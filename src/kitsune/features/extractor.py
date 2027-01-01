from __future__ import annotations

#Check if cython code has been compiled
import os
import subprocess

use_extrapolation=False #experimental correlation code
if use_extrapolation:
    print("Importing AfterImage Cython Library")
    if not os.path.isfile("AfterImage.c"): #has not yet been compiled, so try to do so...
        cmd = "python setup.py build_ext --inplace"
        subprocess.call(cmd,shell=True)
#Import dependencies
import csv
from decimal import Decimal
from functools import lru_cache
import platform
import sys
from typing import Any, NamedTuple

import numpy as np
import kitsune.features.netstat as ns


class _ScapyBackend(NamedTuple):
    rdpcap: Any
    IP: Any
    IPv6: Any
    TCP: Any
    UDP: Any
    ARP: Any
    ICMP: Any


@lru_cache(maxsize=1)
def _load_scapy() -> _ScapyBackend:
    """Lazily import only the Scapy layers required for offline PCAP fallback."""
    from scapy.layers.inet import ICMP, IP, TCP, UDP
    from scapy.layers.inet6 import IPv6
    from scapy.layers.l2 import ARP
    from scapy.utils import rdpcap

    return _ScapyBackend(
        rdpcap=rdpcap,
        IP=IP,
        IPv6=IPv6,
        TCP=TCP,
        UDP=UDP,
        ARP=ARP,
        ICMP=ICMP,
    )


#Extracts Kitsune features from given pcap file one packet at a time using "get_next_vector()"
# If wireshark is installed (tshark) it is used to parse (it's faster), otherwise, scapy is used (much slower).
# If wireshark is used then a tsv file (parsed version of the pcap) will be made -which you can use as your input next time
class FE:
    def __init__(self,file_path,limit=np.inf):
        self.path = file_path
        self.limit = limit
        self.parse_type = None #unknown
        self.curPacketIndx = 0
        self.tsvin = None #used for parsing TSV file
        self.scapyin = None #used for parsing pcap with scapy
        self._scapy: _ScapyBackend | None = None
        self._t0_epoch: Decimal | None = None  # relative epoch anchor (avoids float64 ULP drift)

        ### Prep pcap ##
        self.__prep__()

        ### Prep Feature extractor (AfterImage) ###
        maxHost = 100000000000
        maxSess = 100000000000
        self.nstat = ns.netStat(np.nan, maxHost, maxSess)

    def _get_tshark_path(self):
        if platform.system() == 'Windows':
            return "C:\\Program Files\\Wireshark\\tshark.exe"
        else:
            system_path = os.environ['PATH']
            for path in system_path.split(os.pathsep):
                filename = os.path.join(path, 'tshark')
                if os.path.isfile(filename):
                    return filename
        return ''

    def __prep__(self):
        ### Find file: ###
        if not os.path.isfile(self.path):  # file does not exist
            print("File: " + self.path + " does not exist")
            raise Exception()

        ### check file type ###
        type = self.path.split('.')[-1]

        self._tshark = self._get_tshark_path()
        ##If file is TSV (pre-parsed by wireshark script)
        if type == "tsv":
            self.parse_type = "tsv"

        ##If file is pcap
        elif type == "pcap" or type == 'pcapng':
            # Try parsing via tshark dll of wireshark (faster)
            if os.path.isfile(self._tshark):
                self.pcap2tsv_with_tshark()  # creates local tsv file
                self.path += ".tsv"
                self.parse_type = "tsv"
            else: # Otherwise, parse with scapy (slower)
                print("tshark not found. Trying scapy...")
                self.parse_type = "scapy"
        else:
            print("File: " + self.path + " is not a tsv or pcap file")
            raise Exception()

        ### open readers ##
        if self.parse_type == "tsv":
            maxInt = sys.maxsize
            decrement = True
            while decrement:
                # decrease the maxInt value by factor 10
                # as long as the OverflowError occurs.
                decrement = False
                try:
                    csv.field_size_limit(maxInt)
                except OverflowError:
                    maxInt = int(maxInt / 10)
                    decrement = True

            print("counting lines in file...")
            num_lines = sum(1 for line in open(self.path))
            print("There are " + str(num_lines) + " Packets.")
            self.limit = min(self.limit, num_lines-1)
            self.tsvinf = open(self.path, 'rt', encoding="utf8")
            self.tsvin = csv.reader(self.tsvinf, delimiter='\t')
            row = self.tsvin.__next__() #move iterator past header

        else: # scapy
            print("Reading PCAP file via Scapy...")
            self._scapy = _load_scapy()
            self.scapyin = self._scapy.rdpcap(self.path)
            self.limit = len(self.scapyin)
            print("Loaded " + str(len(self.scapyin)) + " Packets.")

    def _to_relative_timestamp(self, raw_timestamp: str | Decimal | float | int) -> float:
        """Convert an absolute epoch timestamp to seconds relative to the first packet.

        Subtracting t0 in Decimal avoids IEEE 754 float64 precision loss (~238 ns ULP
        at modern Unix epochs ~1.7e9 s) before handing the value to AfterImage.
        """
        if isinstance(raw_timestamp, str):
            ts_dec = Decimal(raw_timestamp.strip())
        elif type(raw_timestamp) is Decimal:
            ts_dec = raw_timestamp
        else:
            # Preserves exact digits for Scapy EDecimal, int, and float inputs
            ts_dec = Decimal(str(raw_timestamp))

        if self._t0_epoch is None:
            self._t0_epoch = ts_dec
            return 0.0
        return float(ts_dec - self._t0_epoch)

    def get_next_vector(self):
        if self.curPacketIndx == self.limit:
            if self.parse_type == 'tsv':
                self.tsvinf.close()
            return []

        ### Parse next packet ###
        if self.parse_type == "tsv":
            row = self.tsvin.__next__()
            IPtype = np.nan
            timestamp = row[0]
            framelen = row[1]
            srcIP = ''
            dstIP = ''
            if row[4] != '':  # IPv4
                srcIP = row[4]
                dstIP = row[5]
                IPtype = 0
            elif row[17] != '':  # ipv6
                srcIP = row[17]
                dstIP = row[18]
                IPtype = 1
            srcproto = row[6] + row[
                8]  # UDP or TCP port: the concatenation of the two port strings will will results in an OR "[tcp|udp]"
            dstproto = row[7] + row[9]  # UDP or TCP port
            srcMAC = row[2]
            dstMAC = row[3]
            if srcproto == '':  # it's a L2/L1 level protocol
                if row[12] != '':  # is ARP
                    srcproto = 'arp'
                    dstproto = 'arp'
                    srcIP = row[14]  # src IP (ARP)
                    dstIP = row[16]  # dst IP (ARP)
                    IPtype = 0
                elif row[10] != '':  # is ICMP
                    srcproto = 'icmp'
                    dstproto = 'icmp'
                    IPtype = 0
                elif srcIP + srcproto + dstIP + dstproto == '':  # some other protocol
                    srcIP = row[2]  # src MAC
                    dstIP = row[3]  # dst MAC

        elif self.parse_type == "scapy":
            scapy = self._scapy if self._scapy is not None else _load_scapy()
            packet = self.scapyin[self.curPacketIndx]
            IPtype = np.nan
            timestamp = packet.time
            framelen = len(packet)
            if packet.haslayer(scapy.IP):  # IPv4
                srcIP = packet[scapy.IP].src
                dstIP = packet[scapy.IP].dst
                IPtype = 0
            elif packet.haslayer(scapy.IPv6):  # ipv6
                srcIP = packet[scapy.IPv6].src
                dstIP = packet[scapy.IPv6].dst
                IPtype = 1
            else:
                srcIP = ''
                dstIP = ''

            if packet.haslayer(scapy.TCP):
                srcproto = str(packet[scapy.TCP].sport)
                dstproto = str(packet[scapy.TCP].dport)
            elif packet.haslayer(scapy.UDP):
                srcproto = str(packet[scapy.UDP].sport)
                dstproto = str(packet[scapy.UDP].dport)
            else:
                srcproto = ''
                dstproto = ''

            srcMAC = packet.src
            dstMAC = packet.dst
            if srcproto == '':  # it's a L2/L1 level protocol
                if packet.haslayer(scapy.ARP):  # is ARP
                    srcproto = 'arp'
                    dstproto = 'arp'
                    srcIP = packet[scapy.ARP].psrc  # src IP (ARP)
                    dstIP = packet[scapy.ARP].pdst  # dst IP (ARP)
                    IPtype = 0
                elif packet.haslayer(scapy.ICMP):  # is ICMP
                    srcproto = 'icmp'
                    dstproto = 'icmp'
                    IPtype = 0
                elif srcIP + srcproto + dstIP + dstproto == '':  # some other protocol
                    srcIP = packet.src  # src MAC
                    dstIP = packet.dst  # dst MAC
        else:
            return []

        self.curPacketIndx = self.curPacketIndx + 1


        ### Extract Features
        try:
            return self.nstat.updateGetStats(IPtype, srcMAC, dstMAC, srcIP, srcproto, dstIP, dstproto,
                                                 int(framelen),
                                                 self._to_relative_timestamp(timestamp))
        except Exception as e:
            print(e)
            return []


    def pcap2tsv_with_tshark(self):
        print('Parsing with tshark...')
        tsv_path = self.path + ".tsv"
        cmd = [
            self._tshark,
            "-r",
            "-",
            "-T",
            "fields",
            "-e", "frame.time_epoch",
            "-e", "frame.len",
            "-e", "eth.src",
            "-e", "eth.dst",
            "-e", "ip.src",
            "-e", "ip.dst",
            "-e", "tcp.srcport",
            "-e", "tcp.dstport",
            "-e", "udp.srcport",
            "-e", "udp.dstport",
            "-e", "icmp.type",
            "-e", "icmp.code",
            "-e", "arp.opcode",
            "-e", "arp.src.hw_mac",
            "-e", "arp.src.proto_ipv4",
            "-e", "arp.dst.hw_mac",
            "-e", "arp.dst.proto_ipv4",
            "-e", "ipv6.src",
            "-e", "ipv6.dst",
            "-E", "header=y",
            "-E", "occurrence=f",
        ]
        try:
            with open(self.path, "rb") as fin, open(tsv_path, "wb") as fout:
                proc = subprocess.run(
                    cmd,
                    stdin=fin,
                    stdout=fout,
                    stderr=subprocess.PIPE,
                    check=False,
                )
        except OSError:
            if os.path.exists(tsv_path):
                os.remove(tsv_path)
            raise

        if proc.returncode != 0 or not os.path.exists(tsv_path) or os.path.getsize(tsv_path) == 0:
            stderr_msg = (proc.stderr or b"").decode("utf-8", errors="replace").strip()
            if os.path.exists(tsv_path):
                os.remove(tsv_path)
            raise RuntimeError(
                f"tshark failed (exit {proc.returncode}) while parsing {self.path!r}: "
                f"{stderr_msg or 'empty TSV output'}"
            )
        print("tshark parsing complete. File saved as: " + tsv_path)

    def get_num_features(self):
        return len(self.nstat.getNetStatHeaders())
