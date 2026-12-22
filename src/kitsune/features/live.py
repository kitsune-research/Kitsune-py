"""
Kitsune NIDS: Zero-Copy Pure-Python Live L2 Capture & Streaming Engine.

Reads raw Ethernet frames directly from a passive SPAN interface via Linux
AF_PACKET sockets, decodes L2/L3/L4 headers (including 802.1Q VLAN tags)
with zero external dependencies, and feeds the canonical R^100 AfterImage
feature extractor in strict O(1) memory.
"""
from __future__ import annotations

import socket
import struct
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Iterator, Optional, Tuple

import numpy as np

import kitsune.features.netstat as ns
from kitsune.features.bpf import BPFProgram, attach_bpf, compile_bpf
from kitsune.model.kitnet import KitNET

SOL_PACKET = 263
PACKET_STATISTICS = 6
ETH_P_ALL = 0x0003


@dataclass(frozen=True)
class ParsedPacket:
    """Canonical packet metadata aligned 1:1 with Kitsune AfterImage FE."""

    ip_type: float
    src_mac: str
    dst_mac: str
    src_ip: str
    src_proto: str
    dst_ip: str
    dst_proto: str
    frame_len: int
    timestamp: float


def _format_mac(raw: bytes) -> str:
    return ":".join(f"{b:02x}" for b in raw)


def parse_ethernet_frame(frame: bytes, timestamp: float) -> Optional[ParsedPacket]:
    """
    Decodes raw L2 Ethernet frame bytes into the 9-field tuple required by
    netStat.updateGetStats, preserving parity with extractor.py (tshark/scapy).
    Supports 802.1Q/802.1ad VLAN tags, IPv4, IPv6, ARP, TCP, UDP, ICMP, and
    raw L2 industrial/control frames (STP, LLDP, GOOSE, PROFINET).
    """
    frame_len = len(frame)
    if frame_len < 14:
        return None

    dst_mac = _format_mac(frame[0:6])
    src_mac = _format_mac(frame[6:12])
    ethertype = struct.unpack("!H", frame[12:14])[0]
    offset = 14

    # Peel 802.1Q / QinQ VLAN tags cleanly (common on enterprise/OT SPAN ports)
    while ethertype in (0x8100, 0x88A8, 0x9100) and frame_len >= offset + 4:
        ethertype = struct.unpack("!H", frame[offset + 2 : offset + 4])[0]
        offset += 4

    ip_type: float = np.nan
    src_ip = ""
    dst_ip = ""
    src_proto = ""
    dst_proto = ""

    if ethertype == 0x0800 and frame_len >= offset + 20:  # IPv4
        ihl = (frame[offset] & 0x0F) * 4
        if ihl >= 20 and frame_len >= offset + ihl:
            proto = frame[offset + 9]
            src_ip = socket.inet_ntoa(frame[offset + 12 : offset + 16])
            dst_ip = socket.inet_ntoa(frame[offset + 16 : offset + 20])
            ip_type = 0.0
            l4_off = offset + ihl
            if proto in (6, 17) and frame_len >= l4_off + 4:  # TCP / UDP
                sport, dport = struct.unpack("!HH", frame[l4_off : l4_off + 4])
                src_proto = str(sport)
                dst_proto = str(dport)
            elif proto == 1:  # ICMP
                src_proto = "icmp"
                dst_proto = "icmp"

    elif ethertype == 0x86DD and frame_len >= offset + 40:  # IPv6
        next_hdr = frame[offset + 6]
        src_ip = socket.inet_ntop(socket.AF_INET6, frame[offset + 8 : offset + 24])
        dst_ip = socket.inet_ntop(socket.AF_INET6, frame[offset + 24 : offset + 40])
        ip_type = 1.0
        l4_off = offset + 40
        if next_hdr in (6, 17) and frame_len >= l4_off + 4:
            sport, dport = struct.unpack("!HH", frame[l4_off : l4_off + 4])
            src_proto = str(sport)
            dst_proto = str(dport)
        elif next_hdr == 58:  # ICMPv6
            src_proto = "icmp"
            dst_proto = "icmp"

    elif ethertype == 0x0806 and frame_len >= offset + 28:  # ARP
        src_proto = "arp"
        dst_proto = "arp"
        src_ip = socket.inet_ntoa(frame[offset + 14 : offset + 18])
        dst_ip = socket.inet_ntoa(frame[offset + 24 : offset + 28])
        ip_type = 0.0

    # Pure L2 fallback (mirrors extractor.py semantics)
    if src_ip + src_proto + dst_ip + dst_proto == "":
        src_ip = src_mac
        dst_ip = dst_mac

    return ParsedPacket(
        ip_type=ip_type,
        src_mac=src_mac,
        dst_mac=dst_mac,
        src_ip=src_ip,
        src_proto=src_proto,
        dst_ip=dst_ip,
        dst_proto=dst_proto,
        frame_len=frame_len,
        timestamp=timestamp,
    )


def _read_interface_sysfs_counter(
    interface: str,
    counter: str,
    sysfs_root: Optional[Path] = None,
) -> Optional[int]:
    """Reads a numeric interface statistics counter from Linux sysfs safely."""
    sysfs_path = (
        Path(f"/sys/class/net/{interface}/statistics/{counter}")
        if sysfs_root is None
        else sysfs_root / interface / "statistics" / counter
    )
    try:
        return int(sysfs_path.read_text(encoding="utf-8").strip())
    except (OSError, ValueError):
        return None


def read_interface_tx_packets(
    interface: str,
    sysfs_root: Optional[Path] = None,
) -> Optional[int]:
    """Reads kernel TX packet counter from sysfs to audit strict passive silence."""
    return _read_interface_sysfs_counter(interface, "tx_packets", sysfs_root=sysfs_root)


def read_interface_rx_dropped(
    interface: str,
    sysfs_root: Optional[Path] = None,
) -> Optional[int]:
    """Reads NIC/driver RX dropped counter from sysfs to surface edge/vSwitch drops."""
    return _read_interface_sysfs_counter(interface, "rx_dropped", sysfs_root=sysfs_root)


class AFPacketCapture:
    """Linux AF_PACKET raw L2 capture context manager with kernel drop telemetry."""

    def __init__(
        self,
        interface: str,
        rcvbuf_bytes: int = 16 * 1024 * 1024,
        timeout_sec: float = 0.5,
        bpf_filter: Optional[str] = None,
    ) -> None:
        if not hasattr(socket, "AF_PACKET"):
            raise RuntimeError(
                "Live AF_PACKET capture requires Linux. On Windows/macOS, "
                "use 'kitsune run --input <trace.pcap>'."
            )
        self.interface = interface
        self.rcvbuf_bytes = rcvbuf_bytes
        self.timeout_sec = timeout_sec
        cleaned_bpf = bpf_filter.strip() if bpf_filter is not None else ""
        self.bpf_filter: Optional[str] = cleaned_bpf or None
        self.bpf_insn_count: int = 0
        self._sock: Optional[socket.socket] = None

    def open(self) -> None:
        compiled_bpf: Optional[BPFProgram] = None
        if self.bpf_filter is not None:
            compiled_bpf = compile_bpf(self.bpf_filter)

        sock = socket.socket(
            socket.AF_PACKET,
            socket.SOCK_RAW,
            socket.ntohs(ETH_P_ALL),
        )
        try:
            try:
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, self.rcvbuf_bytes)
            except OSError:
                pass
            if compiled_bpf is not None:
                self.bpf_insn_count = attach_bpf(sock, compiled_bpf)
            else:
                self.bpf_insn_count = 0
            sock.settimeout(self.timeout_sec)
            sock.bind((self.interface, 0))
        except Exception:
            sock.close()
            raise
        self._sock = sock

    def close(self) -> None:
        if self._sock is not None:
            self._sock.close()
            self._sock = None

    def get_kernel_stats(self) -> Tuple[int, int]:
        """Returns (tp_packets, tp_drops) from kernel PACKET_STATISTICS."""
        if self._sock is None:
            return (0, 0)
        try:
            raw = self._sock.getsockopt(SOL_PACKET, PACKET_STATISTICS, 8)
            tp_packets, tp_drops = struct.unpack("II", raw)
            return int(tp_packets), int(tp_drops)
        except OSError:
            return (0, 0)

    def packets(self) -> Iterator[Tuple[bytes, float]]:
        """Yields (raw_frame, epoch_timestamp); yields (b'', ts) on poll timeout."""
        if self._sock is None:
            raise RuntimeError("Socket not opened. Call open() first.")
        while True:
            try:
                raw_frame = self._sock.recv(65535)
                yield raw_frame, time.time()
            except socket.timeout:
                yield b"", time.time()

    def __enter__(self) -> "AFPacketCapture":
        self.open()
        return self

    def __exit__(self, exc_type, exc_val, exc_tb) -> None:
        self.close()


class LiveKitsune:
    """
    Streaming Kitsune detector fed directly by raw L2 Ethernet frames.
    Preserves exact AfterImage R^100 extraction and KitNET O(k^2) online SGD.
    """

    def __init__(
        self,
        max_autoencoder_size: int = 10,
        FM_grace_period: int = 1000,
        AD_grace_period: int = 2000,
        learning_rate: float = 0.1,
        hidden_ratio: float = 0.75,
        max_host: int = 100000,
        max_sess: int = 100000,
    ) -> None:
        self.nstat = ns.netStat(np.nan, max_host, max_sess)
        self.num_features = len(self.nstat.getNetStatHeaders())
        self.AnomDetector = KitNET(
            self.num_features,
            max_autoencoder_size,
            FM_grace_period,
            AD_grace_period,
            learning_rate,
            hidden_ratio,
        )
        self.packets_processed = 0

    def process_frame(
        self,
        raw_frame: bytes,
        timestamp: Optional[float] = None,
    ) -> Optional[Tuple[float, ParsedPacket]]:
        """Extracts R^100 vector from raw L2 bytes and runs one KitNET step."""
        ts = time.time() if timestamp is None else float(timestamp)
        parsed = parse_ethernet_frame(raw_frame, ts)
        if parsed is None:
            return None

        vec = self.nstat.updateGetStats(
            parsed.ip_type,
            parsed.src_mac,
            parsed.dst_mac,
            parsed.src_ip,
            parsed.src_proto,
            parsed.dst_ip,
            parsed.dst_proto,
            parsed.frame_len,
            parsed.timestamp,
        )
        rmse = float(self.AnomDetector.process(vec))
        self.packets_processed += 1
        return rmse, parsed
