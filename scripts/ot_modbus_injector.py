#!/usr/bin/env python3
"""Raw AF_PACKET Modbus/TCP OT/SCADA traffic generator (Benign Polling + Unauthorized Writes)."""
from __future__ import annotations

import socket
import struct
import sys
import time


def _build_modbus_frame(
    src_mac: bytes,
    dst_mac: bytes,
    src_ip: str,
    dst_ip: str,
    sport: int,
    dport: int,
    tx_id: int,
    func_code: int,
    pdu_data: bytes,
) -> bytes:
    mbap = struct.pack("!HHHB", tx_id & 0xFFFF, 0, len(pdu_data) + 2, 1)
    modbus_payload = mbap + struct.pack("!B", func_code) + pdu_data

    eth = dst_mac + src_mac + struct.pack("!H", 0x0800)
    total_len = 20 + 20 + len(modbus_payload)
    ip = struct.pack(
        "!BBHHHBBH4s4s",
        0x45, 0, total_len, tx_id & 0xFFFF, 0, 64, 6, 0,
        socket.inet_aton(src_ip), socket.inet_aton(dst_ip),
    )
    tcp = struct.pack("!HHLLBBHHH", sport, dport, tx_id * 100, 0, 0x50, 0x18, 8192, 0, 0)
    return eth + ip + tcp + modbus_payload


def main() -> None:
    iface = sys.argv[1] if len(sys.argv) > 1 else "eth0"
    sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW)
    sock.bind((iface, 0))

    hmi_mac = b"\x00\x1b\x1b\x01\x00\x05"
    plc_mac = b"\x00\x1b\x1b\x01\x00\x20"
    atk_mac = b"\xde\xad\xbe\xef\x00\x99"

    print(f"[*] Phase 1: Sending 4,500 benign Modbus/TCP FC 0x03 polling frames on {iface}...")
    for i in range(1, 4501):
        if i % 2 == 1:
            frame = _build_modbus_frame(
                hmi_mac, plc_mac, "10.10.1.5", "10.10.1.20", 49152, 502,
                i, 0x03, struct.pack("!HH", 0x0000, 0x000A),
            )
        else:
            frame = _build_modbus_frame(
                plc_mac, hmi_mac, "10.10.1.20", "10.10.1.5", 502, 49152,
                i - 1, 0x03, struct.pack("!B", 20) + b"\x00\x2a" * 10,
            )
        sock.send(frame)
        time.sleep(0.002)

    print(f"[!] Phase 2: Injecting 1,500 unauthorized Modbus/TCP FC 0x06/0x10 write frames on {iface}...")
    for i in range(4501, 6001):
        if i % 3 == 0:
            pdu = struct.pack("!HH", 0x0001, 0xFFFF)
            fc = 0x06
        else:
            pdu = struct.pack("!HHB", 0x0000, 32, 64) + b"\xff\x00" * 32
            fc = 0x10
        frame = _build_modbus_frame(
            atk_mac, plc_mac, "10.10.1.99", "10.10.1.20", 40000 + (i % 500), 502,
            i, fc, pdu,
        )
        sock.send(frame)
        time.sleep(0.0005)

    sock.close()
    print("[✓] Done: 6,000 Modbus/TCP frames injected.")


if __name__ == "__main__":
    main()
