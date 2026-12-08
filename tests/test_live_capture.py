"""Unit tests for pure-Python L2 live packet parsing and LiveKitsune streaming."""
from __future__ import annotations

import socket
import struct
import os
import re
import subprocess
import sys

import numpy as np

from kitsune.features.live import LiveKitsune, parse_ethernet_frame


def _build_eth_ipv4_tcp(
    src_mac: bytes,
    dst_mac: bytes,
    src_ip: str,
    dst_ip: str,
    sport: int,
    dport: int,
    payload: bytes = b"",
    vlan_id: int | None = None,
) -> bytes:
    eth_hdr = dst_mac + src_mac
    if vlan_id is not None:
        eth_hdr += struct.pack("!HHH", 0x8100, vlan_id, 0x0800)
    else:
        eth_hdr += struct.pack("!H", 0x0800)

    total_len = 20 + 20 + len(payload)
    ip_hdr = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        total_len,
        1,
        0,
        64,
        6,  # TCP
        0,
        socket.inet_aton(src_ip),
        socket.inet_aton(dst_ip),
    )
    tcp_hdr = struct.pack("!HHLLBBHHH", sport, dport, 1, 0, 0x50, 0x18, 8192, 0, 0)
    return eth_hdr + ip_hdr + tcp_hdr + payload


def _build_eth_arp(src_mac: bytes, dst_mac: bytes, src_ip: str, dst_ip: str) -> bytes:
    eth_hdr = dst_mac + src_mac + struct.pack("!H", 0x0806)
    arp_hdr = struct.pack(
        "!HHBBH6s4s6s4s",
        1,
        0x0800,
        6,
        4,
        1,
        src_mac,
        socket.inet_aton(src_ip),
        dst_mac,
        socket.inet_aton(dst_ip),
    )
    return eth_hdr + arp_hdr


def test_parse_ipv4_tcp_and_8021q_modbus() -> None:
    src_mac = b"\x00\x11\x22\x33\x44\x55"
    dst_mac = b"\x66\x77\x88\x99\xaa\xbb"
    frame = _build_eth_ipv4_tcp(
        src_mac,
        dst_mac,
        "10.10.1.5",
        "10.10.1.20",
        49152,
        502,  # Modbus/TCP
        payload=b"\x00\x01\x00\x00\x00\x06\x01\x03\x00\x00\x00\x0a",
        vlan_id=100,
    )
    parsed = parse_ethernet_frame(frame, timestamp=1700000000.25)
    assert parsed is not None
    assert parsed.ip_type == 0.0
    assert parsed.src_mac == "00:11:22:33:44:55"
    assert parsed.dst_mac == "66:77:88:99:aa:bb"
    assert parsed.src_ip == "10.10.1.5"
    assert parsed.dst_ip == "10.10.1.20"
    assert parsed.src_proto == "49152"
    assert parsed.dst_proto == "502"
    assert parsed.frame_len == len(frame)


def test_parse_arp_and_raw_l2_fallback() -> None:
    src_mac = b"\xaa\xbb\xcc\xdd\xee\xff"
    dst_mac = b"\xff\xff\xff\xff\xff\xff"
    arp_frame = _build_eth_arp(src_mac, dst_mac, "192.168.10.1", "192.168.10.2")
    parsed_arp = parse_ethernet_frame(arp_frame, timestamp=1.0)
    assert parsed_arp is not None
    assert parsed_arp.src_proto == "arp"
    assert parsed_arp.dst_proto == "arp"
    assert parsed_arp.src_ip == "192.168.10.1"
    assert parsed_arp.dst_ip == "192.168.10.2"

    # Pure L2 frame (LLDP ethertype 0x88cc)
    lldp = dst_mac + src_mac + struct.pack("!H", 0x88CC) + b"\x00" * 32
    parsed_l2 = parse_ethernet_frame(lldp, timestamp=2.0)
    assert parsed_l2 is not None
    assert np.isnan(parsed_l2.ip_type)
    assert parsed_l2.src_ip == "aa:bb:cc:dd:ee:ff"
    assert parsed_l2.dst_ip == "ff:ff:ff:ff:ff:ff"


def test_live_kitsune_streaming_r100_and_inference() -> None:
    engine = LiveKitsune(max_autoencoder_size=10, FM_grace_period=20, AD_grace_period=30)
    assert engine.num_features == 100

    src_mac = b"\x00\x0c\x29\x00\x00\x01"
    dst_mac = b"\x00\x0c\x29\x00\x00\x02"
    scores: list[float] = []
    for i in range(65):
        frame = _build_eth_ipv4_tcp(
            src_mac,
            dst_mac,
            "10.0.0.10",
            "10.0.0.20",
            50000,
            502,
            payload=b"\x00" * 12,
        )
        res = engine.process_frame(frame, timestamp=1000.0 + i * 0.1)
        assert res is not None
        rmse, _ = res
        scores.append(rmse)

    assert engine.packets_processed == 65
    assert all(s == 0.0 for s in scores[:50])
    assert all(np.isfinite(s) and s >= 0.0 for s in scores[50:])
    assert any(s > 0.0 for s in scores[50:])


def test_cli_live_help() -> None:
    env = {k: v for k, v in os.environ.items() if k not in {"FORCE_COLOR", "CLICOLOR_FORCE"}}
    env["NO_COLOR"] = "1"
    env["TERM"] = "dumb"
    proc = subprocess.run(
        [sys.executable, "-m", "kitsune", "live", "--help"],
        capture_output=True,
        text=True,
        env=env,
        check=False,
    )
    assert proc.returncode == 0
    clean_stdout = re.sub(r"\x1b\[[0-9;]*m", "", proc.stdout)
    assert "--interface" in clean_stdout
    assert "--calib-pkts" in clean_stdout
