from __future__ import annotations

import ipaddress
import struct
from pathlib import Path

import pytest

from kitsune.sanitize import (
    MacAddressMapper,
    PrefixPreservingIPv4Mapper,
    _ones_complement_checksum,
    sanitize_pcap,
)

import numpy as np
from kitsune.engine import Kitsune

def _common_prefix_len(ip_a: str, ip_b: str) -> int:
    a = int(ipaddress.IPv4Address(ip_a))
    b = int(ipaddress.IPv4Address(ip_b))
    xor = a ^ b
    if xor == 0:
        return 32
    return 32 - xor.bit_length()


def _build_eth_ipv4_udp_frame(
    src_mac: bytes,
    dst_mac: bytes,
    src_ip: str,
    dst_ip: str,
    *,
    vlan_id: int | None = None,
) -> bytes:
    eth = dst_mac + src_mac
    if vlan_id is not None:
        eth += struct.pack("!HHH", 0x8100, vlan_id & 0x0FFF, 0x0800)
    else:
        eth += struct.pack("!H", 0x0800)

    payload = b"MODBUS-TEST"
    udp_len = 8 + len(payload)
    udp_hdr = struct.pack("!HHHH", 50000, 502, udp_len, 0)

    ip_total = 20 + len(udp_hdr) + len(payload)
    ip_hdr = bytearray(
        struct.pack(
            "!BBHHHBBH4s4s",
            0x45,
            0,
            ip_total,
            1,
            0,
            64,
            17,
            0,
            ipaddress.IPv4Address(src_ip).packed,
            ipaddress.IPv4Address(dst_ip).packed,
        )
    )
    struct.pack_into("!H", ip_hdr, 10, _ones_complement_checksum(bytes(ip_hdr)))
    return eth + bytes(ip_hdr) + udp_hdr + payload


def _build_eth_ipv4_tcp_frame(
    src_mac: bytes,
    dst_mac: bytes,
    src_ip: str,
    dst_ip: str,
) -> bytes:
    eth = dst_mac + src_mac + struct.pack("!H", 0x0800)
    src_b = ipaddress.IPv4Address(src_ip).packed
    dst_b = ipaddress.IPv4Address(dst_ip).packed
    payload = b"\x00\x01\x00\x00\x00\x06\x01\x03\x00\x00\x00\x02"  # Modbus/TCP Read Holding Registers

    tcp_hdr = bytearray(struct.pack("!HHIIBBHHH", 51234, 502, 100, 200, 0x50, 0x18, 4096, 0, 0))
    pseudo = src_b + dst_b + struct.pack("!BBH", 0, 6, len(tcp_hdr) + len(payload))
    struct.pack_into("!H", tcp_hdr, 16, _ones_complement_checksum(pseudo + bytes(tcp_hdr) + payload))

    ip_total = 20 + len(tcp_hdr) + len(payload)
    ip_hdr = bytearray(struct.pack("!BBHHHBBH4s4s", 0x45, 0, ip_total, 2, 0, 64, 6, 0, src_b, dst_b))
    struct.pack_into("!H", ip_hdr, 10, _ones_complement_checksum(bytes(ip_hdr)))
    return eth + bytes(ip_hdr) + bytes(tcp_hdr) + payload


def _build_eth_arp_request(src_mac: bytes, src_ip: str, target_ip: str) -> bytes:
    eth = b"\xff" * 6 + src_mac + struct.pack("!H", 0x0806)
    arp = struct.pack(
        "!HHBBH6s4s6s4s",
        1,
        0x0800,
        6,
        4,
        1,
        src_mac,
        ipaddress.IPv4Address(src_ip).packed,
        b"\x00" * 6,
        ipaddress.IPv4Address(target_ip).packed,
    )
    return eth + arp


def _write_pcap(path: Path, frames: list[bytes]) -> None:
    ghdr = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    with path.open("wb") as f:
        f.write(ghdr)
        for i, frame in enumerate(frames):
            f.write(struct.pack("<IIII", 1700000000 + i, 0, len(frame), len(frame)))
            f.write(frame)


def _read_pcap_frames(path: Path) -> list[bytes]:
    raw = path.read_bytes()
    offset = 24
    frames: list[bytes] = []
    while offset < len(raw):
        _, _, incl_len, _ = struct.unpack_from("<IIII", raw, offset)
        offset += 16
        frames.append(raw[offset : offset + incl_len])
        offset += incl_len
    return frames


def test_ipv4_prefix_preservation() -> None:
    mapper = PrefixPreservingIPv4Mapper(seed="kitsune-test-seed")
    ip1 = "192.168.10.1"
    ip2 = "192.168.10.2"
    ip3 = "192.168.20.1"

    m1, m2, m3 = mapper.map_ip(ip1), mapper.map_ip(ip2), mapper.map_ip(ip3)

    assert _common_prefix_len(m1, m2) == _common_prefix_len(ip1, ip2)
    assert _common_prefix_len(m1, m3) == _common_prefix_len(ip1, ip3)
    assert m1 != m2
    assert m1 != m3


def test_ipv4_determinism_and_seed_isolation() -> None:
    m_a1 = PrefixPreservingIPv4Mapper(seed="seed-a")
    m_a2 = PrefixPreservingIPv4Mapper(seed="seed-a")
    m_b = PrefixPreservingIPv4Mapper(seed="seed-b")

    assert m_a1.map_ip("10.0.1.50") == m_a2.map_ip("10.0.1.50")
    assert m_a1.map_ip("10.0.1.50") != m_b.map_ip("10.0.1.50")


def test_mac_preserve_oui_and_broadcast() -> None:
    mapper = MacAddressMapper(seed="kitsune-mac-seed", preserve_oui=True)
    orig = "00:1B:1B:01:02:03"
    mapped = mapper.map_mac(orig)

    assert mapped.startswith("00:1b:1b:")
    assert mapped != orig.lower()
    assert mapper.map_mac("ff:ff:ff:ff:ff:ff") == "ff:ff:ff:ff:ff:ff"


def test_mac_full_anonymization_preserves_multicast_bit() -> None:
    mapper = MacAddressMapper(seed="kitsune-mac-seed", preserve_oui=False)
    unicast = mapper.map_mac("00:11:22:33:44:55")
    multicast = mapper.map_mac("01:00:5e:00:00:01")

    assert (int(unicast.split(":")[0], 16) & 0x01) == 0
    assert (int(multicast.split(":")[0], 16) & 0x01) == 1


def test_mac_invalid_raises() -> None:
    mapper = MacAddressMapper(seed="seed")
    with pytest.raises(ValueError, match="MAC inválida"):
        mapper.map_mac("not-a-mac")


def test_sanitize_pcap_vlan_and_sha256(tmp_path: Path) -> None:
    src_pcap = tmp_path / "in.pcap"
    dst_pcap = tmp_path / "out.pcap"
    f1 = _build_eth_ipv4_udp_frame(
        b"\x00\x1b\x1b\x01\x02\x03",
        b"\x00\x1b\x1b\x04\x05\x06",
        "192.168.10.10",
        "192.168.10.20",
        vlan_id=100,
    )
    _write_pcap(src_pcap, [f1])

    stats = sanitize_pcap(src_pcap, dst_pcap, seed="audit-seed", preserve_oui=True)

    assert stats.packets_processed == 1
    assert stats.unique_ipv4 == 2
    assert stats.unique_mac == 2
    assert len(stats.input_sha256) == 64
    assert len(stats.output_sha256) == 64
    assert stats.input_sha256 != stats.output_sha256

    out_frame = _read_pcap_frames(dst_pcap)[0]
    assert out_frame.endswith(b"MODBUS-TEST")
    assert struct.unpack_from("!H", out_frame, 14)[0] == 100
    assert _ones_complement_checksum(out_frame[18:38]) == 0


def test_sanitize_pcap_tcp_checksum_and_arp_no_leak(tmp_path: Path) -> None:
    src_pcap = tmp_path / "ot.pcap"
    dst_pcap = tmp_path / "ot_anon.pcap"
    src_ip, dst_ip = "10.20.30.10", "10.20.30.20"
    plc_mac = b"\x00\x1b\x1b\xaa\xbb\xcc"
    hmi_mac = b"\x00\x1b\x1b\xdd\xee\xff"

    tcp_frame = _build_eth_ipv4_tcp_frame(hmi_mac, plc_mac, src_ip, dst_ip)
    arp_frame = _build_eth_arp_request(hmi_mac, src_ip, dst_ip)
    _write_pcap(src_pcap, [tcp_frame, arp_frame])

    stats = sanitize_pcap(src_pcap, dst_pcap, seed="ot-seed", preserve_oui=True)
    assert stats.packets_processed == 2
    assert stats.unique_ipv4 == 2
    assert stats.unique_mac == 2

    out_tcp, out_arp = _read_pcap_frames(dst_pcap)

    # Cero fugas de las IPs originales ni en TCP ni en ARP
    raw_src = ipaddress.IPv4Address(src_ip).packed
    raw_dst = ipaddress.IPv4Address(dst_ip).packed
    assert raw_src not in out_tcp and raw_dst not in out_tcp
    assert raw_src not in out_arp and raw_dst not in out_arp

    # Checksums IPv4 y TCP siguen siendo válidos tras la reescritura
    ip_hdr = out_tcp[14:34]
    tcp_seg = out_tcp[34:]
    assert _ones_complement_checksum(ip_hdr) == 0
    pseudo = ip_hdr[12:16] + ip_hdr[16:20] + struct.pack("!BBH", 0, 6, len(tcp_seg))
    assert _ones_complement_checksum(pseudo + tcp_seg) == 0

    # En ARP: broadcast y THA cero preservados; SHA consistente con TCP src MAC
    assert out_arp[0:6] == b"\xff" * 6
    assert out_arp[14 + 18 : 14 + 24] == b"\x00" * 6
    assert out_arp[14 + 8 : 14 + 14] == out_tcp[6:12]


def test_sanitize_pcapng_rejected(tmp_path: Path) -> None:
    fake_pcapng = tmp_path / "sample.pcapng"
    fake_pcapng.write_bytes(b"\x0a\x0d\x0d\x0a" + b"\x00" * 24)
    with pytest.raises(ValueError, match="PCAPNG"):
        sanitize_pcap(fake_pcapng, tmp_path / "out.pcap", seed="s")

def _build_timed_tcp_frame(
    src_mac: bytes,
    dst_mac: bytes,
    src_ip: str,
    dst_ip: str,
    src_port: int,
    dst_port: int,
    payload: bytes,
) -> bytes:
    eth = dst_mac + src_mac + struct.pack("!H", 0x0800)
    src_b = ipaddress.IPv4Address(src_ip).packed
    dst_b = ipaddress.IPv4Address(dst_ip).packed

    tcp_hdr = bytearray(
        struct.pack("!HHIIBBHHH", src_port, dst_port, 1000, 2000, 0x50, 0x18, 4096, 0, 0)
    )
    pseudo = src_b + dst_b + struct.pack("!BBH", 0, 6, len(tcp_hdr) + len(payload))
    struct.pack_into("!H", tcp_hdr, 16, _ones_complement_checksum(pseudo + bytes(tcp_hdr) + payload))

    ip_total = 20 + len(tcp_hdr) + len(payload)
    ip_hdr = bytearray(
        struct.pack("!BBHHHBBH4s4s", 0x45, 0, ip_total, 7, 0, 64, 6, 0, src_b, dst_b)
    )
    struct.pack_into("!H", ip_hdr, 10, _ones_complement_checksum(bytes(ip_hdr)))
    return eth + bytes(ip_hdr) + bytes(tcp_hdr) + payload


def _write_pcap_timed(path: Path, timed_frames: list[tuple[int, int, bytes]]) -> None:
    ghdr = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    with path.open("wb") as f:
        f.write(ghdr)
        for ts_sec, ts_usec, frame in timed_frames:
            f.write(struct.pack("<IIII", ts_sec, ts_usec, len(frame), len(frame)))
            f.write(frame)


def _run_kitsune_trace(pcap_path: Path, total_packets: int) -> tuple[list[np.ndarray], list[float]]:
    np.random.seed(1337)
    engine = Kitsune(
        str(pcap_path),
        limit=total_packets,
        max_autoencoder_size=10,
        FM_grace_period=10,
        AD_grace_period=20,
    )
    vectors: list[np.ndarray] = []
    rmses: list[float] = []
    while True:
        vec = engine.FE.get_next_vector()
        if len(vec) == 0:
            break
        vectors.append(np.asarray(vec, dtype=np.float64).copy())
        rmses.append(float(engine.AnomDetector.process(vec)))
    return vectors, rmses


def test_kitsune_rmse_invariance_after_sanitization(tmp_path: Path) -> None:
    src_pcap = tmp_path / "ot_original.pcap"
    anon_pcap = tmp_path / "ot_sanitized.pcap"

    hmi_mac = b"\x00\x1b\x1b\x10\x20\x30"
    plc_mac = b"\x00\x1b\x1b\x40\x50\x60"
    hmi_ip = "10.42.10.15"
    plc_ip = "10.42.10.100"

    timed_frames: list[tuple[int, int, bytes]] = []
    base_sec = 1700001000
    t_usec = 0

    for i in range(60):
        # Tráfico base estable en gracia (0..44) y ráfaga anómala al final (45..59)
        is_anomaly = i >= 45
        delta_usec = 2_000 if is_anomaly else 120_000 + (i % 5) * 15_000
        t_usec += delta_usec
        ts_sec = base_sec + (t_usec // 1_000_000)
        ts_rem = t_usec % 1_000_000

        if i % 2 == 0:
            payload = (b"\x00\x01\x00\x00\x00\x06\x01\x03" + b"A" * (180 if is_anomaly else 4 + (i % 3)))
            frame = _build_timed_tcp_frame(hmi_mac, plc_mac, hmi_ip, plc_ip, 51234, 502, payload)
        else:
            payload = (b"\x00\x01\x00\x00\x00\x05\x01\x03" + b"B" * (140 if is_anomaly else 5 + (i % 4)))
            frame = _build_timed_tcp_frame(plc_mac, hmi_mac, plc_ip, hmi_ip, 502, 51234, payload)
        timed_frames.append((ts_sec, ts_rem, frame))

    _write_pcap_timed(src_pcap, timed_frames)
    sanitize_pcap(src_pcap, anon_pcap, seed="invariance-audit", preserve_oui=False)

    vecs_orig, rmse_orig = _run_kitsune_trace(src_pcap, len(timed_frames))
    vecs_anon, rmse_anon = _run_kitsune_trace(anon_pcap, len(timed_frames))

    assert len(vecs_orig) == 60
    assert len(vecs_anon) == 60
    assert all(v.shape == (100,) for v in vecs_orig)
    assert any(score > 0.0 for score in rmse_orig[30:])

    np.testing.assert_allclose(vecs_orig, vecs_anon, rtol=1e-12, atol=1e-12)
    np.testing.assert_allclose(rmse_orig, rmse_anon, rtol=1e-12, atol=1e-12)