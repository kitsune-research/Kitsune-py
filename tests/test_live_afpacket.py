from __future__ import annotations

import socket
import struct
from pathlib import Path
from typing import Any

import numpy as np
import pytest

import kitsune.features.live as live_mod
from kitsune.features.live import (
    AFPacketCapture,
    parse_ethernet_frame,
    read_interface_tx_packets,
)


def test_parse_ethernet_frame_icmp_ipv6_and_pure_l2() -> None:
    dst_mac = b"\xaa\xbb\xcc\xdd\xee\x02"
    src_mac = b"\xaa\xbb\xcc\xdd\xee\x01"

    # IPv4 ICMP (proto=1)
    ipv4_icmp = (
        struct.pack("!6s6sH", dst_mac, src_mac, 0x0800)
        + struct.pack(
            "!BBHHHBBH4s4s",
            0x45,
            0,
            28,
            1,
            0,
            64,
            1,
            0,
            socket.inet_aton("10.10.1.5"),
            socket.inet_aton("10.10.1.20"),
        )
        + b"\x08\x00\x00\x00\x00\x01\x00\x01"
    )
    pkt_icmp = parse_ethernet_frame(ipv4_icmp, 100.0)
    assert pkt_icmp is not None
    assert pkt_icmp.ip_type == 0.0
    assert pkt_icmp.src_proto == "icmp"
    assert pkt_icmp.dst_proto == "icmp"

    # IPv6 TCP (next_hdr=6)
    src_v6 = socket.inet_pton(socket.AF_INET6, "fe80::1")
    dst_v6 = socket.inet_pton(socket.AF_INET6, "fe80::2")
    ipv6_tcp = (
        struct.pack("!6s6sH", dst_mac, src_mac, 0x86DD)
        + struct.pack("!IHBB16s16s", 0x60000000, 20, 6, 64, src_v6, dst_v6)
        + struct.pack("!HH", 50214, 502)
        + (b"\x00" * 16)
    )
    pkt_v6_tcp = parse_ethernet_frame(ipv6_tcp, 101.0)
    assert pkt_v6_tcp is not None
    assert pkt_v6_tcp.ip_type == 1.0
    assert pkt_v6_tcp.src_ip == "fe80::1"
    assert pkt_v6_tcp.dst_ip == "fe80::2"
    assert pkt_v6_tcp.src_proto == "50214"
    assert pkt_v6_tcp.dst_proto == "502"

    # IPv6 ICMPv6 (next_hdr=58)
    ipv6_icmp = (
        struct.pack("!6s6sH", dst_mac, src_mac, 0x86DD)
        + struct.pack("!IHBB16s16s", 0x60000000, 8, 58, 64, src_v6, dst_v6)
        + (b"\x80\x00\x00\x00\x00\x00\x00\x01")
    )
    pkt_v6_icmp = parse_ethernet_frame(ipv6_icmp, 102.0)
    assert pkt_v6_icmp is not None
    assert pkt_v6_icmp.src_proto == "icmp"
    assert pkt_v6_icmp.dst_proto == "icmp"

    # Pure L2 industrial frame (PROFINET 0x8892) -> MAC fallback
    profinet_l2 = struct.pack("!6s6sH", dst_mac, src_mac, 0x8892) + (b"\x00" * 46)
    pkt_l2 = parse_ethernet_frame(profinet_l2, 103.0)
    assert pkt_l2 is not None
    assert np.isnan(pkt_l2.ip_type)
    assert pkt_l2.src_ip == "aa:bb:cc:dd:ee:01"
    assert pkt_l2.dst_ip == "aa:bb:cc:dd:ee:02"


def test_read_interface_tx_packets_portable(monkeypatch: pytest.MonkeyPatch) -> None:
    class _FakePathOk:
        def __init__(self, _raw: str) -> None:
            pass

        def read_text(self, encoding: str = "utf-8") -> str:
            return "  128 \n"

    class _FakePathFail:
        def __init__(self, _raw: str) -> None:
            pass

        def read_text(self, encoding: str = "utf-8") -> str:
            raise OSError("sysfs unavailable")

    monkeypatch.setattr(live_mod, "Path", _FakePathOk)
    assert read_interface_tx_packets("enp3s0") == 128

    monkeypatch.setattr(live_mod, "Path", _FakePathFail)
    assert read_interface_tx_packets("enp3s0") is None


def test_afpacket_capture_raises_when_unavailable(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delattr(socket, "AF_PACKET", raising=False)
    with pytest.raises(RuntimeError, match="requires Linux"):
        AFPacketCapture("enp3s0")


def test_afpacket_capture_lifecycle_stats_and_timeouts(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(socket, "AF_PACKET", 17, raising=False)
    monkeypatch.setattr(socket, "SOCK_RAW", 3, raising=False)

    created_sockets: list[Any] = []

    class _FakeSocket:
        def __init__(self, family: int, sock_type: int, proto: int) -> None:
            self.family = family
            self.sock_type = sock_type
            self.proto = proto
            self.bound: Any = None
            self.timeout: float | None = None
            self.closed = False
            self._recv_calls = 0
            self.fail_getsockopt = False

        def setsockopt(self, level: int, optname: int, value: int) -> None:
            raise OSError("SO_RCVBUF ignored")

        def settimeout(self, timeout: float) -> None:
            self.timeout = timeout

        def bind(self, addr: Any) -> None:
            self.bound = addr

        def getsockopt(self, level: int, optname: int, buflen: int) -> bytes:
            if self.fail_getsockopt:
                raise OSError("stats unavailable")
            return struct.pack("II", 250, 3)

        def recv(self, bufsize: int) -> bytes:
            self._recv_calls += 1
            if self._recv_calls == 1:
                return b"\xde\xad\xbe\xef"
            raise socket.timeout("poll timeout")

        def close(self) -> None:
            self.closed = True

    def _socket_factory(family: int, sock_type: int, proto: int) -> _FakeSocket:
        sock = _FakeSocket(family, sock_type, proto)
        created_sockets.append(sock)
        return sock

    monkeypatch.setattr(live_mod.socket, "socket", _socket_factory)

    cap = AFPacketCapture("enp3s0", timeout_sec=0.25)
    assert cap.get_kernel_stats() == (0, 0)
    with pytest.raises(RuntimeError, match="Socket not opened"):
        next(cap.packets())

    with cap as active:
        gen = active.packets()
        frame1, ts1 = next(gen)
        frame2, ts2 = next(gen)
        assert frame1 == b"\xde\xad\xbe\xef"
        assert frame2 == b""
        assert ts2 >= ts1
        assert active.get_kernel_stats() == (250, 3)

        created_sockets[0].fail_getsockopt = True
        assert active.get_kernel_stats() == (0, 0)

    assert created_sockets[0].bound == ("enp3s0", 0)
    assert created_sockets[0].timeout == 0.25
    assert created_sockets[0].closed is True


def test_read_interface_rx_dropped_portable(tmp_path) -> None:
    from kitsune.features.live import read_interface_rx_dropped

    stats_dir = tmp_path / "ens192" / "statistics"
    stats_dir.mkdir(parents=True)
    counter_file = stats_dir / "rx_dropped"
    counter_file.write_text("42\n", encoding="utf-8")
    assert read_interface_rx_dropped("ens192", sysfs_root=tmp_path) == 42

    counter_file.write_text("not-an-int\n", encoding="utf-8")
    assert read_interface_rx_dropped("ens192", sysfs_root=tmp_path) is None

    assert read_interface_rx_dropped("missing0", sysfs_root=tmp_path) is None
