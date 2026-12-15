from __future__ import annotations

import ctypes
import re
import socket
import struct
from typing import Any, Iterator, List, Tuple

import pytest
from typer.testing import CliRunner

import kitsune.features.bpf as bpf_mod
import kitsune.features.live as live_mod
from kitsune.cli import app
from kitsune.features.bpf import (
    BPF_MAXINSNS,
    SO_ATTACH_FILTER,
    SockFilter,
    attach_bpf,
    compile_bpf,
)
from kitsune.features.live import AFPacketCapture

runner = CliRunner()
_ANSI_RE = re.compile(r"\x1b\[[0-9;]*m")


def _strip_ansi(text: str) -> str:
    return _ANSI_RE.sub("", text)


def _make_tcp_frame(dst_port: int = 502, seq: int = 1) -> bytes:
    eth = struct.pack(
        "!6s6sH",
        b"\xaa\xbb\xcc\xdd\xee\x02",
        b"\xaa\xbb\xcc\xdd\xee\x01",
        0x0800,
    )
    ip_hdr = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        52,
        seq & 0xFFFF,
        0,
        64,
        6,
        0,
        socket.inet_aton("10.10.1.5"),
        socket.inet_aton("10.10.1.20"),
    )
    tcp_hdr = struct.pack("!HHLLBBHHH", 50214, dst_port, seq, 0, 0x50, 0x18, 4096, 0, 0)
    return eth + ip_hdr + tcp_hdr + (b"\x00" * 12)


def test_compile_bpf_real_libpcap_expressions() -> None:
    try:
        bpf_mod._load_libpcap()
    except RuntimeError:
        pytest.skip("System libpcap not available on this host")

    for expr in (
        "tcp port 502",
        "(tcp port 502) or (vlan and tcp port 502)",
        "not (udp port 5353 or port 1900)",
    ):
        program = compile_bpf(expr)
        assert 1 <= len(program) <= BPF_MAXINSNS
        assert all(len(insn) == 4 for insn in program)

    with pytest.raises(ValueError, match="Invalid BPF filter"):
        compile_bpf("tcp port invalid_token (((")


def test_compile_bpf_empty_and_missing_libpcap(monkeypatch: pytest.MonkeyPatch) -> None:
    with pytest.raises(ValueError, match="cannot be empty"):
        compile_bpf("   ")

    monkeypatch.setattr(bpf_mod.ctypes.util, "find_library", lambda _name: None)

    def _boom(_name: str) -> Any:
        raise OSError("library missing")

    monkeypatch.setattr(bpf_mod.ctypes, "CDLL", _boom)
    with pytest.raises(RuntimeError, match="requires system libpcap"):
        compile_bpf("tcp port 502")


def test_compile_bpf_mocked_libpcap_lifecycle_and_errors(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sample_insns = (SockFilter * 2)(
        SockFilter(0x28, 0, 0, 12),
        SockFilter(0x06, 0, 0, 65535),
    )

    class _FakeLib:
        def __init__(self, *, fail_compile: bool = False, dead_handle: int = 0x1234) -> None:
            self.fail_compile = fail_compile
            self.dead_handle = dead_handle
            self.freed = 0
            self.closed = 0

        def pcap_open_dead(self, _linktype: int, _snaplen: int) -> int:
            return self.dead_handle

        def pcap_compile(self, _handle: int, prog_ptr: Any, _expr: bytes, _opt: int, _mask: int) -> int:
            if self.fail_compile:
                return -1
            prog = ctypes.cast(prog_ptr, ctypes.POINTER(bpf_mod._PcapBpfProgram)).contents
            prog.bf_len = 2
            prog.bf_insns = sample_insns
            return 0

        def pcap_geterr(self, _handle: int) -> bytes:
            return b"syntax error in filter expression"

        def pcap_freecode(self, _prog_ptr: Any) -> None:
            self.freed += 1

        def pcap_close(self, _handle: int) -> None:
            self.closed += 1

    ok_lib = _FakeLib()
    monkeypatch.setattr(bpf_mod, "_load_libpcap", lambda: ok_lib)
    prog = compile_bpf("tcp port 502")
    assert prog == ((0x28, 0, 0, 12), (0x06, 0, 0, 65535))
    assert ok_lib.freed == 1
    assert ok_lib.closed == 1

    err_lib = _FakeLib(fail_compile=True)
    monkeypatch.setattr(bpf_mod, "_load_libpcap", lambda: err_lib)
    with pytest.raises(ValueError, match="syntax error in filter expression"):
        compile_bpf("bad expr")
    assert err_lib.freed == 0
    assert err_lib.closed == 1

    null_lib = _FakeLib(dead_handle=0)
    monkeypatch.setattr(bpf_mod, "_load_libpcap", lambda: null_lib)
    with pytest.raises(RuntimeError, match="dead capture handle"):
        compile_bpf("tcp port 502")


def test_attach_bpf_validates_bounds_and_calls_setsockopt() -> None:
    calls: list[Tuple[int, int, bytes]] = []

    class _FakeSock:
        def setsockopt(self, level: int, optname: int, value: bytes) -> None:
            calls.append((level, optname, value))

    with pytest.raises(ValueError, match="out of bounds"):
        attach_bpf(_FakeSock(), ())

    count = attach_bpf(_FakeSock(), ((0x28, 0, 0, 12), (0x06, 0, 0, 65535)))
    assert count == 2
    assert len(calls) == 1
    assert calls[0][0] == socket.SOL_SOCKET
    assert calls[0][1] == SO_ATTACH_FILTER
    assert len(calls[0][2]) == ctypes.sizeof(bpf_mod._SockFprog)


def test_afpacket_capture_attaches_bpf_before_bind_and_cleans_on_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(socket, "AF_PACKET", 17, raising=False)
    monkeypatch.setattr(socket, "SOCK_RAW", 3, raising=False)

    events: list[str] = []
    created: list[Any] = []

    class _FakeSock:
        def __init__(self, *_args: Any) -> None:
            self.closed = False

        def setsockopt(self, level: int, optname: int, value: Any) -> None:
            if optname == SO_ATTACH_FILTER:
                events.append("attach_bpf")
            else:
                events.append("rcvbuf")

        def settimeout(self, _timeout: float) -> None:
            events.append("timeout")

        def bind(self, _addr: Any) -> None:
            events.append("bind")

        def close(self) -> None:
            self.closed = True
            events.append("close")

    def _sock_factory(*args: Any) -> _FakeSock:
        s = _FakeSock(*args)
        created.append(s)
        return s

    monkeypatch.setattr(live_mod.socket, "socket", _sock_factory)
    monkeypatch.setattr(live_mod, "compile_bpf", lambda _expr: ((0x06, 0, 0, 65535),))

    with AFPacketCapture("ens192", bpf_filter="  tcp port 502  ") as cap:
        assert cap.bpf_filter == "tcp port 502"
        assert cap.bpf_insn_count == 1
    assert events.index("attach_bpf") < events.index("bind")
    assert created[0].closed is True

    # Failure during attach_bpf must close socket cleanly
    events.clear()
    monkeypatch.setattr(
        live_mod,
        "attach_bpf",
        lambda _sock, _prog: (_ for _ in ()).throw(OSError("kernel rejected BPF")),
    )
    cap_fail = AFPacketCapture("ens192", bpf_filter="tcp port 502")
    with pytest.raises(OSError, match="kernel rejected BPF"):
        cap_fail.open()
    assert created[-1].closed is True


def test_live_cli_forwards_bpf_and_handles_invalid_expression(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    seen_bpf: list[str | None] = []
    frames: List[Tuple[bytes, float]] = [(_make_tcp_frame(seq=i + 1), 1700000000.0 + i * 0.01) for i in range(12)]

    class _FakeCapture:
        def __init__(self, interface: str, bpf_filter: str | None = None, **_kwargs: Any) -> None:
            seen_bpf.append(bpf_filter)
            self.interface = interface
            self.bpf_insn_count = 7 if bpf_filter else 0

        def __enter__(self) -> "_FakeCapture":
            if seen_bpf[-1] == "bad syntax (((":
                raise ValueError("Invalid BPF filter 'bad syntax (((': syntax error")
            return self

        def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
            return None

        def packets(self) -> Iterator[Tuple[bytes, float]]:
            yield from frames

        def get_kernel_stats(self) -> Tuple[int, int]:
            return (len(frames), 0)

    monkeypatch.setattr(live_mod, "AFPacketCapture", _FakeCapture)
    monkeypatch.setattr(live_mod, "read_interface_tx_packets", lambda _iface: 0)

    res_ok = runner.invoke(
        app,
        [
            "live",
            "-i",
            "ens192",
            "--bpf",
            "(tcp port 502) or (vlan and tcp port 502)",
            "-n",
            "12",
            "--fm-grace",
            "4",
            "--ad-grace",
            "4",
            "--tau",
            "1.5",
        ],
    )
    out_ok = _strip_ansi(res_ok.output)
    assert res_ok.exit_code == 0, out_ok
    assert seen_bpf[-1] == "(tcp port 502) or (vlan and tcp port 502)"
    assert "Kernel BPF" in out_ok
    assert "7 insns" in out_ok

    res_bad = runner.invoke(app, ["live", "-i", "ens192", "--bpf", "bad syntax ((("])
    out_bad = _strip_ansi(res_bad.output)
    assert res_bad.exit_code == 1
    assert "Invalid BPF filter" in out_bad

    res_blank = runner.invoke(
        app,
        ["live", "-i", "ens192", "--bpf", "   ", "-n", "10", "--fm-grace", "4", "--ad-grace", "4", "--tau", "1.5"],
    )
    assert res_blank.exit_code == 0
    assert seen_bpf[-1] is None
