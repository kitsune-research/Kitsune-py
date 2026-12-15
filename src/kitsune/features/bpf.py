"""
Kitsune NIDS: Kernel-Space Classic BPF (cBPF) Compiler & AF_PACKET Attacher.

Compiles standard tcpdump/libpcap filter expressions (e.g., ``tcp port 502`` or
``not (udp port 5353 or port 1900)``) via system ``libpcap`` using ``ctypes``
with zero extra Python dependencies, and attaches the resulting bytecode to a
Linux ``AF_PACKET`` socket via ``SO_ATTACH_FILTER`` so irrelevant IT noise is
discarded in kernel space before entering Python.

Note for 802.1Q SPAN trunks (e.g. ESXi VLAN 4095):
    Standard expressions such as ``tcp port 502`` match untagged Ethernet frames
    only. To match both untagged and 802.1Q-tagged frames, write:
    ``(tcp port 502) or (vlan and tcp port 502)``.
"""
from __future__ import annotations

import ctypes
import ctypes.util
import socket
from typing import Any, Sequence, Tuple

SO_ATTACH_FILTER = 26
DLT_EN10MB = 1
DEFAULT_SNAPLEN = 65535
PCAP_NETMASK_UNKNOWN = 0xFFFFFFFF
BPF_MAXINSNS = 4096

BPFInstruction = Tuple[int, int, int, int]
BPFProgram = Tuple[BPFInstruction, ...]


class SockFilter(ctypes.Structure):
    """Matches Linux ``struct sock_filter`` and libpcap ``struct bpf_insn``."""

    _fields_ = [
        ("code", ctypes.c_uint16),
        ("jt", ctypes.c_uint8),
        ("jf", ctypes.c_uint8),
        ("k", ctypes.c_uint32),
    ]


class _PcapBpfProgram(ctypes.Structure):
    """Matches libpcap ``struct bpf_program``."""

    _fields_ = [
        ("bf_len", ctypes.c_uint),
        ("bf_insns", ctypes.POINTER(SockFilter)),
    ]


class _SockFprog(ctypes.Structure):
    """Matches Linux ``struct sock_fprog`` expected by ``SO_ATTACH_FILTER``."""

    _fields_ = [
        ("len", ctypes.c_ushort),
        ("filter", ctypes.POINTER(SockFilter)),
    ]


def _load_libpcap() -> ctypes.CDLL:
    """Loads system libpcap (or Npcap on Windows) without external Python packages."""
    candidates: list[str] = []
    discovered = ctypes.util.find_library("pcap")
    if discovered:
        candidates.append(discovered)
    candidates.extend(
        [
            "libpcap.so.0.8",
            "libpcap.so.1",
            "libpcap.so",
            "libpcap.dylib",
            "wpcap.dll",
            r"C:\Windows\System32\Npcap\wpcap.dll",
        ]
    )

    seen: set[str] = set()
    for name in candidates:
        if name in seen:
            continue
        seen.add(name)
        try:
            lib = ctypes.CDLL(name)
            lib.pcap_open_dead.argtypes = [ctypes.c_int, ctypes.c_int]
            lib.pcap_open_dead.restype = ctypes.c_void_p

            lib.pcap_compile.argtypes = [
                ctypes.c_void_p,
                ctypes.POINTER(_PcapBpfProgram),
                ctypes.c_char_p,
                ctypes.c_int,
                ctypes.c_uint32,
            ]
            lib.pcap_compile.restype = ctypes.c_int

            lib.pcap_geterr.argtypes = [ctypes.c_void_p]
            lib.pcap_geterr.restype = ctypes.c_char_p

            lib.pcap_freecode.argtypes = [ctypes.POINTER(_PcapBpfProgram)]
            lib.pcap_freecode.restype = None

            lib.pcap_close.argtypes = [ctypes.c_void_p]
            lib.pcap_close.restype = None
            return lib
        except (OSError, AttributeError):
            continue

    raise RuntimeError(
        "BPF filtering requires system libpcap (e.g., 'sudo apt install libpcap0.8')."
    )


def compile_bpf(
    expression: str,
    *,
    linktype: int = DLT_EN10MB,
    snaplen: int = DEFAULT_SNAPLEN,
    optimize: int = 1,
) -> BPFProgram:
    """
    Compiles a tcpdump/BPF expression into an immutable tuple of
    ``(code, jt, jf, k)`` instructions suitable for ``SO_ATTACH_FILTER``.
    """
    expr = expression.strip()
    if not expr:
        raise ValueError("BPF filter expression cannot be empty.")

    lib = _load_libpcap()
    handle = lib.pcap_open_dead(int(linktype), int(snaplen))
    if not handle:
        raise RuntimeError("libpcap failed to open dead capture handle for BPF compilation.")

    prog = _PcapBpfProgram()
    compiled = False
    try:
        rc = lib.pcap_compile(
            handle,
            ctypes.byref(prog),
            expr.encode("utf-8"),
            int(optimize),
            PCAP_NETMASK_UNKNOWN,
        )
        if rc != 0:
            raw_err = lib.pcap_geterr(handle)
            err_msg = (
                raw_err.decode("utf-8", errors="replace")
                if raw_err
                else "syntax error"
            )
            raise ValueError(f"Invalid BPF filter {expr!r}: {err_msg}")

        compiled = True
        count = int(prog.bf_len)
        if count <= 0 or count > BPF_MAXINSNS:
            raise ValueError(
                f"Compiled BPF program length ({count}) out of bounds (1..{BPF_MAXINSNS})."
            )

        insns: BPFProgram = tuple(
            (
                int(prog.bf_insns[i].code),
                int(prog.bf_insns[i].jt),
                int(prog.bf_insns[i].jf),
                int(prog.bf_insns[i].k),
            )
            for i in range(count)
        )
        return insns
    finally:
        if compiled:
            lib.pcap_freecode(ctypes.byref(prog))
        lib.pcap_close(handle)


def attach_bpf(sock: Any, program: Sequence[BPFInstruction]) -> int:
    """
    Attaches a compiled cBPF program to a raw socket via ``SO_ATTACH_FILTER``.
    Returns the number of attached BPF instructions.
    """
    count = len(program)
    if count <= 0 or count > BPF_MAXINSNS:
        raise ValueError(
            f"BPF program length ({count}) out of bounds (1..{BPF_MAXINSNS})."
        )

    array_type = SockFilter * count
    insn_array = array_type(
        *(SockFilter(code, jt, jf, k) for code, jt, jf, k in program)
    )
    fprog = _SockFprog(len=count, filter=insn_array)
    # Keep insn_array alive on the stack until setsockopt completes copy_from_user.
    sock.setsockopt(socket.SOL_SOCKET, SO_ATTACH_FILTER, bytes(fprog))
    return count
