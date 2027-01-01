from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pytest
from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.inet6 import IPv6
from scapy.layers.l2 import ARP, Ether
from scapy.utils import EDecimal, wrpcap

from kitsune.features.extractor import FE


TSV_HEADER = (
    "frame.time_epoch\tframe.len\teth.src\teth.dst\tip.src\tip.dst\t"
    "tcp.srcport\ttcp.dstport\tudp.srcport\tudp.dstport\ticmp.type\ticmp.code\t"
    "arp.opcode\tarp.src.hw_mac\tarp.src.proto_ipv4\tarp.dst.hw_mac\t"
    "arp.dst.proto_ipv4\tipv6.src\tipv6.dst\n"
)


def test_importing_extractor_engine_and_cli_does_not_load_scapy() -> None:
    """Module import must be silent and never pull scapy into sys.modules."""
    code = (
        "import sys\n"
        "import kitsune.features.extractor\n"
        "import kitsune.engine\n"
        "import kitsune.cli\n"
        "loaded = [m for m in sys.modules if m == 'scapy' or m.startswith('scapy.')]\n"
        "assert not loaded, f'Unexpected scapy modules loaded: {loaded}'\n"
    )
    proc = subprocess.run(
        [sys.executable, "-c", code],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, f"stderr={proc.stderr!r} stdout={proc.stdout!r}"
    assert "Importing Scapy Library" not in proc.stdout


def test_tsv_mode_never_imports_scapy(tmp_path: Path) -> None:
    """Running FE on a TSV trace must not import scapy and must handle sys.maxsize."""
    tsv = tmp_path / "sample.tsv"
    tsv.write_text(
        TSV_HEADER
        + "1798761600.000000\t64\t00:11:22:33:44:55\t66:77:88:99:aa:bb\t"
        "10.0.0.1\t10.0.0.2\t50200\t502\t\t\t\t\t\t\t\t\t\t\t\n"
        + "1798761600.001000\t72\t00:11:22:33:44:55\t66:77:88:99:aa:bb\t"
        "10.0.0.1\t10.0.0.2\t50200\t502\t\t\t\t\t\t\t\t\t\t\t\n",
        encoding="utf-8",
    )
    code = (
        "import sys\n"
        "from kitsune.features.extractor import FE\n"
        f"fe = FE({str(tsv)!r})\n"
        "v1 = fe.get_next_vector()\n"
        "v2 = fe.get_next_vector()\n"
        "assert len(v1) == 100 and len(v2) == 100\n"
        "loaded = [m for m in sys.modules if m == 'scapy' or m.startswith('scapy.')]\n"
        "assert not loaded, f'Scapy leaked in TSV mode: {loaded}'\n"
    )
    proc = subprocess.run(
        [sys.executable, "-c", code],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, f"stderr={proc.stderr!r} stdout={proc.stdout!r}"


def test_scapy_lazy_backend_parses_all_supported_layers(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Scapy fallback must lazily load IP/IPv6/TCP/UDP/ARP/ICMP and emit R^100 vectors."""
    monkeypatch.setattr(FE, "_get_tshark_path", lambda self: "")

    eth = Ether(src="00:11:22:33:44:55", dst="66:77:88:99:aa:bb")
    pkts = [
        eth / IP(src="10.0.0.1", dst="10.0.0.2") / TCP(sport=50200, dport=502) / b"tcp",
        eth / IP(src="10.0.0.1", dst="10.0.0.2") / UDP(sport=53000, dport=53) / b"udp",
        eth / IP(src="10.0.0.1", dst="10.0.0.2") / ICMP(),
        eth / ARP(psrc="10.0.0.1", pdst="10.0.0.2"),
        eth / IPv6(src="fd00::1", dst="fd00::2") / TCP(sport=44300, dport=443) / b"v6",
    ]
    for idx, pkt in enumerate(pkts):
        pkt.time = EDecimal(f"1798761600.00{idx}000")

    pcap = tmp_path / "mixed.pcap"
    wrpcap(str(pcap), pkts)

    fe = FE(str(pcap))
    assert fe.parse_type == "scapy"
    assert fe._scapy is not None

    for idx in range(len(pkts)):
        vec = fe.get_next_vector()
        assert len(vec) == 100, f"Failed on packet index {idx}"
    assert fe.get_next_vector() == []
