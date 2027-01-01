from __future__ import annotations

from decimal import Decimal
from pathlib import Path

import numpy as np
import pytest
from scapy.layers.inet import IP, TCP
from scapy.layers.l2 import Ether
from scapy.utils import EDecimal, wrpcap

from kitsune.features.extractor import FE


TSV_HEADER = (
    "frame.time_epoch\tframe.len\teth.src\teth.dst\tip.src\tip.dst\t"
    "tcp.srcport\ttcp.dstport\tudp.srcport\tudp.dstport\ticmp.type\ticmp.code\t"
    "arp.opcode\tarp.src.hw_mac\tarp.src.proto_ipv4\tarp.dst.hw_mac\t"
    "arp.dst.proto_ipv4\tipv6.src\tipv6.dst\n"
)


def _write_tsv(path: Path, timestamps: list[str]) -> None:
    lines = [TSV_HEADER]
    for idx, ts in enumerate(timestamps):
        plen = 64 + (idx * 8)
        lines.append(
            f"{ts}\t{plen}\t00:11:22:33:44:55\t66:77:88:99:aa:bb\t"
            f"10.0.0.1\t10.0.0.2\t50200\t502\t\t\t\t\t\t\t\t\t\t\t\n"
        )
    path.write_text("".join(lines), encoding="utf-8")


def _make_fe_stub() -> FE:
    fe = object.__new__(FE)
    fe._t0_epoch = None
    return fe


def test_relative_epoch_preserves_sub_microsecond_delta() -> None:
    """Modern 2027 Unix epochs (~1.79e9 s) lose 100 ns deltas in raw float64."""
    t0_str = "1798761600.000000000"
    t1_str = "1798761600.000000100"  # +100 ns
    t2_str = "1798761600.000000250"  # +250 ns

    # Confirm the underlying IEEE 754 float64 failure mode we are fixing
    assert float(t1_str) - float(t0_str) == 0.0

    fe = _make_fe_stub()
    assert fe._to_relative_timestamp(t0_str) == 0.0
    assert fe._to_relative_timestamp(t1_str) == pytest.approx(1e-7, abs=1e-15)
    assert fe._to_relative_timestamp(t2_str) == pytest.approx(2.5e-7, abs=1e-15)


def test_relative_epoch_handles_edecimal_and_out_of_order_packets() -> None:
    """Scapy EDecimal and out-of-order packets must not lose precision or mutate t0."""
    fe = _make_fe_stub()
    t0 = EDecimal("1798761600.500000000")
    t_earlier = EDecimal("1798761600.499999800")  # -200 ns before t0
    t_later = Decimal("1798761600.500000300")  # +300 ns after t0

    assert fe._to_relative_timestamp(t0) == 0.0
    assert fe._to_relative_timestamp(t_earlier) == pytest.approx(-2e-7, abs=1e-15)
    assert fe._to_relative_timestamp(t_later) == pytest.approx(3e-7, abs=1e-15)
    assert fe._t0_epoch == Decimal("1798761600.500000000")


def test_tsv_modern_epoch_matches_zero_based_epoch(tmp_path: Path) -> None:
    """FE in TSV mode must produce identical R^100 vectors for 2027 vs 0-based epochs."""
    offsets = [
        Decimal("0.000000000"),
        Decimal("0.000000100"),
        Decimal("0.000000250"),
        Decimal("0.000001000"),
        Decimal("0.005000000"),
    ]
    base_2027 = Decimal("1798761600")

    tsv_modern = tmp_path / "modern.tsv"
    tsv_zero = tmp_path / "zero.tsv"
    _write_tsv(tsv_modern, [f"{base_2027 + d:.9f}" for d in offsets])
    _write_tsv(tsv_zero, [f"{d:.9f}" for d in offsets])

    fe_modern = FE(str(tsv_modern))
    fe_zero = FE(str(tsv_zero))

    vecs_modern = [fe_modern.get_next_vector() for _ in offsets]
    vecs_zero = [fe_zero.get_next_vector() for _ in offsets]

    for idx, (vm, vz) in enumerate(zip(vecs_modern, vecs_zero, strict=True)):
        assert len(vm) == 100
        assert np.allclose(vm, vz, rtol=0.0, atol=1e-12), f"Drift at packet {idx}"


def test_scapy_modern_epoch_matches_zero_based_epoch(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """FE in Scapy mode must preserve exact epoch translation invariance."""
    monkeypatch.setattr(FE, "_get_tshark_path", lambda self: "")

    offsets = [
        Decimal("0.000000"),
        Decimal("0.000001"),
        Decimal("0.000003"),
        Decimal("0.000010"),
        Decimal("0.002500"),
    ]
    base_2027 = Decimal("1798761600")

    def _build_pcap(out: Path, base: Decimal) -> None:
        pkts = []
        for idx, delta in enumerate(offsets):
            pkt = (
                Ether(src="00:11:22:33:44:55", dst="66:77:88:99:aa:bb")
                / IP(src="10.0.0.1", dst="10.0.0.2")
                / TCP(sport=50200, dport=502)
                / (b"A" * (16 + idx * 4))
            )
            pkt.time = EDecimal(str(base + delta))
            pkts.append(pkt)
        wrpcap(str(out), pkts)

    pcap_modern = tmp_path / "modern.pcap"
    pcap_zero = tmp_path / "zero.pcap"
    _build_pcap(pcap_modern, base_2027)
    _build_pcap(pcap_zero, Decimal("0"))

    fe_modern = FE(str(pcap_modern))
    fe_zero = FE(str(pcap_zero))
    assert fe_modern.parse_type == "scapy"
    assert fe_zero.parse_type == "scapy"

    vecs_modern = [fe_modern.get_next_vector() for _ in offsets]
    vecs_zero = [fe_zero.get_next_vector() for _ in offsets]

    for idx, (vm, vz) in enumerate(zip(vecs_modern, vecs_zero, strict=True)):
        assert len(vm) == 100
        assert np.allclose(vm, vz, rtol=0.0, atol=1e-12), f"Drift at packet {idx}"
