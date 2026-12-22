from __future__ import annotations

import json
import re
import socket
import struct
from pathlib import Path
from typing import Iterator, List, Tuple

import pytest
from typer.testing import CliRunner

from kitsune.cli import app

runner = CliRunner()
_ANSI_RE = re.compile(r"\x1b\[[0-9;]*m")


def _strip_ansi(text: str) -> str:
    return _ANSI_RE.sub("", text)


def _make_tcp_frame(
    src_ip: str = "10.10.1.5",
    dst_ip: str = "10.10.1.20",
    src_port: int = 50214,
    dst_port: int = 502,
    payload_len: int = 12,
    seq: int = 1,
) -> bytes:
    eth = struct.pack(
        "!6s6sH",
        b"\xaa\xbb\xcc\xdd\xee\x02",
        b"\xaa\xbb\xcc\xdd\xee\x01",
        0x0800,
    )
    total_len = 20 + 20 + payload_len
    ip_hdr = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        total_len,
        seq & 0xFFFF,
        0,
        64,
        6,
        0,
        socket.inet_aton(src_ip),
        socket.inet_aton(dst_ip),
    )
    tcp_hdr = struct.pack(
        "!HHLLBBHHH",
        src_port,
        dst_port,
        seq,
        0,
        0x50,
        0x18,
        4096,
        0,
        0,
    )
    return eth + ip_hdr + tcp_hdr + (b"\x00" * payload_len)


def _make_fake_capture_cls(
    frames: List[Tuple[bytes, float]],
    drops: int = 0,
):
    class _FakeAFPacketCapture:
        def __init__(self, interface: str, **kwargs) -> None:
            self.interface = interface

        def __enter__(self) -> "_FakeAFPacketCapture":
            return self

        def __exit__(self, exc_type, exc_val, exc_tb) -> None:
            return None

        def packets(self) -> Iterator[Tuple[bytes, float]]:
            yield from frames

        def get_kernel_stats(self) -> Tuple[int, int]:
            return (len(frames), drops)

    return _FakeAFPacketCapture


def test_live_cli_rejects_invalid_arguments() -> None:
    res_fmt = runner.invoke(app, ["live", "-i", "eth0", "--format", "xml"])
    assert res_fmt.exit_code == 1
    assert "Invalid format" in _strip_ansi(res_fmt.output)

    res_sigma = runner.invoke(app, ["live", "-i", "eth0", "--min-sigma-log", "-0.1"])
    assert res_sigma.exit_code == 1
    assert "--min-sigma-log must be non-negative" in _strip_ansi(res_sigma.output)

    res_calib = runner.invoke(
        app,
        ["live", "-i", "eth0", "--calib-pkts", "100", "--burn-in", "100"],
    )
    assert res_calib.exit_code == 1
    assert "--calib-pkts must be strictly greater than --burn-in" in _strip_ansi(res_calib.output)


def test_live_cli_ndjson_auto_calibration_and_sigma_floor(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    base_ts = 1733990400.0
    frames: List[Tuple[bytes, float]] = [
        (b"", base_ts),  # Empty frame skipped
        (b"\x00\x01\x02\x03", base_ts + 0.001),  # Truncated frame skipped
    ]
    for i in range(30):
        frames.append((_make_tcp_frame(seq=i + 1), base_ts + 0.002 * (i + 1)))

    tx_reads = iter([42, 42])
    monkeypatch.setattr(
        "kitsune.features.live.AFPacketCapture",
        _make_fake_capture_cls(frames, drops=0),
    )
    monkeypatch.setattr(
        "kitsune.features.live.read_interface_tx_packets",
        lambda _iface: next(tx_reads, 42),
    )

    out_file = tmp_path / "telemetry.ndjson"
    result = runner.invoke(
        app,
        [
            "live",
            "-i",
            "enp3s0",
            "--format",
            "ndjson",
            "--out",
            str(out_file),
            "--probe-id",
            "LAB-TEST-01",
            "--fm-grace",
            "5",
            "--ad-grace",
            "8",
            "--calib-pkts",
            "10",
            "--burn-in",
            "2",
            "--min-sigma-log",
            "0.50",
        ],
    )
    assert result.exit_code == 0, _strip_ansi(result.output)

    lines = [json.loads(line) for line in out_file.read_text(encoding="utf-8").splitlines()]
    assert len(lines) == 31  # 30 packets + 1 closing session_summary
    summary = lines[-1]
    assert summary["event_type"] == "session_summary"
    assert summary["probe_id"] == "LAB-TEST-01"
    assert summary["frames_ingested"] == 30
    assert summary["tx_delta"] == 0
    assert summary["passive_silence_ok"] is True
    assert summary["min_sigma_log"] == pytest.approx(0.50)
    assert summary["effective_sigma_log"] >= 0.50


def test_live_cli_cef_alerts_only_and_health_summary(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    base_ts = 1733990500.0
    frames: List[Tuple[bytes, float]] = [
        (_make_tcp_frame(seq=i + 1), base_ts + 0.005 * i) for i in range(18)
    ]
    # Anomalous burst after grace period
    for i in range(4):
        frames.append(
            (
                _make_tcp_frame(
                    src_ip="10.10.1.99",
                    dst_ip="10.10.1.20",
                    src_port=44444 + i,
                    dst_port=502,
                    payload_len=240,
                    seq=100 + i,
                ),
                base_ts + 0.1 + 0.001 * i,
            )
        )

    tx_reads = iter([10, 10])
    monkeypatch.setattr(
        "kitsune.features.live.AFPacketCapture",
        _make_fake_capture_cls(frames, drops=0),
    )
    monkeypatch.setattr(
        "kitsune.features.live.read_interface_tx_packets",
        lambda _iface: next(tx_reads, 10),
    )

    out_file = tmp_path / "alerts.cef"
    result = runner.invoke(
        app,
        [
            "live",
            "-i",
            "enp3s0",
            "--format",
            "cef",
            "--alerts-only",
            "--tau",
            "1e-9",
            "--fm-grace",
            "5",
            "--ad-grace",
            "8",
            "--probe-id",
            "LAB-CEF-01",
            "--out",
            str(out_file),
        ],
    )
    assert result.exit_code == 0, _strip_ansi(result.output)

    cef_lines = out_file.read_text(encoding="utf-8").splitlines()
    assert len(cef_lines) >= 2
    assert any("|KITSUNE-ANOM-001|" in line for line in cef_lines[:-1])
    assert "|KITSUNE-HEALTH-001|" in cef_lines[-1]
    assert "dvchost=LAB-CEF-01" in cef_lines[-1]


def test_live_cli_csv_limit_and_na_tx_delta(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    base_ts = 1733990600.0
    frames = [(_make_tcp_frame(seq=i + 1), base_ts + 0.01 * i) for i in range(25)]

    monkeypatch.setattr(
        "kitsune.features.live.AFPacketCapture",
        _make_fake_capture_cls(frames, drops=1),
    )
    monkeypatch.setattr(
        "kitsune.features.live.read_interface_tx_packets",
        lambda _iface: None,
    )

    out_file = tmp_path / "telemetry.csv"
    result = runner.invoke(
        app,
        [
            "live",
            "-i",
            "enp3s0",
            "--format",
            "csv",
            "--tau",
            "0.5",
            "--fm-grace",
            "5",
            "--ad-grace",
            "5",
            "--limit",
            "15",
            "--out",
            str(out_file),
        ],
    )
    assert result.exit_code == 0, _strip_ansi(result.output)
    assert "N/A pkts" in _strip_ansi(result.output)

    rows = out_file.read_text(encoding="utf-8").splitlines()
    assert rows[0] == "packet_idx,timestamp,src_ip,src_proto,dst_ip,dst_proto,frame_len,rmse,alert"
    assert len(rows) == 16  # header + 15 limited packets


@pytest.mark.parametrize(
    ("exc_cls", "expected_msg"),
    [
        (PermissionError, "Permission denied"),
        (RuntimeError, "Live capture error"),
    ],
)
def test_live_cli_handles_capture_exceptions(
    monkeypatch: pytest.MonkeyPatch,
    exc_cls: type[Exception],
    expected_msg: str,
) -> None:
    class _FailingCapture:
        def __init__(self, interface: str, **kwargs) -> None:
            self.interface = interface

        def __enter__(self) -> "_FailingCapture":
            raise exc_cls("simulated failure")

        def __exit__(self, exc_type, exc_val, exc_tb) -> None:
            return None

    monkeypatch.setattr("kitsune.features.live.AFPacketCapture", _FailingCapture)
    monkeypatch.setattr("kitsune.features.live.read_interface_tx_packets", lambda _i: None)

    result = runner.invoke(app, ["live", "-i", "enp3s0", "--tau", "0.5"])
    assert result.exit_code == 1
    assert expected_msg in _strip_ansi(result.output)


def test_live_cli_help_documents_quoted_bpf_and_format() -> None:
    res = runner.invoke(app, ["live", "--help"])
    assert res.exit_code == 0
    lines = [line.strip(" │|") for line in _strip_ansi(res.output).splitlines()]
    normalized = " ".join(" ".join(lines).split())
    assert "--format" in normalized
    assert "--out" in normalized
    assert "--bpf" in normalized
    assert '"(tcp port 502) or (vlan and tcp port 502)"' in normalized


def test_live_cli_warns_on_nic_rx_dropped_when_kernel_drops_zero(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    base_ts = 1733990400.0
    frames: List[Tuple[bytes, float]] = [
        (_make_tcp_frame(seq=i + 1), base_ts + 0.01 * (i + 1)) for i in range(12)
    ]

    tx_reads = iter([100, 100])
    rx_drop_reads = iter([10, 12])
    monkeypatch.setattr(
        "kitsune.features.live.AFPacketCapture",
        _make_fake_capture_cls(frames, drops=0),
    )
    monkeypatch.setattr(
        "kitsune.features.live.read_interface_tx_packets",
        lambda _iface: next(tx_reads, 100),
    )
    monkeypatch.setattr(
        "kitsune.features.live.read_interface_rx_dropped",
        lambda _iface: next(rx_drop_reads, 12),
    )

    out_file = tmp_path / "edge_drop.ndjson"
    result = runner.invoke(
        app,
        [
            "live",
            "-i",
            "ens192",
            "--format",
            "ndjson",
            "--out",
            str(out_file),
            "--tau",
            "0.5",
            "--fm-grace",
            "3",
            "--ad-grace",
            "4",
        ],
    )
    assert result.exit_code == 0

    lines = [line.strip(" │|") for line in _strip_ansi(result.output).splitlines()]
    normalized = " ".join(" ".join(lines).split())
    assert "NIC RX Dropped (sysfs)" in normalized
    assert "2 pkts" in normalized
    assert "WARNING: NIC/driver reported 2 rx_dropped packets (sysfs) while AF_PACKET kernel_drops=0." in normalized

    records = [json.loads(line) for line in out_file.read_text(encoding="utf-8").splitlines()]
    summary = records[-1]
    assert summary["event_type"] == "session_summary"
    assert summary["kernel_drops"] == 0
    assert summary["nic_rx_dropped_delta"] == 2
    assert summary["passive_silence_ok"] is True


def test_live_cli_clamps_nic_rx_dropped_reset_and_handles_missing_sysfs(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    base_ts = 1733990400.0
    frames: List[Tuple[bytes, float]] = [
        (_make_tcp_frame(seq=i + 1), base_ts + 0.01 * (i + 1)) for i in range(10)
    ]

    # Case 1: interface counter reset (end < start) -> clamped to 0, no warning
    tx_reads = iter([0, 0])
    rx_drop_reads = iter([50, 5])
    monkeypatch.setattr(
        "kitsune.features.live.AFPacketCapture",
        _make_fake_capture_cls(frames, drops=0),
    )
    monkeypatch.setattr(
        "kitsune.features.live.read_interface_tx_packets",
        lambda _iface: next(tx_reads, 0),
    )
    monkeypatch.setattr(
        "kitsune.features.live.read_interface_rx_dropped",
        lambda _iface: next(rx_drop_reads, 5),
    )

    out_reset = tmp_path / "reset.ndjson"
    res_reset = runner.invoke(
        app,
        [
            "live",
            "-i",
            "ens192",
            "--format",
            "ndjson",
            "--out",
            str(out_reset),
            "--tau",
            "0.5",
            "--fm-grace",
            "2",
            "--ad-grace",
            "3",
        ],
    )
    assert res_reset.exit_code == 0
    assert "WARNING: NIC/driver reported" not in _strip_ansi(res_reset.output)
    summary_reset = json.loads(out_reset.read_text(encoding="utf-8").splitlines()[-1])
    assert summary_reset["nic_rx_dropped_delta"] == 0

    # Case 2: sysfs unavailable (Windows / restricted container) -> None / N/A, no warning
    monkeypatch.setattr("kitsune.features.live.read_interface_tx_packets", lambda _i: None)
    monkeypatch.setattr("kitsune.features.live.read_interface_rx_dropped", lambda _i: None)

    out_na = tmp_path / "na.ndjson"
    res_na = runner.invoke(
        app,
        [
            "live",
            "-i",
            "ens192",
            "--format",
            "ndjson",
            "--out",
            str(out_na),
            "--tau",
            "0.5",
            "--fm-grace",
            "2",
            "--ad-grace",
            "3",
        ],
    )
    assert res_na.exit_code == 0
    assert "WARNING: NIC/driver reported" not in _strip_ansi(res_na.output)
    summary_na = json.loads(out_na.read_text(encoding="utf-8").splitlines()[-1])
    assert summary_na["nic_rx_dropped_delta"] is None
