from __future__ import annotations

import importlib.util
import json
from pathlib import Path
from types import ModuleType

import pytest


def _load_soak_module() -> ModuleType:
    script_path = Path(__file__).resolve().parents[1] / "scripts" / "soak_telemetry.py"
    spec = importlib.util.spec_from_file_location("soak_telemetry", script_path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


soak = _load_soak_module()


def test_steady_state_slope_excludes_cold_start_warmup() -> None:
    """Reproduces Block 4B pattern: cold-start jump followed by flat 165,288 KB plateau."""
    points = [
        (0.0, 13_066),
        (15.0, 110_000),
        (30.0, 150_000),
        (60.0, 165_288),
        (120.0, 165_288),
        (180.0, 165_288),
        (240.0, 165_288),
        (285.0, 165_288),
    ]
    global_slope = soak.compute_rss_slope_kb_per_hour(points)
    steady_count, steady_slope = soak.compute_steady_state_rss_slope(points, warmup_sec=60.0)

    assert global_slope > 100_000.0
    assert steady_count == 5
    assert steady_slope == pytest.approx(0.0, abs=1e-6)


def test_steady_state_slope_returns_none_when_insufficient_samples() -> None:
    points = [(0.0, 10_000), (15.0, 20_000), (60.0, 30_000)]
    steady_count, steady_slope = soak.compute_steady_state_rss_slope(points, warmup_sec=60.0)
    assert steady_count == 1
    assert steady_slope is None


def test_main_persists_soak_summary_as_closing_ndjson_record(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Validates BK-4B-03 (NDJSON persistence) and BK-4B-04 (--warmup-sec) end-to-end."""
    fake_now = {"t": 0.0}

    def fake_monotonic() -> float:
        return fake_now["t"]

    def fake_sleep(dt_s: float) -> None:
        fake_now["t"] += dt_s

    mem_sequence = iter(
        [
            {"vm_rss_kb": 13_066, "vm_hwm_kb": 13_066, "vm_size_kb": 100_000, "threads": 4},
            {"vm_rss_kb": 165_288, "vm_hwm_kb": 165_288, "vm_size_kb": 483_864, "threads": 4},
            {"vm_rss_kb": 165_288, "vm_hwm_kb": 165_288, "vm_size_kb": 483_864, "threads": 4},
        ]
    )
    nic_sequence = iter(
        [
            {"rx_packets": 100, "rx_dropped": 0, "tx_packets": 0},
            {"rx_packets": 200, "rx_dropped": 0, "tx_packets": 0},
            {"rx_packets": 350, "rx_dropped": 1, "tx_packets": 0},
            {"rx_packets": 500, "rx_dropped": 2, "tx_packets": 0},
        ]
    )

    monkeypatch.setattr(soak.time, "monotonic", fake_monotonic)
    monkeypatch.setattr(soak.time, "sleep", fake_sleep)
    monkeypatch.setattr(soak, "read_proc_memory", lambda _pid: next(mem_sequence, None))
    monkeypatch.setattr(soak, "read_proc_cpu_ticks", lambda _pid: 100)
    monkeypatch.setattr(soak, "read_nic_stats", lambda _iface: next(nic_sequence))

    out_file = tmp_path / "soak_test.ndjson"
    rc = soak.main(
        [
            "--pid",
            "1508",
            "--interface",
            "ens192",
            "--interval",
            "30",
            "--duration",
            "70",
            "--warmup-sec",
            "30",
            "--out",
            str(out_file),
        ]
    )

    assert rc == 0
    lines = out_file.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 4  # 3 soak_sample + 1 closing soak_summary

    samples = [json.loads(line) for line in lines[:-1]]
    assert all(s["record_type"] == "soak_sample" for s in samples)

    closing = json.loads(lines[-1])
    stdout_summary = json.loads(capsys.readouterr().out)

    assert closing == stdout_summary
    assert closing["record_type"] == "soak_summary"
    assert closing["samples"] == 3
    assert closing["warmup_sec"] == 30.0
    assert closing["steady_state_samples"] == 2
    assert closing["steady_state_rss_slope_kb_per_hour"] == 0.0
    assert closing["rss_slope_kb_per_hour"] > 0.0
    assert closing["nic_rx_delta"] == 400
    assert closing["nic_rx_dropped_delta"] == 2
    assert closing["nic_tx_delta"] == 0
    assert closing["passive_silence_ok"] is True


def test_negative_warmup_sec_rejected(tmp_path: Path) -> None:
    with pytest.raises(SystemExit) as exc:
        soak.main(["--pid", "1234", "--warmup-sec", "-5", "--out", str(tmp_path / "x.ndjson")])
    assert exc.value.code == 2