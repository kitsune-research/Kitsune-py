from __future__ import annotations

import json
import re
from pathlib import Path

import pytest
from typer.testing import CliRunner

import kitsune.cli as cli_mod
from kitsune.cli import app

runner = CliRunner()
_ANSI_RE = re.compile(r"\x1b\[[0-9;]*m")


def _strip_ansi(text: str) -> str:
    return _ANSI_RE.sub("", text)


def test_run_cli_validation_errors(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    dummy_in = tmp_path / "trace.tsv"
    dummy_in.write_text("0\n", encoding="utf-8")

    res_fmt = runner.invoke(
        app,
        ["run", "-i", str(dummy_in), "--format", "parquet"],
    )
    assert res_fmt.exit_code == 1
    assert "Invalid format" in _strip_ansi(res_fmt.output)

    monkeypatch.setattr(cli_mod, "Kitsune", None)
    res_core = runner.invoke(app, ["run", "-i", str(dummy_in)])
    assert res_core.exit_code == 1
    assert "could not be imported" in _strip_ansi(res_core.output)


def test_run_cli_csv_and_ndjson_streaming(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    dummy_in = tmp_path / "trace.tsv"
    dummy_in.write_text("0\n", encoding="utf-8")

    class _FakeKitsune:
        def __init__(self, file_path: str, limit: float, **kwargs) -> None:
            self._scores = [0.0, 0.0, 0.125, 0.25, 1.75]
            self._limit = limit
            self._idx = 0

        def proc_next_packet(self) -> float:
            if self._idx >= len(self._scores) or self._idx >= self._limit:
                return -1
            val = self._scores[self._idx]
            self._idx += 1
            return val

    monkeypatch.setattr(cli_mod, "Kitsune", _FakeKitsune)

    csv_out = tmp_path / "scores.csv"
    res_csv = runner.invoke(
        app,
        [
            "run",
            "-i",
            str(dummy_in),
            "-n",
            "3",
            "-f",
            "csv",
            "-o",
            str(csv_out),
            "--fm-grace",
            "1",
            "--ad-grace",
            "1",
        ],
    )
    assert res_csv.exit_code == 0, _strip_ansi(res_csv.output)
    csv_lines = csv_out.read_text(encoding="utf-8").splitlines()
    assert csv_lines[0] == "packet_idx,rmse"
    assert len(csv_lines) == 4

    ndjson_out = tmp_path / "scores.ndjson"
    res_ndjson = runner.invoke(
        app,
        [
            "run",
            "-i",
            str(dummy_in),
            "-n",
            "0",
            "-f",
            "ndjson",
            "-o",
            str(ndjson_out),
        ],
    )
    assert res_ndjson.exit_code == 0, _strip_ansi(res_ndjson.output)
    records = [json.loads(line) for line in ndjson_out.read_text(encoding="utf-8").splitlines()]
    assert len(records) == 5
    assert records[-1] == {"packet_idx": 5, "rmse": 1.75}


def test_eval_cli_benchmark_and_json_export(tmp_path: Path) -> None:
    scores_path = tmp_path / "scores.csv"
    labels_path = tmp_path / "labels.csv"
    json_out = tmp_path / "report.json"

    score_rows = ["packet_idx,rmse"]
    label_rows = []
    # 5 grace pkts + 15 benign (low RMSE) + 10 attack (high RMSE)
    for idx in range(1, 31):
        if idx <= 20:
            score_rows.append(f"{idx},{0.05 + 0.001 * idx:.6f}")
            label_rows.append("0")
        else:
            score_rows.append(f"{idx},{1.50 + 0.05 * (idx - 20):.6f}")
            label_rows.append("1")

    scores_path.write_text("\n".join(score_rows) + "\n", encoding="utf-8")
    labels_path.write_text("\n".join(label_rows) + "\n", encoding="utf-8")

    result = runner.invoke(
        app,
        [
            "eval",
            "-s",
            str(scores_path),
            "-l",
            str(labels_path),
            "--skip-grace",
            "5",
            "--json",
            str(json_out),
        ],
    )
    assert result.exit_code == 0, _strip_ansi(result.output)
    report = json.loads(json_out.read_text(encoding="utf-8"))
    assert report["n_packets"] == 25
    assert report["n_pos"] == 10
    assert report["n_neg"] == 15
    assert report["auc"] == pytest.approx(1.0)
    assert report["tpr_at_fpr_0"] == pytest.approx(1.0)


def test_eval_cli_mismatch_and_error_paths(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    scores_path = tmp_path / "scores_1d.csv"
    labels_path = tmp_path / "labels_2d.csv"

    scores_path.write_text("0.1\n0.2\n0.9\n1.2\n1.5\n", encoding="utf-8")
    labels_path.write_text("1,0\n2,0\n3,1\n4,1\n", encoding="utf-8")

    # Dimension mismatch warning (5 scores vs 4 labels) + skip_grace=0
    res_ok = runner.invoke(
        app,
        ["eval", "-s", str(scores_path), "-l", str(labels_path), "--skip-grace", "0"],
    )
    assert res_ok.exit_code == 0, _strip_ansi(res_ok.output)
    assert "Dimension mismatch" in _strip_ansi(res_ok.output)

    # skip_grace >= stream length -> error
    res_grace = runner.invoke(
        app,
        ["eval", "-s", str(scores_path), "-l", str(labels_path), "--skip-grace", "10"],
    )
    assert res_grace.exit_code == 1
    assert "shorter than skip_grace" in _strip_ansi(res_grace.output)

    # Single-class labels -> ValueError from compute_roc_metrics
    single_lbl = tmp_path / "single.csv"
    single_lbl.write_text("0\n0\n0\n0\n0\n", encoding="utf-8")
    res_single = runner.invoke(
        app,
        ["eval", "-s", str(scores_path), "-l", str(single_lbl), "--skip-grace", "0"],
    )
    assert res_single.exit_code == 1
    assert "Evaluation failed" in _strip_ansi(res_single.output)

    # Missing metrics module guard
    monkeypatch.setattr(cli_mod, "compute_roc_metrics", None)
    res_nomod = runner.invoke(
        app,
        ["eval", "-s", str(scores_path), "-l", str(labels_path), "--skip-grace", "0"],
    )
    assert res_nomod.exit_code == 1
    assert "could not be imported" in _strip_ansi(res_nomod.output)
