from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

from kitsune.features.extractor import FE


def _make_stub_fe(pcap_path: Path, fake_tshark: Path) -> FE:
    fe = object.__new__(FE)
    fe.path = str(pcap_path)
    fe._tshark = str(fake_tshark)
    return fe


def test_pcap2tsv_uses_stdin_without_shell_and_handles_spaces(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """tshark must be invoked with shell=False, '-r -', and binary stdin even with spaces."""
    tricky_dir = tmp_path / "dir with spaces"
    tricky_dir.mkdir()
    pcap = tricky_dir / "cap;test.pcap"
    pcap.write_bytes(b"FAKE_PCAP_BYTES")
    fake_tshark = tmp_path / "tshark"
    fake_tshark.write_text("", encoding="utf-8")

    captured: dict[str, object] = {}

    def fake_run(cmd, *, stdin=None, stdout=None, stderr=None, check=False, shell=False):
        captured["cmd"] = cmd
        captured["shell"] = shell
        captured["stdin_bytes"] = stdin.read()
        stdout.write(b"frame.time_epoch\tframe.len\n1.0\t64\n")
        return subprocess.CompletedProcess(cmd, 0, stdout=None, stderr=b"")

    monkeypatch.setattr(subprocess, "run", fake_run)

    fe = _make_stub_fe(pcap, fake_tshark)
    fe.pcap2tsv_with_tshark()

    assert captured["shell"] is False
    cmd = captured["cmd"]
    assert isinstance(cmd, list)
    assert cmd[0] == str(fake_tshark)
    assert cmd[1:3] == ["-r", "-"]
    assert captured["stdin_bytes"] == b"FAKE_PCAP_BYTES"

    tsv = Path(str(pcap) + ".tsv")
    assert tsv.exists()
    assert tsv.read_text(encoding="utf-8").startswith("frame.time_epoch\t")


def test_pcap2tsv_raises_and_cleans_up_on_nonzero_exit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Non-zero tshark exit must raise RuntimeError with stderr and remove partial TSV."""
    pcap = tmp_path / "sample.pcap"
    pcap.write_bytes(b"FAKE_PCAP")
    fake_tshark = tmp_path / "tshark"

    def fake_run(cmd, *, stdin=None, stdout=None, stderr=None, check=False):
        return subprocess.CompletedProcess(
            cmd, 2, stdout=None, stderr=b"tshark: Permission denied"
        )

    monkeypatch.setattr(subprocess, "run", fake_run)

    fe = _make_stub_fe(pcap, fake_tshark)
    with pytest.raises(RuntimeError, match="Permission denied"):
        fe.pcap2tsv_with_tshark()

    assert not Path(str(pcap) + ".tsv").exists()


def test_pcap2tsv_raises_and_cleans_up_on_empty_output(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Empty TSV output must fail fast with RuntimeError instead of StopIteration."""
    pcap = tmp_path / "empty.pcap"
    pcap.write_bytes(b"FAKE_PCAP")
    fake_tshark = tmp_path / "tshark"

    def fake_run(cmd, *, stdin=None, stdout=None, stderr=None, check=False):
        return subprocess.CompletedProcess(cmd, 0, stdout=None, stderr=b"")

    monkeypatch.setattr(subprocess, "run", fake_run)

    fe = _make_stub_fe(pcap, fake_tshark)
    with pytest.raises(RuntimeError, match="empty TSV output"):
        fe.pcap2tsv_with_tshark()

    assert not Path(str(pcap) + ".tsv").exists()
