from __future__ import annotations

import ipaddress
import json
import re
import struct
from pathlib import Path

from typer.testing import CliRunner

from kitsune.cli import app
from kitsune.sanitize import _ones_complement_checksum

_ANSI_RE = re.compile(r"\x1b\[[0-9;]*m")
_CLEAN_ENV = {"NO_COLOR": "1", "TERM": "dumb", "COLUMNS": "120"}


def _clean_output(text: str) -> str:
    stripped = _ANSI_RE.sub("", text)
    return "\n".join(line.strip(" │|") for line in stripped.splitlines())


def _write_sample_pcap(path: Path) -> None:
    src_mac = b"\x00\x1b\x1b\x01\x02\x03"
    dst_mac = b"\x00\x1b\x1b\x04\x05\x06"
    eth = dst_mac + src_mac + struct.pack("!H", 0x0800)
    payload = b"OT-AUDIT"
    udp_hdr = struct.pack("!HHHH", 50000, 502, 8 + len(payload), 0)
    ip_hdr = bytearray(
        struct.pack(
            "!BBHHHBBH4s4s",
            0x45,
            0,
            20 + len(udp_hdr) + len(payload),
            1,
            0,
            64,
            17,
            0,
            ipaddress.IPv4Address("192.168.50.10").packed,
            ipaddress.IPv4Address("192.168.50.20").packed,
        )
    )
    struct.pack_into("!H", ip_hdr, 10, _ones_complement_checksum(bytes(ip_hdr)))
    frame = eth + bytes(ip_hdr) + udp_hdr + payload

    ghdr = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    with path.open("wb") as f:
        f.write(ghdr)
        f.write(struct.pack("<IIII", 1700000000, 0, len(frame), len(frame)))
        f.write(frame)


def test_cli_sanitize_help_renders_cleanly() -> None:
    runner = CliRunner()
    res = runner.invoke(app, ["sanitize", "--help"], env=_CLEAN_ENV)
    assert res.exit_code == 0
    clean = _clean_output(res.output)
    assert "--out" in clean
    assert "--seed" in clean
    assert "--preserve-oui" in clean
    assert "--manifest" in clean
    assert "--force" in clean


def test_cli_sanitize_end_to_end_and_manifest(tmp_path: Path) -> None:
    src = tmp_path / "plant_capture.pcap"
    dst = tmp_path / "plant_anon.pcap"
    manifest = tmp_path / "custody.json"
    _write_sample_pcap(src)

    secret_seed = "super-secret-ot-seed-2026"
    runner = CliRunner()
    res = runner.invoke(
        app,
        [
            "sanitize",
            str(src),
            "--out",
            str(dst),
            "--seed",
            secret_seed,
            "--manifest",
            str(manifest),
        ],
        env=_CLEAN_ENV,
    )

    assert res.exit_code == 0, res.output
    assert dst.exists()
    assert manifest.exists()
    # La semilla nunca debe filtrarse en stdout ni en el manifiesto
    assert secret_seed not in res.output
    manifest_text = manifest.read_text(encoding="utf-8")
    assert secret_seed not in manifest_text

    data = json.loads(manifest_text)
    assert data["schema_version"] == "1.0"
    assert data["input_file"] == "plant_capture.pcap"
    assert data["output_file"] == "plant_anon.pcap"
    assert data["packets_processed"] == 1
    assert data["unique_ipv4"] == 2
    assert data["unique_mac"] == 2
    assert data["preserve_oui"] is True
    assert data["seed_mode"] == "deterministic"
    assert data["input_sha256"] != data["output_sha256"]


def test_cli_sanitize_refuses_overwrite_without_force(tmp_path: Path) -> None:
    src = tmp_path / "in.pcap"
    dst = tmp_path / "out.pcap"
    _write_sample_pcap(src)
    dst.write_bytes(b"existing")

    runner = CliRunner()
    res = runner.invoke(app, ["sanitize", str(src), "-o", str(dst)], env=_CLEAN_ENV)
    assert res.exit_code == 2
    assert "--force" in _clean_output(res.output)

    res_force = runner.invoke(
        app, ["sanitize", str(src), "-o", str(dst), "--force"], env=_CLEAN_ENV
    )
    assert res_force.exit_code == 0


def test_cli_sanitize_refuses_same_input_and_output(tmp_path: Path) -> None:
    src = tmp_path / "same.pcap"
    _write_sample_pcap(src)

    runner = CliRunner()
    res = runner.invoke(
        app, ["sanitize", str(src), "-o", str(src), "--force"], env=_CLEAN_ENV
    )
    assert res.exit_code == 2


def test_cli_sanitize_rejects_pcapng(tmp_path: Path) -> None:
    src = tmp_path / "capture.pcapng"
    src.write_bytes(b"\x0a\x0d\x0d\x0a" + b"\x00" * 24)

    runner = CliRunner()
    res = runner.invoke(
        app, ["sanitize", str(src), "-o", str(tmp_path / "out.pcap")], env=_CLEAN_ENV
    )
    assert res.exit_code == 2
    assert "PCAPNG" in _clean_output(res.output)

    