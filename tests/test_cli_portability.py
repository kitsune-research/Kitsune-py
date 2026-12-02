"""Regression tests for CLI entrypoints and Windows cp1252 console encoding."""

import os
import subprocess
import sys


def test_cli_module_and_script_help_cp1252() -> None:
    env = os.environ.copy()
    env["PYTHONIOENCODING"] = "cp1252"

    for cmd in ([sys.executable, "-m", "kitsune", "--help"], ["kitsune", "--help"]):
        res = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            encoding="cp1252",
            errors="replace",
            env=env,
        )
        assert res.returncode == 0, f"{cmd} failed: {res.stderr}"
        assert "kitsune" in res.stdout.lower()
