#!/usr/bin/env python3
"""
Kitsune NIDS: Lightweight Soak-Test Telemetry Collector (Linux /proc + sysfs).

Audits memory stability (VmRSS, VmHWM, global & steady-state RSS growth slope in KB/h),
CPU usage, and strict passive silence (NIC TX delta == 0) while ``kitsune live`` runs
continuously on a constrained sensor VM (e.g., LAB-KITSUNE-01, 2 GB RAM).

Zero third-party dependencies (Python stdlib only).
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import signal
import sys
import time
from pathlib import Path
from typing import Any, Dict, Optional, Sequence, Tuple


def _get_clk_tck() -> float:
    """Returns OS clock ticks per second (Linux sysconf with portable fallback)."""
    if hasattr(os, "sysconf") and "SC_CLK_TCK" in getattr(os, "sysconf_names", {}):
        return float(os.sysconf(os.sysconf_names["SC_CLK_TCK"]))
    return 100.0


def find_pid_by_match(pattern: str) -> Optional[int]:
    """Finds the newest running PID whose /proc/<pid>/cmdline contains pattern."""
    self_pid = os.getpid()
    matches: list[int] = []
    proc_root = Path("/proc")
    if not proc_root.exists():
        return None
    for entry in proc_root.iterdir():
        if not entry.name.isdigit():
            continue
        pid = int(entry.name)
        if pid == self_pid:
            continue
        try:
            cmdline = (entry / "cmdline").read_bytes().replace(b"\x00", b" ").decode("utf-8", errors="ignore")
        except OSError:
            continue
        if pattern in cmdline and "soak_telemetry.py" not in cmdline:
            matches.append(pid)
    return max(matches) if matches else None


def read_proc_memory(pid: int) -> Optional[Dict[str, int]]:
    """Reads VmRSS, VmHWM, VmSize (KB) and Threads from /proc/<pid>/status."""
    status_path = Path(f"/proc/{pid}/status")
    try:
        lines = status_path.read_text(encoding="utf-8").splitlines()
    except OSError:
        return None

    data: Dict[str, int] = {"vm_rss_kb": 0, "vm_hwm_kb": 0, "vm_size_kb": 0, "threads": 0}
    mapping = {
        "VmRSS:": "vm_rss_kb",
        "VmHWM:": "vm_hwm_kb",
        "VmSize:": "vm_size_kb",
        "Threads:": "threads",
    }
    for line in lines:
        for prefix, key in mapping.items():
            if line.startswith(prefix):
                parts = line.split()
                if len(parts) >= 2 and parts[1].isdigit():
                    data[key] = int(parts[1])
                break
    return data


def read_proc_cpu_ticks(pid: int) -> Optional[int]:
    """Reads process user+system CPU ticks from /proc/<pid>/stat."""
    stat_path = Path(f"/proc/{pid}/stat")
    try:
        raw = stat_path.read_text(encoding="utf-8").strip()
    except OSError:
        return None
    rparen = raw.rfind(")")
    if rparen == -1:
        return None
    fields = raw[rparen + 2 :].split()
    if len(fields) < 13:
        return None
    return int(fields[11]) + int(fields[12])


def read_nic_stats(interface: str) -> Dict[str, Optional[int]]:
    """Reads rx_packets, rx_dropped and tx_packets from sysfs."""
    base = Path(f"/sys/class/net/{interface}/statistics")
    out: Dict[str, Optional[int]] = {}
    for metric in ("rx_packets", "rx_dropped", "tx_packets"):
        try:
            out[metric] = int((base / metric).read_text(encoding="utf-8").strip())
        except OSError:
            out[metric] = None
    return out


def compute_rss_slope_kb_per_hour(points: Sequence[Tuple[float, int]]) -> float:
    """Computes OLS linear slope of VmRSS (KB) over elapsed time (KB/hour)."""
    n = len(points)
    if n < 2:
        return 0.0
    mean_x = sum(x for x, _ in points) / n
    mean_y = sum(y for _, y in points) / n
    denom = sum((x - mean_x) ** 2 for x, _ in points)
    if denom <= 0.0:
        return 0.0
    num = sum((x - mean_x) * (y - mean_y) for x, y in points)
    slope_per_sec = num / denom
    return slope_per_sec * 3600.0


def compute_steady_state_rss_slope(
    points: Sequence[Tuple[float, int]],
    warmup_sec: float,
) -> Tuple[int, Optional[float]]:
    """Computes post-warmup OLS RSS slope (KB/hour) excluding cold-start samples.

    Returns ``(steady_state_samples, slope_kb_per_hour)``. When fewer than 2 samples
    have ``elapsed_sec >= warmup_sec``, returns ``None`` for the slope so callers can
    distinguish insufficient steady-state data from a true ``0.0`` plateau.
    """
    steady_points = [(t, rss) for t, rss in points if t >= warmup_sec]
    if len(steady_points) < 2:
        return len(steady_points), None
    return len(steady_points), compute_rss_slope_kb_per_hour(steady_points)


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Lightweight soak-test RSS/CPU/NIC telemetry collector for Kitsune NIDS."
    )
    parser.add_argument("--pid", type=int, default=None, help="Target process PID.")
    parser.add_argument(
        "--match",
        type=str,
        default="kitsune live",
        help="Sub-string to auto-locate target PID in /proc/*/cmdline when --pid is omitted.",
    )
    parser.add_argument("--interface", "-i", type=str, default="ens192", help="Passive SPAN NIC to audit.")
    parser.add_argument("--interval", type=float, default=30.0, help="Sampling interval in seconds (default: 30).")
    parser.add_argument("--duration", type=float, default=0.0, help="Max duration in seconds (0 = until exit/Ctrl+C).")
    parser.add_argument(
        "--warmup-sec",
        type=float,
        default=60.0,
        help="Initial warm-up window in seconds excluded from steady-state RSS slope (default: 60).",
    )
    parser.add_argument("--out", "-o", type=Path, required=True, help="Output NDJSON telemetry file.")
    parser.add_argument("--alerts-file", type=Path, default=None, help="Optional alerts NDJSON file to count lines.")
    args = parser.parse_args(argv)

    if args.warmup_sec < 0.0:
        parser.error("--warmup-sec must be >= 0")

    pid = args.pid if args.pid is not None else find_pid_by_match(args.match)
    if pid is None:
        print(f"[!] Target process not found (match={args.match!r}).", file=sys.stderr)
        return 1

    stop = False

    def _on_signal(_signum: int, _frame: Any) -> None:
        nonlocal stop
        stop = True

    signal.signal(signal.SIGINT, _on_signal)
    signal.signal(signal.SIGTERM, _on_signal)

    clk_tck = _get_clk_tck()
    start_mono = time.monotonic()
    nic_start = read_nic_stats(args.interface)
    prev_ticks = read_proc_cpu_ticks(pid)
    prev_mono = start_mono

    rss_points: list[Tuple[float, int]] = []
    peak_hwm_kb = 0
    last_nic = nic_start

    args.out.parent.mkdir(parents=True, exist_ok=True)
    with open(args.out, "w", encoding="utf-8", buffering=1) as fh:
        while not stop:
            now_mono = time.monotonic()
            elapsed = now_mono - start_mono
            if args.duration > 0.0 and elapsed > args.duration:
                break

            mem = read_proc_memory(pid)
            if mem is None:
                print(f"[i] Target PID {pid} exited at t={elapsed:.1f}s.", file=sys.stderr)
                break

            cur_ticks = read_proc_cpu_ticks(pid)
            dt_sec = now_mono - prev_mono
            cpu_pct = 0.0
            if cur_ticks is not None and prev_ticks is not None and dt_sec > 0.0:
                cpu_pct = ((cur_ticks - prev_ticks) / clk_tck) / dt_sec * 100.0
            prev_ticks = cur_ticks
            prev_mono = now_mono

            nic = read_nic_stats(args.interface)
            last_nic = nic
            tx_delta = (
                nic["tx_packets"] - nic_start["tx_packets"]
                if nic["tx_packets"] is not None and nic_start["tx_packets"] is not None
                else None
            )
            rx_delta = (
                nic["rx_packets"] - nic_start["rx_packets"]
                if nic["rx_packets"] is not None and nic_start["rx_packets"] is not None
                else None
            )
            rx_drop_delta = (
                nic["rx_dropped"] - nic_start["rx_dropped"]
                if nic["rx_dropped"] is not None and nic_start["rx_dropped"] is not None
                else None
            )

            alerts_lines: Optional[int] = None
            if args.alerts_file is not None and args.alerts_file.exists():
                try:
                    with open(args.alerts_file, "rb") as af:
                        alerts_lines = sum(1 for _ in af)
                except OSError:
                    alerts_lines = None

            rss_points.append((elapsed, mem["vm_rss_kb"]))
            peak_hwm_kb = max(peak_hwm_kb, mem["vm_hwm_kb"], mem["vm_rss_kb"])

            sample = {
                "record_type": "soak_sample",
                "timestamp": dt.datetime.now(dt.timezone.utc).isoformat(),
                "elapsed_sec": round(elapsed, 2),
                "pid": pid,
                "interface": args.interface,
                "vm_rss_kb": mem["vm_rss_kb"],
                "vm_hwm_kb": mem["vm_hwm_kb"],
                "vm_size_kb": mem["vm_size_kb"],
                "threads": mem["threads"],
                "cpu_pct": round(cpu_pct, 2),
                "nic_rx_delta": rx_delta,
                "nic_rx_dropped_delta": rx_drop_delta,
                "nic_tx_delta": tx_delta,
                "alerts_lines": alerts_lines,
            }
            fh.write(json.dumps(sample) + "\n")

            sleep_left = args.interval
            while sleep_left > 0.0 and not stop:
                step = min(0.5, sleep_left)
                time.sleep(step)
                sleep_left -= step
                if args.duration > 0.0 and (time.monotonic() - start_mono) > args.duration:
                    stop = True
                    break

        total_elapsed = time.monotonic() - start_mono
        slope_kb_h = compute_rss_slope_kb_per_hour(rss_points)
        steady_samples, steady_slope_kb_h = compute_steady_state_rss_slope(rss_points, args.warmup_sec)
        init_rss = rss_points[0][1] if rss_points else 0
        final_rss = rss_points[-1][1] if rss_points else 0
        final_tx_delta = (
            last_nic["tx_packets"] - nic_start["tx_packets"]
            if last_nic["tx_packets"] is not None and nic_start["tx_packets"] is not None
            else None
        )
        final_rx_delta = (
            last_nic["rx_packets"] - nic_start["rx_packets"]
            if last_nic["rx_packets"] is not None and nic_start["rx_packets"] is not None
            else None
        )
        final_rx_drop_delta = (
            last_nic["rx_dropped"] - nic_start["rx_dropped"]
            if last_nic["rx_dropped"] is not None and nic_start["rx_dropped"] is not None
            else None
        )

        summary = {
            "record_type": "soak_summary",
            "timestamp": dt.datetime.now(dt.timezone.utc).isoformat(),
            "pid": pid,
            "interface": args.interface,
            "samples": len(rss_points),
            "elapsed_sec": round(total_elapsed, 2),
            "warmup_sec": round(args.warmup_sec, 2),
            "steady_state_samples": steady_samples,
            "initial_rss_mb": round(init_rss / 1024.0, 2),
            "final_rss_mb": round(final_rss / 1024.0, 2),
            "peak_hwm_mb": round(peak_hwm_kb / 1024.0, 2),
            "rss_slope_kb_per_hour": round(slope_kb_h, 2),
            "steady_state_rss_slope_kb_per_hour": (
                round(steady_slope_kb_h, 2) if steady_slope_kb_h is not None else None
            ),
            "nic_rx_delta": final_rx_delta,
            "nic_rx_dropped_delta": final_rx_drop_delta,
            "nic_tx_delta": final_tx_delta,
            "passive_silence_ok": final_tx_delta == 0 if final_tx_delta is not None else None,
        }
        # Persist closing soak_summary in the NDJSON artifact for SHA-256 chain of custody (BK-4B-03)
        fh.write(json.dumps(summary) + "\n")

    print(json.dumps(summary, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())