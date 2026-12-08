"""Forensic phase audit for stealth HMI-spoofed Modbus/TCP SPAN telemetry."""
from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

import numpy as np

from kitsune.metrics import compute_roc_metrics

HMI_IP = "10.10.1.5"
PLC_IP = "10.10.1.20"
MODBUS_PORT = "502"


def _is_modbus_hmi_flow(rec: dict[str, Any]) -> bool:
    src_ip = str(rec.get("src_ip", ""))
    dst_ip = str(rec.get("dst_ip", ""))
    ports = {str(rec.get("src_proto", "")), str(rec.get("dst_proto", ""))}
    return {src_ip, dst_ip} == {HMI_IP, PLC_IP} and MODBUS_PORT in ports


def _is_stealth_write_frame(
    records: list[dict[str, Any]], idx: int, phase_tag: str
) -> bool:
    """Identify injected FC 0x10 or FC 0x06 frames by L2 length & pairing."""
    rec = records[idx]
    src_ip = str(rec.get("src_ip", ""))
    frame_len = int(rec.get("frame_len", 0))

    if phase_tag == "2A":
        # FC 0x10 req = 131 B (HMI->PLC), resp = 66 B (PLC->HMI)
        if src_ip == HMI_IP and frame_len >= 120:
            return True
        if src_ip == PLC_IP and frame_len <= 70:
            return True
        return False

    # Phase 2B: FC 0x06 req = 66 B (same as FC 0x03 req), resp = 66 B (vs 83 B benign)
    if src_ip == PLC_IP and frame_len <= 70:
        return True
    if src_ip == HMI_IP and idx + 1 < len(records):
        nxt = records[idx + 1]
        if str(nxt.get("src_ip", "")) == PLC_IP and int(nxt.get("frame_len", 0)) <= 70:
            return True
    return False


def _summarize(label: str, recs: list[dict[str, Any]]) -> np.ndarray:
    scores = np.array([float(r["rmse"]) for r in recs], dtype=np.float64)
    alerts = sum(1 for r in recs if bool(r.get("alert")))
    rate = (alerts / len(recs) * 100.0) if recs else float("nan")
    med = float(np.median(scores)) if scores.size else float("nan")
    p95 = float(np.percentile(scores, 95)) if scores.size else float("nan")
    mx = float(np.max(scores)) if scores.size else float("nan")
    print(
        f"{label:<36} | n={len(recs):>4,} | alerts={alerts:>4,} ({rate:>6.2f}%) "
        f"| med={med:.4f} | p95={p95:.4f} | max={mx:.4f}"
    )
    return scores


def _print_roc(title: str, benign: np.ndarray, attack: np.ndarray) -> None:
    if benign.size == 0 or attack.size == 0:
        return
    y_true = np.concatenate(
        [np.zeros(benign.size, dtype=np.int32), np.ones(attack.size, dtype=np.int32)]
    )
    y_scores = np.concatenate([benign, attack])
    roc = compute_roc_metrics(y_true, y_scores)
    print(
        f"{title:<30} : AUC={roc['auc']:.4f} | EER={roc['eer']:.4f} "
        f"| TPR@FPR=0: {roc['tpr_at_fpr_0'] * 100:>6.2f}% "
        f"| TPR@FPR<=0.001: {roc['tpr_at_fpr_001'] * 100:>6.2f}%"
    )


def audit_stealth(ndjson_path: Path) -> None:
    if not ndjson_path.is_file():
        print(f"[!] Archivo no encontrado: {ndjson_path}", file=sys.stderr)
        sys.exit(1)

    records: list[dict[str, Any]] = []
    with ndjson_path.open("r", encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if line:
                records.append(json.loads(line))

    tau_vals = [float(r["tau"]) for r in records if r.get("tau") is not None]
    tau = tau_vals[-1] if tau_vals else None

    modbus_seq = 0
    ambient_total = 0
    ambient_exec: list[dict[str, Any]] = []
    phase1_exec: list[dict[str, Any]] = []
    phase2a_exec: list[dict[str, Any]] = []
    phase2b_exec: list[dict[str, Any]] = []

    for r in records:
        is_exec = r.get("phase") == "EXEC_MONITOR" and r.get("tau") is not None
        if not _is_modbus_hmi_flow(r):
            ambient_total += 1
            if is_exec:
                ambient_exec.append(r)
            continue

        modbus_seq += 1
        if not is_exec:
            continue

        if modbus_seq <= 4500:
            phase1_exec.append(r)
        elif modbus_seq <= 5250:
            phase2a_exec.append(r)
        else:
            phase2b_exec.append(r)

    p2a_writes = [
        r for i, r in enumerate(phase2a_exec) if _is_stealth_write_frame(phase2a_exec, i, "2A")
    ]
    p2a_interleaved = [
        r for i, r in enumerate(phase2a_exec) if not _is_stealth_write_frame(phase2a_exec, i, "2A")
    ]
    p2b_writes = [
        r for i, r in enumerate(phase2b_exec) if _is_stealth_write_frame(phase2b_exec, i, "2B")
    ]
    p2b_interleaved = [
        r for i, r in enumerate(phase2b_exec) if not _is_stealth_write_frame(phase2b_exec, i, "2B")
    ]

    p1_fp_indices = [int(r["packet_idx"]) for r in phase1_exec if bool(r.get("alert"))]

    print(f"=== Auditoria Forense Modbus/TCP Sigiloso (HMI Spoofing): {ndjson_path} ===")
    print(
        f"Total NDJSON: {len(records):,} | Flujo HMI<->PLC: {modbus_seq:,} "
        f"| Ruido ambiental SPAN: {ambient_total:,} (en EXEC_MONITOR: {len(ambient_exec):,})"
    )
    print(f"Umbral calibrado (tau): {tau:.6f}" if tau is not None else "Umbral calibrado (tau): N/A")
    print("-" * 96)

    s_p1 = _summarize("[Fase 1  | Benigno FC 0x03]", phase1_exec)
    s_p2a = _summarize("[Fase 2A | Ventana FC 0x10 (20%)]", phase2a_exec)
    _summarize("  ├─ Tramas FC 0x10 directas", p2a_writes)
    _summarize("  └─ FC 0x03 intercaladas (hister.)", p2a_interleaved)
    s_p2b = _summarize("[Fase 2B | Ventana FC 0x06 (20%)]", phase2b_exec)
    _summarize("  ├─ Tramas FC 0x06 directas", p2b_writes)
    _summarize("  └─ FC 0x03 intercaladas (hister.)", p2b_interleaved)
    if ambient_exec:
        _summarize("[Ambient | Ruido switch SPAN]", ambient_exec)

    print("-" * 96)
    if p1_fp_indices:
        print(
            f"[!] FP en Fase 1: {len(p1_fp_indices):,} tramas "
            f"(primer pkt_idx=#{p1_fp_indices[0]:,}, ultimo pkt_idx=#{p1_fp_indices[-1]:,})"
        )
    else:
        print("[✓] Fase 1 limpia: 0 falsos positivos (FPR = 0.000%)")

    eps = 1e-12
    ben_med = float(np.median(s_p1)) if s_p1.size else eps
    if s_p2a.size:
        print(
            f"SNR Fase 2A (FC 0x10) : mediana={float(np.median(s_p2a)) / max(ben_med, eps):.2f}x "
            f"| pico={float(np.max(s_p2a)) / max(ben_med, eps):.2f}x"
        )
    if s_p2b.size:
        print(
            f"SNR Fase 2B (FC 0x06) : mediana={float(np.median(s_p2b)) / max(ben_med, eps):.2f}x "
            f"| pico={float(np.max(s_p2b)) / max(ben_med, eps):.2f}x"
        )

    print("-" * 96)
    _print_roc("ROC Fase 1 vs Fase 2A (FC 0x10)", s_p1, s_p2a)
    _print_roc("ROC Fase 1 vs Fase 2B (FC 0x06)", s_p1, s_p2b)
    _print_roc("ROC Fase 1 vs Fase 2 Combinada", s_p1, np.concatenate([s_p2a, s_p2b]))


def main() -> None:
    target = Path(sys.argv[1]) if len(sys.argv) > 1 else Path("/tmp/live_span_ot_stealth.ndjson")
    audit_stealth(target)


if __name__ == "__main__":
    main()
