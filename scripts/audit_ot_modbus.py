"""Forensic phase audit for live Modbus/TCP SPAN telemetry (FPR, TPR, SNR, AUC)."""
from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

import numpy as np

from kitsune.metrics import compute_roc_metrics

HMI_IP = "10.10.1.5"
PLC_IP = "10.10.1.20"
ATK_IP = "10.10.1.99"
MODBUS_PORT = "502"


def _classify_flow(rec: dict[str, Any]) -> str:
    src_ip = str(rec.get("src_ip", ""))
    dst_ip = str(rec.get("dst_ip", ""))
    ports = {str(rec.get("src_proto", "")), str(rec.get("dst_proto", ""))}

    if src_ip == ATK_IP and dst_ip == PLC_IP and str(rec.get("dst_proto", "")) == MODBUS_PORT:
        return "attack"
    if {src_ip, dst_ip} == {HMI_IP, PLC_IP} and MODBUS_PORT in ports:
        return "benign"
    return "ambient"


def audit_ndjson(ndjson_path: Path) -> None:
    if not ndjson_path.is_file():
        print(f"[!] Archivo no encontrado: {ndjson_path}", file=sys.stderr)
        sys.exit(1)

    records: list[dict[str, Any]] = []
    with ndjson_path.open("r", encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if line:
                records.append(json.loads(line))

    if not records:
        print("[!] El archivo NDJSON está vacío.", file=sys.stderr)
        sys.exit(1)

    tau_values = [float(r["tau"]) for r in records if r.get("tau") is not None]
    tau = tau_values[-1] if tau_values else None

    ambient_total = sum(1 for r in records if _classify_flow(r) == "ambient")
    exec_records = [r for r in records if r.get("phase") == "EXEC_MONITOR" and r.get("tau") is not None]

    benign_exec = [r for r in exec_records if _classify_flow(r) == "benign"]
    attack_exec = [r for r in exec_records if _classify_flow(r) == "attack"]
    ambient_exec = [r for r in exec_records if _classify_flow(r) == "ambient"]

    # Subdivisión por longitud L2 del ataque: FC 0x06 (~66 B) vs FC 0x10 (~131 B)
    fc06 = [r for r in attack_exec if int(r.get("frame_len", 0)) < 100]
    fc10 = [r for r in attack_exec if int(r.get("frame_len", 0)) >= 100]

    benign_rmse = np.array([float(r["rmse"]) for r in benign_exec], dtype=np.float64)
    attack_rmse = np.array([float(r["rmse"]) for r in attack_exec], dtype=np.float64)

    fp = sum(1 for r in benign_exec if bool(r.get("alert")))
    tp = sum(1 for r in attack_exec if bool(r.get("alert")))
    fn = len(attack_exec) - tp

    fpr = (fp / len(benign_exec)) if benign_exec else float("nan")
    tpr = (tp / len(attack_exec)) if attack_exec else float("nan")

    eps = 1e-12
    benign_med = float(np.median(benign_rmse)) if benign_rmse.size else 0.0
    benign_max = float(np.max(benign_rmse)) if benign_rmse.size else 0.0
    attack_med = float(np.median(attack_rmse)) if attack_rmse.size else 0.0
    attack_max = float(np.max(attack_rmse)) if attack_rmse.size else 0.0

    snr_median = attack_med / max(benign_med, eps) if attack_rmse.size else float("nan")
    snr_peak = attack_max / max(benign_med, eps) if attack_rmse.size else float("nan")
    snr_vs_tau = (attack_max / tau) if (tau and tau > 0 and attack_rmse.size) else float("nan")

    first_attack_idx = attack_exec[0]["packet_idx"] if attack_exec else None
    first_alert_offset = next(
        (i + 1 for i, r in enumerate(attack_exec) if bool(r.get("alert"))),
        None,
    )

    print(f"=== Auditoria Forense Modbus/TCP SPAN: {ndjson_path} ===")
    print(f"Total tramas NDJSON       : {len(records):,} (ruido ambiental SPAN total: {ambient_total:,})")
    print(f"Tramas en EXEC_MONITOR    : {len(exec_records):,} (benigno={len(benign_exec):,}, ataque={len(attack_exec):,}, ambiental={len(ambient_exec):,})")
    print(f"Umbral calibrado (tau)    : {tau:.6f}" if tau is not None else "Umbral calibrado (tau)    : N/A")
    print("-" * 64)
    print(f"[Fase 1 | Benigno FC 0x03 ] n={len(benign_exec):,} | FP={fp:,} | FPR={fpr * 100:.3f}% | median={benign_med:.4f} | max={benign_max:.4f}")
    print(f"[Fase 2 | Ataque OT Total ] n={len(attack_exec):,} | TP={tp:,} | FN={fn:,} | TPR={tpr * 100:.2f}% | median={attack_med:.4f} | max={attack_max:.4f}")
    if fc06:
        tp_06 = sum(1 for r in fc06 if bool(r.get("alert")))
        print(f"  ├─ FC 0x06 (Write Single)   : n={len(fc06):,} | TP={tp_06:,} ({(tp_06 / len(fc06)) * 100:.2f}%)")
    if fc10:
        tp_10 = sum(1 for r in fc10 if bool(r.get("alert")))
        print(f"  └─ FC 0x10 (Write Multiple) : n={len(fc10):,} | TP={tp_10:,} ({(tp_10 / len(fc10)) * 100:.2f}%)")
    print("-" * 64)
    print(f"SNR Mediana (Atk / Ben)   : {snr_median:.2f}x")
    print(f"SNR Pico    (Max / Ben)   : {snr_peak:.2f}x")
    print(f"SNR vs Tau  (Max / tau)   : {snr_vs_tau:.2f}x")
    if first_attack_idx is not None:
        print(f"Inicio ataque (pkt_idx)   : #{first_attack_idx:,} | Primera alerta en paquete +{first_alert_offset} del ataque")

    if benign_rmse.size > 0 and attack_rmse.size > 0:
        y_true = np.concatenate([np.zeros(benign_rmse.size, dtype=np.int32), np.ones(attack_rmse.size, dtype=np.int32)])
        y_scores = np.concatenate([benign_rmse, attack_rmse])
        roc = compute_roc_metrics(y_true, y_scores)
        print("-" * 64)
        print(
            f"NDSS 2018 ROC (EXEC_MONITOR) : AUC={roc['auc']:.4f} | EER={roc['eer']:.4f} "
            f"| TPR@FPR=0: {roc['tpr_at_fpr_0'] * 100:.2f}% | TPR@FPR<=0.001: {roc['tpr_at_fpr_001'] * 100:.2f}%"
        )


def main() -> None:
    target = Path(sys.argv[1]) if len(sys.argv) > 1 else Path("/tmp/live_span_ot_modbus.ndjson")
    audit_ndjson(target)


if __name__ == "__main__":
    main()
