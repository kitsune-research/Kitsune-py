"""
Kitsune SIEM Telemetry & Audit Formatters (NDJSON v1.0 + ArcSight CEF v0).

Provides deterministic, zero-dependency event serialisation for SOC ingestion,
automated NIS2/IEC 62443 reporting pipelines, and passive sensor health audits.
"""

from __future__ import annotations

from datetime import datetime, timezone
import ipaddress
import json
import time
from typing import Any, Dict, Optional

SCHEMA_VERSION: str = "1.0"
CEF_VENDOR: str = "Kitsune"
CEF_PRODUCT: str = "Kitsune-NIDS"


def _get_device_version() -> str:
    try:
        from kitsune import __version__

        return str(__version__)
    except Exception:
        return "0.5.0"


def _timestamp_to_iso(timestamp: float) -> str:
    return (
        datetime.fromtimestamp(timestamp, tz=timezone.utc)
        .isoformat(timespec="microseconds")
        .replace("+00:00", "Z")
    )


def _escape_cef_header(value: str) -> str:
    cleaned = str(value).replace("\r", " ").replace("\n", " ")
    return cleaned.replace("\\", "\\\\").replace("|", "\\|")


def _escape_cef_ext(value: str) -> str:
    cleaned = str(value).replace("\r", " ").replace("\n", " ")
    return cleaned.replace("\\", "\\\\").replace("=", "\\=")


def _looks_like_ip(value: str) -> bool:
    if not value:
        return False
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def _is_numeric_port(value: str) -> bool:
    if not value or not value.isdigit():
        return False
    port = int(value)
    return 0 <= port <= 65535


def compute_cef_severity(
    rmse: float,
    tau: Optional[float],
    is_alert: bool,
) -> int:
    """Maps RMSE/tau ratio to a 0-10 CEF severity scale."""
    if not is_alert or tau is None or tau <= 0.0:
        return 1
    snr = rmse / tau
    if snr >= 2.5:
        return 9
    if snr >= 1.5:
        return 7
    return 5


def build_ndjson_event(
    *,
    packet_idx: int,
    timestamp: float,
    src_mac: str,
    dst_mac: str,
    src_ip: str,
    src_proto: str,
    dst_ip: str,
    dst_proto: str,
    frame_len: int,
    rmse: float,
    tau: Optional[float],
    is_alert: bool,
    phase: str,
    probe_id: str,
    interface: str,
    mu_log: Optional[float] = None,
    raw_sigma_log: Optional[float] = None,
    effective_sigma_log: Optional[float] = None,
    min_sigma_log: float = 0.0,
    low_variance: bool = False,
    fm_grace: int = 0,
    ad_grace: int = 0,
    calib_pkts: int = 0,
) -> Dict[str, Any]:
    """Builds a normalized NDJSON v1.0 telemetry/alert record."""
    snr = round(rmse / tau, 6) if (tau is not None and tau > 0.0) else None
    severity = compute_cef_severity(rmse, tau, is_alert)

    return {
        "schema_version": SCHEMA_VERSION,
        "event_type": "anomaly_alert" if is_alert else "packet_telemetry",
        "probe_id": probe_id,
        "interface": interface,
        "packet_idx": packet_idx,
        "timestamp": timestamp,
        "timestamp_iso": _timestamp_to_iso(timestamp),
        "src_mac": src_mac,
        "dst_mac": dst_mac,
        "src_ip": src_ip,
        "src_proto": src_proto,
        "dst_ip": dst_ip,
        "dst_proto": dst_proto,
        "frame_len": frame_len,
        "rmse": rmse,
        "tau": tau,
        "snr": snr,
        "severity": severity,
        "alert": is_alert,
        "phase": phase,
        "baseline": {
            "mu_log": mu_log,
            "sigma_log": raw_sigma_log,
            "effective_sigma_log": effective_sigma_log,
            "min_sigma_log": min_sigma_log,
            "low_variance": low_variance,
            "fm_grace": fm_grace,
            "ad_grace": ad_grace,
            "calib_pkts": calib_pkts,
        },
    }


def build_ndjson_summary(
    *,
    probe_id: str,
    interface: str,
    frames_ingested: int,
    alerts_flagged: int,
    max_rmse: float,
    tau: Optional[float],
    mu_log: Optional[float],
    raw_sigma_log: Optional[float],
    effective_sigma_log: Optional[float],
    min_sigma_log: float,
    low_variance: bool,
    kernel_pkts: int,
    kernel_drops: int,
    tx_delta: Optional[int],
    elapsed_sec: float,
    effective_fps: float,
    timestamp: Optional[float] = None,
    nic_rx_dropped_delta: Optional[int] = None,
) -> Dict[str, Any]:
    """Builds the closing passive-silence & sensor health summary record."""
    ts = time.time() if timestamp is None else timestamp
    return {
        "schema_version": SCHEMA_VERSION,
        "event_type": "session_summary",
        "probe_id": probe_id,
        "interface": interface,
        "timestamp": ts,
        "timestamp_iso": _timestamp_to_iso(ts),
        "frames_ingested": frames_ingested,
        "alerts_flagged": alerts_flagged,
        "max_rmse": max_rmse,
        "tau": tau,
        "mu_log": mu_log,
        "sigma_log": raw_sigma_log,
        "effective_sigma_log": effective_sigma_log,
        "min_sigma_log": min_sigma_log,
        "low_variance": low_variance,
        "kernel_pkts": kernel_pkts,
        "kernel_drops": kernel_drops,
        "nic_rx_dropped_delta": nic_rx_dropped_delta,
        "tx_delta": tx_delta,
        "passive_silence_ok": (tx_delta == 0) if tx_delta is not None else None,
        "elapsed_sec": round(elapsed_sec, 6),
        "effective_fps": round(effective_fps, 2),
    }


def format_ndjson(record: Dict[str, Any]) -> str:
    """Serialises a telemetry or summary dictionary as a single NDJSON line."""
    return json.dumps(record, separators=(",", ":"))


def format_cef_event(
    *,
    packet_idx: int,
    timestamp: float,
    src_mac: str,
    dst_mac: str,
    src_ip: str,
    src_proto: str,
    dst_ip: str,
    dst_proto: str,
    frame_len: int,
    rmse: float,
    tau: Optional[float],
    is_alert: bool,
    phase: str,
    probe_id: str,
    interface: str,
    effective_sigma_log: Optional[float] = None,
    device_version: Optional[str] = None,
) -> str:
    """Formats a packet telemetry or anomaly alert as an ArcSight CEF v0 line."""
    ver = device_version or _get_device_version()
    sig_id = "KITSUNE-ANOM-001" if is_alert else "KITSUNE-TEL-001"
    name = "KitNET Reconstruction Anomaly" if is_alert else "KitNET Packet Telemetry"
    severity = compute_cef_severity(rmse, tau, is_alert)

    ext = [
        f"rt={int(timestamp * 1000)}",
        f"dvchost={_escape_cef_ext(probe_id)}",
        f"deviceInboundInterface={_escape_cef_ext(interface)}",
    ]
    if src_mac:
        ext.append(f"smac={_escape_cef_ext(src_mac)}")
    if dst_mac:
        ext.append(f"dmac={_escape_cef_ext(dst_mac)}")
    if _looks_like_ip(src_ip):
        ext.append(f"src={src_ip}")
    if _looks_like_ip(dst_ip):
        ext.append(f"dst={dst_ip}")
    if _is_numeric_port(src_proto):
        ext.append(f"spt={src_proto}")
    elif src_proto:
        ext.append(f"proto={_escape_cef_ext(src_proto)}")
    if _is_numeric_port(dst_proto):
        ext.append(f"dpt={dst_proto}")

    ext.extend(
        [
            f"in={frame_len}",
            f"cn1={packet_idx}",
            "cn1Label=PacketIndex",
            f"cfp1={rmse:.6f}",
            "cfp1Label=RMSE",
        ]
    )

    if tau is not None:
        ext.extend([f"cfp2={tau:.6f}", "cfp2Label=ThresholdTau"])
        if tau > 0.0:
            ext.extend([f"cfp3={rmse / tau:.4f}", "cfp3Label=SNR"])
    if effective_sigma_log is not None:
        ext.extend([f"cfp4={effective_sigma_log:.4f}", "cfp4Label=EffectiveSigmaLog"])

    ext.extend([f"cs1={_escape_cef_ext(phase)}", "cs1Label=SensorPhase"])

    header = (
        f"CEF:0|{_escape_cef_header(CEF_VENDOR)}|{_escape_cef_header(CEF_PRODUCT)}|"
        f"{_escape_cef_header(ver)}|{_escape_cef_header(sig_id)}|"
        f"{_escape_cef_header(name)}|{severity}|"
    )
    return header + " ".join(ext)


def format_cef_summary(
    *,
    probe_id: str,
    interface: str,
    frames_ingested: int,
    alerts_flagged: int,
    max_rmse: float,
    tau: Optional[float],
    effective_sigma_log: Optional[float],
    low_variance: bool,
    kernel_pkts: int,
    kernel_drops: int,
    tx_delta: Optional[int],
    timestamp: Optional[float] = None,
    device_version: Optional[str] = None,
    nic_rx_dropped_delta: Optional[int] = None,
) -> str:
    """Formats a closing passive sensor health & silence audit event in CEF v0."""
    ver = device_version or _get_device_version()
    ts = time.time() if timestamp is None else timestamp

    if tx_delta is not None and tx_delta > 0:
        severity = 6
    elif kernel_drops > 0:
        severity = 4
    elif nic_rx_dropped_delta is not None and nic_rx_dropped_delta > 0:
        severity = 3
    else:
        severity = 1

    ext = [
        f"rt={int(ts * 1000)}",
        f"dvchost={_escape_cef_ext(probe_id)}",
        f"deviceInboundInterface={_escape_cef_ext(interface)}",
        f"cn1={frames_ingested}",
        "cn1Label=FramesIngested",
        f"cn2={kernel_drops}",
        "cn2Label=KernelDrops",
        f"cfp1={max_rmse:.6f}",
        "cfp1Label=MaxRMSE",
    ]
    if tx_delta is not None:
        ext.extend([f"cn3={tx_delta}", "cn3Label=TxDelta"])
    if tau is not None:
        ext.extend([f"cfp2={tau:.6f}", "cfp2Label=ThresholdTau"])
    if effective_sigma_log is not None:
        ext.extend([f"cfp4={effective_sigma_log:.4f}", "cfp4Label=EffectiveSigmaLog"])

    ext.extend(
        [
            f"cs1={alerts_flagged}",
            "cs1Label=AlertsFlagged",
            f"cs2={str(low_variance).lower()}",
            "cs2Label=LowVarianceBaseline",
            f"cs3={kernel_pkts}",
            "cs3Label=KernelRxPackets",
        ]
    )
    if nic_rx_dropped_delta is not None:
        ext.extend([f"cs4={nic_rx_dropped_delta}", "cs4Label=NicRxDroppedDelta"])

    header = (
        f"CEF:0|{_escape_cef_header(CEF_VENDOR)}|{_escape_cef_header(CEF_PRODUCT)}|"
        f"{_escape_cef_header(ver)}|KITSUNE-HEALTH-001|"
        f"Kitsune Passive Sensor Audit Summary|{severity}|"
    )
    return header + " ".join(ext)
