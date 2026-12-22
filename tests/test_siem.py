from __future__ import annotations

import json
import pytest

from kitsune.siem import (
    SCHEMA_VERSION,
    _escape_cef_ext,
    _escape_cef_header,
    _is_numeric_port,
    _looks_like_ip,
    build_ndjson_event,
    build_ndjson_summary,
    compute_cef_severity,
    format_cef_event,
    format_cef_summary,
    format_ndjson,
)


def test_cef_helpers_and_escaping() -> None:
    assert _escape_cef_header("a|b\\c\nd\re") == "a\\|b\\\\c d e"
    assert _escape_cef_ext("k=v\\x\ny\rz") == "k\\=v\\\\x y z"

    assert _looks_like_ip("10.10.1.5") is True
    assert _looks_like_ip("fe80::1") is True
    assert _looks_like_ip("") is False
    assert _looks_like_ip("not-an-ip") is False

    assert _is_numeric_port("502") is True
    assert _is_numeric_port("0") is True
    assert _is_numeric_port("65535") is True
    assert _is_numeric_port("65536") is False
    assert _is_numeric_port("arp") is False
    assert _is_numeric_port("") is False


@pytest.mark.parametrize(
    ("rmse", "tau", "is_alert", "expected"),
    [
        (0.2, 0.5, False, 1),
        (1.0, None, True, 1),
        (1.0, 0.0, True, 1),
        (0.6, 0.5, True, 5),
        (0.9, 0.5, True, 7),
        (1.5, 0.5, True, 9),
    ],
)
def test_compute_cef_severity_tiers(
    rmse: float,
    tau: float | None,
    is_alert: bool,
    expected: int,
) -> None:
    assert compute_cef_severity(rmse, tau, is_alert) == expected


def test_ndjson_event_alert_and_telemetry_serialization() -> None:
    alert_rec = build_ndjson_event(
        packet_idx=4210,
        timestamp=1733990400.125,
        src_mac="aa:bb:cc:dd:ee:01",
        dst_mac="aa:bb:cc:dd:ee:02",
        src_ip="10.10.1.5",
        src_proto="50214",
        dst_ip="10.10.1.20",
        dst_proto="502",
        frame_len=78,
        rmse=1.456,
        tau=0.5278,
        is_alert=True,
        phase="EXEC_MONITOR",
        probe_id="LAB-LNX-02",
        interface="enp3s0",
        mu_log=-1.0445,
        raw_sigma_log=0.1312,
        effective_sigma_log=0.15,
        min_sigma_log=0.15,
        low_variance=True,
        fm_grace=1000,
        ad_grace=2000,
        calib_pkts=1000,
    )
    raw = format_ndjson(alert_rec)
    parsed = json.loads(raw)
    assert parsed["schema_version"] == SCHEMA_VERSION
    assert parsed["event_type"] == "anomaly_alert"
    assert parsed["severity"] == 9
    assert parsed["snr"] == pytest.approx(1.456 / 0.5278, rel=1e-5)
    assert parsed["timestamp_iso"].endswith("Z")
    assert parsed["baseline"]["low_variance"] is True
    assert parsed["baseline"]["effective_sigma_log"] == 0.15

    tel_rec = build_ndjson_event(
        packet_idx=10,
        timestamp=1733990400.0,
        src_mac="",
        dst_mac="",
        src_ip="",
        src_proto="arp",
        dst_ip="",
        dst_proto="",
        frame_len=60,
        rmse=0.0,
        tau=None,
        is_alert=False,
        phase="FM_GRACE",
        probe_id="probe-1",
        interface="eth0",
    )
    assert tel_rec["event_type"] == "packet_telemetry"
    assert tel_rec["snr"] is None
    assert tel_rec["severity"] == 1


def test_ndjson_summary_passive_silence_states() -> None:
    ok = build_ndjson_summary(
        probe_id="LAB-LNX-02",
        interface="enp3s0",
        frames_ingested=6000,
        alerts_flagged=12,
        max_rmse=1.45,
        tau=0.52,
        mu_log=-1.0,
        raw_sigma_log=0.13,
        effective_sigma_log=0.15,
        min_sigma_log=0.15,
        low_variance=True,
        kernel_pkts=6000,
        kernel_drops=0,
        tx_delta=0,
        elapsed_sec=10.5,
        effective_fps=571.428,
        timestamp=1733990460.0,
    )
    assert ok["event_type"] == "session_summary"
    assert ok["passive_silence_ok"] is True

    breach = build_ndjson_summary(
        probe_id="LAB-LNX-02",
        interface="enp3s0",
        frames_ingested=100,
        alerts_flagged=0,
        max_rmse=0.1,
        tau=None,
        mu_log=None,
        raw_sigma_log=None,
        effective_sigma_log=None,
        min_sigma_log=0.0,
        low_variance=False,
        kernel_pkts=100,
        kernel_drops=2,
        tx_delta=3,
        elapsed_sec=1.0,
        effective_fps=100.0,
    )
    assert breach["passive_silence_ok"] is False

    unknown = build_ndjson_summary(
        probe_id="win-probe",
        interface="eth0",
        frames_ingested=0,
        alerts_flagged=0,
        max_rmse=0.0,
        tau=None,
        mu_log=None,
        raw_sigma_log=None,
        effective_sigma_log=None,
        min_sigma_log=0.0,
        low_variance=False,
        kernel_pkts=0,
        kernel_drops=0,
        tx_delta=None,
        elapsed_sec=0.1,
        effective_fps=0.0,
    )
    assert unknown["passive_silence_ok"] is None


def test_format_cef_event_ip_and_non_ip_paths() -> None:
    ip_line = format_cef_event(
        packet_idx=101,
        timestamp=1733990400.5,
        src_mac="aa:bb:cc:dd:ee:01",
        dst_mac="aa:bb:cc:dd:ee:02",
        src_ip="10.10.1.5",
        src_proto="50214",
        dst_ip="10.10.1.20",
        dst_proto="502",
        frame_len=78,
        rmse=1.456,
        tau=0.5278,
        is_alert=True,
        phase="EXEC_MONITOR",
        probe_id="probe=1",
        interface="enp3s0",
        effective_sigma_log=0.15,
        device_version="0.6.0-dev",
    )
    assert ip_line.startswith("CEF:0|Kitsune|Kitsune-NIDS|0.6.0-dev|KITSUNE-ANOM-001|")
    assert "|9|" in ip_line
    assert "dvchost=probe\\=1" in ip_line
    assert "src=10.10.1.5 dst=10.10.1.20 spt=50214 dpt=502" in ip_line
    assert "cfp3Label=SNR" in ip_line
    assert "cfp4=0.1500 cfp4Label=EffectiveSigmaLog" in ip_line

    arp_line = format_cef_event(
        packet_idx=2,
        timestamp=1733990401.0,
        src_mac="",
        dst_mac="",
        src_ip="not-an-ip",
        src_proto="arp",
        dst_ip="",
        dst_proto="",
        frame_len=42,
        rmse=0.0,
        tau=None,
        is_alert=False,
        phase="FM_GRACE",
        probe_id="LAB-LNX-02",
        interface="enp3s0",
    )
    assert "|KITSUNE-TEL-001|" in arp_line
    assert "proto=arp" in arp_line
    assert "src=" not in arp_line
    assert "spt=" not in arp_line
    assert "cfp2=" not in arp_line


def test_format_cef_summary_severity_escalation() -> None:
    healthy = format_cef_summary(
        probe_id="LAB-LNX-02",
        interface="enp3s0",
        frames_ingested=1000,
        alerts_flagged=0,
        max_rmse=0.2,
        tau=0.5,
        effective_sigma_log=0.2,
        low_variance=False,
        kernel_pkts=1000,
        kernel_drops=0,
        tx_delta=0,
        timestamp=1733990460.0,
    )
    assert "|KITSUNE-HEALTH-001|Kitsune Passive Sensor Audit Summary|1|" in healthy
    assert "cn3=0 cn3Label=TxDelta" in healthy

    dropped = format_cef_summary(
        probe_id="LAB-LNX-02",
        interface="enp3s0",
        frames_ingested=1000,
        alerts_flagged=0,
        max_rmse=0.2,
        tau=None,
        effective_sigma_log=None,
        low_variance=False,
        kernel_pkts=1005,
        kernel_drops=5,
        tx_delta=0,
    )
    assert "|KITSUNE-HEALTH-001|Kitsune Passive Sensor Audit Summary|4|" in dropped

    tx_breach = format_cef_summary(
        probe_id="LAB-LNX-02",
        interface="enp3s0",
        frames_ingested=1000,
        alerts_flagged=1,
        max_rmse=1.2,
        tau=0.5,
        effective_sigma_log=0.15,
        low_variance=True,
        kernel_pkts=1000,
        kernel_drops=0,
        tx_delta=2,
    )
    assert "|KITSUNE-HEALTH-001|Kitsune Passive Sensor Audit Summary|6|" in tx_breach


def test_summary_nic_rx_dropped_delta_ndjson_and_cef() -> None:
    rec = build_ndjson_summary(
        probe_id="lab-kitsune-01",
        interface="ens192",
        frames_ingested=4686,
        alerts_flagged=0,
        max_rmse=0.12,
        tau=0.25,
        mu_log=-2.5,
        raw_sigma_log=0.15,
        effective_sigma_log=0.15,
        min_sigma_log=0.05,
        low_variance=False,
        kernel_pkts=4686,
        kernel_drops=0,
        nic_rx_dropped_delta=2,
        tx_delta=0,
        elapsed_sec=300.0,
        effective_fps=15.62,
        timestamp=1700000000.0,
    )
    assert rec["nic_rx_dropped_delta"] == 2
    assert rec["kernel_drops"] == 0
    assert rec["passive_silence_ok"] is True

    edge_drop_cef = format_cef_summary(
        probe_id="lab-kitsune-01",
        interface="ens192",
        frames_ingested=4686,
        alerts_flagged=0,
        max_rmse=0.12,
        tau=0.25,
        effective_sigma_log=0.15,
        low_variance=False,
        kernel_pkts=4686,
        kernel_drops=0,
        nic_rx_dropped_delta=2,
        tx_delta=0,
        timestamp=1700000000.0,
    )
    assert "|KITSUNE-HEALTH-001|Kitsune Passive Sensor Audit Summary|3|" in edge_drop_cef
    assert "cs4=2 cs4Label=NicRxDroppedDelta" in edge_drop_cef

    # Precedence: kernel_drops (4) and tx_delta (6) still override nic_rx_dropped_delta (3)
    kernel_drop_cef = format_cef_summary(
        probe_id="lab-kitsune-01",
        interface="ens192",
        frames_ingested=4686,
        alerts_flagged=0,
        max_rmse=0.12,
        tau=0.25,
        effective_sigma_log=0.15,
        low_variance=False,
        kernel_pkts=4686,
        kernel_drops=5,
        nic_rx_dropped_delta=2,
        tx_delta=0,
        timestamp=1700000000.0,
    )
    assert "|KITSUNE-HEALTH-001|Kitsune Passive Sensor Audit Summary|4|" in kernel_drop_cef

    tx_breach_cef = format_cef_summary(
        probe_id="lab-kitsune-01",
        interface="ens192",
        frames_ingested=4686,
        alerts_flagged=0,
        max_rmse=0.12,
        tau=0.25,
        effective_sigma_log=0.15,
        low_variance=False,
        kernel_pkts=4686,
        kernel_drops=5,
        nic_rx_dropped_delta=2,
        tx_delta=1,
        timestamp=1700000000.0,
    )
    assert "|KITSUNE-HEALTH-001|Kitsune Passive Sensor Audit Summary|6|" in tx_breach_cef
