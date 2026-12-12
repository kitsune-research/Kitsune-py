"""
Kitsune Dynamic Thresholding & Statistical Anomaly Scoring Engine.

Implements the log-normal tail estimation described in NDSS 2018 (Section IV-D).
Translates continuous reconstruction RMSE signals into calibrated binary alerts
while remaining resilient to early SGD numerical transients and hyper-periodic
SCADA polling baselines.
"""

from __future__ import annotations

from typing import Any, Dict, Optional, Tuple
import numpy as np

LOW_VARIANCE_SIGMA_THRESHOLD: float = 0.15


def fit_lognormal_baseline(
    scores: np.ndarray,
    burn_in: int = 1000,
    eps: float = 1e-12,
) -> Tuple[float, float]:
    """
    Fits a log-normal distribution to the post-convergence benign RMSE scores.

    Parameters
    ----------
    scores : np.ndarray
        1D array of RMSE scores observed during benign/training execution.
    burn_in : int
        Number of initial samples to discard to avoid SGD convergence spikes
        (e.g., artifact at packet #2543).
    eps : float
        Small numerical floor to prevent log(0).

    Returns
    -------
    mu_log : float
        Mean of the log-transformed scores.
    sigma_log : float
        Standard deviation of the log-transformed scores.
    """
    valid_scores = np.asarray(scores, dtype=np.float64)
    if len(valid_scores) <= burn_in:
        raise ValueError(
            f"Insufficient samples ({len(valid_scores)}) to discard burn-in ({burn_in})."
        )

    clean_segment = valid_scores[burn_in:]
    clean_segment = np.clip(clean_segment, eps, None)

    log_scores = np.log(clean_segment)
    mu_log = float(np.mean(log_scores))
    sigma_log = float(np.std(log_scores))

    return mu_log, sigma_log


def assess_baseline_variance(
    sigma_log: float,
    min_sigma_log: float = 0.0,
    warn_threshold: float = LOW_VARIANCE_SIGMA_THRESHOLD,
) -> Dict[str, Any]:
    """
    Evaluates whether the calibrated log-RMSE standard deviation is abnormally
    tight (typical of hyper-periodic SCADA polling) and applies the optional
    lower-bound floor min_sigma_log.
    """
    if sigma_log < 0:
        raise ValueError("sigma_log must be non-negative.")
    if min_sigma_log < 0:
        raise ValueError("min_sigma_log must be non-negative.")
    if warn_threshold < 0:
        raise ValueError("warn_threshold must be non-negative.")

    effective_sigma = max(float(sigma_log), float(min_sigma_log))
    clamped = effective_sigma > float(sigma_log)
    low_variance = float(sigma_log) < float(warn_threshold)

    warning: Optional[str] = None
    if low_variance:
        base_msg = (
            f"Low baseline variance detected (sigma_log={sigma_log:.4f} < {warn_threshold:.2f}); "
            "hyper-periodic traffic (e.g. SCADA polling) may cause jitter false positives."
        )
        if clamped:
            warning = (
                f"{base_msg} Floor applied: effective sigma_log={effective_sigma:.4f} "
                f"(--min-sigma-log={min_sigma_log:.4f})."
            )
        else:
            warning = (
                f"{base_msg} Consider setting --min-sigma-log (e.g. 0.15-0.20)."
            )

    return {
        "raw_sigma_log": float(sigma_log),
        "effective_sigma_log": effective_sigma,
        "min_sigma_log": float(min_sigma_log),
        "clamped": clamped,
        "low_variance": low_variance,
        "warning": warning,
    }


def calculate_lognormal_threshold(
    mu_log: float,
    sigma_log: float,
    k: float = 3.0902,
    min_sigma_log: float = 0.0,
) -> float:
    """
    Calculates analytical anomaly threshold tau:
        tau = exp(mu_log + k * max(sigma_log, min_sigma_log))

    Parameters
    ----------
    mu_log : float
        Mean of ln(RMSE) from benign baseline.
    sigma_log : float
        Standard deviation of ln(RMSE) from benign baseline.
    k : float
        Parametric sensitivity factor (default: 3.0902 for FPR <= 0.001).
    min_sigma_log : float
        Optional lower bound for sigma_log to prevent over-tight thresholds
        on hyper-periodic industrial baselines (default: 0.0).

    Returns
    -------
    tau : float
        Dynamic alert threshold in RMSE units.
    """
    if sigma_log < 0:
        raise ValueError("sigma_log must be non-negative.")
    if min_sigma_log < 0:
        raise ValueError("min_sigma_log must be non-negative.")
    effective_sigma = max(float(sigma_log), float(min_sigma_log))
    return float(np.exp(mu_log + k * effective_sigma))


def evaluate_detection_profile(
    scores: np.ndarray,
    threshold: float,
) -> Dict[str, Any]:
    """
    Evaluates streaming scores against a calibrated threshold.

    Returns summary metrics including alert count, peak-to-threshold ratio (SNR),
    and anomaly boolean mask.
    """
    scores_arr = np.asarray(scores, dtype=np.float64)
    anomalies = scores_arr > threshold
    total_packets = len(scores_arr)
    alert_count = int(np.sum(anomalies))
    max_score = float(np.max(scores_arr)) if total_packets > 0 else 0.0

    snr_ratio = (max_score / threshold) if threshold > 0 else 0.0

    return {
        "threshold": threshold,
        "total_packets": total_packets,
        "alert_count": alert_count,
        "alert_rate": float(alert_count / total_packets) if total_packets > 0 else 0.0,
        "max_score": max_score,
        "snr_vs_threshold": snr_ratio,
        "anomalies": anomalies,
    }
