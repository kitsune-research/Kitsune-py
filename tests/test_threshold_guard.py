from __future__ import annotations

import numpy as np
import pytest

from kitsune.threshold import (
    LOW_VARIANCE_SIGMA_THRESHOLD,
    assess_baseline_variance,
    calculate_lognormal_threshold,
    fit_lognormal_baseline,
)


def test_fit_lognormal_baseline_rejects_insufficient_samples() -> None:
    scores = np.ones(10, dtype=np.float64)
    with pytest.raises(ValueError, match="Insufficient samples"):
        fit_lognormal_baseline(scores, burn_in=10)


def test_assess_baseline_variance_normal_and_low_paths() -> None:
    normal = assess_baseline_variance(0.35, min_sigma_log=0.0)
    assert normal["low_variance"] is False
    assert normal["clamped"] is False
    assert normal["effective_sigma_log"] == pytest.approx(0.35)
    assert normal["warning"] is None

    tight_unclamped = assess_baseline_variance(0.1312, min_sigma_log=0.0)
    assert tight_unclamped["low_variance"] is True
    assert tight_unclamped["clamped"] is False
    assert tight_unclamped["effective_sigma_log"] == pytest.approx(0.1312)
    assert tight_unclamped["warning"] is not None
    assert "Consider setting --min-sigma-log" in tight_unclamped["warning"]

    tight_clamped = assess_baseline_variance(0.1312, min_sigma_log=0.18)
    assert tight_clamped["low_variance"] is True
    assert tight_clamped["clamped"] is True
    assert tight_clamped["effective_sigma_log"] == pytest.approx(0.18)
    assert tight_clamped["warning"] is not None
    assert "Floor applied" in tight_clamped["warning"]


@pytest.mark.parametrize(
    ("sigma_log", "min_sigma_log", "warn_threshold"),
    [
        (-0.01, 0.0, LOW_VARIANCE_SIGMA_THRESHOLD),
        (0.2, -0.05, LOW_VARIANCE_SIGMA_THRESHOLD),
        (0.2, 0.0, -0.1),
    ],
)
def test_assess_baseline_variance_rejects_negative_inputs(
    sigma_log: float,
    min_sigma_log: float,
    warn_threshold: float,
) -> None:
    with pytest.raises(ValueError):
        assess_baseline_variance(
            sigma_log,
            min_sigma_log=min_sigma_log,
            warn_threshold=warn_threshold,
        )


def test_calculate_lognormal_threshold_min_sigma_floor_and_errors() -> None:
    tau_raw = calculate_lognormal_threshold(-1.0, 0.10, k=3.0902, min_sigma_log=0.0)
    tau_floored = calculate_lognormal_threshold(-1.0, 0.10, k=3.0902, min_sigma_log=0.20)
    assert tau_floored == pytest.approx(float(np.exp(-1.0 + 3.0902 * 0.20)))
    assert tau_floored > tau_raw

    tau_unclamped = calculate_lognormal_threshold(-1.0, 0.30, k=3.0902, min_sigma_log=0.20)
    assert tau_unclamped == pytest.approx(float(np.exp(-1.0 + 3.0902 * 0.30)))

    with pytest.raises(ValueError, match="sigma_log"):
        calculate_lognormal_threshold(-1.0, -0.1)
    with pytest.raises(ValueError, match="min_sigma_log"):
        calculate_lognormal_threshold(-1.0, 0.2, min_sigma_log=-0.1)
