"""
Sample Size & Statistical Confidence
================================================
Prevents "small-sample overconfidence" by pairing every aggregate eval metric
with a 95% confidence interval and a sample-power assessment:

  - wilson_ci(successes, total) : Exact Wilson score 95% CI for proportions
    (Diagnosis Accuracy, Citation Correctness, Injection Block Rate, etc.).
    Unlike normal approximation (p ± 1.96*SE), Wilson works cleanly even when
    p = 1.0 or p = 0.0 and when sample sizes are modest (n = 10–30).
  - mean_ci(values) : Student's t 95% CI for continuous DeepEval 0–1 scores.
  - percentile(values, pct) : Linear-interpolated latency percentiles (p50/p95).
  - required_sample_size(...) : Sample size needed for a target margin of error.
"""

from __future__ import annotations

import math
from typing import List

from evals.pipeline.eval_structures import ConfidenceInterval

# Two-tailed t critical values for 95% confidence (df = 1..30, fallback 1.96 for df > 30)
_T_CRIT_95 = {
    1: 12.706, 2: 4.303, 3: 3.182, 4: 2.776, 5: 2.571,
    6: 2.447,  7: 2.365, 8: 2.306, 9: 2.262, 10: 2.228,
    11: 2.201, 12: 2.179, 13: 2.160, 14: 2.145, 15: 2.131,
    16: 2.120, 17: 2.110, 18: 2.101, 19: 2.093, 20: 2.086,
    25: 2.060, 30: 2.042,
}


def _t_critical_95(df: int) -> float:
    if df <= 0:
        return 1.96
    if df in _T_CRIT_95:
        return _T_CRIT_95[df]
    if df > 30:
        return 1.96
    # Nearest lower key for 21..24 or 26..29
    keys = sorted(k for k in _T_CRIT_95 if k <= df)
    return _T_CRIT_95[keys[-1]] if keys else 1.96


def wilson_ci(successes: int, total: int, z: float = 1.96) -> ConfidenceInterval:
    """Compute a 95% Wilson score confidence interval for a binomial proportion."""
    if total <= 0:
        return ConfidenceInterval(estimate=0.0, lower=0.0, upper=0.0, sample_size=0, method="wilson")

    p = successes / total
    z2 = z * z
    denom = 1.0 + z2 / total
    center = (p + z2 / (2.0 * total)) / denom
    half_width = (z * math.sqrt((p * (1.0 - p) + z2 / (4.0 * total)) / total)) / denom

    return ConfidenceInterval(
        estimate=round(p, 4),
        lower=round(max(0.0, center - half_width), 4),
        upper=round(min(1.0, center + half_width), 4),
        sample_size=total,
        confidence_level=0.95,
        method="wilson",
    )


def mean_ci(values: List[float], clamp_unit: bool = True) -> ConfidenceInterval:
    """Compute a 95% Student's t confidence interval for the sample mean."""
    n = len(values)
    if n == 0:
        return ConfidenceInterval(estimate=0.0, lower=0.0, upper=0.0, sample_size=0, method="t_interval")

    mean = sum(values) / n
    if n == 1:
        return ConfidenceInterval(
            estimate=round(mean, 4),
            lower=round(mean, 4),
            upper=round(mean, 4),
            sample_size=1,
            method="t_interval",
        )

    variance = sum((x - mean) ** 2 for x in values) / (n - 1)
    se = math.sqrt(variance / n)
    t_crit = _t_critical_95(n - 1)
    margin = t_crit * se

    lower = mean - margin
    upper = mean + margin
    if clamp_unit:
        lower = max(0.0, lower)
        upper = min(1.0, upper)

    return ConfidenceInterval(
        estimate=round(mean, 4),
        lower=round(lower, 4),
        upper=round(upper, 4),
        sample_size=n,
        confidence_level=0.95,
        method="t_interval",
    )


def percentile(values: List[float], pct: float) -> float:
    """Compute linear-interpolated percentile (0-100) for latency metrics."""
    if not values:
        return 0.0
    ordered = sorted(values)
    if len(ordered) == 1:
        return round(ordered[0], 3)
    k = (len(ordered) - 1) * (pct / 100.0)
    f = math.floor(k)
    c = math.ceil(k)
    if f == c:
        return round(ordered[int(k)], 3)
    val = ordered[f] * (c - k) + ordered[c] * (k - f)
    return round(val, 3)


def required_sample_size(
    expected_rate: float = 0.90,
    margin_of_error: float = 0.05,
    z: float = 1.96,
) -> int:
    """Minimum cases needed to estimate a pass rate within ±margin_of_error at 95% CI."""
    if margin_of_error <= 0:
        return 0
    return math.ceil((z ** 2 * expected_rate * (1.0 - expected_rate)) / (margin_of_error ** 2))


def assess_sample_power(n: int) -> str:
    """Describe statistical power and confidence width for the dataset size n."""
    req_5pct = required_sample_size(expected_rate=0.90, margin_of_error=0.05)
    req_10pct = required_sample_size(expected_rate=0.90, margin_of_error=0.10)
    if n < 30:
        return (
            f"n={n} (<30): Wilson 95% CIs are reported to prevent small-sample overconfidence; "
            f"need n>={req_10pct} for ±10% MoE or n>={req_5pct} for ±5% MoE at 90% accuracy."
        )
    return f"n={n} (>=30): Sufficient for ±{round(1.96 * math.sqrt(0.09 / n) * 100, 1)}% margin of error at 95% CI."
