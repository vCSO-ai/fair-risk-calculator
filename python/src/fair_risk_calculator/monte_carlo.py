"""Monte Carlo simulation for FAIR risk quantification."""

import math
import random


def monte_carlo_risk(tef_range, vuln_range, lm_range, iterations=10000, seed=None):
    """Run a Monte Carlo simulation over FAIR input ranges.

    Each iteration samples TEF, Vulnerability, and Loss Magnitude from
    PERT distributions defined by their {min, likely, max} ranges, then
    calculates annualized loss for that sample.

    Args:
        tef_range (dict): ``{min, likely, max}`` for Threat Event Frequency.
        vuln_range (dict): ``{min, likely, max}`` for Vulnerability (0-1).
        lm_range (dict): ``{min, likely, max}`` for Loss Magnitude ($).
        iterations (int): Number of simulation iterations (default 10 000).
        seed (int | None): Random seed for reproducibility.

    Returns:
        dict: Simulation results with keys:
            - ``mean`` (float)
            - ``median`` (float)
            - ``p5`` (float): 5th percentile
            - ``p25`` (float): 25th percentile
            - ``p75`` (float): 75th percentile
            - ``p95`` (float): 95th percentile
            - ``min`` (float)
            - ``max`` (float)
            - ``iterations`` (int)
            - ``distribution_summary`` (dict): histogram-style bucket counts.
    """
    if iterations < 1:
        raise ValueError("iterations must be at least 1")

    rng = random.Random(seed)
    results = []

    for _ in range(iterations):
        tef = _sample_pert(rng, tef_range["min"], tef_range["likely"], tef_range["max"])
        vuln = _sample_pert(rng, vuln_range["min"], vuln_range["likely"], vuln_range["max"])
        # Clamp vulnerability to [0, 1]
        vuln = max(0.0, min(1.0, vuln))
        lm = _sample_pert(rng, lm_range["min"], lm_range["likely"], lm_range["max"])
        lm = max(0.0, lm)

        lef = tef * vuln
        annualized_loss = lef * lm
        results.append(annualized_loss)

    results.sort()
    n = len(results)

    return {
        "mean": round(_mean(results), 2),
        "median": round(_percentile(results, 50), 2),
        "p5": round(_percentile(results, 5), 2),
        "p25": round(_percentile(results, 25), 2),
        "p75": round(_percentile(results, 75), 2),
        "p95": round(_percentile(results, 95), 2),
        "min": round(results[0], 2),
        "max": round(results[-1], 2),
        "iterations": n,
        "distribution_summary": _build_histogram(results),
    }


# ---------------------------------------------------------------------------
# PERT distribution sampling
# ---------------------------------------------------------------------------

def _pert_alpha_beta(low, likely, high, lam=4):
    """Compute alpha and beta shape parameters for PERT distribution.

    Uses the standard PERT formulas:
        mu = (low + lam*likely + high) / (lam + 2)
        alpha = ((mu - low) * (2*likely - low - high)) / ((likely - mu) * (high - low))
        beta  = alpha * (high - mu) / (mu - low)

    Falls back to a uniform sample when the range is degenerate.
    """
    rng_span = high - low
    if rng_span == 0:
        return None  # degenerate — will return the point value
    mu = (low + lam * likely + high) / (lam + 2)

    # Guard against division by zero when likely == mu
    denom = (likely - mu) * rng_span
    if abs(denom) < 1e-12:
        # Symmetric case — use alpha = beta = 1 + lam/2 (the PERT default for symmetric)
        alpha = 1 + lam / 2
        beta = alpha
    else:
        alpha = ((mu - low) * (2 * likely - low - high)) / denom
        beta = alpha * (high - mu) / (mu - low)

    # Ensure both shape params are > 0 — fall back to uniform if not
    if alpha <= 0 or beta <= 0:
        alpha = 1.0
        beta = 1.0

    return alpha, beta


def _sample_pert(rng, low, likely, high):
    """Draw a single sample from a PERT distribution using Beta variate."""
    if low == high:
        return low

    params = _pert_alpha_beta(low, likely, high)
    if params is None:
        return low

    alpha, beta = params
    # Python's random.betavariate is available since 2.x
    x = rng.betavariate(alpha, beta)
    return low + x * (high - low)


# ---------------------------------------------------------------------------
# Statistics helpers (no numpy needed)
# ---------------------------------------------------------------------------

def _mean(data):
    return sum(data) / len(data)


def _percentile(sorted_data, p):
    """Linear-interpolation percentile on pre-sorted data."""
    n = len(sorted_data)
    if n == 1:
        return sorted_data[0]
    k = (p / 100) * (n - 1)
    f = math.floor(k)
    c = math.ceil(k)
    if f == c:
        return sorted_data[int(k)]
    d = k - f
    return sorted_data[f] * (1 - d) + sorted_data[c] * d


def _build_histogram(sorted_data, buckets=10):
    """Create a simple histogram summary from sorted data."""
    if not sorted_data:
        return {}
    lo = sorted_data[0]
    hi = sorted_data[-1]
    if lo == hi:
        return {f"{lo:.0f}": len(sorted_data)}

    width = (hi - lo) / buckets
    result = {}
    for i in range(buckets):
        bucket_lo = lo + i * width
        bucket_hi = lo + (i + 1) * width
        label = f"{bucket_lo:,.0f}-{bucket_hi:,.0f}"
        count = sum(
            1
            for v in sorted_data
            if (bucket_lo <= v < bucket_hi) or (i == buckets - 1 and v == bucket_hi)
        )
        result[label] = count
    return result
