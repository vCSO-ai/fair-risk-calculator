"""Core FAIR risk calculation functions."""


def calculate_risk(tef, vuln, cs, lm_range):
    """Calculate risk using the FAIR taxonomy.

    Args:
        tef (float): Threat Event Frequency — expected events per year.
        vuln (float): Vulnerability — probability a threat event becomes
            a loss event (0-1).
        cs (float): Control Strength — effectiveness of controls (0-1).
            Higher values mean stronger controls, reducing effective
            vulnerability.
        lm_range (dict): Loss Magnitude range with keys ``min``, ``likely``,
            and ``max`` (dollar values).

    Returns:
        dict: Calculated risk with keys:
            - ``lef`` (float): Loss Event Frequency (events/year).
            - ``expected_loss`` (float): PERT-weighted expected single-loss
              magnitude.
            - ``risk_range`` (dict): Annualized risk with ``low``,
              ``expected``, and ``high`` values.

    Raises:
        ValueError: If inputs are outside valid ranges.
    """
    _validate_probability(vuln, "vuln")
    _validate_probability(cs, "cs")
    if tef < 0:
        raise ValueError("tef must be non-negative")
    _validate_lm_range(lm_range)

    # Effective vulnerability after control strength is applied
    effective_vuln = vuln * (1 - cs)

    # Loss Event Frequency = TEF * effective vulnerability
    lef = tef * effective_vuln

    # Expected loss magnitude using PERT-weighted mean
    expected_loss = _pert_mean(lm_range["min"], lm_range["likely"], lm_range["max"])

    # Annualized risk
    risk_low = lef * lm_range["min"]
    risk_expected = lef * expected_loss
    risk_high = lef * lm_range["max"]

    return {
        "lef": round(lef, 6),
        "expected_loss": round(expected_loss, 2),
        "risk_range": {
            "low": round(risk_low, 2),
            "expected": round(risk_expected, 2),
            "high": round(risk_high, 2),
        },
    }


def compare_scenarios(scenarios):
    """Compare multiple named risk scenarios.

    Each scenario is a dict with ``name``, ``tef``, ``vuln``, ``cs``,
    and ``lm_range`` keys.  All scenarios are run through
    :func:`calculate_risk` and returned sorted by expected risk
    (descending) with pairwise deltas from the highest-risk scenario.

    Args:
        scenarios (list[dict]): List of scenario dicts.

    Returns:
        list[dict]: Sorted results, each with ``name``, ``result``,
        and ``delta_from_highest`` keys.
    """
    if not scenarios:
        raise ValueError("scenarios list must not be empty")

    results = []
    for s in scenarios:
        result = calculate_risk(s["tef"], s["vuln"], s["cs"], s["lm_range"])
        results.append({"name": s["name"], "result": result})

    # Sort descending by expected risk
    results.sort(key=lambda r: r["result"]["risk_range"]["expected"], reverse=True)

    highest = results[0]["result"]["risk_range"]["expected"]
    for r in results:
        r["delta_from_highest"] = round(
            highest - r["result"]["risk_range"]["expected"], 2
        )

    return results


def annualized_risk_reduction(scenario_before, scenario_after, control_annual_cost):
    """Calculate the ROI of a control investment.

    Args:
        scenario_before (dict): Baseline scenario parameters (``tef``,
            ``vuln``, ``cs``, ``lm_range``).
        scenario_after (dict): Post-control scenario parameters.
        control_annual_cost (float): Annual cost of the control.

    Returns:
        dict: Risk reduction analysis with ``risk_before``,
        ``risk_after``, ``risk_reduction``, ``net_benefit``, and
        ``roi_percent``.
    """
    if control_annual_cost < 0:
        raise ValueError("control_annual_cost must be non-negative")

    before = calculate_risk(
        scenario_before["tef"],
        scenario_before["vuln"],
        scenario_before["cs"],
        scenario_before["lm_range"],
    )
    after = calculate_risk(
        scenario_after["tef"],
        scenario_after["vuln"],
        scenario_after["cs"],
        scenario_after["lm_range"],
    )

    risk_before = before["risk_range"]["expected"]
    risk_after = after["risk_range"]["expected"]
    risk_reduction = risk_before - risk_after
    net_benefit = risk_reduction - control_annual_cost

    if control_annual_cost == 0:
        roi_percent = float("inf") if risk_reduction > 0 else 0.0
    else:
        roi_percent = (net_benefit / control_annual_cost) * 100

    return {
        "risk_before": round(risk_before, 2),
        "risk_after": round(risk_after, 2),
        "risk_reduction": round(risk_reduction, 2),
        "net_benefit": round(net_benefit, 2),
        "roi_percent": round(roi_percent, 2),
    }


# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------

def _pert_mean(low, likely, high):
    """PERT-weighted mean: (min + 4*likely + max) / 6."""
    return (low + 4 * likely + high) / 6


def _validate_probability(value, name):
    if not (0 <= value <= 1):
        raise ValueError(f"{name} must be between 0 and 1, got {value}")


def _validate_lm_range(lm_range):
    for key in ("min", "likely", "max"):
        if key not in lm_range:
            raise ValueError(f"lm_range must contain '{key}'")
    if lm_range["min"] < 0:
        raise ValueError("lm_range.min must be non-negative")
    if not (lm_range["min"] <= lm_range["likely"] <= lm_range["max"]):
        raise ValueError("lm_range must satisfy min <= likely <= max")
