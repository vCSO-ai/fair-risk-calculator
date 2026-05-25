"""Tests for fair_risk_calculator — 25+ test cases covering all five public functions."""

import math
import sys
import os

# Ensure the package is importable from the tests directory
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

import pytest
from fair_risk_calculator import (
    calculate_risk,
    compare_scenarios,
    annualized_risk_reduction,
    monte_carlo_risk,
    fair_taxonomy,
)


# ===================================================================
# calculate_risk
# ===================================================================

class TestCalculateRisk:
    """Core FAIR risk calculation."""

    def test_basic_calculation(self):
        """Standard scenario produces expected values."""
        result = calculate_risk(
            tef=12,  # monthly attacks
            vuln=0.5,
            cs=0.3,
            lm_range={"min": 10_000, "likely": 50_000, "max": 200_000},
        )
        assert result["lef"] == pytest.approx(4.2, abs=1e-4)
        # PERT mean = (10000 + 4*50000 + 200000) / 6 = 68333.33
        assert result["expected_loss"] == pytest.approx(68_333.33, abs=0.01)
        assert result["risk_range"]["low"] == pytest.approx(42_000, abs=0.01)
        assert result["risk_range"]["expected"] == pytest.approx(287_000, abs=1)
        assert result["risk_range"]["high"] == pytest.approx(840_000, abs=0.01)

    def test_zero_vulnerability(self):
        """Zero vulnerability means zero risk regardless of TEF."""
        result = calculate_risk(
            tef=100, vuln=0.0, cs=0.0,
            lm_range={"min": 1_000_000, "likely": 5_000_000, "max": 10_000_000},
        )
        assert result["lef"] == 0
        assert result["risk_range"]["expected"] == 0

    def test_full_vulnerability_no_controls(self):
        """vuln=1, cs=0 means every threat event becomes a loss event."""
        result = calculate_risk(
            tef=10, vuln=1.0, cs=0.0,
            lm_range={"min": 100, "likely": 100, "max": 100},
        )
        assert result["lef"] == 10
        assert result["expected_loss"] == 100
        assert result["risk_range"]["expected"] == 1000

    def test_full_control_strength(self):
        """cs=1 means controls block everything, zero effective vulnerability."""
        result = calculate_risk(
            tef=50, vuln=0.8, cs=1.0,
            lm_range={"min": 10_000, "likely": 50_000, "max": 100_000},
        )
        assert result["lef"] == 0
        assert result["risk_range"]["expected"] == 0

    def test_zero_tef(self):
        """No threat events means no risk."""
        result = calculate_risk(
            tef=0, vuln=0.9, cs=0.1,
            lm_range={"min": 50_000, "likely": 100_000, "max": 500_000},
        )
        assert result["lef"] == 0
        assert result["risk_range"]["expected"] == 0

    def test_lm_range_ordering(self):
        """low <= expected <= high in the risk range."""
        result = calculate_risk(
            tef=24, vuln=0.6, cs=0.2,
            lm_range={"min": 5_000, "likely": 25_000, "max": 150_000},
        )
        rr = result["risk_range"]
        assert rr["low"] <= rr["expected"] <= rr["high"]

    def test_invalid_vuln_raises(self):
        """Vulnerability > 1 raises ValueError."""
        with pytest.raises(ValueError, match="vuln"):
            calculate_risk(
                tef=10, vuln=1.5, cs=0.0,
                lm_range={"min": 100, "likely": 200, "max": 300},
            )

    def test_invalid_cs_raises(self):
        """Control strength < 0 raises ValueError."""
        with pytest.raises(ValueError, match="cs"):
            calculate_risk(
                tef=10, vuln=0.5, cs=-0.1,
                lm_range={"min": 100, "likely": 200, "max": 300},
            )

    def test_invalid_lm_range_order(self):
        """min > max raises ValueError."""
        with pytest.raises(ValueError, match="min <= likely <= max"):
            calculate_risk(
                tef=10, vuln=0.5, cs=0.0,
                lm_range={"min": 500, "likely": 200, "max": 100},
            )

    def test_negative_tef_raises(self):
        """Negative TEF raises ValueError."""
        with pytest.raises(ValueError, match="tef"):
            calculate_risk(
                tef=-1, vuln=0.5, cs=0.0,
                lm_range={"min": 100, "likely": 200, "max": 300},
            )

    def test_missing_lm_field_raises(self):
        """Missing 'likely' in lm_range raises ValueError."""
        with pytest.raises(ValueError, match="likely"):
            calculate_risk(
                tef=10, vuln=0.5, cs=0.0,
                lm_range={"min": 100, "max": 300},
            )


# ===================================================================
# monte_carlo_risk
# ===================================================================

class TestMonteCarloRisk:
    """Monte Carlo simulation tests."""

    def test_output_shape(self):
        """Result contains all expected keys."""
        result = monte_carlo_risk(
            tef_range={"min": 5, "likely": 12, "max": 24},
            vuln_range={"min": 0.2, "likely": 0.5, "max": 0.8},
            lm_range={"min": 10_000, "likely": 50_000, "max": 200_000},
            iterations=1000,
            seed=42,
        )
        for key in ("mean", "median", "p5", "p25", "p75", "p95", "min", "max",
                     "iterations", "distribution_summary"):
            assert key in result, f"Missing key: {key}"

    def test_iterations_count(self):
        """Returned iterations matches requested."""
        result = monte_carlo_risk(
            tef_range={"min": 1, "likely": 2, "max": 3},
            vuln_range={"min": 0.1, "likely": 0.3, "max": 0.5},
            lm_range={"min": 1000, "likely": 5000, "max": 10000},
            iterations=500,
            seed=1,
        )
        assert result["iterations"] == 500

    def test_percentile_ordering(self):
        """Percentiles are in ascending order."""
        result = monte_carlo_risk(
            tef_range={"min": 5, "likely": 10, "max": 20},
            vuln_range={"min": 0.3, "likely": 0.5, "max": 0.7},
            lm_range={"min": 20_000, "likely": 80_000, "max": 300_000},
            iterations=5000,
            seed=99,
        )
        assert result["p5"] <= result["p25"]
        assert result["p25"] <= result["median"]
        assert result["median"] <= result["p75"]
        assert result["p75"] <= result["p95"]

    def test_min_max_bounds(self):
        """Min/max of distribution are within overall bounds."""
        result = monte_carlo_risk(
            tef_range={"min": 1, "likely": 2, "max": 3},
            vuln_range={"min": 0.1, "likely": 0.3, "max": 0.5},
            lm_range={"min": 1000, "likely": 5000, "max": 10000},
            iterations=2000,
            seed=7,
        )
        assert result["min"] >= 0
        assert result["min"] <= result["max"]

    def test_seed_reproducibility(self):
        """Same seed produces identical results."""
        args = dict(
            tef_range={"min": 5, "likely": 10, "max": 15},
            vuln_range={"min": 0.2, "likely": 0.4, "max": 0.6},
            lm_range={"min": 10_000, "likely": 40_000, "max": 100_000},
            iterations=3000,
            seed=12345,
        )
        r1 = monte_carlo_risk(**args)
        r2 = monte_carlo_risk(**args)
        assert r1["mean"] == r2["mean"]
        assert r1["p95"] == r2["p95"]

    def test_zero_range_produces_deterministic(self):
        """When all ranges are point values, result is deterministic."""
        result = monte_carlo_risk(
            tef_range={"min": 10, "likely": 10, "max": 10},
            vuln_range={"min": 0.5, "likely": 0.5, "max": 0.5},
            lm_range={"min": 100_000, "likely": 100_000, "max": 100_000},
            iterations=100,
            seed=1,
        )
        assert result["mean"] == pytest.approx(500_000, rel=0.001)
        assert result["p5"] == pytest.approx(500_000, rel=0.001)
        assert result["p95"] == pytest.approx(500_000, rel=0.001)

    def test_distribution_summary_has_entries(self):
        """Histogram summary is non-empty and sums to iterations."""
        result = monte_carlo_risk(
            tef_range={"min": 1, "likely": 5, "max": 10},
            vuln_range={"min": 0.1, "likely": 0.3, "max": 0.6},
            lm_range={"min": 5000, "likely": 20_000, "max": 50_000},
            iterations=2000,
            seed=42,
        )
        summary = result["distribution_summary"]
        assert len(summary) > 0
        total = sum(summary.values())
        assert total == 2000


# ===================================================================
# compare_scenarios
# ===================================================================

class TestCompareScenarios:
    """Scenario comparison tests."""

    def test_sorted_descending(self):
        """Scenarios are returned highest-risk first."""
        scenarios = [
            {"name": "Low", "tef": 2, "vuln": 0.2, "cs": 0.5,
             "lm_range": {"min": 1000, "likely": 5000, "max": 10000}},
            {"name": "High", "tef": 50, "vuln": 0.9, "cs": 0.1,
             "lm_range": {"min": 100_000, "likely": 500_000, "max": 1_000_000}},
            {"name": "Medium", "tef": 12, "vuln": 0.5, "cs": 0.3,
             "lm_range": {"min": 10_000, "likely": 50_000, "max": 200_000}},
        ]
        results = compare_scenarios(scenarios)
        assert results[0]["name"] == "High"
        assert results[-1]["name"] == "Low"

    def test_delta_from_highest(self):
        """First element has delta 0; others have positive deltas."""
        scenarios = [
            {"name": "A", "tef": 10, "vuln": 0.5, "cs": 0.0,
             "lm_range": {"min": 10_000, "likely": 30_000, "max": 50_000}},
            {"name": "B", "tef": 10, "vuln": 0.3, "cs": 0.0,
             "lm_range": {"min": 10_000, "likely": 30_000, "max": 50_000}},
        ]
        results = compare_scenarios(scenarios)
        assert results[0]["delta_from_highest"] == 0
        assert results[1]["delta_from_highest"] > 0

    def test_empty_scenarios_raises(self):
        """Empty scenario list raises ValueError."""
        with pytest.raises(ValueError, match="empty"):
            compare_scenarios([])

    def test_single_scenario(self):
        """Single scenario returns a one-element list with zero delta."""
        results = compare_scenarios([
            {"name": "Only", "tef": 5, "vuln": 0.5, "cs": 0.2,
             "lm_range": {"min": 1000, "likely": 5000, "max": 10000}},
        ])
        assert len(results) == 1
        assert results[0]["delta_from_highest"] == 0


# ===================================================================
# annualized_risk_reduction
# ===================================================================

class TestAnnualizedRiskReduction:
    """Risk reduction ROI tests."""

    def test_positive_roi(self):
        """Control that reduces risk more than it costs has positive ROI."""
        before = {"tef": 24, "vuln": 0.7, "cs": 0.1,
                  "lm_range": {"min": 50_000, "likely": 200_000, "max": 500_000}}
        after = {"tef": 24, "vuln": 0.7, "cs": 0.6,
                 "lm_range": {"min": 50_000, "likely": 200_000, "max": 500_000}}
        result = annualized_risk_reduction(before, after, 100_000)
        assert result["risk_reduction"] > 0
        assert result["net_benefit"] > 0
        assert result["roi_percent"] > 0

    def test_negative_roi(self):
        """Expensive control with small risk reduction has negative ROI."""
        before = {"tef": 1, "vuln": 0.1, "cs": 0.0,
                  "lm_range": {"min": 1000, "likely": 2000, "max": 3000}}
        after = {"tef": 1, "vuln": 0.1, "cs": 0.1,
                 "lm_range": {"min": 1000, "likely": 2000, "max": 3000}}
        result = annualized_risk_reduction(before, after, 500_000)
        assert result["net_benefit"] < 0
        assert result["roi_percent"] < 0

    def test_zero_cost_infinite_roi(self):
        """Free control with positive reduction yields infinite ROI."""
        before = {"tef": 10, "vuln": 0.5, "cs": 0.0,
                  "lm_range": {"min": 10_000, "likely": 50_000, "max": 100_000}}
        after = {"tef": 10, "vuln": 0.5, "cs": 0.5,
                 "lm_range": {"min": 10_000, "likely": 50_000, "max": 100_000}}
        result = annualized_risk_reduction(before, after, 0)
        assert result["roi_percent"] == float("inf")

    def test_risk_values_match_calculate_risk(self):
        """Before/after values match standalone calculate_risk calls."""
        params_before = {"tef": 12, "vuln": 0.6, "cs": 0.2,
                         "lm_range": {"min": 20_000, "likely": 80_000, "max": 250_000}}
        params_after = {"tef": 12, "vuln": 0.6, "cs": 0.5,
                        "lm_range": {"min": 20_000, "likely": 80_000, "max": 250_000}}

        direct_before = calculate_risk(12, 0.6, 0.2, params_before["lm_range"])
        direct_after = calculate_risk(12, 0.6, 0.5, params_after["lm_range"])

        result = annualized_risk_reduction(params_before, params_after, 50_000)
        assert result["risk_before"] == direct_before["risk_range"]["expected"]
        assert result["risk_after"] == direct_after["risk_range"]["expected"]


# ===================================================================
# fair_taxonomy
# ===================================================================

class TestFairTaxonomy:
    """Taxonomy structure tests."""

    def test_root_is_risk(self):
        tree = fair_taxonomy()
        assert tree["name"] == "Risk"

    def test_has_two_top_children(self):
        tree = fair_taxonomy()
        children = tree["children"]
        assert len(children) == 2
        names = [c["name"] for c in children]
        assert "Loss Event Frequency (LEF)" in names
        assert "Loss Magnitude (LM)" in names

    def test_lef_has_tef_and_vuln(self):
        tree = fair_taxonomy()
        lef = tree["children"][0]
        child_names = [c["name"] for c in lef["children"]]
        assert "Threat Event Frequency (TEF)" in child_names
        assert "Vulnerability (Vuln)" in child_names

    def test_all_nodes_have_description(self):
        """Every node in the tree has a non-empty description."""
        tree = fair_taxonomy()
        stack = [tree]
        while stack:
            node = stack.pop()
            assert "description" in node, f"Node {node['name']} missing description"
            assert len(node["description"]) > 0
            if "children" in node:
                stack.extend(node["children"])
