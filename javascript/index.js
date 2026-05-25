/**
 * fair-risk-calculator
 *
 * FAIR model cyber risk quantification with Monte Carlo simulation.
 * Calculate Loss Event Frequency, Loss Magnitude, and annualized risk.
 *
 * @module fair-risk-calculator
 */

"use strict";

const { monteCarloRisk } = require("./lib/monte-carlo");
const { fairTaxonomy } = require("./lib/taxonomy");

// ---------------------------------------------------------------------------
// Internal helpers
// ---------------------------------------------------------------------------

function pertMean(low, likely, high) {
  return (low + 4 * likely + high) / 6;
}

function validateProbability(value, name) {
  if (value < 0 || value > 1) {
    throw new RangeError(name + " must be between 0 and 1, got " + value);
  }
}

function validateLmRange(lmRange) {
  if (
    lmRange == null ||
    lmRange.min === undefined ||
    lmRange.likely === undefined ||
    lmRange.max === undefined
  ) {
    throw new Error("lm_range must contain min, likely, and max");
  }
  if (lmRange.min < 0) {
    throw new RangeError("lm_range.min must be non-negative");
  }
  if (!(lmRange.min <= lmRange.likely && lmRange.likely <= lmRange.max)) {
    throw new RangeError("lm_range must satisfy min <= likely <= max");
  }
}

function round2(v) {
  return Math.round(v * 100) / 100;
}

function round6(v) {
  return Math.round(v * 1000000) / 1000000;
}

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------

/**
 * Calculate risk using the FAIR taxonomy.
 *
 * @param {number} tef - Threat Event Frequency (events/year).
 * @param {number} vuln - Vulnerability (0-1).
 * @param {number} cs - Control Strength (0-1).
 * @param {object} lmRange - {min, likely, max} for Loss Magnitude ($).
 * @returns {object} {lef, expected_loss, risk_range: {low, expected, high}}
 */
function calculateRisk(tef, vuln, cs, lmRange) {
  validateProbability(vuln, "vuln");
  validateProbability(cs, "cs");
  if (tef < 0) throw new RangeError("tef must be non-negative");
  validateLmRange(lmRange);

  const effectiveVuln = vuln * (1 - cs);
  const lef = tef * effectiveVuln;
  const expectedLoss = pertMean(lmRange.min, lmRange.likely, lmRange.max);

  return {
    lef: round6(lef),
    expected_loss: round2(expectedLoss),
    risk_range: {
      low: round2(lef * lmRange.min),
      expected: round2(lef * expectedLoss),
      high: round2(lef * lmRange.max),
    },
  };
}

/**
 * Compare multiple named risk scenarios.
 *
 * @param {Array<object>} scenarios - [{name, tef, vuln, cs, lm_range}, ...]
 * @returns {Array<object>} Sorted by expected risk (desc) with delta analysis.
 */
function compareScenarios(scenarios) {
  if (!scenarios || scenarios.length === 0) {
    throw new Error("scenarios list must not be empty");
  }

  const results = scenarios.map(function (s) {
    return {
      name: s.name,
      result: calculateRisk(s.tef, s.vuln, s.cs, s.lm_range),
    };
  });

  results.sort(function (a, b) {
    return b.result.risk_range.expected - a.result.risk_range.expected;
  });

  const highest = results[0].result.risk_range.expected;
  results.forEach(function (r) {
    r.delta_from_highest = round2(highest - r.result.risk_range.expected);
  });

  return results;
}

/**
 * Calculate the ROI of a control investment.
 *
 * @param {object} scenarioBefore - {tef, vuln, cs, lm_range}
 * @param {object} scenarioAfter - {tef, vuln, cs, lm_range}
 * @param {number} controlAnnualCost - Annual cost of the control ($).
 * @returns {object} {risk_before, risk_after, risk_reduction, net_benefit, roi_percent}
 */
function annualizedRiskReduction(
  scenarioBefore,
  scenarioAfter,
  controlAnnualCost
) {
  if (controlAnnualCost < 0) {
    throw new RangeError("controlAnnualCost must be non-negative");
  }

  const before = calculateRisk(
    scenarioBefore.tef,
    scenarioBefore.vuln,
    scenarioBefore.cs,
    scenarioBefore.lm_range
  );
  const after = calculateRisk(
    scenarioAfter.tef,
    scenarioAfter.vuln,
    scenarioAfter.cs,
    scenarioAfter.lm_range
  );

  const riskBefore = before.risk_range.expected;
  const riskAfter = after.risk_range.expected;
  const riskReduction = riskBefore - riskAfter;
  const netBenefit = riskReduction - controlAnnualCost;

  let roiPercent;
  if (controlAnnualCost === 0) {
    roiPercent = riskReduction > 0 ? Infinity : 0;
  } else {
    roiPercent = (netBenefit / controlAnnualCost) * 100;
  }

  return {
    risk_before: round2(riskBefore),
    risk_after: round2(riskAfter),
    risk_reduction: round2(riskReduction),
    net_benefit: round2(netBenefit),
    roi_percent: round2(roiPercent),
  };
}

module.exports = {
  calculateRisk,
  monteCarloRisk,
  fairTaxonomy,
  compareScenarios,
  annualizedRiskReduction,
};
