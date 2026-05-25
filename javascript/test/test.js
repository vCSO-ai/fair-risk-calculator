/**
 * Tests for fair-risk-calculator — 25+ test cases covering all five public functions.
 */

"use strict";

const assert = require("assert");
const {
  calculateRisk,
  monteCarloRisk,
  fairTaxonomy,
  compareScenarios,
  annualizedRiskReduction,
} = require("../index");

let passed = 0;
let failed = 0;

function test(name, fn) {
  try {
    fn();
    passed++;
    console.log("  PASS: " + name);
  } catch (err) {
    failed++;
    console.error("  FAIL: " + name);
    console.error("    " + err.message);
  }
}

function assertApprox(actual, expected, tolerance, msg) {
  if (tolerance === undefined) tolerance = 0.01;
  const diff = Math.abs(actual - expected);
  const relTol = Math.abs(expected) * tolerance || tolerance;
  if (diff > relTol) {
    throw new Error(
      (msg || "") +
        " expected ~" +
        expected +
        " but got " +
        actual +
        " (diff=" +
        diff +
        ")"
    );
  }
}

function assertThrows(fn, pattern) {
  let threw = false;
  try {
    fn();
  } catch (e) {
    threw = true;
    if (pattern && !pattern.test(e.message)) {
      throw new Error(
        "Expected error matching " + pattern + " but got: " + e.message
      );
    }
  }
  if (!threw) throw new Error("Expected function to throw");
}

// ===================================================================
// calculateRisk
// ===================================================================

console.log("\ncalculateRisk");

test("basic calculation", function () {
  const r = calculateRisk(12, 0.5, 0.3, {
    min: 10000,
    likely: 50000,
    max: 200000,
  });
  assertApprox(r.lef, 4.2, 0.001);
  // PERT mean = (10000 + 200000 + 50000*4) / 6 = 68333.33
  assertApprox(r.expected_loss, 68333.33, 0.001);
  assertApprox(r.risk_range.low, 42000, 0.001);
  assertApprox(r.risk_range.expected, 287000, 0.01);
  assertApprox(r.risk_range.high, 840000, 0.001);
});

test("zero vulnerability", function () {
  const r = calculateRisk(100, 0.0, 0.0, {
    min: 1000000,
    likely: 5000000,
    max: 10000000,
  });
  assert.strictEqual(r.lef, 0);
  assert.strictEqual(r.risk_range.expected, 0);
});

test("full vulnerability no controls", function () {
  const r = calculateRisk(10, 1.0, 0.0, {
    min: 100,
    likely: 100,
    max: 100,
  });
  assert.strictEqual(r.lef, 10);
  assert.strictEqual(r.expected_loss, 100);
  assert.strictEqual(r.risk_range.expected, 1000);
});

test("full control strength", function () {
  const r = calculateRisk(50, 0.8, 1.0, {
    min: 10000,
    likely: 50000,
    max: 100000,
  });
  assert.strictEqual(r.lef, 0);
  assert.strictEqual(r.risk_range.expected, 0);
});

test("zero tef", function () {
  const r = calculateRisk(0, 0.9, 0.1, {
    min: 50000,
    likely: 100000,
    max: 500000,
  });
  assert.strictEqual(r.lef, 0);
  assert.strictEqual(r.risk_range.expected, 0);
});

test("lm_range ordering: low <= expected <= high", function () {
  const r = calculateRisk(24, 0.6, 0.2, {
    min: 5000,
    likely: 25000,
    max: 150000,
  });
  assert.ok(r.risk_range.low <= r.risk_range.expected);
  assert.ok(r.risk_range.expected <= r.risk_range.high);
});

test("invalid vuln throws", function () {
  assertThrows(function () {
    calculateRisk(10, 1.5, 0.0, { min: 100, likely: 200, max: 300 });
  }, /vuln/);
});

test("invalid cs throws", function () {
  assertThrows(function () {
    calculateRisk(10, 0.5, -0.1, { min: 100, likely: 200, max: 300 });
  }, /cs/);
});

test("invalid lm_range order throws", function () {
  assertThrows(function () {
    calculateRisk(10, 0.5, 0.0, { min: 500, likely: 200, max: 100 });
  }, /min.*likely.*max/i);
});

test("negative tef throws", function () {
  assertThrows(function () {
    calculateRisk(-1, 0.5, 0.0, { min: 100, likely: 200, max: 300 });
  }, /tef/);
});

test("missing lm_range field throws", function () {
  assertThrows(function () {
    calculateRisk(10, 0.5, 0.0, { min: 100, max: 300 });
  }, /min.*likely.*max|likely/i);
});

// ===================================================================
// monteCarloRisk
// ===================================================================

console.log("\nmonteCarloRisk");

test("output shape has all keys", function () {
  const r = monteCarloRisk(
    { min: 5, likely: 12, max: 24 },
    { min: 0.2, likely: 0.5, max: 0.8 },
    { min: 10000, likely: 50000, max: 200000 },
    1000,
    42
  );
  var keys = [
    "mean",
    "median",
    "p5",
    "p25",
    "p75",
    "p95",
    "min",
    "max",
    "iterations",
    "distribution_summary",
  ];
  keys.forEach(function (k) {
    assert.ok(k in r, "Missing key: " + k);
  });
});

test("iterations count matches", function () {
  const r = monteCarloRisk(
    { min: 1, likely: 2, max: 3 },
    { min: 0.1, likely: 0.3, max: 0.5 },
    { min: 1000, likely: 5000, max: 10000 },
    500,
    1
  );
  assert.strictEqual(r.iterations, 500);
});

test("percentile ordering", function () {
  const r = monteCarloRisk(
    { min: 5, likely: 10, max: 20 },
    { min: 0.3, likely: 0.5, max: 0.7 },
    { min: 20000, likely: 80000, max: 300000 },
    5000,
    99
  );
  assert.ok(r.p5 <= r.p25, "p5 <= p25");
  assert.ok(r.p25 <= r.median, "p25 <= median");
  assert.ok(r.median <= r.p75, "median <= p75");
  assert.ok(r.p75 <= r.p95, "p75 <= p95");
});

test("min/max bounds", function () {
  const r = monteCarloRisk(
    { min: 1, likely: 2, max: 3 },
    { min: 0.1, likely: 0.3, max: 0.5 },
    { min: 1000, likely: 5000, max: 10000 },
    2000,
    7
  );
  assert.ok(r.min >= 0);
  assert.ok(r.min <= r.max);
});

test("seed reproducibility", function () {
  var args = [
    { min: 5, likely: 10, max: 15 },
    { min: 0.2, likely: 0.4, max: 0.6 },
    { min: 10000, likely: 40000, max: 100000 },
    3000,
    12345,
  ];
  const r1 = monteCarloRisk.apply(null, args);
  const r2 = monteCarloRisk.apply(null, args);
  assert.strictEqual(r1.mean, r2.mean);
  assert.strictEqual(r1.p95, r2.p95);
});

test("zero range produces deterministic output", function () {
  const r = monteCarloRisk(
    { min: 10, likely: 10, max: 10 },
    { min: 0.5, likely: 0.5, max: 0.5 },
    { min: 100000, likely: 100000, max: 100000 },
    100,
    1
  );
  assertApprox(r.mean, 500000, 0.001);
  assertApprox(r.p5, 500000, 0.001);
  assertApprox(r.p95, 500000, 0.001);
});

test("distribution summary sums to iterations", function () {
  const r = monteCarloRisk(
    { min: 1, likely: 5, max: 10 },
    { min: 0.1, likely: 0.3, max: 0.6 },
    { min: 5000, likely: 20000, max: 50000 },
    2000,
    42
  );
  const summary = r.distribution_summary;
  let total = 0;
  for (var key in summary) total += summary[key];
  assert.strictEqual(total, 2000);
});

// ===================================================================
// compareScenarios
// ===================================================================

console.log("\ncompareScenarios");

test("sorted descending by expected risk", function () {
  const results = compareScenarios([
    {
      name: "Low",
      tef: 2,
      vuln: 0.2,
      cs: 0.5,
      lm_range: { min: 1000, likely: 5000, max: 10000 },
    },
    {
      name: "High",
      tef: 50,
      vuln: 0.9,
      cs: 0.1,
      lm_range: { min: 100000, likely: 500000, max: 1000000 },
    },
    {
      name: "Medium",
      tef: 12,
      vuln: 0.5,
      cs: 0.3,
      lm_range: { min: 10000, likely: 50000, max: 200000 },
    },
  ]);
  assert.strictEqual(results[0].name, "High");
  assert.strictEqual(results[results.length - 1].name, "Low");
});

test("delta_from_highest", function () {
  const results = compareScenarios([
    {
      name: "A",
      tef: 10,
      vuln: 0.5,
      cs: 0.0,
      lm_range: { min: 10000, likely: 30000, max: 50000 },
    },
    {
      name: "B",
      tef: 10,
      vuln: 0.3,
      cs: 0.0,
      lm_range: { min: 10000, likely: 30000, max: 50000 },
    },
  ]);
  assert.strictEqual(results[0].delta_from_highest, 0);
  assert.ok(results[1].delta_from_highest > 0);
});

test("empty scenarios throws", function () {
  assertThrows(function () {
    compareScenarios([]);
  }, /empty/);
});

test("single scenario has zero delta", function () {
  const results = compareScenarios([
    {
      name: "Only",
      tef: 5,
      vuln: 0.5,
      cs: 0.2,
      lm_range: { min: 1000, likely: 5000, max: 10000 },
    },
  ]);
  assert.strictEqual(results.length, 1);
  assert.strictEqual(results[0].delta_from_highest, 0);
});

// ===================================================================
// annualizedRiskReduction
// ===================================================================

console.log("\nannualizedRiskReduction");

test("positive ROI", function () {
  const r = annualizedRiskReduction(
    {
      tef: 24,
      vuln: 0.7,
      cs: 0.1,
      lm_range: { min: 50000, likely: 200000, max: 500000 },
    },
    {
      tef: 24,
      vuln: 0.7,
      cs: 0.6,
      lm_range: { min: 50000, likely: 200000, max: 500000 },
    },
    100000
  );
  assert.ok(r.risk_reduction > 0);
  assert.ok(r.net_benefit > 0);
  assert.ok(r.roi_percent > 0);
});

test("negative ROI", function () {
  const r = annualizedRiskReduction(
    {
      tef: 1,
      vuln: 0.1,
      cs: 0.0,
      lm_range: { min: 1000, likely: 2000, max: 3000 },
    },
    {
      tef: 1,
      vuln: 0.1,
      cs: 0.1,
      lm_range: { min: 1000, likely: 2000, max: 3000 },
    },
    500000
  );
  assert.ok(r.net_benefit < 0);
  assert.ok(r.roi_percent < 0);
});

test("zero cost infinite ROI", function () {
  const r = annualizedRiskReduction(
    {
      tef: 10,
      vuln: 0.5,
      cs: 0.0,
      lm_range: { min: 10000, likely: 50000, max: 100000 },
    },
    {
      tef: 10,
      vuln: 0.5,
      cs: 0.5,
      lm_range: { min: 10000, likely: 50000, max: 100000 },
    },
    0
  );
  assert.strictEqual(r.roi_percent, Infinity);
});

test("values match standalone calculate_risk", function () {
  const paramsBefore = {
    tef: 12,
    vuln: 0.6,
    cs: 0.2,
    lm_range: { min: 20000, likely: 80000, max: 250000 },
  };
  const paramsAfter = {
    tef: 12,
    vuln: 0.6,
    cs: 0.5,
    lm_range: { min: 20000, likely: 80000, max: 250000 },
  };
  const directBefore = calculateRisk(12, 0.6, 0.2, paramsBefore.lm_range);
  const directAfter = calculateRisk(12, 0.6, 0.5, paramsAfter.lm_range);
  const r = annualizedRiskReduction(paramsBefore, paramsAfter, 50000);
  assert.strictEqual(r.risk_before, directBefore.risk_range.expected);
  assert.strictEqual(r.risk_after, directAfter.risk_range.expected);
});

// ===================================================================
// fairTaxonomy
// ===================================================================

console.log("\nfairTaxonomy");

test("root is Risk", function () {
  assert.strictEqual(fairTaxonomy().name, "Risk");
});

test("has two top children", function () {
  const children = fairTaxonomy().children;
  assert.strictEqual(children.length, 2);
  const names = children.map(function (c) {
    return c.name;
  });
  assert.ok(names.indexOf("Loss Event Frequency (LEF)") >= 0);
  assert.ok(names.indexOf("Loss Magnitude (LM)") >= 0);
});

test("LEF has TEF and Vuln", function () {
  const lef = fairTaxonomy().children[0];
  const names = lef.children.map(function (c) {
    return c.name;
  });
  assert.ok(names.indexOf("Threat Event Frequency (TEF)") >= 0);
  assert.ok(names.indexOf("Vulnerability (Vuln)") >= 0);
});

test("all nodes have description", function () {
  const stack = [fairTaxonomy()];
  while (stack.length > 0) {
    const node = stack.pop();
    assert.ok(
      node.description && node.description.length > 0,
      "Node " + node.name + " missing description"
    );
    if (node.children) {
      for (let i = 0; i < node.children.length; i++) {
        stack.push(node.children[i]);
      }
    }
  }
});

// ===================================================================
// Summary
// ===================================================================

console.log("\n" + (passed + failed) + " tests: " + passed + " passed, " + failed + " failed\n");
if (failed > 0) process.exit(1);
