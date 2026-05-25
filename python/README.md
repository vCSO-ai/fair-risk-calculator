# fair-risk-calculator

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)

Quantitative cyber risk analysis using the FAIR (Factor Analysis of Information Risk) model. Calculates Loss Event Frequency, Loss Magnitude, and annualized risk in dollar terms using deterministic formulas and Monte Carlo simulation.

Available as both a Python package and a JavaScript (Node.js) module with identical APIs and zero external dependencies.

## Install

**Python**

```bash
pip install fair-risk-calculator
```

**JavaScript**

```bash
npm install fair-risk-calculator
```

## Quick Start

### Basic Risk Calculation

**Python**

```python
from fair_risk_calculator import calculate_risk

result = calculate_risk(
    tef=12,          # 12 threat events per year
    vuln=0.5,        # 50% chance each event exploits a vulnerability
    cs=0.3,          # controls block 30% of successful exploits
    lm_range={
        "min": 10_000,
        "likely": 50_000,
        "max": 200_000
    }
)

print(f"Loss Event Frequency: {result['lef']} events/year")
print(f"Expected single loss: ${result['expected_loss']:,.2f}")
print(f"Annualized risk:      ${result['risk_range']['expected']:,.2f}")
```

**JavaScript**

```js
const { calculateRisk } = require("fair-risk-calculator");

const result = calculateRisk(12, 0.5, 0.3, {
  min: 10000,
  likely: 50000,
  max: 200000,
});

console.log(`Loss Event Frequency: ${result.lef} events/year`);
console.log(`Expected single loss: $${result.expected_loss.toLocaleString()}`);
console.log(`Annualized risk:      $${result.risk_range.expected.toLocaleString()}`);
```

### Monte Carlo Simulation

**Python**

```python
from fair_risk_calculator import monte_carlo_risk

result = monte_carlo_risk(
    tef_range={"min": 5, "likely": 12, "max": 24},
    vuln_range={"min": 0.2, "likely": 0.5, "max": 0.8},
    lm_range={"min": 10_000, "likely": 50_000, "max": 200_000},
    iterations=10_000,
    seed=42  # reproducible results
)

print(f"Mean annualized loss: ${result['mean']:,.2f}")
print(f"95th percentile:      ${result['p95']:,.2f}")
print(f"5th percentile:       ${result['p5']:,.2f}")
```

**JavaScript**

```js
const { monteCarloRisk } = require("fair-risk-calculator");

const result = monteCarloRisk(
  { min: 5, likely: 12, max: 24 },
  { min: 0.2, likely: 0.5, max: 0.8 },
  { min: 10000, likely: 50000, max: 200000 },
  10000,
  42
);

console.log(`Mean annualized loss: $${result.mean.toLocaleString()}`);
console.log(`95th percentile:      $${result.p95.toLocaleString()}`);
```

## API Reference

### `calculate_risk(tef, vuln, cs, lm_range)` / `calculateRisk(tef, vuln, cs, lmRange)`

Calculates risk using the FAIR taxonomy with deterministic inputs.

| Parameter  | Type   | Description                                        |
|-----------|--------|----------------------------------------------------|
| `tef`     | number | Threat Event Frequency (events/year)               |
| `vuln`    | number | Vulnerability probability (0-1)                    |
| `cs`      | number | Control Strength (0-1). Higher = stronger controls |
| `lm_range`| object | `{min, likely, max}` for Loss Magnitude in dollars |

**Returns:**

```
{
  lef: number,            // Loss Event Frequency (events/year)
  expected_loss: number,  // PERT-weighted expected single-loss magnitude ($)
  risk_range: {
    low: number,          // lef * lm_range.min
    expected: number,     // lef * expected_loss (annualized)
    high: number          // lef * lm_range.max
  }
}
```

Effective vulnerability is computed as `vuln * (1 - cs)`. This means control strength directly reduces the probability that a threat event becomes a loss event.

---

### `monte_carlo_risk(tef_range, vuln_range, lm_range, iterations, seed)` / `monteCarloRisk(...)`

Runs a Monte Carlo simulation with PERT-distributed input ranges.

| Parameter     | Type        | Default | Description                               |
|--------------|-------------|---------|-------------------------------------------|
| `tef_range`  | object      | -       | `{min, likely, max}` for TEF              |
| `vuln_range` | object      | -       | `{min, likely, max}` for Vulnerability    |
| `lm_range`   | object      | -       | `{min, likely, max}` for Loss Magnitude   |
| `iterations` | number      | 10000   | Number of simulation iterations           |
| `seed`       | number/null | null    | Random seed for reproducibility           |

**Returns:**

```
{
  mean: number,
  median: number,
  p5: number,     // 5th percentile
  p25: number,    // 25th percentile
  p75: number,    // 75th percentile
  p95: number,    // 95th percentile
  min: number,
  max: number,
  iterations: number,
  distribution_summary: object  // histogram buckets → counts
}
```

---

### `fair_taxonomy()` / `fairTaxonomy()`

Returns the complete FAIR taxonomy tree as a nested structure. No parameters.

**Returns:** Nested object with `name`, `description`, `unit`, and optional `children` at each node.

---

### `compare_scenarios(scenarios)` / `compareScenarios(scenarios)`

Compares multiple named risk scenarios.

| Parameter    | Type  | Description                                                  |
|-------------|-------|--------------------------------------------------------------|
| `scenarios` | array | `[{name, tef, vuln, cs, lm_range}, ...]`                    |

**Returns:** Array sorted by expected risk (descending), each with:

```
{
  name: string,
  result: object,          // same shape as calculate_risk output
  delta_from_highest: number  // difference from highest-risk scenario ($)
}
```

---

### `annualized_risk_reduction(before, after, cost)` / `annualizedRiskReduction(before, after, cost)`

Calculates the ROI of a control investment.

| Parameter             | Type   | Description                        |
|----------------------|--------|------------------------------------|
| `scenario_before`    | object | `{tef, vuln, cs, lm_range}`       |
| `scenario_after`     | object | `{tef, vuln, cs, lm_range}`       |
| `control_annual_cost`| number | Annual cost of the control ($)     |

**Returns:**

```
{
  risk_before: number,
  risk_after: number,
  risk_reduction: number,
  net_benefit: number,      // risk_reduction - control_annual_cost
  roi_percent: number       // (net_benefit / cost) * 100
}
```

## FAIR Taxonomy

The FAIR model decomposes risk into measurable components:

```
Risk ($/ year)
├── Loss Event Frequency (LEF) — events/year
│   ├── Threat Event Frequency (TEF) — events/year
│   │   ├── Contact Frequency
│   │   └── Probability of Action
│   └── Vulnerability (Vuln) — probability (0-1)
│       ├── Threat Capability (TCap)
│       └── Control Strength (CS)
└── Loss Magnitude (LM) — dollars
    ├── Primary Loss
    │   ├── Asset Loss
    │   └── Operational Loss
    └── Secondary Loss
        ├── Secondary Loss Event Frequency
        └── Secondary Loss Magnitude
            ├── Fines & Judgments
            └── Reputation Damage
```

At the calculation level, this library focuses on the core formula:

```
Risk = LEF x LM
LEF  = TEF x Effective Vulnerability
Effective Vulnerability = Vuln x (1 - Control Strength)
```

## Monte Carlo Methodology

The simulation uses the **PERT (Program Evaluation and Review Technique) distribution** to model uncertainty in each input parameter. PERT is preferred over triangular distributions for risk analysis because it places more weight around the most likely value, producing a smoother, more realistic bell-shaped curve.

**PERT distribution parameters:**

- Mean: `(min + 4 * likely + max) / 6`
- The shape is derived from Beta distribution parameters calculated from the min/likely/max values

**Simulation process:**

1. For each iteration, sample TEF, Vulnerability, and Loss Magnitude independently from their PERT distributions
2. Calculate `LEF = TEF * Vuln` and `Annualized Loss = LEF * LM` for each sample
3. Aggregate results into percentiles and summary statistics

**Reproducibility:** Both Python and JavaScript implementations support seeded random number generation. Python uses `random.Random(seed)` with Beta variates; JavaScript uses a seeded Linear Congruential Generator with Marsaglia-Tsang gamma sampling for Beta variates.

## Example: Comparing Two Scenarios

A company evaluates whether to invest $150,000/year in an advanced endpoint detection platform.

**Python**

```python
from fair_risk_calculator import annualized_risk_reduction

before = {
    "tef": 24,          # 2 threat events/month
    "vuln": 0.6,        # 60% exploitable
    "cs": 0.2,          # basic controls
    "lm_range": {"min": 50_000, "likely": 250_000, "max": 1_000_000}
}

after = {
    "tef": 24,          # same threat frequency
    "vuln": 0.6,        # same vulnerability
    "cs": 0.7,          # much stronger controls
    "lm_range": {"min": 50_000, "likely": 250_000, "max": 1_000_000}
}

result = annualized_risk_reduction(before, after, 150_000)

print(f"Risk before:    ${result['risk_before']:>12,.2f}")
print(f"Risk after:     ${result['risk_after']:>12,.2f}")
print(f"Risk reduction: ${result['risk_reduction']:>12,.2f}")
print(f"Control cost:   ${150_000:>12,.2f}")
print(f"Net benefit:    ${result['net_benefit']:>12,.2f}")
print(f"ROI:            {result['roi_percent']:>11.1f}%")
```

**Output:**

```
Risk before:    $3,168,000.00
Risk after:     $1,188,000.00
Risk reduction: $1,980,000.00
Control cost:   $  150,000.00
Net benefit:    $1,830,000.00
ROI:              1220.0%
```

**JavaScript**

```js
const { annualizedRiskReduction } = require("fair-risk-calculator");

const result = annualizedRiskReduction(
  { tef: 24, vuln: 0.6, cs: 0.2, lm_range: { min: 50000, likely: 250000, max: 1000000 } },
  { tef: 24, vuln: 0.6, cs: 0.7, lm_range: { min: 50000, likely: 250000, max: 1000000 } },
  150000
);

console.log(`ROI: ${result.roi_percent}%`);
```

## Further Reading

- For a comprehensive overview of cyber risk quantification methods, see [What Is Cyber Risk Quantification](https://vcso.ai/learn/what-is-cyber-risk-quantification/) on vCSO.ai
- To compare FAIR with other quantification approaches, read [FAIR vs Monte Carlo Cyber Risk Quantification](https://vcso.ai/learn/fair-vs-monte-carlo-cyber-risk-quantification/)
- For a comparison of commercial risk quantification platforms, see [Cyber Risk Quantification Tools Comparison](https://vcso.ai/learn/cyber-risk-quantification-tools-comparison/)

## License

[MIT](LICENSE)
