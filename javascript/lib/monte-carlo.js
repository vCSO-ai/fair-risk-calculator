/**
 * Monte Carlo simulation for FAIR risk quantification.
 * @module monte-carlo
 */

// ---------------------------------------------------------------------------
// Seeded LCG pseudo-random number generator
// ---------------------------------------------------------------------------

/**
 * Create a seeded linear congruential generator.
 * Uses the Numerical Recipes constants (a=1664525, c=1013904223, m=2^32).
 *
 * @param {number|null} seed - Integer seed, or null for Math.random fallback.
 * @returns {function} A function that returns a float in [0, 1).
 */
function createRng(seed) {
  if (seed == null) {
    return Math.random;
  }
  let state = seed >>> 0; // coerce to uint32
  return function lcg() {
    state = (state * 1664525 + 1013904223) >>> 0;
    return state / 0x100000000;
  };
}

// ---------------------------------------------------------------------------
// PERT distribution sampling
// ---------------------------------------------------------------------------

/**
 * Compute PERT alpha/beta shape parameters.
 * @private
 */
function pertAlphaBeta(low, likely, high, lam) {
  if (lam === undefined) lam = 4;
  const range = high - low;
  if (range === 0) return null;

  const mu = (low + lam * likely + high) / (lam + 2);
  const denom = (likely - mu) * range;

  let alpha, beta;
  if (Math.abs(denom) < 1e-12) {
    alpha = 1 + lam / 2;
    beta = alpha;
  } else {
    alpha = ((mu - low) * (2 * likely - low - high)) / denom;
    beta = (alpha * (high - mu)) / (mu - low);
  }

  if (alpha <= 0 || beta <= 0) {
    alpha = 1;
    beta = 1;
  }
  return { alpha, beta };
}

/**
 * Sample from a Beta distribution using Joehnk's method (no external deps).
 * Works for any alpha > 0, beta > 0.
 * @private
 */
function betaVariate(rng, alpha, beta) {
  // For alpha >= 1 and beta >= 1, use the standard rejection method
  // For general case, use the gamma-ratio method via Marsaglia-Tsang
  const ga = gammaVariate(rng, alpha);
  const gb = gammaVariate(rng, beta);
  return ga / (ga + gb);
}

/**
 * Sample from a Gamma distribution using Marsaglia-Tsang method.
 * @private
 */
function gammaVariate(rng, shape) {
  if (shape < 1) {
    // Boost: Gamma(shape) = Gamma(shape+1) * U^(1/shape)
    return gammaVariate(rng, shape + 1) * Math.pow(rng(), 1 / shape);
  }

  const d = shape - 1 / 3;
  const c = 1 / Math.sqrt(9 * d);

  while (true) {
    let x, v;
    do {
      x = normalVariate(rng);
      v = 1 + c * x;
    } while (v <= 0);

    v = v * v * v;
    const u = rng();
    const x2 = x * x;

    if (u < 1 - 0.0331 * x2 * x2) return d * v;
    if (Math.log(u) < 0.5 * x2 + d * (1 - v + Math.log(v))) return d * v;
  }
}

/**
 * Box-Muller normal variate.
 * @private
 */
function normalVariate(rng) {
  let u1, u2;
  do {
    u1 = rng();
  } while (u1 === 0);
  u2 = rng();
  return Math.sqrt(-2 * Math.log(u1)) * Math.cos(2 * Math.PI * u2);
}

/**
 * Draw a single sample from a PERT distribution.
 * @private
 */
function samplePert(rng, low, likely, high) {
  if (low === high) return low;
  const params = pertAlphaBeta(low, likely, high);
  if (!params) return low;
  const x = betaVariate(rng, params.alpha, params.beta);
  return low + x * (high - low);
}

// ---------------------------------------------------------------------------
// Statistics helpers
// ---------------------------------------------------------------------------

function mean(arr) {
  let sum = 0;
  for (let i = 0; i < arr.length; i++) sum += arr[i];
  return sum / arr.length;
}

function percentile(sorted, p) {
  const n = sorted.length;
  if (n === 1) return sorted[0];
  const k = (p / 100) * (n - 1);
  const f = Math.floor(k);
  const c = Math.ceil(k);
  if (f === c) return sorted[f];
  const d = k - f;
  return sorted[f] * (1 - d) + sorted[c] * d;
}

function buildHistogram(sorted, buckets) {
  if (buckets === undefined) buckets = 10;
  if (sorted.length === 0) return {};
  const lo = sorted[0];
  const hi = sorted[sorted.length - 1];
  if (lo === hi) {
    const result = {};
    result[Math.round(lo).toString()] = sorted.length;
    return result;
  }

  const width = (hi - lo) / buckets;
  const result = {};
  for (let i = 0; i < buckets; i++) {
    const bLo = lo + i * width;
    const bHi = lo + (i + 1) * width;
    const label =
      Math.round(bLo).toLocaleString("en-US") +
      "-" +
      Math.round(bHi).toLocaleString("en-US");
    let count = 0;
    for (let j = 0; j < sorted.length; j++) {
      const v = sorted[j];
      if (
        (v >= bLo && v < bHi) ||
        (i === buckets - 1 && v === bHi)
      ) {
        count++;
      }
    }
    result[label] = count;
  }
  return result;
}

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------

/**
 * Run a Monte Carlo simulation over FAIR input ranges.
 *
 * @param {object} tefRange - {min, likely, max} for Threat Event Frequency.
 * @param {object} vulnRange - {min, likely, max} for Vulnerability (0-1).
 * @param {object} lmRange - {min, likely, max} for Loss Magnitude ($).
 * @param {number} [iterations=10000] - Number of iterations.
 * @param {number|null} [seed=null] - Random seed for reproducibility.
 * @returns {object} Simulation results.
 */
function monteCarloRisk(tefRange, vulnRange, lmRange, iterations, seed) {
  if (iterations === undefined) iterations = 10000;
  if (seed === undefined) seed = null;
  if (iterations < 1) throw new Error("iterations must be at least 1");

  const rng = createRng(seed);
  const results = [];

  for (let i = 0; i < iterations; i++) {
    let tef = samplePert(rng, tefRange.min, tefRange.likely, tefRange.max);
    let vuln = samplePert(rng, vulnRange.min, vulnRange.likely, vulnRange.max);
    vuln = Math.max(0, Math.min(1, vuln));
    let lm = samplePert(rng, lmRange.min, lmRange.likely, lmRange.max);
    lm = Math.max(0, lm);

    const lef = tef * vuln;
    results.push(lef * lm);
  }

  results.sort(function (a, b) {
    return a - b;
  });

  return {
    mean: round2(mean(results)),
    median: round2(percentile(results, 50)),
    p5: round2(percentile(results, 5)),
    p25: round2(percentile(results, 25)),
    p75: round2(percentile(results, 75)),
    p95: round2(percentile(results, 95)),
    min: round2(results[0]),
    max: round2(results[results.length - 1]),
    iterations: results.length,
    distribution_summary: buildHistogram(results),
  };
}

function round2(v) {
  return Math.round(v * 100) / 100;
}

module.exports = { monteCarloRisk };
