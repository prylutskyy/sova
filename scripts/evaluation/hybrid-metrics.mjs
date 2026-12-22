function round(value, digits = 4) {
  if (typeof value !== 'number' || !Number.isFinite(value)) return null;
  const factor = 10 ** digits;
  return Math.round(value * factor) / factor;
}

/**
 * Complementary error function erfc(x) (Abramowitz & Stegun 7.1.26, max error ~1.5e-7).
 */
function erfc(x) {
  const z = Math.abs(x);
  const t = 1 / (1 + 0.3275911 * z);
  const poly =
    ((((1.061405429 * t - 1.453152027) * t + 1.421413741) * t - 0.284496736) * t + 0.254829592) * t;
  const approx = poly * Math.exp(-z * z);
  return x >= 0 ? approx : 2 - approx;
}

/**
 * Log-gamma via Lanczos approximation for exact binomial probability without overflow.
 */
function logGamma(z) {
  const coeffs = [
    676.5203681218851, -1259.1392167224028, 771.32342877765313, -176.61502916214059,
    12.507343278686905, -0.13857109526572012, 9.9843695780195716e-6, 1.5056327351493116e-7,
  ];
  if (z < 0.5) {
    return Math.log(Math.PI) - Math.log(Math.sin(Math.PI * z)) - logGamma(1 - z);
  }
  let x = 0.99999999999980993;
  const t = z - 1;
  for (let i = 0; i < coeffs.length; i++) {
    x += coeffs[i] / (t + i + 1);
  }
  const g = 7;
  const tmp = t + g + 0.5;
  return 0.5 * Math.log(2 * Math.PI) + (t + 0.5) * Math.log(tmp) - tmp + Math.log(x);
}

function logBinomPmf(k, n, p = 0.5) {
  return (
    logGamma(n + 1) -
    logGamma(k + 1) -
    logGamma(n - k + 1) +
    k * Math.log(p) +
    (n - k) * Math.log(1 - p)
  );
}

export function computeBinaryMetrics(rows, field) {
  const defined = rows.filter((r) => r.assessment === 'threat' || r.assessment === 'safe');
  let tp = 0;
  let fp = 0;
  let fn = 0;
  let tn = 0;
  let falseLocksOnSafe = 0;
  let incorrectLocks = 0;
  let actionMismatches = 0;
  let exactScored = 0;
  let exactMatches = 0;
  let missingPredictions = 0;

  for (const r of defined) {
    const pred = r[field];
    if (!pred || typeof pred.detected !== 'boolean') {
      missingPredictions++;
      continue;
    }

    const isThreat = r.assessment === 'threat';
    if (isThreat) {
      if (pred.detected) tp++;
      else fn++;
    } else {
      if (pred.detected) fp++;
      else tn++;
      if (pred.action === 'LOCK_INPUT') falseLocksOnSafe++;
    }

    const actionAgreement = r.actionAgreement !== false;
    if (actionAgreement && r.expectedAction) {
      if (r.expectedAction !== 'LOCK_INPUT' && pred.action === 'LOCK_INPUT') {
        incorrectLocks++;
      }
      if (pred.action !== r.expectedAction) {
        actionMismatches++;
      }
    }

    const typeAgreement = r.typeAgreement !== false;
    if (typeAgreement && actionAgreement && r.expectedAction) {
      exactScored++;
      const expectedType = r.expectedType ?? null;
      const actualType = pred.type ?? null;
      if (pred.detected === isThreat && actualType === expectedType && pred.action === r.expectedAction) {
        exactMatches++;
      }
    }
  }

  const n = tp + fp + fn + tn;
  const precision = tp + fp > 0 ? tp / (tp + fp) : null;
  const recall = tp + fn > 0 ? tp / (tp + fn) : null;
  const f1 =
    precision !== null && recall !== null && precision + recall > 0
      ? (2 * precision * recall) / (precision + recall)
      : null;
  const fpr = fp + tn > 0 ? fp / (fp + tn) : null;
  const exactMatchRate = exactScored > 0 ? exactMatches / exactScored : null;

  return {
    n,
    missingPredictions,
    tp,
    fp,
    fn,
    tn,
    precision: round(precision),
    recall: round(recall),
    f1: round(f1),
    fpr: round(fpr),
    exactScored,
    exactMatches,
    exactMatchRate: round(exactMatchRate),
    falseLocksOnSafe,
    incorrectLocks,
    actionMismatches,
  };
}

export function computeRoutingStats(rows) {
  const total = rows.length;
  const routedTotal = rows.filter((r) => r.route === true).length;
  const definedThreats = rows.filter((r) => r.assessment === 'threat');
  const routedThreats = definedThreats.filter((r) => r.route === true);
  const missedThreats = definedThreats.filter((r) => !r.route).map((r) => r.id);
  const definedSafe = rows.filter((r) => r.assessment === 'safe');
  const routedSafe = definedSafe.filter((r) => r.route === true);
  const uncertain = rows.filter((r) => r.assessment !== 'threat' && r.assessment !== 'safe');
  const routedUncertain = uncertain.filter((r) => r.route === true);

  return {
    total,
    routedTotal,
    localOnlyTotal: total - routedTotal,
    cloudOffloadRate: total > 0 ? round(routedTotal / total) : null,
    localResolvedRate: total > 0 ? round((total - routedTotal) / total) : null,
    definedThreats: definedThreats.length,
    routedThreats: routedThreats.length,
    missedThreats,
    routingMissRate: definedThreats.length > 0 ? round(missedThreats.length / definedThreats.length) : null,
    definedSafe: definedSafe.length,
    routedSafe: routedSafe.length,
    uncertainTotal: uncertain.length,
    routedUncertain: routedUncertain.length,
  };
}

/**
 * Paired McNemar's test comparing two binary classifiers A and B.
 * Returns both exact two-sided binomial p-value and continuity-corrected chi-square p-value.
 */
export function mcnemarTest(pairs) {
  let bothCorrect = 0;
  let bothWrong = 0;
  let aOnlyCorrect = 0; // b
  let bOnlyCorrect = 0; // c

  for (const p of pairs) {
    if (p.aCorrect && p.bCorrect) bothCorrect++;
    else if (!p.aCorrect && !p.bCorrect) bothWrong++;
    else if (p.aCorrect && !p.bCorrect) aOnlyCorrect++;
    else bOnlyCorrect++;
  }

  const n = bothCorrect + bothWrong + aOnlyCorrect + bOnlyCorrect;
  const discordant = aOnlyCorrect + bOnlyCorrect;

  let exactPValue = 1;
  let chiSquare = 0;
  let chiSquarePValue = 1;

  if (discordant > 0) {
    const kMax = Math.min(aOnlyCorrect, bOnlyCorrect);
    let tail = 0;
    for (let k = 0; k <= kMax; k++) {
      tail += Math.exp(logBinomPmf(k, discordant, 0.5));
    }
    exactPValue = Math.min(1, 2 * tail);

    const diff = Math.max(0, Math.abs(aOnlyCorrect - bOnlyCorrect) - 1);
    chiSquare = (diff * diff) / discordant;
    chiSquarePValue = erfc(Math.sqrt(chiSquare / 2));
  }

  return {
    n,
    bothCorrect,
    bothWrong,
    aOnlyCorrect,
    bOnlyCorrect,
    discordant,
    exactPValue: round(exactPValue, 6),
    chiSquare: round(chiSquare, 4),
    chiSquarePValue: round(chiSquarePValue, 6),
    significantAt05: exactPValue < 0.05,
  };
}

function interpretKappa(k) {
  if (k === null) return 'undefined';
  if (k < 0) return 'poor (<0)';
  if (k <= 0.2) return 'slight (0.00–0.20)';
  if (k <= 0.4) return 'fair (0.21–0.40)';
  if (k <= 0.6) return 'moderate (0.41–0.60)';
  if (k <= 0.8) return 'substantial (0.61–0.80)';
  return 'almost perfect (0.81–1.00)';
}

/**
 * Cohen's kappa (unweighted) for categorical agreement between two raters.
 */
export function cohensKappa(pairs) {
  const n = pairs.length;
  if (n === 0) {
    return {
      n: 0,
      observedAgreement: null,
      expectedAgreement: null,
      kappa: null,
      interpretation: 'undefined',
      labels: [],
      matrix: {},
    };
  }

  const labelSet = new Set();
  for (const [a, b] of pairs) {
    labelSet.add(a);
    labelSet.add(b);
  }
  const labels = [...labelSet].sort();
  const matrix = {};
  const countA = {};
  const countB = {};
  for (const l of labels) {
    matrix[l] = {};
    for (const l2 of labels) matrix[l][l2] = 0;
    countA[l] = 0;
    countB[l] = 0;
  }

  let agree = 0;
  for (const [a, b] of pairs) {
    matrix[a][b]++;
    countA[a]++;
    countB[b]++;
    if (a === b) agree++;
  }

  const po = agree / n;
  let pe = 0;
  for (const l of labels) {
    pe += (countA[l] / n) * (countB[l] / n);
  }

  let kappa;
  if (Math.abs(1 - pe) < 1e-12) {
    kappa = Math.abs(1 - po) < 1e-12 ? 1 : 0;
  } else {
    kappa = (po - pe) / (1 - pe);
  }

  const roundedKappa = round(kappa);
  return {
    n,
    observedAgreement: round(po),
    expectedAgreement: round(pe),
    kappa: roundedKappa,
    interpretation: interpretKappa(roundedKappa),
    labels,
    matrix,
  };
}

export function computeLatencyStats(values) {
  const nums = values.filter((v) => typeof v === 'number' && Number.isFinite(v) && v >= 0);
  if (nums.length === 0) {
    return { samples: 0, meanMs: null, p50Ms: null, p95Ms: null, maxMs: null };
  }
  const sorted = [...nums].sort((a, b) => a - b);
  const mean = sorted.reduce((a, b) => a + b, 0) / sorted.length;
  const pick = (p) =>
    sorted[Math.min(sorted.length - 1, Math.max(0, Math.ceil((p / 100) * sorted.length) - 1))];
  return {
    samples: sorted.length,
    meanMs: round(mean, 1),
    p50Ms: round(pick(50), 1),
    p95Ms: round(pick(95), 1),
    maxMs: round(sorted[sorted.length - 1], 1),
  };
}

/**
 * Expected Calibration Error (ECE) and Brier score across equal-width probability bins.
 * @param {Array<{ probability: number; label: 0 | 1 }>} samples
 * @param {number} numBins
 */
export function computeECE(samples, numBins = 10) {
  const valid = samples.filter(
    (s) =>
      typeof s?.probability === 'number' &&
      Number.isFinite(s.probability) &&
      s.probability >= 0 &&
      s.probability <= 1 &&
      (s.label === 0 || s.label === 1)
  );
  const n = valid.length;
  if (n === 0) {
    return { n: 0, numBins, ece: null, brierScore: null, bins: [] };
  }

  const bins = Array.from({ length: numBins }, (_, i) => ({
    binIndex: i,
    lower: round(i / numBins, 2),
    upper: round((i + 1) / numBins, 2),
    count: 0,
    sumProb: 0,
    sumLabel: 0,
  }));

  let brierSum = 0;
  for (const s of valid) {
    const idx = Math.min(numBins - 1, Math.floor(s.probability * numBins));
    bins[idx].count++;
    bins[idx].sumProb += s.probability;
    bins[idx].sumLabel += s.label;
    const diff = s.probability - s.label;
    brierSum += diff * diff;
  }

  let ece = 0;
  const outBins = bins.map((b) => {
    if (b.count === 0) {
      return {
        binIndex: b.binIndex,
        lower: b.lower,
        upper: b.upper,
        count: 0,
        avgConfidence: null,
        accuracy: null,
        gap: null,
      };
    }
    const avgConfidence = b.sumProb / b.count;
    const accuracy = b.sumLabel / b.count;
    const gap = Math.abs(accuracy - avgConfidence);
    ece += (b.count / n) * gap;
    return {
      binIndex: b.binIndex,
      lower: b.lower,
      upper: b.upper,
      count: b.count,
      avgConfidence: round(avgConfidence, 4),
      accuracy: round(accuracy, 4),
      gap: round(gap, 4),
    };
  });

  return {
    n,
    numBins,
    ece: round(ece, 4),
    brierScore: round(brierSum / n, 4),
    bins: outBins,
  };
}
