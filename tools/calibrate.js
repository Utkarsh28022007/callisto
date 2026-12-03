#!/usr/bin/env node
/**
 * PhishLens Plain-JS Logistic Regression Calibration (Phase 4)
 * - Fits L2-regularized logistic regression over binary rule-fire features on data/design_set.csv ONLY.
 * - Never touches data/test_set.csv and never overwrites data.js, cues.js, urlParser.js, or scoring.js defaults.
 * - Proposes integer weights + validation-selected threshold in rules_calibrated.json.
 */
'use strict';

const fs = require('node:fs');
const path = require('node:path');
const { parseCsv } = require('./split_dataset.js');
const { inspectSplitStatus } = require('./dataset_status.js');
const { loadEngine, thresholdSweep, formatPct, formatPctCI } = require('./metrics.js');

const ROOT = path.resolve(__dirname, '..');

const DEFAULT_WEIGHTS = {
  // URL rules (12)
  noHttps: 8,
  ipHost: 20,
  port: 10,
  atSign: 25,
  subdomains: 12,
  riskyTld: 12,
  shortener: 10,
  punycode: 20,
  mixedScript: 25,
  hyphens: 8,
  longUrl: 5,
  keywords: 8,
  // Brand rules (4)
  trusted: -20,
  brandSubdomain: 30,
  brandLookalike: 30,
  brandMismatch: 20,
  // Cue rules (9)
  cred: 25,
  kyc: 15,
  urgency: 15,
  threat: 12,
  reward: 12,
  payment: 10,
  greeting: 6,
  cta: 8,
  hinglish: 15,
  // Scoring combos & safe credit (4)
  comboUrgencyCredLink: 10,
  comboBrandDeception: 10,
  comboShortenerPressure: 5,
  safeNoLinkNoCred: -10
};

function sigmoid(z) {
  if (z > 35) return 1 - 1e-15;
  if (z < -35) return 1e-15;
  return 1 / (1 + Math.exp(-z));
}

/**
 * Fit binary L2-regularized logistic regression via batch gradient descent.
 */
function fitLogisticRegression(X, y, opts = {}) {
  const epochs = opts.epochs || 1200;
  const lr = opts.lr || 0.5;
  const lambda = opts.lambda !== undefined ? opts.lambda : 0.2;
  const n = X.length;
  const d = n > 0 ? X[0].length : 0;
  const weights = new Array(d).fill(0);
  let bias = 0;
  if (n === 0 || d === 0) return { weights, bias };

  for (let epoch = 0; epoch < epochs; epoch++) {
    const gradW = new Array(d).fill(0);
    let gradB = 0;
    for (let i = 0; i < n; i++) {
      let z = bias;
      const xi = X[i];
      for (let j = 0; j < d; j++) z += weights[j] * xi[j];
      const err = sigmoid(z) - y[i];
      gradB += err;
      for (let j = 0; j < d; j++) {
        if (xi[j] !== 0) gradW[j] += err * xi[j];
      }
    }
    bias -= (lr * gradB) / n;
    for (let j = 0; j < d; j++) {
      weights[j] -= lr * (gradW[j] / n + lambda * weights[j]);
    }
  }
  return { weights, bias };
}

function selectThresholdLowFpr(sweep, rows, scores, targetFpr = 0.02) {
  const candidates = sweep.filter((m) => m.fpr.rate <= targetFpr);
  const pool = candidates.length > 0 ? candidates : sweep;

  // Compute borderline count within +/- 3 points for tie-breaking and reporting
  const withBorderline = pool.map((m) => {
    let borderline = 0;
    for (let i = 0; i < scores.length; i++) {
      if (Math.abs(scores[i] - m.threshold) <= 3) borderline++;
    }
    return { metrics: m, borderline };
  });

  withBorderline.sort((a, b) => {
    const rDiff = b.metrics.recall.rate - a.metrics.recall.rate;
    if (Math.abs(rDiff) > 1e-9) return rDiff;
    const fDiff = b.metrics.f1.rate - a.metrics.f1.rate;
    if (Math.abs(fDiff) > 1e-9) return fDiff;
    const bDiff = a.borderline - b.borderline;
    if (bDiff !== 0) return bDiff;
    return Math.abs(a.metrics.threshold - 30) - Math.abs(b.metrics.threshold - 30);
  });

  // If many contiguous thresholds tie at the top, pick median of top-tier for widest margin
  const top = withBorderline[0];
  const tied = withBorderline.filter((item) =>
    Math.abs(item.metrics.recall.rate - top.metrics.recall.rate) <= 1e-9 &&
    Math.abs(item.metrics.f1.rate - top.metrics.f1.rate) <= 1e-9 &&
    item.borderline === top.borderline
  );
  const chosen = tied[Math.floor(tied.length / 2)] || top;
  const total = rows.length || 1;
  return {
    targetFpr,
    achievedTarget: candidates.length > 0,
    threshold: chosen.metrics.threshold,
    metrics: chosen.metrics,
    borderlineCount: chosen.borderline,
    borderlineRate: chosen.borderline / total,
    total
  };
}

function runCalibration() {
  const status = inspectSplitStatus();
  const engine = loadEngine();
  const ruleIds = Object.keys(DEFAULT_WEIGHTS);

  const designPath = path.join(ROOT, 'data', 'design_set.csv');
  const valPath = path.join(ROOT, 'data', 'val_set.csv');
  const designRows = fs.existsSync(designPath) ? parseCsv(fs.readFileSync(designPath, 'utf8')) : [];
  let valRows = fs.existsSync(valPath) ? parseCsv(fs.readFileSync(valPath, 'utf8')) : [];
  let valSourceName = 'data/val_set.csv';

  if (valRows.length === 0) {
    console.warn('WARNING: PLACEHOLDER DATA - NOT A BENCHMARK. data/val_set.csv is missing; using data/design_set.csv as placeholder validation fallback for threshold selection.');
    valRows = designRows;
    valSourceName = 'data/design_set.csv (fallback; val_set.csv missing)';
  } else if (status.isPlaceholder) {
    console.warn('WARNING: PLACEHOLDER DATA - NOT A BENCHMARK. Calibration weights and thresholds are placeholder only until >= 300/class real messages are supplied.');
  }

  const X = [];
  const y = [];
  const fireStats = {};
  ruleIds.forEach((id) => { fireStats[id] = { total: 0, phishing: 0, legit: 0 }; });

  designRows.forEach((row) => {
    const res = engine.analyse(row.text);
    const fired = new Set(res.findings.map((f) => f.id));
    const isPhish = String(row.label || '').toLowerCase() === 'phishing' ? 1 : 0;
    const vec = ruleIds.map((id) => {
      const bit = fired.has(id) ? 1 : 0;
      if (bit) {
        fireStats[id].total++;
        if (isPhish) fireStats[id].phishing++;
        else fireStats[id].legit++;
      }
      return bit;
    });
    X.push(vec);
    y.push(isPhish);
  });

  const model = fitLogisticRegression(X, y, { epochs: 1200, lr: 0.5, lambda: 0.2 });

  let maxAbsObserved = 0;
  ruleIds.forEach((id, idx) => {
    if (fireStats[id].total > 0) {
      maxAbsObserved = Math.max(maxAbsObserved, Math.abs(model.weights[idx]));
    }
  });
  const scale = maxAbsObserved > 0 ? 30 / maxAbsObserved : 0;

  const diffRows = [];
  const proposedWeights = {};
  const pureRescaledWeights = {};
  let observedRulesCount = 0;

  ruleIds.forEach((id, idx) => {
    const oldW = DEFAULT_WEIGHTS[id];
    const stats = fireStats[id];
    const coef = stats.total > 0 ? model.weights[idx] : 0;
    const rescaled = stats.total > 0 ? Math.max(-40, Math.min(40, Math.round(coef * scale))) : 0;
    const newW = stats.total > 0 ? rescaled : oldW;
    if (stats.total > 0) observedRulesCount++;

    proposedWeights[id] = newW;
    pureRescaledWeights[id] = rescaled;
    diffRows.push({
      rule: id,
      fires: stats.total,
      firesPhish: stats.phishing,
      firesLegit: stats.legit,
      learnedCoef: Number(coef.toFixed(4)),
      oldWeight: oldW,
      newWeight: newW,
      pureLrInteger: rescaled,
      delta: newW - oldW,
      source: stats.total > 0 ? 'learned_design' : 'unobserved_kept_default'
    });
  });

  const valResults = valRows.map((r) => engine.analyse(r.text, { weights: proposedWeights }));
  const valScores = valResults.map((r) => r.score);
  const sweep = thresholdSweep(valRows, valResults, 0, 100, 1);
  const selection = selectThresholdLowFpr(sweep, valRows, valScores, 0.02);

  const output = {
    status: status.label,
    isPlaceholder: status.isPlaceholder,
    trainedOn: 'data/design_set.csv',
    trainedOnCount: designRows.length,
    observedRulesCount,
    totalRulesCount: ruleIds.length,
    validationSource: valSourceName,
    validationCount: valRows.length,
    targetFpr: selection.targetFpr,
    achievedFprTarget: selection.achievedTarget,
    threshold: selection.threshold,
    borderlineWindow: 3,
    borderlineCount: selection.borderlineCount,
    borderlineRate: Number(selection.borderlineRate.toFixed(4)),
    logisticRegression: {
      lambda: 0.2,
      epochs: 1200,
      lr: 0.5,
      intercept: Number(model.bias.toFixed(4)),
      rescaleMaxTo: 30
    },
    weights: proposedWeights,
    pureRescaledWeights,
    defaultWeights: DEFAULT_WEIGHTS,
    diff: diffRows
  };

  const outPath = path.join(ROOT, 'rules_calibrated.json');
  fs.writeFileSync(outPath, JSON.stringify(output, null, 2) + '\n', 'utf8');

  console.log(`\n=== PhishLens Logistic Regression Calibration (${status.label}) ===`);
  console.log(`Design set: ${designRows.length} rows | Observed rules: ${observedRulesCount}/${ruleIds.length}`);
  console.log(`Validation threshold selection (${valSourceName}, n=${valRows.length}, target FPR <= ${(selection.targetFpr * 100).toFixed(1)}%):`);
  console.log(`  Selected threshold : ${selection.threshold} (achieved target: ${selection.achievedTarget})`);
  console.log(`  Accuracy : ${formatPctCI(selection.metrics.accuracy)}`);
  console.log(`  Precision: ${formatPctCI(selection.metrics.precision)}`);
  console.log(`  Recall   : ${formatPctCI(selection.metrics.recall)}`);
  console.log(`  FPR      : ${formatPctCI(selection.metrics.fpr)}`);
  console.log(`  Borderline (+/-3 of T=${selection.threshold}): ${selection.borderlineCount}/${selection.total} (${formatPct(selection.borderlineRate)})`);

  console.log('\nRule Weight Diff Table (oldWeight = hand-picked default, newWeight = proposed integer):');
  console.log('Rule                      | Fires(P/L) | Coef    | Old | New | Delta | Source');
  console.log('--------------------------+------------+---------+-----+-----+-------+------------------------');
  diffRows.forEach((d) => {
    const fl = `${d.firesPhish}/${d.firesLegit}`;
    const deltaStr = (d.delta >= 0 ? '+' : '') + d.delta;
    console.log(
      `${d.rule.padEnd(25)} | ${fl.padStart(10)} | ${d.learnedCoef.toFixed(3).padStart(7)} | ${String(d.oldWeight).padStart(3)} | ${String(d.newWeight).padStart(3)} | ${deltaStr.padStart(5)} | ${d.source}`
    );
  });
  console.log(`\nProposed calibrated weights written to rules_calibrated.json (default weights in engine files NOT overwritten).`);
  return output;
}

if (require.main === module) {
  runCalibration();
}

module.exports = {
  DEFAULT_WEIGHTS,
  sigmoid,
  fitLogisticRegression,
  selectThresholdLowFpr,
  runCalibration
};
