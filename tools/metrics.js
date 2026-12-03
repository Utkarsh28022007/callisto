#!/usr/bin/env node
/**
 * PhishLens Statistical Metrics, 95% Wilson CIs, and Validation Threshold Sweep
 * Evaluates validation split (or clearly labelled placeholder fallback) without ever
 * opening data/test_set.csv. Outputs tools/threshold_sweep.csv and tools/report.html.
 */
'use strict';

const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const { parseCsv } = require('./split_dataset.js');
const { inspectSplitStatus } = require('./dataset_status.js');

const ROOT = path.resolve(__dirname, '..');

function loadEngine(opts = {}) {
  const brandsFile = opts.brandsPath || path.join(ROOT, 'brands.json');
  let customBrands = null;
  if (fs.existsSync(brandsFile)) {
    customBrands = JSON.parse(fs.readFileSync(brandsFile, 'utf8'));
  }
  const ctx = {
    window: null,
    globalThis: null,
    PHISHLENS_BRANDS: customBrands,
    console,
    URL,
    RegExp,
    Math,
    Object,
    Array,
    String
  };
  ctx.window = ctx;
  ctx.globalThis = ctx;
  ['data.js', 'urlParser.js', 'brandMatch.js', 'cues.js', 'scoring.js'].forEach((file) => {
    const code = fs.readFileSync(path.join(ROOT, file), 'utf8');
    vm.runInNewContext(code, ctx, { filename: file });
  });
  return ctx.PhishLens;
}

function loadDemoSamples() {
  const ctx = { window: null };
  ctx.window = ctx;
  vm.runInNewContext(fs.readFileSync(path.join(ROOT, 'samples.js'), 'utf8'), ctx, { filename: 'samples.js' });
  return ctx.PhishLens.SAMPLES;
}

/**
 * Compute 95% Wilson score confidence interval for binomial proportion k / n.
 */
function wilsonCI(k, n, z = 1.959963984540054) {
  if (!n || n <= 0) {
    return { k: 0, n: 0, rate: 0, low: 0, high: 0, defined: false };
  }
  const p = k / n;
  const z2 = z * z;
  const denom = 1 + z2 / n;
  const center = (p + z2 / (2 * n)) / denom;
  const half = (z / denom) * Math.sqrt((p * (1 - p)) / n + z2 / (4 * n * n));
  return {
    k,
    n,
    rate: p,
    low: k === 0 ? 0 : Math.max(0, center - half),
    high: k === n ? 1 : Math.min(1, center + half),
    defined: true
  };
}

function computeConfusionMetrics(rows, results, threshold = 30) {
  let tp = 0;
  let tn = 0;
  let fp = 0;
  let fn = 0;
  for (let i = 0; i < rows.length; i++) {
    const isPhish = String(rows[i].label || '').toLowerCase() === 'phishing';
    const flagged = results[i].score >= threshold;
    if (isPhish && flagged) tp++;
    else if (isPhish && !flagged) fn++;
    else if (!isPhish && flagged) fp++;
    else tn++;
  }
  const total = rows.length;
  const positives = tp + fn;
  const negatives = tn + fp;
  const predictedPos = tp + fp;
  const f1Denom = 2 * tp + fp + fn;

  return {
    threshold,
    total,
    positives,
    negatives,
    tp,
    tn,
    fp,
    fn,
    accuracy: wilsonCI(tp + tn, total),
    precision: wilsonCI(tp, predictedPos),
    recall: wilsonCI(tp, positives),
    fpr: wilsonCI(fp, negatives),
    f1: {
      rate: f1Denom > 0 ? (2 * tp) / f1Denom : 0,
      defined: f1Denom > 0
    }
  };
}

function thresholdSweep(rows, results, minT = 0, maxT = 100, step = 1) {
  const out = [];
  for (let t = minT; t <= maxT; t += step) {
    out.push(computeConfusionMetrics(rows, results, t));
  }
  return out;
}

function computeRocAuc(sweep) {
  const pts = sweep
    .map((m) => ({ fpr: m.fpr.rate, tpr: m.recall.rate }))
    .sort((a, b) => a.fpr - b.fpr || a.tpr - b.tpr);
  let auc = 0;
  for (let i = 1; i < pts.length; i++) {
    auc += (pts[i].fpr - pts[i - 1].fpr) * ((pts[i].tpr + pts[i - 1].tpr) / 2);
  }
  return auc;
}

function formatPct(rate) {
  return `${(rate * 100).toFixed(1)}%`;
}

function formatPctCI(ci) {
  if (!ci || !ci.defined) return 'N/A (0 trials)';
  return `${formatPct(ci.rate)} (${ci.k}/${ci.n}, 95% CI ${formatPct(ci.low)}-${formatPct(ci.high)})`;
}

function sweepToCsv(sweep) {
  const header = [
    'threshold', 'tp', 'fp', 'tn', 'fn',
    'accuracy', 'accuracy_ci_low', 'accuracy_ci_high',
    'precision', 'precision_ci_low', 'precision_ci_high',
    'recall', 'recall_ci_low', 'recall_ci_high',
    'f1', 'fpr', 'fpr_ci_low', 'fpr_ci_high'
  ].join(',');
  const lines = [header];
  sweep.forEach((m) => {
    lines.push([
      m.threshold, m.tp, m.fp, m.tn, m.fn,
      m.accuracy.rate.toFixed(4), m.accuracy.low.toFixed(4), m.accuracy.high.toFixed(4),
      m.precision.defined ? m.precision.rate.toFixed(4) : '',
      m.precision.defined ? m.precision.low.toFixed(4) : '',
      m.precision.defined ? m.precision.high.toFixed(4) : '',
      m.recall.rate.toFixed(4), m.recall.low.toFixed(4), m.recall.high.toFixed(4),
      m.f1.rate.toFixed(4),
      m.fpr.rate.toFixed(4), m.fpr.low.toFixed(4), m.fpr.high.toFixed(4)
    ].join(','));
  });
  return lines.join('\n') + '\n';
}

function buildSvgCurve(points, opts) {
  const w = 420;
  const h = 300;
  const pad = { top: 24, right: 20, bottom: 42, left: 48 };
  const pw = w - pad.left - pad.right;
  const ph = h - pad.top - pad.bottom;
  const sx = (x) => (pad.left + x * pw).toFixed(1);
  const sy = (y) => (pad.top + (1 - y) * ph).toFixed(1);

  const polyline = points.map((p) => `${sx(p.x)},${sy(p.y)}`).join(' ');
  const hl = opts.highlight;
  const gridTicks = [0, 0.25, 0.5, 0.75, 1.0].map((v) => {
    const gx = sx(v);
    const gy = sy(v);
    return `
      <line x1="${pad.left}" y1="${gy}" x2="${w - pad.right}" y2="${gy}" stroke="#2a3548" stroke-width="1"/>
      <line x1="${gx}" y1="${pad.top}" x2="${gx}" y2="${h - pad.bottom}" stroke="#2a3548" stroke-width="1"/>
      <text x="${pad.left - 8}" y="${Number(gy) + 4}" fill="#9fb0c8" font-size="11" text-anchor="end">${Math.round(v * 100)}%</text>
      <text x="${gx}" y="${h - pad.bottom + 16}" fill="#9fb0c8" font-size="11" text-anchor="middle">${Math.round(v * 100)}%</text>
    `;
  }).join('');

  const diag = opts.diagonal
    ? `<line x1="${sx(0)}" y1="${sy(0)}" x2="${sx(1)}" y2="${sy(1)}" stroke="#64748b" stroke-dasharray="4 4" stroke-width="1.2"/>`
    : '';

  const hlCircle = hl
    ? `<circle cx="${sx(hl.x)}" cy="${sy(hl.y)}" r="5" fill="#f59e0b" stroke="#0f172a" stroke-width="1.5"/>
       <text x="${Math.min(Number(sx(hl.x)) + 8, w - 120)}" y="${Math.max(Number(sy(hl.y)) - 8, 36)}" fill="#fbbf24" font-size="11" font-weight="600">T=${hl.t} (${formatPct(hl.x)}, ${formatPct(hl.y)})</text>`
    : '';

  return `<svg viewBox="0 0 ${w} ${h}" width="${w}" height="${h}" role="img" aria-label="${opts.title}">
    <rect x="0" y="0" width="${w}" height="${h}" rx="8" fill="#111927"/>
    ${gridTicks}
    <rect x="${pad.left}" y="${pad.top}" width="${pw}" height="${ph}" fill="none" stroke="#475569" stroke-width="1.2"/>
    ${diag}
    <polyline fill="none" stroke="${opts.color}" stroke-width="2.4" points="${polyline}"/>
    ${hlCircle}
    <text x="${pad.left + pw / 2}" y="${h - 6}" fill="#cbd5e1" font-size="12" text-anchor="middle">${opts.xLabel}</text>
    <text x="14" y="${pad.top + ph / 2}" fill="#cbd5e1" font-size="12" text-anchor="middle" transform="rotate(-90 14 ${pad.top + ph / 2})">${opts.yLabel}</text>
  </svg>`;
}

function escapeHtml(str) {
  return String(str)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

function renderReportHtml({ statusLabel, isPlaceholder, sweepSourceName, defaultMetrics, sweep, demoMetrics, rocAuc }) {
  const prPoints = sweep
    .filter((m) => m.precision.defined)
    .map((m) => ({ x: m.recall.rate, y: m.precision.rate, t: m.threshold }));
  const rocPoints = sweep.map((m) => ({ x: m.fpr.rate, y: m.recall.rate, t: m.threshold }));
  const hlPr = defaultMetrics.precision.defined
    ? { x: defaultMetrics.recall.rate, y: defaultMetrics.precision.rate, t: defaultMetrics.threshold }
    : null;
  const hlRoc = { x: defaultMetrics.fpr.rate, y: defaultMetrics.recall.rate, t: defaultMetrics.threshold };

  const prSvg = buildSvgCurve(prPoints, {
    title: 'Precision-Recall Curve (Thresholds 0 to 100)',
    xLabel: 'Recall (Sensitivity)',
    yLabel: 'Precision',
    color: '#38bdf8',
    diagonal: false,
    highlight: hlPr
  });
  const rocSvg = buildSvgCurve(rocPoints, {
    title: 'ROC-Style Curve (TPR vs FPR, Thresholds 0 to 100)',
    xLabel: 'False Positive Rate (FPR)',
    yLabel: 'True Positive Rate (Recall)',
    color: '#34d399',
    diagonal: true,
    highlight: hlRoc
  });

  const keyThresholds = [0, 10, 20, 30, 40, 50, 60, 75, 90, 100]
    .map((t) => sweep.find((m) => m.threshold === t))
    .filter(Boolean);

  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; img-src 'self' data:;">
<title>PhishLens Evaluation Report</title>
<style>
  body { font-family: system-ui, -apple-system, sans-serif; background: #0b1220; color: #e2e8f0; margin: 0; padding: 24px; line-height: 1.5; }
  main { max-width: 980px; margin: 0 auto; }
  .banner { padding: 12px 16px; border-radius: 8px; margin-bottom: 20px; font-weight: 600; border: 1px solid; }
  .banner.warn { background: #3b1d0f; border-color: #f59e0b; color: #fde68a; }
  .banner.ok { background: #0f2e22; border-color: #10b981; color: #a7f3d0; }
  .cards { display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 12px; margin: 16px 0; }
  .card { background: #111927; border: 1px solid #243044; border-radius: 8px; padding: 14px; }
  .charts { display: grid; grid-template-columns: repeat(auto-fit, minmax(400px, 1fr)); gap: 16px; margin: 20px 0; }
  table { width: 100%; border-collapse: collapse; margin: 16px 0; background: #111927; }
  th, td { padding: 8px 10px; border: 1px solid #243044; text-align: left; font-size: 14px; }
  th { background: #182336; }
  code { background: #1e293b; padding: 2px 5px; border-radius: 4px; }
</style>
</head>
<body>
<main>
  <h1>PhishLens Statistical Evaluation Report</h1>
  <div class="banner ${isPlaceholder ? 'warn' : 'ok'}">
    Status: ${escapeHtml(statusLabel)} — Sweep Source: <code>${escapeHtml(sweepSourceName)}</code> (n = ${defaultMetrics.total})
  </div>

  <h2>Metrics at Threshold &ge; ${defaultMetrics.threshold} (${escapeHtml(sweepSourceName)})</h2>
  <div class="cards">
    <div class="card"><strong>Accuracy</strong><div>${escapeHtml(formatPctCI(defaultMetrics.accuracy))}</div></div>
    <div class="card"><strong>Precision</strong><div>${escapeHtml(formatPctCI(defaultMetrics.precision))}</div></div>
    <div class="card"><strong>Recall (TPR)</strong><div>${escapeHtml(formatPctCI(defaultMetrics.recall))}</div></div>
    <div class="card"><strong>FPR</strong><div>${escapeHtml(formatPctCI(defaultMetrics.fpr))}</div></div>
    <div class="card"><strong>F1 Score</strong><div>${defaultMetrics.f1.defined ? escapeHtml(formatPct(defaultMetrics.f1.rate)) : 'N/A'}</div></div>
    <div class="card"><strong>Confusion Matrix</strong><div>TP=${defaultMetrics.tp}, FP=${defaultMetrics.fp}, TN=${defaultMetrics.tn}, FN=${defaultMetrics.fn}</div></div>
  </div>

  <h2>Threshold Sweep Curves (0..100, step 1; Sweep ROC AUC = ${rocAuc.toFixed(3)})</h2>
  <div class="charts">
    <div><h3>Precision / Recall Curve</h3>${prSvg}</div>
    <div><h3>ROC-Style Curve (TPR vs FPR)</h3>${rocSvg}</div>
  </div>

  <h2>Sampled Threshold Operating Points</h2>
  <table>
    <thead><tr><th>Threshold</th><th>TP</th><th>FP</th><th>TN</th><th>FN</th><th>Accuracy (95% CI)</th><th>Precision</th><th>Recall</th><th>FPR</th><th>F1</th></tr></thead>
    <tbody>
      ${keyThresholds.map((m) => `<tr>
        <td>${m.threshold}</td><td>${m.tp}</td><td>${m.fp}</td><td>${m.tn}</td><td>${m.fn}</td>
        <td>${escapeHtml(formatPct(m.accuracy.rate))} [${escapeHtml(formatPct(m.accuracy.low))}-${escapeHtml(formatPct(m.accuracy.high))}]</td>
        <td>${m.precision.defined ? escapeHtml(formatPct(m.precision.rate)) : 'N/A'}</td>
        <td>${escapeHtml(formatPct(m.recall.rate))}</td>
        <td>${escapeHtml(formatPct(m.fpr.rate))}</td>
        <td>${m.f1.defined ? escapeHtml(formatPct(m.f1.rate)) : 'N/A'}</td>
      </tr>`).join('')}
    </tbody>
  </table>

  <h2>Demo Suite (<code>samples.js</code>, 20 samples — demo suite, not a benchmark)</h2>
  <table>
    <thead><tr><th>Metric</th><th>Value &amp; 95% Wilson CI</th></tr></thead>
    <tbody>
      <tr><td>Accuracy</td><td>${escapeHtml(formatPctCI(demoMetrics.accuracy))}</td></tr>
      <tr><td>Precision</td><td>${escapeHtml(formatPctCI(demoMetrics.precision))}</td></tr>
      <tr><td>Recall</td><td>${escapeHtml(formatPctCI(demoMetrics.recall))}</td></tr>
      <tr><td>FPR</td><td>${escapeHtml(formatPctCI(demoMetrics.fpr))}</td></tr>
      <tr><td>F1 Score</td><td>${escapeHtml(formatPct(demoMetrics.f1.rate))}</td></tr>
      <tr><td>Confusion Matrix</td><td>TP=${demoMetrics.tp}, FP=${demoMetrics.fp}, TN=${demoMetrics.tn}, FN=${demoMetrics.fn}</td></tr>
    </tbody>
  </table>
</main>
</body>
</html>
`;
}

function main() {
  const splitStatus = inspectSplitStatus();
  const engine = loadEngine();
  const demoSamples = loadDemoSamples();

  const valPath = path.join(ROOT, 'data', 'val_set.csv');
  const designPath = path.join(ROOT, 'data', 'design_set.csv');

  let sweepSourceName = 'data/val_set.csv';
  let sweepRows = fs.existsSync(valPath) ? parseCsv(fs.readFileSync(valPath, 'utf8')) : [];
  if (sweepRows.length === 0) {
    console.warn('WARNING: PLACEHOLDER DATA - NOT A BENCHMARK. data/val_set.csv is missing or empty; using data/design_set.csv as placeholder sweep preview.');
    sweepSourceName = 'data/design_set.csv (fallback; val_set.csv missing)';
    sweepRows = fs.existsSync(designPath) ? parseCsv(fs.readFileSync(designPath, 'utf8')) : [];
  } else if (splitStatus.isPlaceholder) {
    console.warn('WARNING: PLACEHOLDER DATA - NOT A BENCHMARK. Validation set is placeholder or below 180/class.');
  }

  const sweepResults = sweepRows.map((r) => engine.analyse(r.text));
  const sweep = thresholdSweep(sweepRows, sweepResults, 0, 100, 1);
  const defaultMetrics = computeConfusionMetrics(sweepRows, sweepResults, 30);
  const rocAuc = computeRocAuc(sweep);

  const designRows = fs.existsSync(designPath) ? parseCsv(fs.readFileSync(designPath, 'utf8')) : [];
  const designResults = designRows.map((r) => engine.analyse(r.text));
  const designMetrics = computeConfusionMetrics(designRows, designResults, 30);

  const demoResults = demoSamples.map((s) => engine.analyse(s.text));
  const demoMetrics = computeConfusionMetrics(demoSamples, demoResults, 30);

  const csvOut = path.join(__dirname, 'threshold_sweep.csv');
  const htmlOut = path.join(__dirname, 'report.html');
  fs.writeFileSync(csvOut, sweepToCsv(sweep), 'utf8');
  fs.writeFileSync(htmlOut, renderReportHtml({
    statusLabel: splitStatus.label,
    isPlaceholder: splitStatus.isPlaceholder,
    sweepSourceName,
    defaultMetrics,
    sweep,
    demoMetrics,
    rocAuc
  }), 'utf8');

  console.log(`\n=== PhishLens Statistical Report (${splitStatus.label}) ===`);
  console.log(`Sweep source: ${sweepSourceName} (n=${defaultMetrics.total})`);
  console.log(`  Accuracy : ${formatPctCI(defaultMetrics.accuracy)}`);
  console.log(`  Precision: ${formatPctCI(defaultMetrics.precision)}`);
  console.log(`  Recall   : ${formatPctCI(defaultMetrics.recall)}`);
  console.log(`  FPR      : ${formatPctCI(defaultMetrics.fpr)}`);
  console.log(`  F1       : ${defaultMetrics.f1.defined ? formatPct(defaultMetrics.f1.rate) : 'N/A'}`);
  console.log(`  Matrix   : TP=${defaultMetrics.tp}, FP=${defaultMetrics.fp}, TN=${defaultMetrics.tn}, FN=${defaultMetrics.fn}`);
  console.log(`  ROC AUC  : ${rocAuc.toFixed(3)}`);

  console.log(`\nDesign set (data/design_set.csv - ${splitStatus.label}, n=${designMetrics.total}):`);
  console.log(`  Accuracy : ${formatPctCI(designMetrics.accuracy)}`);
  console.log(`  Precision: ${formatPctCI(designMetrics.precision)}`);
  console.log(`  Recall   : ${formatPctCI(designMetrics.recall)}`);
  console.log(`  FPR      : ${formatPctCI(designMetrics.fpr)}`);
  console.log(`  F1       : ${designMetrics.f1.defined ? formatPct(designMetrics.f1.rate) : 'N/A'}`);

  console.log('\nDemo Suite (samples.js - demo suite, not a benchmark, n=20):');
  console.log(`  Accuracy : ${formatPctCI(demoMetrics.accuracy)}`);
  console.log(`  Precision: ${formatPctCI(demoMetrics.precision)}`);
  console.log(`  Recall   : ${formatPctCI(demoMetrics.recall)}`);
  console.log(`  FPR      : ${formatPctCI(demoMetrics.fpr)}`);
  console.log(`  F1       : ${demoMetrics.f1.defined ? formatPct(demoMetrics.f1.rate) : 'N/A'}`);
  console.log(`\nWrote: ${path.relative(ROOT, csvOut)} and ${path.relative(ROOT, htmlOut)}`);
}

if (require.main === module) {
  main();
}

module.exports = {
  loadEngine,
  loadDemoSamples,
  wilsonCI,
  computeConfusionMetrics,
  thresholdSweep,
  computeRocAuc,
  formatPct,
  formatPctCI,
  sweepToCsv,
  renderReportHtml
};
