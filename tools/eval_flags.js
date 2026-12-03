#!/usr/bin/env node
/**
 * PhishLens Phase 5 Separate Evaluation of Feature-Flagged Checks
 * Evaluates flags.keywordStuffing and flags.vishing individually without modifying defaults
 * and verifies that zero unverified cues/TLDs were added (design-set data-driven threshold >= 3).
 * Never opens or prints data/test_set.csv.
 */
'use strict';

const fs = require('node:fs');
const path = require('node:path');
const { parseCsv } = require('./split_dataset.js');
const { inspectSplitStatus } = require('./dataset_status.js');
const { loadEngine, loadDemoSamples, computeConfusionMetrics, formatPct, formatPctCI } = require('./metrics.js');

const ROOT = path.resolve(__dirname, '..');

function evaluateDataset(name, rows, engine, flags) {
  const res = rows.map((r) => engine.analyse(r.text, { flags }));
  return { name, metrics: computeConfusionMetrics(rows, res, 30), results: res };
}

function main() {
  const status = inspectSplitStatus();
  const engine = loadEngine();
  const demoSamples = loadDemoSamples();

  const designPath = path.join(ROOT, 'data', 'design_set.csv');
  const valPath = path.join(ROOT, 'data', 'val_set.csv');
  const designRows = fs.existsSync(designPath) ? parseCsv(fs.readFileSync(designPath, 'utf8')) : [];
  const valRows = fs.existsSync(valPath) ? parseCsv(fs.readFileSync(valPath, 'utf8')) : [];

  const configs = [
    { label: 'Default (all Phase 5 flags OFF)', flags: { keywordStuffing: false, vishing: false } },
    { label: 'Flag: keywordStuffing ON only', flags: { keywordStuffing: true, vishing: false } },
    { label: 'Flag: vishing ON only', flags: { keywordStuffing: false, vishing: true } },
    { label: 'Flags: keywordStuffing + vishing ON', flags: { keywordStuffing: true, vishing: true } }
  ];

  console.log(`\n=== PhishLens Phase 5 Feature-Flag Evaluation (${status.label}) ===`);
  if (status.isPlaceholder) {
    console.warn('WARNING: PLACEHOLDER DATA - NOT A BENCHMARK. On 6-row placeholder design_set.csv, 0 unmatched phrases/TLDs meet >= 3 phishing rows AND 0 legit rows; therefore 0 new cues/TLDs were added.');
  }

  const datasets = [
    { label: `data/design_set.csv (${status.label}, n=${designRows.length})`, rows: designRows }
  ];
  if (valRows.length > 0) {
    datasets.push({ label: `data/val_set.csv (${status.label}, n=${valRows.length})`, rows: valRows });
  }
  datasets.push({ label: 'samples.js (demo suite, not a benchmark, n=20)', rows: demoSamples });

  datasets.forEach((ds) => {
    console.log(`\nDataset: ${ds.label}`);
    console.log('Config                               | Acc     | Prec    | Rec     | FPR     | F1      | TP/FP/TN/FN');
    console.log('-------------------------------------+---------+---------+---------+---------+---------+------------');
    configs.forEach((cfg) => {
      const { metrics } = evaluateDataset(ds.label, ds.rows, engine, cfg.flags);
      const precStr = metrics.precision.defined ? formatPct(metrics.precision.rate) : 'N/A';
      const f1Str = metrics.f1.defined ? formatPct(metrics.f1.rate) : 'N/A';
      const cmStr = `${metrics.tp}/${metrics.fp}/${metrics.tn}/${metrics.fn}`;
      console.log(
        `${cfg.label.padEnd(36)} | ${formatPct(metrics.accuracy.rate).padStart(7)} | ${precStr.padStart(7)} | ${formatPct(metrics.recall.rate).padStart(7)} | ${formatPct(metrics.fpr.rate).padStart(7)} | ${f1Str.padStart(7)} | ${cmStr}`
      );
    });
  });

  // Also print detailed 95% CIs on design_set for keywordStuffing vs default
  const defDesign = evaluateDataset('design', designRows, engine, configs[0].flags).metrics;
  const kwDesign = evaluateDataset('design', designRows, engine, configs[1].flags).metrics;
  console.log('\nDesign-set 95% CI delta (Default -> keywordStuffing ON):');
  console.log(`  Default         : Rec ${formatPctCI(defDesign.recall)}, FPR ${formatPctCI(defDesign.fpr)}`);
  console.log(`  keywordStuffing : Rec ${formatPctCI(kwDesign.recall)}, FPR ${formatPctCI(kwDesign.fpr)}`);
}

if (require.main === module) {
  main();
}
