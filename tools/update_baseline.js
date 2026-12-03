#!/usr/bin/env node
/**
 * Regenerates baseline_scores.json programmatically from the 20 demo samples in samples.js.
 * Usage: node tools/update_baseline.js
 */
'use strict';

const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const ROOT = path.resolve(__dirname, '..');
const THRESHOLD = 30;

function loadEngine() {
  const ctx = { window: null, console, URL, RegExp, Math, Object, Array, String };
  ctx.window = ctx;
  ctx.globalThis = ctx;
  ['data.js', 'urlParser.js', 'brandMatch.js', 'cues.js', 'scoring.js', 'samples.js'].forEach((f) => {
    vm.runInNewContext(fs.readFileSync(path.join(ROOT, f), 'utf8'), ctx, { filename: f });
  });
  return ctx.PhishLens;
}

function main() {
  const engine = loadEngine();
  const samples = engine.SAMPLES || [];
  let tp = 0, tn = 0, fp = 0, fn = 0;

  const evaluated = samples.map((s, idx) => {
    const res = engine.analyse(s.text);
    const predicted = res.score >= THRESHOLD ? 'phishing' : 'legit';
    const correct = predicted === s.label;
    if (s.label === 'phishing' && predicted === 'phishing') tp++;
    else if (s.label === 'legit' && predicted === 'legit') tn++;
    else if (s.label === 'legit' && predicted === 'phishing') fp++;
    else if (s.label === 'phishing' && predicted === 'legit') fn++;

    return {
      index: idx + 1,
      id: s.id,
      title: s.title,
      label: s.label,
      predicted,
      correct,
      score: res.score,
      level: res.level,
      rules: res.findings.map((f) => ({ id: f.id, points: f.points }))
    };
  });

  const total = samples.length;
  const accuracy = total ? Number(((tp + tn) / total * 100).toFixed(1)) : 0;
  const precision = (tp + fp) ? Number((tp / (tp + fp) * 100).toFixed(1)) : 0;
  const recall = (tp + fn) ? Number((tp / (tp + fn) * 100).toFixed(1)) : 0;

  const output = {
    generatedAt: new Date().toISOString(),
    note: 'Demo suite only (samples.js), NOT a real-world benchmark.',
    threshold: THRESHOLD,
    metrics: { total, tp, tn, fp, fn, accuracy, precision, recall },
    samples: evaluated
  };

  fs.writeFileSync(path.join(ROOT, 'baseline_scores.json'), JSON.stringify(output, null, 2) + '\n', 'utf8');
  console.log(`Updated baseline_scores.json -> 20-sample demo suite: Acc=${accuracy}%, Prec=${precision}%, Rec=${recall}% (TP=${tp}, TN=${tn}, FP=${fp}, FN=${fn})`);
}

main();
