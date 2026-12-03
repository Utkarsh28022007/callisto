#!/usr/bin/env node
/**
 * PhishLens Stratified Deduplicated Dataset Splitter
 * Splits a combined CSV (text,label,source,language,category) into:
 *   - design_set.csv (60%)
 *   - val_set.csv    (20%)
 *   - test_set.csv   (20%)
 * Enforces exact + normalized deduplication across all splits and samples.js,
 * writes split SHA-256 hashes to DATA_SPLIT.txt, and warns loudly if placeholder/undersized.
 *
 * Usage:
 *   node tools/split_dataset.js <combined.csv> [--out-dir data] [--seed 20261203] [--hash-file DATA_SPLIT.txt]
 */
'use strict';

const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const ROOT = path.resolve(__dirname, '..');
const MIN_PER_CLASS = 300;

function normalizeText(text) {
  return String(text || '')
    .toLowerCase()
    .replace(/\s+/g, ' ')
    .trim();
}

function sha256(strOrBuf) {
  return crypto.createHash('sha256').update(strOrBuf).digest('hex');
}

function mulberry32(seed) {
  let a = seed >>> 0;
  return function () {
    a |= 0;
    a = (a + 0x6D2B79F5) | 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

function shuffleWithSeed(arr, seed) {
  const copy = arr.slice();
  const rand = mulberry32(seed);
  for (let i = copy.length - 1; i > 0; i--) {
    const j = Math.floor(rand() * (i + 1));
    const tmp = copy[i];
    copy[i] = copy[j];
    copy[j] = tmp;
  }
  return copy;
}

function parseCsv(text) {
  const rows = [];
  let row = [];
  let cell = '';
  let inQuotes = false;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    const next = text[i + 1];
    if (inQuotes) {
      if (ch === '"' && next === '"') { cell += '"'; i++; }
      else if (ch === '"') inQuotes = false;
      else cell += ch;
    } else if (ch === '"') inQuotes = true;
    else if (ch === ',') { row.push(cell); cell = ''; }
    else if (ch === '\r' && next === '\n') { row.push(cell); rows.push(row); row = []; cell = ''; i++; }
    else if (ch === '\n' || ch === '\r') { row.push(cell); rows.push(row); row = []; cell = ''; }
    else cell += ch;
  }
  if (cell.length > 0 || row.length > 0) { row.push(cell); rows.push(row); }
  if (rows.length < 2) return [];
  const headers = rows[0].map((h) => h.trim());
  const out = [];
  for (let r = 1; r < rows.length; r++) {
    if (rows[r].length === 1 && !rows[r][0].trim()) continue;
    const obj = {};
    headers.forEach((h, idx) => { obj[h] = (rows[r][idx] || '').trim(); });
    out.push(obj);
  }
  return out;
}

function toCsv(records) {
  const cols = ['text', 'label', 'source', 'language', 'category'];
  const lines = [cols.join(',')];
  records.forEach((rec) => {
    lines.push(cols.map((c) => `"${String(rec[c] || '').replace(/"/g, '""')}"`).join(','));
  });
  return lines.join('\n') + '\n';
}

function loadDemoSamples() {
  const ctx = { window: null };
  ctx.window = ctx;
  ctx.globalThis = ctx;
  vm.runInNewContext(fs.readFileSync(path.join(ROOT, 'samples.js'), 'utf8'), ctx, { filename: 'samples.js' });
  return (ctx.PhishLens && ctx.PhishLens.SAMPLES) || [];
}

function splitDataset(records, options) {
  const opts = options || {};
  const seed = Number(opts.seed != null ? opts.seed : 20261203);
  const demoSamples = opts.demoSamples || loadDemoSamples();

  const demoNorm = new Set(demoSamples.map((s) => normalizeText(s.text)));
  const demoExact = new Set(demoSamples.map((s) => String(s.text || '').trim()));

  const seenExact = new Set();
  const seenNorm = new Set();
  const byLabel = { phishing: [], legit: [] };
  let skippedDemoOverlap = 0;
  let skippedDup = 0;

  records.forEach((r) => {
    const rawText = String(r.text || '').trim();
    const norm = normalizeText(rawText);
    const lbl = String(r.label || '').toLowerCase().trim();
    if (!rawText || (lbl !== 'phishing' && lbl !== 'legit')) return;

    if (demoExact.has(rawText) || demoNorm.has(norm)) {
      skippedDemoOverlap++;
      return;
    }
    if (seenExact.has(rawText) || seenNorm.has(norm)) {
      skippedDup++;
      return;
    }

    seenExact.add(rawText);
    seenNorm.add(norm);
    byLabel[lbl].push({
      text: rawText,
      label: lbl,
      source: r.source || 'unspecified',
      language: r.language || 'en',
      category: r.category || 'general'
    });
  });

  const design = [];
  const val = [];
  const test = [];

  ['phishing', 'legit'].forEach((lbl, offset) => {
    const shuffled = shuffleWithSeed(byLabel[lbl], seed + offset * 97);
    const n = shuffled.length;
    const nDesign = Math.round(n * 0.6);
    const nVal = Math.round(n * 0.2);
    design.push(...shuffled.slice(0, nDesign));
    val.push(...shuffled.slice(nDesign, nDesign + nVal));
    test.push(...shuffled.slice(nDesign + nVal));
  });

  const finalDesign = shuffleWithSeed(design, seed + 11);
  const finalVal = shuffleWithSeed(val, seed + 22);
  const finalTest = shuffleWithSeed(test, seed + 33);

  verifyDisjoint(finalDesign, finalVal, finalTest, demoNorm);

  const isPlaceholder =
    records.some((r) => String(r.source || '').toUpperCase() === 'PLACEHOLDER') ||
    byLabel.phishing.length < MIN_PER_CLASS ||
    byLabel.legit.length < MIN_PER_CLASS;

  return {
    seed,
    design: finalDesign,
    val: finalVal,
    test: finalTest,
    counts: {
      phishing: byLabel.phishing.length,
      legit: byLabel.legit.length,
      skippedDup,
      skippedDemoOverlap
    },
    isPlaceholder
  };
}

function verifyDisjoint(design, val, test, demoNorm) {
  const sets = [
    { name: 'design', rows: design },
    { name: 'val', rows: val },
    { name: 'test', rows: test }
  ];
  const seen = new Map();
  sets.forEach((s) => {
    s.rows.forEach((r) => {
      const norm = normalizeText(r.text);
      if (demoNorm.has(norm)) {
        throw new Error(`Split "${s.name}" overlaps with samples.js`);
      }
      if (seen.has(norm)) {
        throw new Error(`Overlap detected between "${seen.get(norm)}" and "${s.name}"`);
      }
      seen.set(norm, s.name);
    });
  });
}

function runSplitCli(argv) {
  const inputCsv = argv[2];
  if (!inputCsv) {
    console.error('Usage: node tools/split_dataset.js <combined.csv> [--out-dir data] [--seed 20261203] [--hash-file DATA_SPLIT.txt]');
    process.exit(1);
  }
  const getArg = (flag, fallback) => {
    const idx = argv.indexOf(flag);
    return idx !== -1 && argv[idx + 1] ? argv[idx + 1] : fallback;
  };

  const outDir = path.resolve(getArg('--out-dir', path.join(ROOT, 'data')));
  const seed = Number(getArg('--seed', '20261203'));
  const hashFile = path.resolve(getArg('--hash-file', path.join(ROOT, 'DATA_SPLIT.txt')));

  const records = parseCsv(fs.readFileSync(path.resolve(inputCsv), 'utf8'));
  const res = splitDataset(records, { seed });

  fs.mkdirSync(outDir, { recursive: true });
  const designCsv = toCsv(res.design);
  const valCsv = toCsv(res.val);
  const testCsv = toCsv(res.test);

  fs.writeFileSync(path.join(outDir, 'design_set.csv'), designCsv, 'utf8');
  fs.writeFileSync(path.join(outDir, 'val_set.csv'), valCsv, 'utf8');
  fs.writeFileSync(path.join(outDir, 'test_set.csv'), testCsv, 'utf8');

  const splitMeta = [
    `PhishLens Dataset Split Record`,
    `Generated: ${new Date().toISOString()}`,
    `Seed: ${res.seed}`,
    `Status: ${res.isPlaceholder ? 'PLACEHOLDER DATA - NOT A BENCHMARK' : 'REAL LABELLED BENCHMARK'}`,
    `Total Unique Rows: phishing=${res.counts.phishing}, legit=${res.counts.legit} (deduped=${res.counts.skippedDup}, demoOverlapSkipped=${res.counts.skippedDemoOverlap})`,
    `Split Counts: design=${res.design.length}, val=${res.val.length}, test=${res.test.length}`,
    `Zero overlap verified (exact & normalized) across design/val/test and samples.js.`,
    '',
    'SHA-256 Hashes:',
    `${sha256(designCsv)}  design_set.csv`,
    `${sha256(valCsv)}  val_set.csv`,
    `${sha256(testCsv)}  test_set.csv`
  ].join('\n') + '\n';

  fs.writeFileSync(hashFile, splitMeta, 'utf8');
  console.log(splitMeta);

  if (res.isPlaceholder) {
    console.warn('\n!!! WARNING: PLACEHOLDER DATA - NOT A BENCHMARK (< 300 rows per class or placeholder source) !!!\n');
  }
}

if (require.main === module) {
  runSplitCli(process.argv);
}

module.exports = { splitDataset, normalizeText, parseCsv, toCsv };
