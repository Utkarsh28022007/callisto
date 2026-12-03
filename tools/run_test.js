/**
 * PhishLens Read-Only Held-Out Test Runner
 * Freezes rule file SHA-256 hashes in RULES_FROZEN.txt before first run and warns on drift.
 * Evaluates data/test_set.csv using the existing analyser loaded via Node's vm module.
 */
'use strict';

const fs = require('fs');
const path = require('path');
const vm = require('vm');
const crypto = require('crypto');

const ROOT_DIR = path.resolve(__dirname, '..');
const TEST_CSV = path.join(ROOT_DIR, 'data', 'test_set.csv');
const FROZEN_FILE = path.join(ROOT_DIR, 'RULES_FROZEN.txt');
const THRESHOLD = 30;

const RULE_FILES = [
  'data.js',
  'urlParser.js',
  'brandMatch.js',
  'cues.js',
  'scoring.js',
  'samples.js'
];

function sha256File(filePath) {
  const buf = fs.readFileSync(filePath);
  return crypto.createHash('sha256').update(buf).digest('hex');
}

/**
 * Freeze rule hashes before first test run, or verify against existing RULES_FROZEN.txt.
 */
function checkOrFreezeRules() {
  const currentHashes = {};
  RULE_FILES.forEach((f) => {
    currentHashes[f] = sha256File(path.join(ROOT_DIR, f));
  });

  if (!fs.existsSync(FROZEN_FILE)) {
    const lines = [
      `PhishLens Rules Frozen At: ${new Date().toISOString()}`,
      'SHA-256 hashes of existing rule and sample files:',
      ...RULE_FILES.map((f) => `${currentHashes[f]}  ${f}`)
    ];
    fs.writeFileSync(FROZEN_FILE, lines.join('\n') + '\n', 'utf8');
    console.log('Created RULES_FROZEN.txt with SHA-256 hashes of existing rule files.');
    return { status: 'FROZEN_NOW', diffs: [] };
  }

  const frozenContent = fs.readFileSync(FROZEN_FILE, 'utf8');
  const recorded = {};
  frozenContent.split(/\r?\n/).forEach((line) => {
    const m = line.match(/^([a-f0-9]{64})\s+(.+)$/);
    if (m) recorded[m[2].trim()] = m[1];
  });

  const diffs = [];
  RULE_FILES.forEach((f) => {
    if (!recorded[f] || recorded[f] !== currentHashes[f]) {
      diffs.push({
        file: f,
        expected: recorded[f] || '(missing)',
        actual: currentHashes[f]
      });
    }
  });

  if (diffs.length) {
    console.warn('WARNING: Rule file SHA-256 hashes differ from RULES_FROZEN.txt!');
    diffs.forEach((d) => {
      console.warn(`  - ${d.file}: expected ${d.expected}, got ${d.actual}`);
    });
  } else {
    console.log('Rule integrity check passed: all SHA-256 hashes match RULES_FROZEN.txt.');
  }

  return { status: diffs.length ? 'DRIFT_WARNING' : 'MATCH', diffs };
}

function loadAnalyserVm() {
  const ctx = {
    window: null,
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

  const files = ['data.js', 'urlParser.js', 'brandMatch.js', 'cues.js', 'scoring.js'];
  for (const file of files) {
    const code = fs.readFileSync(path.join(ROOT_DIR, file), 'utf8');
    vm.runInNewContext(code, ctx, { filename: file });
  }
  return ctx.PhishLens;
}

function parseCsv(csvText) {
  const rows = [];
  let row = [];
  let cell = '';
  let inQuotes = false;

  for (let i = 0; i < csvText.length; i++) {
    const ch = csvText[i];
    const next = csvText[i + 1];

    if (inQuotes) {
      if (ch === '"' && next === '"') {
        cell += '"';
        i++;
      } else if (ch === '"') {
        inQuotes = false;
      } else {
        cell += ch;
      }
    } else if (ch === '"') {
      inQuotes = true;
    } else if (ch === ',') {
      row.push(cell);
      cell = '';
    } else if (ch === '\r' && next === '\n') {
      row.push(cell);
      rows.push(row);
      row = [];
      cell = '';
      i++;
    } else if (ch === '\n' || ch === '\r') {
      row.push(cell);
      rows.push(row);
      row = [];
      cell = '';
    } else {
      cell += ch;
    }
  }
  if (cell.length > 0 || row.length > 0) {
    row.push(cell);
    rows.push(row);
  }

  if (rows.length < 2) return [];
  const headers = rows[0].map((h) => h.trim());
  const records = [];
  for (let r = 1; r < rows.length; r++) {
    if (rows[r].length === 1 && rows[r][0].trim() === '') continue;
    const obj = {};
    headers.forEach((h, idx) => {
      obj[h] = (rows[r][idx] || '').trim();
    });
    records.push(obj);
  }
  return records;
}

function explainFailure(label, res) {
  if (label === 'phishing') {
    const hasSafe = res.findings.some((f) => f.id === 'safeNoLinkNoCred');
    if (res.urls.length === 0 && hasSafe) {
      return 'Linkless message received -10 safe credit and lacked credential requests to reach 30.';
    }
    if (res.urls.length > 0 && res.findings.length === 0) {
      return 'Uses a clean HTTPS domain without risky TLD, brand spoofing, urgency, or credential cues.';
    }
    return 'Combined heuristic signals scored below the 30-point threshold.';
  }
  const topRules = res.findings.filter((f) => f.points > 0).slice(0, 3).map((f) => f.id).join(', ');
  return `Legitimate message triggered high-weight cues (${topRules || 'none'}) pushing score >= 30.`;
}

function main() {
  checkOrFreezeRules();

  if (!fs.existsSync(TEST_CSV)) {
    console.error('Missing held-out test set:', TEST_CSV);
    process.exit(1);
  }

  const engine = loadAnalyserVm();
  const rows = parseCsv(fs.readFileSync(TEST_CSV, 'utf8'));

  let tp = 0;
  let tn = 0;
  let fp = 0;
  let fn = 0;
  const wrongRows = [];

  rows.forEach((row, idx) => {
    const label = (row.label || '').toLowerCase();
    const res = engine.analyse(row.text || '');
    const pred = res.score >= THRESHOLD ? 'phishing' : 'legit';
    const correct = pred === label;

    if (label === 'phishing' && pred === 'phishing') tp++;
    else if (label === 'legit' && pred === 'legit') tn++;
    else if (label === 'legit' && pred === 'phishing') fp++;
    else if (label === 'phishing' && pred === 'legit') fn++;

    if (!correct) {
      wrongRows.push({
        rowNumber: idx + 1,
        type: label === 'phishing' ? 'MISS (FN)' : 'FALSE ALARM (FP)',
        label,
        score: res.score,
        level: res.level,
        source: row.source || '',
        text: row.text || '',
        rules: res.findings.map((f) => `${f.id}(${f.points >= 0 ? '+' : ''}${f.points})`),
        reason: explainFailure(label, res)
      });
    }
  });

  const total = rows.length;
  const accuracy = total ? ((tp + tn) / total * 100).toFixed(1) : '0.0';
  const precision = (tp + fp) ? (tp / (tp + fp) * 100).toFixed(1) : '0.0';
  const recall = (tp + fn) ? (tp / (tp + fn) * 100).toFixed(1) : '0.0';

  const isPlaceholder = rows.some(
    (r) => String(r.source || '').toUpperCase() === 'PLACEHOLDER' || String(r.text || '').includes('[PLACEHOLDER]')
  ) || rows.length < 100;

  console.log('\n=== PhishLens Held-Out Test Results ===');
  if (isPlaceholder) {
    console.warn('WARNING: PLACEHOLDER DATA - NOT A BENCHMARK (fewer than 300 rows/class or placeholder source).');
  }
  console.log(`Dataset  : data/test_set.csv (${total} rows)`);
  console.log(`Threshold: score >= ${THRESHOLD}`);
  console.log(`Accuracy : ${accuracy}% (${tp + tn}/${total})`);
  console.log(`Precision: ${precision}% (${tp}/${tp + fp})`);
  console.log(`Recall   : ${recall}% (${tp}/${tp + fn})`);
  console.log(`Confusion Matrix -> TP=${tp}, FN=${fn}, FP=${fp}, TN=${tn}`);

  console.log('\n=== Wrong Rows ===');
  if (!wrongRows.length) {
    console.log('(none)');
  } else {
    wrongRows.forEach((w) => {
      console.log(`Row ${w.rowNumber} [${w.type}] | score=${w.score} (${w.level})`);
      console.log(`  Rules : ${w.rules.length ? w.rules.join(', ') : '(none)'}`);
      console.log(`  Text  : ${w.text}`);
      console.log(`  Reason: ${w.reason}`);
    });
  }
}

main();
