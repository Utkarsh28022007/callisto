/**
 * PhishLens Offline PhiUSIIL URL Dataset Analyser (Read-Only)
 * Loads existing PhishLens rules via Node's vm module without modifying any file.
 * Samples 1000 phishing (label=0) + 1000 legitimate (label=1) URLs with fixed seed=42,
 * evaluates analyseUrl() (score >= 30 flagged), prints metrics & breakdown, and
 * writes generic rule suggestions (never URL-specific rules).
 *
 * Never fetches or opens any URL from the dataset.
 */
'use strict';

const fs = require('fs');
const path = require('path');
const vm = require('vm');

const ROOT_DIR = path.resolve(__dirname, '..');
const PHIUSIIL_CSV = path.join(ROOT_DIR, 'data', 'PhiUSIIL_Phishing_URL_Dataset.csv');
const DEFAULT_SUGGESTIONS_FILE = path.join(__dirname, 'phiusiil_suggestions.txt');
const SEED = 42;
const SAMPLE_PER_CLASS = 1000;
const THRESHOLD = 30;

/**
 * Deterministic Mulberry32 PRNG so seed=42 sampling is 100% repeatable.
 */
function createPrng(seed) {
  let t = seed >>> 0;
  return function () {
    t += 0x6D2B79F5;
    let r = Math.imul(t ^ (t >>> 15), 1 | t);
    r ^= r + Math.imul(r ^ (r >>> 7), 61 | r);
    return ((r ^ (r >>> 14)) >>> 0) / 4294967296;
  };
}

function shuffleWithSeed(arr, seed) {
  const copy = arr.slice();
  const rand = createPrng(seed);
  for (let i = copy.length - 1; i > 0; i--) {
    const j = Math.floor(rand() * (i + 1));
    const tmp = copy[i];
    copy[i] = copy[j];
    copy[j] = tmp;
  }
  return copy;
}

/**
 * Load existing PhishLens engine modules into an isolated Node vm context (read-only).
 */
function loadEngineVm() {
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
  for (const f of files) {
    const src = fs.readFileSync(path.join(ROOT_DIR, f), 'utf8');
    vm.runInNewContext(src, ctx, { filename: f });
  }
  return ctx.PhishLens;
}

/**
 * Parse a single CSV line supporting RFC-4180 quotes.
 */
function parseCsvLine(line) {
  const fields = [];
  let cell = '';
  let inQuotes = false;

  for (let i = 0; i < line.length; i++) {
    const ch = line[i];
    const next = line[i + 1];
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
      fields.push(cell);
      cell = '';
    } else {
      cell += ch;
    }
  }
  fields.push(cell);
  return fields;
}

/**
 * Score a parsed URL object identically to scoring.js (dedupe by id, clamp 0-100).
 */
function scoreUrlResult(urlRes) {
  if (!urlRes || !Array.isArray(urlRes.findings)) return { score: 0, findings: [] };
  const byId = new Map();
  for (const f of urlRes.findings) {
    const prev = byId.get(f.id);
    if (!prev || f.points > prev.points) {
      byId.set(f.id, f);
    }
  }
  const unique = Array.from(byId.values());
  const rawSum = unique.reduce((s, f) => s + f.points, 0);
  const score = Math.max(0, Math.min(100, rawSum));
  return { score, findings: unique };
}

function readExistingRiskyTlds() {
  const src = fs.readFileSync(path.join(ROOT_DIR, 'urlParser.js'), 'utf8');
  const m = src.match(/var RISKY_TLDS\s*=\s*\{([\s\S]*?)\};/);
  const set = new Set();
  if (m) {
    (m[1].match(/[a-z0-9]+(?=\s*:)/gi) || []).forEach((k) => set.add(k.toLowerCase()));
  }
  return set;
}

function increment(map, key) {
  map.set(key, (map.get(key) || 0) + 1);
}

function topEntries(map, limit) {
  return Array.from(map.entries())
    .sort((a, b) => b[1] - a[1] || String(a[0]).localeCompare(String(b[0])))
    .slice(0, limit);
}

function inspectAndSamplePhiUsiil(csvPath) {
  const raw = fs.readFileSync(csvPath, 'utf8');
  const lines = raw.split(/\r?\n/).filter((l) => l.trim().length > 0);
  if (lines.length < 2) {
    throw new Error('CSV file has fewer than 2 lines.');
  }

  const headers = parseCsvLine(lines[0]).map((h) => h.trim());
  const urlColIdx = headers.findIndex((h) => h.toLowerCase() === 'url');
  const labelColIdx = headers.findIndex((h) => h.toLowerCase() === 'label');

  if (urlColIdx === -1) {
    throw new Error(
      `No raw URL column ("URL") found in ${path.basename(csvPath)}. Columns present: ${headers.join(', ')}`
    );
  }
  if (labelColIdx === -1) {
    throw new Error(
      `No label column ("label") found in ${path.basename(csvPath)}. Columns present: ${headers.join(', ')}`
    );
  }

  const phishingPool = [];
  const legitPool = [];
  let totalRows = 0;

  for (let i = 1; i < lines.length; i++) {
    const cols = parseCsvLine(lines[i]);
    if (cols.length <= Math.max(urlColIdx, labelColIdx)) continue;
    totalRows++;
    const rawUrl = (cols[urlColIdx] || '').trim();
    const rawLabel = (cols[labelColIdx] || '').trim();
    if (!rawUrl) continue;

    // PhiUSIIL convention: 1 = LEGITIMATE, 0 = PHISHING
    if (rawLabel === '0') {
      phishingPool.push({ url: rawUrl, label: 'phishing', rawLabel: '0' });
    } else if (rawLabel === '1') {
      legitPool.push({ url: rawUrl, label: 'legit', rawLabel: '1' });
    }
  }

  const sampledPhishing = shuffleWithSeed(phishingPool, SEED).slice(0, SAMPLE_PER_CLASS);
  const sampledLegit = shuffleWithSeed(legitPool, SEED + 1).slice(0, SAMPLE_PER_CLASS);

  return {
    headers,
    urlCol: headers[urlColIdx],
    labelCol: headers[labelColIdx],
    totalRows,
    phishingCount: phishingPool.length,
    legitCount: legitPool.length,
    sample: sampledPhishing.concat(sampledLegit)
  };
}

function getTld(urlRes) {
  if (!urlRes || !urlRes.host || /^\d+\.\d+\.\d+\.\d+$/.test(urlRes.host)) return '';
  const parts = urlRes.host.split('.').filter(Boolean);
  return parts.length ? parts[parts.length - 1].toLowerCase() : '';
}

function main() {
  if (!fs.existsSync(PHIUSIIL_CSV)) {
    console.error(`Missing dataset file: ${PHIUSIIL_CSV}`);
    console.error('Place PhiUSIIL_Phishing_URL_Dataset.csv inside phishlens/data/ and re-run.');
    process.exit(1);
  }

  const engine = loadEngineVm();
  const riskyTlds = readExistingRiskyTlds();
  const dataset = inspectAndSamplePhiUsiil(PHIUSIIL_CSV);

  let tp = 0;
  let tn = 0;
  let fp = 0;
  let fn = 0;
  let unparsed = 0;

  const misses = [];
  const falseAlarms = [];
  const missRules = new Map();
  const missTlds = new Map();
  const missDigitPatterns = new Map();
  const missHyphenBuckets = new Map();
  const missLengthBuckets = new Map();
  const fpReasons = new Map();

  for (const item of dataset.sample) {
    const urlRes = engine.analyseUrl(item.url);
    if (!urlRes) {
      unparsed++;
      continue;
    }
    const scored = scoreUrlResult(urlRes);
    const pred = scored.score >= THRESHOLD ? 'phishing' : 'legit';
    const ruleList = scored.findings.map((f) => `${f.id}(${f.points >= 0 ? '+' : ''}${f.points})`);

    if (item.label === 'phishing' && pred === 'phishing') {
      tp++;
    } else if (item.label === 'legit' && pred === 'legit') {
      tn++;
    } else if (item.label === 'legit' && pred === 'phishing') {
      fp++;
      scored.findings.filter((f) => f.points > 0).forEach((f) => increment(fpReasons, f.id));
      if (falseAlarms.length < 15) {
        falseAlarms.push({ url: item.url, score: scored.score, rules: ruleList });
      }
    } else {
      fn++;
      scored.findings.forEach((f) => increment(missRules, f.id));
      if (!scored.findings.length) increment(missRules, '(none)');

      const tld = getTld(urlRes);
      if (tld) increment(missTlds, '.' + tld + (riskyTlds.has(tld) ? '' : ' [not in riskyTld]'));

      const digitRuns = (urlRes.host.match(/\d+/g) || []).length;
      const digitsTotal = (urlRes.host.match(/\d/g) || []).length;
      const digitBucket = digitsTotal === 0 ? '0 digits' : digitsTotal <= 2 ? '1-2 digits' : digitsTotal <= 5 ? '3-5 digits' : '6+ digits';
      increment(missDigitPatterns, `${digitBucket} (${digitRuns} group(s) in host)`);

      const hyphens = (urlRes.host.match(/-/g) || []).length;
      increment(missHyphenBuckets, hyphens === 0 ? '0 hyphens' : hyphens <= 2 ? '1-2 hyphens' : '3+ hyphens');

      const len = item.url.length;
      const lenBucket = len <= 30 ? '<=30 chars' : len <= 50 ? '31-50 chars' : len <= 75 ? '51-75 chars' : '>75 chars';
      increment(missLengthBuckets, lenBucket);

      if (misses.length < 15) {
        misses.push({ url: item.url, score: scored.score, rules: ruleList });
      }
    }
  }

  const evaluated = tp + tn + fp + fn;
  const accuracy = evaluated ? ((tp + tn) / evaluated * 100).toFixed(2) : '0.00';
  const precision = (tp + fp) ? (tp / (tp + fp) * 100).toFixed(2) : '0.00';
  const recall = (tp + fn) ? (tp / (tp + fn) * 100).toFixed(2) : '0.00';
  const legitRate = (tn + fp) ? (tn / (tn + fp) * 100).toFixed(2) : '0.00';
  const fpRate = (tn + fp) ? (fp / (tn + fp) * 100).toFixed(2) : '0.00';

  const lines = [];
  lines.push('=== PhishLens Offline PhiUSIIL URL Analysis (Read-Only) ===');
  lines.push(`Columns: ${dataset.headers.length} | URL column: "${dataset.urlCol}" | Label column: "${dataset.labelCol}"`);
  lines.push('Label mapping: 1 -> legit, 0 -> phishing');
  lines.push(`Total dataset rows: ${dataset.totalRows} (phishing=${dataset.phishingCount}, legit=${dataset.legitCount})`);
  lines.push(`Sampled (seed=${SEED}): ${dataset.sample.length} URLs (parsed=${evaluated}, unparsed=${unparsed})`);
  lines.push('');
  lines.push(`Metrics (flagged at score >= ${THRESHOLD}):`);
  lines.push(`  Accuracy       : ${accuracy}% (${tp + tn}/${evaluated})`);
  lines.push(`  Precision      : ${precision}% (${tp}/${tp + fp})`);
  lines.push(`  Phishing Recall: ${recall}% (${tp}/${tp + fn})`);
  lines.push(`  Legit Specificity: ${legitRate}% (${tn}/${tn + fp}) | False Positive Rate: ${fpRate}%`);
  lines.push(`  Confusion Matrix -> TP=${tp}, FN=${fn}, FP=${fp}, TN=${tn}`);
  lines.push('');
  lines.push('Rules firing on MISSED phishing URLs:');
  topEntries(missRules, 15).forEach(([k, v]) => lines.push(`  - ${k}: ${v}`));
  lines.push('');
  lines.push('Top TLDs in MISSED phishing URLs:');
  topEntries(missTlds, 15).forEach(([k, v]) => lines.push(`  - ${k}: ${v}`));
  lines.push('');
  lines.push('Digit patterns in MISSED phishing hostnames:');
  topEntries(missDigitPatterns, 10).forEach(([k, v]) => lines.push(`  - ${k}: ${v}`));
  lines.push('');
  lines.push('Hyphen counts in MISSED phishing hostnames:');
  topEntries(missHyphenBuckets, 10).forEach(([k, v]) => lines.push(`  - ${k}: ${v}`));
  lines.push('');
  lines.push('URL lengths in MISSED phishing URLs:');
  topEntries(missLengthBuckets, 10).forEach(([k, v]) => lines.push(`  - ${k}: ${v}`));
  lines.push('');
  lines.push('Most common reasons LEGITIMATE URLs were falsely flagged:');
  topEntries(fpReasons, 15).forEach(([k, v]) => lines.push(`  - ${k}: ${v}`));
  lines.push('');
  lines.push('15 Example MISSED Phishing URLs:');
  misses.forEach((m, i) => {
    lines.push(`  ${i + 1}. score=${m.score} | rules=[${m.rules.join(', ') || 'none'}] | ${m.url}`);
  });
  lines.push('');
  lines.push('15 Example FALSE ALARM Legit URLs:');
  falseAlarms.forEach((f, i) => {
    lines.push(`  ${i + 1}. score=${f.score} | rules=[${f.rules.join(', ') || 'none'}] | ${f.url}`);
  });
  lines.push('');
  lines.push('GENERIC SUGGESTIONS (derived strictly from aggregate miss/FP patterns):');
  topEntries(missTlds, 10)
    .filter(([k]) => k.includes('[not in riskyTld]'))
    .slice(0, 5)
    .forEach(([k, v]) => {
      const cleanTld = k.split(' ')[0];
      lines.push(`- Add ${cleanTld} to riskyTld (+12): appeared in ${v} missed phishing URLs in the sampled PhiUSIIL set.`);
    });

  const outArgIdx = process.argv.indexOf('--out');
  const outPath = outArgIdx !== -1 && process.argv[outArgIdx + 1]
    ? path.resolve(process.argv[outArgIdx + 1])
    : DEFAULT_SUGGESTIONS_FILE;
  const output = lines.join('\n') + '\n';
  fs.writeFileSync(outPath, output, 'utf8');
  console.log(output);
  console.log('Saved report to:', outPath);
}

main();
