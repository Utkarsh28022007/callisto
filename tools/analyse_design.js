/**
 * PhishLens Read-Only Design Set Analyser
 * Loads the existing analyser via Node's vm module without modifying any engine file.
 * Evaluates data/design_set.csv and writes suggestions to tools/suggestions.txt.
 */
'use strict';

const fs = require('fs');
const path = require('path');
const vm = require('vm');

const ROOT_DIR = path.resolve(__dirname, '..');
const DESIGN_CSV = path.join(ROOT_DIR, 'data', 'design_set.csv');
const SUGGESTIONS_OUT = path.join(__dirname, 'suggestions.txt');
const THRESHOLD = 30;

const STOP_WORDS = new Set([
  'the', 'and', 'for', 'your', 'you', 'are', 'with', 'this', 'that', 'from',
  'have', 'has', 'had', 'not', 'but', 'now', 'into', 'our', 'can', 'will',
  'was', 'were', 'been', 'please', 'kindly', 'here', 'click', 'open', 'tap',
  'placeholder', 'all', 'any', 'out', 'off', 'per', 'via', 'due'
]);

/**
 * Load existing PhishLens engine scripts in a fresh vm context (read-only).
 */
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

/**
 * Parse RFC-4180 CSV into array of objects keyed by header row.
 */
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

/**
 * Read existing RISKY_TLDS map keys directly from urlParser.js without modifying it.
 */
function readExistingRiskyTlds() {
  const src = fs.readFileSync(path.join(ROOT_DIR, 'urlParser.js'), 'utf8');
  const match = src.match(/var RISKY_TLDS\s*=\s*\{([\s\S]*?)\};/);
  const set = new Set();
  if (match) {
    const keys = match[1].match(/[a-z0-9]+(?=\s*:)/gi) || [];
    keys.forEach((k) => set.add(k.toLowerCase()));
  }
  return set;
}

/**
 * Blank out matched cue spans and URL spans so we only count unmatched prose n-grams.
 */
function extractUnmatchedProse(text, engine) {
  const urlSpans = engine.extractUrls(text);
  const cueFindings = engine.scanCues(text, urlSpans);
  const chars = text.split('');

  const maskSpan = (s, e) => {
    for (let i = s; i < e && i < chars.length; i++) {
      chars[i] = ' ';
    }
  };

  urlSpans.forEach((u) => maskSpan(u.start, u.end));
  cueFindings.forEach((cf) => {
    (cf.matches || []).forEach((m) => maskSpan(m.start, m.end));
  });

  return chars.join('');
}

function main() {
  if (!fs.existsSync(DESIGN_CSV)) {
    console.error('Missing dataset:', DESIGN_CSV);
    process.exit(1);
  }

  const engine = loadAnalyserVm();
  const existingRiskyTlds = readExistingRiskyTlds();
  const rows = parseCsv(fs.readFileSync(DESIGN_CSV, 'utf8'));

  let tp = 0;
  let tn = 0;
  let fp = 0;
  let fn = 0;
  const wrongRows = [];
  const wordCounts = new Map();
  const bigramCounts = new Map();
  const missingTldCounts = new Map();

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
        rules: res.findings.map((f) => `${f.id}(${f.points >= 0 ? '+' : ''}${f.points})`)
      });
    }

    if (label === 'phishing') {
      // Unmatched prose tokens and bigrams
      const unmatched = extractUnmatchedProse(row.text || '', engine);
      const tokens = (unmatched.toLowerCase().match(/[a-z]{3,}/g) || []).filter(
        (tok) => !STOP_WORDS.has(tok)
      );
      const seenWords = new Set();
      tokens.forEach((tok) => {
        if (!seenWords.has(tok)) {
          wordCounts.set(tok, (wordCounts.get(tok) || 0) + 1);
          seenWords.add(tok);
        }
      });
      const seenBigrams = new Set();
      for (let i = 0; i < tokens.length - 1; i++) {
        const bg = `${tokens[i]} ${tokens[i + 1]}`;
        if (!seenBigrams.has(bg)) {
          bigramCounts.set(bg, (bigramCounts.get(bg) || 0) + 1);
          seenBigrams.add(bg);
        }
      }

      // TLDs in phishing URLs missing from RISKY_TLDS
      (res.urls || []).forEach((u) => {
        if (!u.host || /^\d+\.\d+\.\d+\.\d+$/.test(u.host)) return;
        const parts = u.host.split('.').filter(Boolean);
        const tld = parts.length ? parts[parts.length - 1].toLowerCase() : '';
        if (tld && !existingRiskyTlds.has(tld)) {
          missingTldCounts.set(tld, (missingTldCounts.get(tld) || 0) + 1);
        }
      });
    }
  });

  const total = rows.length;
  const accuracy = total ? ((tp + tn) / total * 100).toFixed(1) : '0.0';
  const precision = (tp + fp) ? (tp / (tp + fp) * 100).toFixed(1) : '0.0';
  const recall = (tp + fn) ? (tp / (tp + fn) * 100).toFixed(1) : '0.0';

  const topWords = Array.from(wordCounts.entries())
    .sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))
    .slice(0, 15);
  const topBigrams = Array.from(bigramCounts.entries())
    .sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))
    .slice(0, 15);
  const missingTlds = Array.from(missingTldCounts.entries())
    .sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]));

  const isPlaceholder = rows.some(
    (r) => String(r.source || '').toUpperCase() === 'PLACEHOLDER' || String(r.text || '').includes('[PLACEHOLDER]')
  ) || rows.length < 300;

  const lines = [];
  lines.push('=== PhishLens Design Set Analysis (Read-Only) ===');
  if (isPlaceholder) {
    lines.push('WARNING: PLACEHOLDER DATA - NOT A BENCHMARK (supply >= 300 rows/class via tools/split_dataset.js).');
  }
  lines.push(`Dataset: data/design_set.csv (${total} rows)`);
  lines.push(`Threshold: score >= ${THRESHOLD}`);
  lines.push('');
  lines.push('1. METRICS & CONFUSION MATRIX');
  lines.push(`   Accuracy : ${accuracy}% (${tp + tn}/${total})`);
  lines.push(`   Precision: ${precision}% (${tp}/${tp + fp})`);
  lines.push(`   Recall   : ${recall}% (${tp}/${tp + fn})`);
  lines.push(`   Confusion Matrix -> TP=${tp}, FN=${fn}, FP=${fp}, TN=${tn}`);
  lines.push('');
  lines.push('2. FREQUENT UNMATCHED WORDS IN PHISHING ROWS (no cue rule matched)');
  if (topWords.length) {
    topWords.forEach(([w, c]) => lines.push(`   - ${w} (${c} phishing row(s))`));
  } else {
    lines.push('   (none)');
  }
  lines.push('');
  lines.push('   FREQUENT UNMATCHED 2-WORD PHRASES IN PHISHING ROWS');
  if (topBigrams.length) {
    topBigrams.forEach(([bg, c]) => lines.push(`   - "${bg}" (${c} phishing row(s))`));
  } else {
    lines.push('   (none)');
  }
  lines.push('');
  lines.push('3. PHISHING URL TLDs MISSING FROM RISKY_TLDS');
  if (missingTlds.length) {
    missingTlds.forEach(([tld, c]) => lines.push(`   - .${tld} (${c} URL(s))`));
  } else {
    lines.push('   (none)');
  }
  lines.push('');
  lines.push('4. MISSES & FALSE ALARMS');
  if (wrongRows.length) {
    wrongRows.forEach((w) => {
      lines.push(`   - Row ${w.rowNumber} [${w.type}] score=${w.score} (${w.level})`);
      lines.push(`     Rules: ${w.rules.length ? w.rules.join(', ') : '(none)'}`);
      lines.push(`     Text : ${w.text}`);
    });
  } else {
    lines.push('   (none — 0 misses and 0 false alarms on current design_set.csv)');
  }
  lines.push('');
  lines.push('SUGGESTIONS ONLY (no rule files modified):');
  if (missingTlds.length) {
    lines.push(`- Consider reviewing non-standard TLDs seen in phishing rows: ${missingTlds.map(([t]) => '.' + t).join(', ')}`);
  }
  if (topBigrams.length) {
    lines.push(`- Consider reviewing unmatched phishing 2-word phrases for candidate cue rules: ${topBigrams.slice(0, 5).map(([b]) => '"' + b + '"').join(', ')}`);
  }
  if (!wrongRows.length) {
    lines.push('- Current rules caught all design rows; gather real labelled messages before adjusting weights.');
  }

  const reportText = lines.join('\n') + '\n';
  fs.writeFileSync(SUGGESTIONS_OUT, reportText, 'utf8');
  console.log(reportText);
  console.log('Saved suggestions to:', SUGGESTIONS_OUT);
}

main();
