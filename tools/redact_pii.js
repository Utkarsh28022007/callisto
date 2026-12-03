#!/usr/bin/env node
/**
 * PhishLens PII Redaction Utility
 * Tokenizes phone numbers, emails, personal names, account/card digits,
 * Aadhaar/PAN numbers, OTP codes, and reference IDs while preserving URLs and generic greetings.
 *
 * Usage:
 *   node tools/redact_pii.js input.csv output.csv
 */
'use strict';

const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const ROOT = path.resolve(__dirname, '..');

function loadExtractUrls() {
  const ctx = { window: null, console, URL, RegExp, Math, Object, Array, String };
  ctx.window = ctx;
  ctx.globalThis = ctx;
  vm.runInNewContext(fs.readFileSync(path.join(ROOT, 'urlParser.js'), 'utf8'), ctx, { filename: 'urlParser.js' });
  return ctx.PhishLens.extractUrls;
}

const GENERIC_GREETING_WORDS = new Set([
  'customer', 'user', 'member', 'client', 'subscriber', 'consumer',
  'sir', 'madam', 'friend', 'all', 'team', 'valued', 'account', 'holder'
]);

/**
 * Replace PII outside URL spans so URL structures stay intact for analysis.
 */
function redactPii(inputText, extractUrlsFn) {
  const text = String(inputText || '');
  const extract = extractUrlsFn || loadExtractUrls();
  const urlSpans = extract(text);

  // Split text into alternating [non-url, url, non-url, ...] segments
  const parts = [];
  let cursor = 0;
  urlSpans.forEach((span) => {
    if (span.start > cursor) {
      parts.push({ isUrl: false, text: text.slice(cursor, span.start) });
    }
    parts.push({ isUrl: true, text: text.slice(span.start, span.end) });
    cursor = span.end;
  });
  if (cursor < text.length) {
    parts.push({ isUrl: false, text: text.slice(cursor) });
  }

  return parts.map((seg) => (seg.isUrl ? seg.text : redactProseSegment(seg.text))).join('');
}

function redactProseSegment(prose) {
  let out = prose;

  // 1. Email addresses
  out = out.replace(/\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g, '<EMAIL>');

  // 2. PAN (ABCDE1234F) and 12-digit Aadhaar (XXXX XXXX XXXX or XXXXXXXXXXXX)
  out = out.replace(/\b[A-Z]{5}\d{4}[A-Z]\b/g, '<ID>');
  out = out.replace(/\b\d{4}[\s-]\d{4}[\s-]\d{4}\b/g, '<ID>');
  out = out.replace(/\b\d{12}\b/g, '<ID>');

  // 3. OTP codes near OTP / verification code mentions
  out = out.replace(/\b(\d{4,8})(\s+is\s+(?:your|the)\s+(?:otp|one[- ]time\s+password|verification\s+code))\b/gi, '<OTP>$2');
  out = out.replace(/\b((?:otp|one[- ]time\s+password|verification\s+code)\s*(?:is|:|-)?\s*)(\d{4,8})\b/gi, '$1<OTP>');

  // 4. Account / card digits (A/c **4821, card ending 4821, 13-19 digit cards)
  out = out.replace(/\b((?:a\/c|acct|account|card)(?:\s+(?:no\.?|number|ending))?\s*[:#-]?\s*)(?:[*xX]{2,}\d{2,6}|\d{4,16})\b/gi, '$1<ACCT>');
  out = out.replace(/\b[*xX]{2,}\d{4}\b/g, '<ACCT>');
  out = out.replace(/\b(?:\d{4}[-\s]?){3,4}\d{1,4}\b/g, '<ACCT>');

  // 5. Phone numbers (+91..., 1800-..., 10-digit Indian mobile numbers or masked 9XXXXXXXXX)
  out = out.replace(/(?:\+91[-\s]?)?\b[6-9]\d{9}\b/g, '<PHONE>');
  out = out.replace(/(?:\+91[-\s]?)?\b[6-9][xX*]{9}\b/g, '<PHONE>');
  out = out.replace(/\b1800[-\s]?\d{3}[-\s]?\d{4}\b/g, '<PHONE>');

  // 6. Reference / order / invoice / parcel IDs (#INV-4092, #IN88421, #408-9182736-1122334, Ref/Txn ID)
  out = out.replace(/#[A-Za-z0-9-]{3,}/g, '#<ID>');
  out = out.replace(/\b((?:ref(?:erence)?|txn|utr|order|invoice|ticket|tracking)\s*(?:no\.?|number|id)?\s*[:#-]?\s*)[A-Za-z0-9-]{5,}\b/gi, '$1<ID>');

  // 7. Personal names after greetings (preserve generic greetings like "Dear customer")
  out = out.replace(/\b([Dd]ear|[Hh]i|[Hh]ello|[Hh]ey)\s+([A-Z][a-z]{1,25}(?:\s+[A-Z][a-z]{1,25})?)(?=[,!\n])/g, (full, greet, name) => {
    const firstWord = name.split(/\s+/)[0].toLowerCase();
    if (GENERIC_GREETING_WORDS.has(firstWord)) return full;
    return `${greet} <NAME>`;
  });

  return out;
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
  return rows;
}

function toCsvRow(fields) {
  return fields.map((v) => `"${String(v == null ? '' : v).replace(/"/g, '""')}"`).join(',');
}

if (require.main === module) {
  const inFile = process.argv[2];
  const outFile = process.argv[3];
  if (!inFile || !outFile) {
    console.error('Usage: node tools/redact_pii.js <input.csv> <output.csv>');
    process.exit(1);
  }
  const extractUrls = loadExtractUrls();
  const rows = parseCsv(fs.readFileSync(path.resolve(inFile), 'utf8'));
  if (rows.length < 2) {
    console.error('Input CSV must contain header and at least one row.');
    process.exit(1);
  }
  const header = rows[0].map((h) => h.trim());
  const textIdx = header.indexOf('text');
  if (textIdx === -1) {
    console.error('CSV must contain a "text" column.');
    process.exit(1);
  }
  const outLines = [toCsvRow(header)];
  let changed = 0;
  for (let i = 1; i < rows.length; i++) {
    if (rows[i].length === 1 && !rows[i][0].trim()) continue;
    const copy = rows[i].slice();
    const orig = copy[textIdx] || '';
    const red = redactPii(orig, extractUrls);
    if (red !== orig) changed++;
    copy[textIdx] = red;
    outLines.push(toCsvRow(copy));
  }
  fs.writeFileSync(path.resolve(outFile), outLines.join('\n') + '\n', 'utf8');
  console.log(`Redacted ${outLines.length - 1} rows (${changed} modified) -> ${outFile}`);
}

module.exports = { redactPii };
