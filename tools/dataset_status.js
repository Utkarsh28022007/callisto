#!/usr/bin/env node
/**
 * Checks whether data/design_set.csv and data/val_set.csv contain real data (>= 300/class)
 * or placeholder rows. NEVER opens or prints data/test_set.csv.
 */
'use strict';

const fs = require('node:fs');
const path = require('node:path');
const { parseCsv } = require('./split_dataset.js');

const ROOT = path.resolve(__dirname, '..');

function inspectSplitStatus() {
  const designPath = path.join(ROOT, 'data', 'design_set.csv');
  const valPath = path.join(ROOT, 'data', 'val_set.csv');

  const designRows = fs.existsSync(designPath) ? parseCsv(fs.readFileSync(designPath, 'utf8')) : [];
  const valRows = fs.existsSync(valPath) ? parseCsv(fs.readFileSync(valPath, 'utf8')) : [];

  const countClasses = (rows) => ({
    total: rows.length,
    phishing: rows.filter((r) => (r.label || '').toLowerCase() === 'phishing').length,
    legit: rows.filter((r) => (r.label || '').toLowerCase() === 'legit').length,
    hasPlaceholder: rows.some((r) => String(r.source || '').toUpperCase() === 'PLACEHOLDER' || String(r.text || '').includes('[PLACEHOLDER]'))
  });

  const dStats = countClasses(designRows);
  const vStats = countClasses(valRows);
  const isPlaceholder = dStats.hasPlaceholder || dStats.phishing < 180 || dStats.legit < 180 || vStats.total === 0;

  return {
    isPlaceholder,
    label: isPlaceholder ? 'PLACEHOLDER DATA - NOT A BENCHMARK' : 'REAL DATASET',
    design: dStats,
    val: vStats
  };
}

if (require.main === module) {
  const status = inspectSplitStatus();
  console.log('Dataset Status:', status.label);
  console.log('  design_set.csv:', status.design);
  console.log('  val_set.csv   :', status.val);
  if (status.isPlaceholder) {
    console.warn('WARNING: PLACEHOLDER DATA - NOT A BENCHMARK. Supply >= 300 phishing and >= 300 legit messages and run tools/split_dataset.js.');
  }
}

module.exports = { inspectSplitStatus };
