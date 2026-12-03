#!/usr/bin/env node
/**
 * PhishLens Plain-Node Unit Test Suite (zero external dependencies)
 * Tests: all 9 cue categories (>=5 pos, >=5 neg each), safety-warning masking,
 * all 12 URL checks, brand matching, scoring combos, and known regression fixes.
 */
'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const ROOT = path.resolve(__dirname, '..');

function loadEngine() {
  const ctx = { window: null, console, URL, RegExp, Math, Object, Array, String };
  ctx.window = ctx;
  ctx.globalThis = ctx;
  ['data.js', 'urlParser.js', 'brandMatch.js', 'cues.js', 'scoring.js', 'samples.js'].forEach((f) => {
    vm.runInNewContext(fs.readFileSync(path.join(ROOT, f), 'utf8'), ctx, { filename: f });
  });
  return ctx.PhishLens;
}

const engine = loadEngine();
let passed = 0;
let failed = 0;

function runTest(name, fn) {
  try {
    fn();
    passed++;
  } catch (err) {
    failed++;
    console.error('FAIL:', name, '\n ', err.message);
  }
}

// 1. Regression fix from Phase 1
runTest('Phase 1 regression: Urgent account validation no longer scores 0', () => {
  const res = engine.analyse('Urgent account validation required now at https://account-alert.support/validate');
  assert.ok(res.score > 0, `Expected score > 0, got ${res.score}`);
  assert.ok(res.findings.some((f) => f.id === 'urgency'), 'Expected urgency finding');
});

// 2. Cue rule positive & negative suites (>= 5 positive & >= 5 negative per category)
const CUE_TEST_CASES = {
  cred: {
    pos: [
      'Please share your OTP immediately.',
      'Enter your ATM PIN to continue.',
      'Confirm your CVV before expiry.',
      'Update your net banking password now.',
      'Banking details required to verify your profile.'
    ],
    neg: [
      '123456 is your OTP. Do not share this OTP with anyone.',
      'We will never ask you for your password or PIN.',
      'Your card statement was generated today.',
      'Meet me near the ATM outside campus.',
      'Enter the auditorium using the side door.'
    ]
  },
  kyc: {
    pos: [
      'Your e-KYC is pending for your bank account.',
      'Re-KYC verification must be finished.',
      'PAN card update required before Friday.',
      'Aadhaar verification expired yesterday.',
      'Your PAN card is expiring soon.'
    ],
    neg: [
      'Please bring your ID card to class tomorrow.',
      'Verification of exam forms starts Monday.',
      'Cooking pan is on the kitchen shelf.',
      'The app update improves battery life.',
      'Your library pass is active.'
    ]
  },
  urgency: {
    pos: [
      'Urgent action needed on your wallet.',
      'Respond urgently to avoid service loss.',
      'Complete verification within 24 hrs.',
      'Your card is being blocked for security.',
      'Account expiring today without renewal.'
    ],
    neg: [
      'Your parcel will arrive next week.',
      'Take your time reviewing the project notes.',
      'We are meeting at 5 PM at the library.',
      'Monthly newsletter for December 2026.',
      'Block D seminar hall is booked for Friday.'
    ]
  },
  threat: {
    pos: [
      'Failure to comply will trigger legal action.',
      'Your account will be suspended tonight.',
      'Electricity will be cut unless settled.',
      'Pay immediately to avoid penalties.',
      'Account will be permanently blocked today.'
    ],
    neg: [
      'Your order shipped cleanly this morning.',
      'Please enjoy 10% off your next coffee.',
      'Cut the paper along the dotted line.',
      'Library late book returned last semester.',
      'Thanks for visiting our campus stall.'
    ]
  },
  reward: {
    pos: [
      'Congratulations! You won a voucher.',
      "You've won a brand new phone today.",
      'Lucky draw cashback waiting for you.',
      'Claim your tax refund immediately.',
      'Claim your festival prizes online.'
    ],
    neg: [
      'Your monthly invoice is attached.',
      'Order #12345 is out for delivery.',
      'We checked out at the grocery store.',
      'The meeting agenda is ready for review.',
      'Submit your lab assignment by Tuesday.'
    ]
  },
  payment: {
    pos: [
      'Pay a redelivery fee of Rs 25 to proceed.',
      'Rs 199 clearance charge must be paid.',
      'Customs fee of ₹450 pending for package.',
      'Registration fees INR 500 required now.',
      'Handling charge of Rs 35.50 due.'
    ],
    neg: [
      'Rs 1,250.00 debited at AMAZON on your card.',
      'Airtel bill of Rs 499 is due on 10 Dec.',
      'Free delivery on orders above Rs 199.',
      'Cleared security check in 5 hours 50 minutes.',
      'Paid Rs 300 for lunch yesterday.'
    ]
  },
  greeting: {
    pos: [
      'Dear customer, check your status.',
      'Dear valued user, review your account.',
      'Dear account holder, read this notice.',
      'Dear subscriber, your plan updated.',
      'Dear member, confirm your profile.'
    ],
    neg: [
      'Hi Rahul, see you at the lab.',
      'Hello team, slides are uploaded.',
      'Good morning Priya, here is the receipt.',
      'Hey! Check out these photos.',
      'Dear Professor Sharma, please find attached.'
    ]
  },
  cta: {
    pos: [
      'Click here to confirm your details.',
      'Tap the link to schedule redelivery.',
      'Open this link immediately.',
      'Call now to stop disconnection.',
      'Click this link before midnight.'
    ],
    neg: [
      'Visit our nearest branch with ID proof.',
      'Call the number on the back of your card.',
      'Pay directly via the official Airtel app.',
      'Open your notebook to page twelve.',
      'Track anytime inside the mobile app.'
    ]
  },
  hinglish: {
    pos: [
      'Aapka account band ho jayega.',
      'Turant verify karo apna khata.',
      'Jaldi link par click karo.',
      'Aapka khata band kar diya gaya hai.',
      'Kripya khata band hone se bachayein.'
    ],
    neg: [
      'Kal shaam ko chai peene chalte hain.',
      'Exam timetable website par aa gaya.',
      'Please send the assignment PDF today.',
      'Happy birthday! Have a great year ahead.',
      'Library closes at 8 PM tonight.'
    ]
  }
};

Object.keys(CUE_TEST_CASES).forEach((ruleId) => {
  const group = CUE_TEST_CASES[ruleId];
  assert.ok(group.pos.length >= 5 && group.neg.length >= 5);
  group.pos.forEach((txt, i) => {
    runTest(`Cue ${ruleId} positive #${i + 1}`, () => {
      const cues = engine.scanCues(txt, []);
      assert.ok(cues.some((c) => c.id === ruleId), `Expected ${ruleId} to match "${txt}"`);
    });
  });
  group.neg.forEach((txt, i) => {
    runTest(`Cue ${ruleId} negative #${i + 1}`, () => {
      const cues = engine.scanCues(txt, []);
      assert.equal(cues.some((c) => c.id === ruleId), false, `Expected ${ruleId} NOT to match "${txt}"`);
    });
  });
});

// 3. Safety-warning masking
runTest('Safety-warning masking strips warning sentence while keeping non-warning text', () => {
  const text = '849201 is your OTP. Do not share this OTP with anyone. Staff will never ask for OTP.';
  const cues = engine.scanCues(text, []);
  assert.equal(cues.some((c) => c.id === 'cred'), false);
  const res = engine.analyse(text);
  assert.equal(res.level, 'Low');
});

// 4. All 12 URL checks + registeredDomain + defanged/bare/multi/punctuation
runTest('registeredDomain handles multi-part suffixes including www.youruni.ac.in', () => {
  assert.equal(engine.registeredDomain('www.youruni.ac.in'), 'youruni.ac.in');
  assert.equal(engine.registeredDomain('retail.onlinesbi.sbi'), 'onlinesbi.sbi');
  assert.equal(engine.registeredDomain('netbanking.hdfcbank.com'), 'hdfcbank.com');
  assert.equal(engine.registeredDomain('www.indiapost.gov.in'), 'indiapost.gov.in');
  assert.equal(engine.registeredDomain('portal.example.co.uk'), 'example.co.uk');
});

runTest('URL parser checks: noHttps, ipHost, port, atSign, subdomains, riskyTld, keywords', () => {
  const u1 = engine.analyseUrl('http://198.51.100.42:8080/path');
  const ids1 = u1.findings.map((f) => f.id);
  assert.ok(ids1.includes('noHttps'));
  assert.ok(ids1.includes('ipHost'));
  assert.ok(ids1.includes('port'));

  const uKw = engine.analyseUrl('https://login-portal.example/auth');
  assert.ok(uKw.findings.some((f) => f.id === 'keywords'));

  const u2 = engine.analyseUrl('https://bank.com@a.b.c.evil-portal-verify-now.xyz/very/long/path/that/exceeds/seventy/five/characters/easily');
  const ids2 = u2.findings.map((f) => f.id);
  assert.ok(ids2.includes('atSign'));
  assert.ok(ids2.includes('subdomains'));
  assert.ok(ids2.includes('riskyTld'));
  assert.ok(ids2.includes('hyphens'));
  assert.ok(ids2.includes('longUrl'));
});

runTest('URL parser checks: shortener, punycode, mixedScript, defanged hxxp/[.], multiple links', () => {
  const shortU = engine.analyseUrl('https://bit.ly/3xYz');
  assert.ok(shortU.findings.some((f) => f.id === 'shortener'));

  const cyrillicU = engine.analyseUrl('https://\u0430mazon.in/claim');
  const cyrIds = cyrillicU.findings.map((f) => f.id);
  assert.ok(cyrIds.includes('punycode'));
  assert.ok(cyrIds.includes('mixedScript'));

  const spans = engine.extractUrls('Check hxxp://sbi[.]co[.]in[.]evil.top/login, or bit.ly/abc!');
  assert.equal(spans.length, 2);
  assert.equal(spans[0].raw, 'hxxp://sbi[.]co[.]in[.]evil.top/login');
  assert.equal(spans[1].raw, 'bit.ly/abc');
});

// 5. Brand matching checks
runTest('Brand matching: trusted, brandSubdomain, brandLookalike (0/1/3/5/rn/vv), brandMismatch', () => {
  const trusted = engine.analyseUrl('https://www.amazon.in/orders');
  assert.ok(trusted.findings.some((f) => f.id === 'trusted'));

  const subSpoof = engine.analyseUrl('https://hdfcbank.com.secure-verify.xyz/login');
  const subIds = subSpoof.findings.map((f) => f.id);
  assert.ok(subIds.includes('brandSubdomain'));
  assert.ok(subIds.includes('riskyTld'));
  assert.ok(subIds.includes('keywords'));

  const rnSpoof = engine.analyseUrl('https://paytrn.com/kyc');
  assert.ok(rnSpoof.findings.some((f) => f.id === 'brandLookalike'));

  const digitSpoof = engine.analyseUrl('https://amaz0n-help.com/login');
  assert.ok(digitSpoof.findings.some((f) => f.id === 'brandLookalike'));

  const mismatchMsg = engine.analyse('SBI alert: update here https://evil-portal.com');
  assert.ok(mismatchMsg.findings.some((f) => f.id === 'brandMismatch'));
});

// 6. Scoring combos, safe credit, clamp, and sort order
runTest('Scoring combos, safeNoLinkNoCred, clamping 0-100, and sorting by abs(points)', () => {
  const combo1 = engine.analyse('Urgent: share your OTP now at https://evil.com');
  assert.ok(combo1.findings.some((f) => f.id === 'comboUrgencyCredLink'));

  const combo2 = engine.analyse('HDFC alert: open https://hdfcbank-secure.click/login');
  assert.ok(combo2.findings.some((f) => f.id === 'comboBrandDeception'));

  const combo3 = engine.analyse('Urgent KYC check: https://bit.ly/12345');
  assert.ok(combo3.findings.some((f) => f.id === 'comboShortenerPressure'));

  const safeMsg = engine.analyse('Are we meeting at 5?');
  assert.ok(safeMsg.findings.some((f) => f.id === 'safeNoLinkNoCred'));
  assert.equal(safeMsg.score, 0);

  for (let i = 1; i < combo1.findings.length; i++) {
    assert.ok(Math.abs(combo1.findings[i - 1].points) >= Math.abs(combo1.findings[i].points));
  }
});

// 7. Phase 2 tools: redact_pii.js and split_dataset.js
const { redactPii } = require('./redact_pii.js');
const { splitDataset, normalizeText } = require('./split_dataset.js');

runTest('Phase 2 redactPii masks phone, email, OTP, acct, PAN/Aadhaar, name, ID while keeping URLs & generic greetings', () => {
  const raw = 'Hi Rahul, Dear customer, call +91 9876543210 or help@bank.com. OTP 482910 for A/c XX4821 PAN ABCDE1234F Ref #INV-4092 at https://hdfc-verify.xyz/login';
  const red = redactPii(raw, engine.extractUrls);
  assert.ok(red.includes('Hi <NAME>,'), `Expected <NAME>, got: ${red}`);
  assert.ok(red.includes('Dear customer'), 'Should preserve generic greeting');
  assert.ok(red.includes('<PHONE>'));
  assert.ok(red.includes('<EMAIL>'));
  assert.ok(red.includes('OTP <OTP>'));
  assert.ok(red.includes('<ACCT>'));
  assert.ok(red.includes('<ID>'));
  assert.ok(red.includes('https://hdfc-verify.xyz/login'), 'Should preserve URL intact');
});

runTest('Phase 2 splitDataset stratifies 60/20/20, deduplicates, and rejects overlaps with samples.js', () => {
  const sampleRecords = [];
  for (let i = 0; i < 10; i++) {
    sampleRecords.push({ text: `Phish msg ${i} https://bad-${i}.xyz`, label: 'phishing', source: 'synthetic_test' });
    sampleRecords.push({ text: `Legit msg ${i} meeting at ${i} PM`, label: 'legit', source: 'synthetic_test' });
  }
  // Inject a duplicate and a samples.js overlap
  sampleRecords.push({ text: '  phish msg 0   https://bad-0.xyz ', label: 'phishing', source: 'dup' });
  sampleRecords.push({ text: engine.SAMPLES[0].text, label: 'phishing', source: 'overlap' });

  const split = splitDataset(sampleRecords, { seed: 42, demoSamples: engine.SAMPLES });
  assert.equal(split.counts.phishing, 10);
  assert.equal(split.counts.legit, 10);
  assert.equal(split.counts.skippedDup, 1);
  assert.equal(split.counts.skippedDemoOverlap, 1);
  assert.equal(split.design.length, 12); // 60% of 20
  assert.equal(split.val.length, 4);     // 20% of 20
  assert.equal(split.test.length, 4);    // 20% of 20
  assert.equal(split.isPlaceholder, true); // < 300 per class

  const normSets = [split.design, split.val, split.test].map((arr) => new Set(arr.map((r) => normalizeText(r.text))));
  normSets[0].forEach((t) => {
    assert.equal(normSets[1].has(t), false);
    assert.equal(normSets[2].has(t), false);
  });
});

// 8. Phase 3 tools: metrics.js (Wilson CI, confusion matrix, threshold sweep)
const { wilsonCI, computeConfusionMetrics, thresholdSweep, sweepToCsv } = require('./metrics.js');

runTest('Phase 3 wilsonCI computes exact bounds and handles edge proportions (0/n, n/n, 0/0)', () => {
  const zero = wilsonCI(0, 10);
  assert.equal(zero.rate, 0);
  assert.equal(zero.low, 0);
  assert.ok(zero.high > 0.25 && zero.high < 0.30, `Expected ~0.278 upper bound for 0/10, got ${zero.high}`);

  const full = wilsonCI(10, 10);
  assert.equal(full.rate, 1);
  assert.equal(full.high, 1);
  assert.ok(full.low > 0.70 && full.low < 0.75, `Expected ~0.722 lower bound for 10/10, got ${full.low}`);

  const nineteen = wilsonCI(19, 20);
  assert.ok(Math.abs(nineteen.rate - 0.95) < 1e-9);
  assert.ok(nineteen.low > 0.75 && nineteen.low < 0.78);
  assert.ok(nineteen.high > 0.985 && nineteen.high <= 1);

  const empty = wilsonCI(0, 0);
  assert.equal(empty.defined, false);
});

runTest('Phase 3 computeConfusionMetrics and thresholdSweep produce 101 thresholds (0..100)', () => {
  const rows = [
    { label: 'phishing' },
    { label: 'phishing' },
    { label: 'legit' },
    { label: 'legit' }
  ];
  const results = [{ score: 80 }, { score: 20 }, { score: 40 }, { score: 5 }];
  const m = computeConfusionMetrics(rows, results, 30);
  assert.equal(m.tp, 1);
  assert.equal(m.fn, 1);
  assert.equal(m.fp, 1);
  assert.equal(m.tn, 1);
  assert.ok(Math.abs(m.accuracy.rate - 0.5) < 1e-9);
  assert.ok(Math.abs(m.precision.rate - 0.5) < 1e-9);
  assert.ok(Math.abs(m.recall.rate - 0.5) < 1e-9);
  assert.ok(Math.abs(m.fpr.rate - 0.5) < 1e-9);
  assert.ok(Math.abs(m.f1.rate - 0.5) < 1e-9);

  const sweep = thresholdSweep(rows, results, 0, 100, 1);
  assert.equal(sweep.length, 101);
  assert.equal(sweep[0].tp + sweep[0].fp, 4);
  assert.equal(sweep[100].tp + sweep[100].fp, 0);
  const csvLines = sweepToCsv(sweep).trim().split('\n');
  assert.equal(csvLines.length, 102);
});

// 9. Phase 4 calibration: logistic regression, threshold selection, scoring.js opt-in weights
const { fitLogisticRegression, selectThresholdLowFpr } = require('./calibrate.js');

runTest('Phase 4 fitLogisticRegression assigns positive weight to phishing feature and negative to legit feature', () => {
  const X = [
    [1, 0], [1, 0], [1, 0], [1, 0],
    [0, 1], [0, 1], [0, 1], [0, 1]
  ];
  const y = [1, 1, 1, 1, 0, 0, 0, 0];
  const fit = fitLogisticRegression(X, y, { epochs: 500, lr: 0.5, lambda: 0.1 });
  assert.ok(fit.weights[0] > 0.5, `Expected positive coef for phishing feature, got ${fit.weights[0]}`);
  assert.ok(fit.weights[1] < -0.5, `Expected negative coef for legit feature, got ${fit.weights[1]}`);
});

runTest('Phase 4 selectThresholdLowFpr respects FPR <= 2% target and computes borderline rate', () => {
  const rows = [
    { label: 'phishing' }, { label: 'phishing' },
    { label: 'legit' }, { label: 'legit' }, { label: 'legit' }
  ];
  const res = [{ score: 45 }, { score: 25 }, { score: 15 }, { score: 5 }, { score: 0 }];
  const sweep = thresholdSweep(rows, res, 0, 100, 1);
  const sel = selectThresholdLowFpr(sweep, rows, res.map((r) => r.score), 0.02);
  assert.equal(sel.achievedTarget, true);
  assert.ok(sel.metrics.fpr.rate <= 0.02);
  assert.ok(sel.threshold >= 16 && sel.threshold <= 25);
  assert.equal(sel.total, 5);
  assert.ok(sel.borderlineRate >= 0 && sel.borderlineRate <= 1);
});

runTest('Phase 4 scoring.js analyse supports opt-in calibratedRules while preserving hand-picked defaults', () => {
  const msg = 'Urgent KYC update at https://evil-bank.xyz';
  const defRes = engine.analyse(msg);
  assert.equal(defRes.calibrated, false);
  assert.equal(defRes.threshold, 30);

  const calRes = engine.analyse(msg, {
    calibratedRules: {
      trainedOnCount: 50,
      threshold: 25,
      weights: { urgency: 10, kyc: 10, riskyTld: 20 }
    }
  });
  assert.equal(calRes.calibrated, true);
  assert.equal(calRes.calibratedOn, 50);
  assert.equal(calRes.threshold, 25);
  assert.ok(calRes.findings.some((f) => f.id === 'urgency' && f.points === 10 && f.defaultPoints === 15));
  assert.equal(engine.analyse(msg).score, defRes.score, 'Default analyse() must remain unmodified');
});

// 10. Phase 5: brands.json registry (>= 20 Indian brands), per-brand tests, feature flags, localisation stubs
runTest('Phase 5 brands.json loads cleanly, includes >= 20 Indian brands, and syncs with data.js', () => {
  const raw = JSON.parse(fs.readFileSync(path.join(ROOT, 'brands.json'), 'utf8'));
  assert.ok(Array.isArray(raw) && raw.length >= 21);
  const indianCount = raw.filter((b) => b.category !== 'education_custom').length;
  assert.ok(indianCount >= 20, `Expected >= 20 Indian brands, got ${indianCount}`);
  assert.deepEqual(Array.from(engine.BRANDS, (b) => b.id), raw.map((b) => b.id));
});

const brandsList = JSON.parse(fs.readFileSync(path.join(ROOT, 'brands.json'), 'utf8'));
brandsList.forEach((brand) => {
  runTest(`Phase 5 brand coverage (${brand.id}): trusted, subdomain, lookalike/homoglyph, mismatch`, () => {
    const primaryDomain = brand.domains[0];
    const primaryKeyword = brand.keywords[0];
    const primaryMention = brand.mentions.find((m) => m.indexOf('.') === -1) || brand.mentions[0];

    // 1. Trusted domain (or exact trusted host such as pay.google.com)
    const trustedUrl = `https://${primaryDomain}/portal`;
    const uTrusted = engine.analyseUrl(trustedUrl);
    assert.ok(uTrusted.findings.some((f) => f.id === 'trusted'), `Expected trusted on ${trustedUrl}`);

    // 2. Subdomain spoofing
    const subSpoofUrl = `https://${primaryDomain}.verify-user.xyz/login`;
    const uSub = engine.analyseUrl(subSpoofUrl);
    assert.ok(uSub.findings.some((f) => f.id === 'brandSubdomain'), `Expected brandSubdomain on ${subSpoofUrl}`);

    // 3. Look-alike / Cyrillic homoglyph on first character ('a'/'e'/'o'/'p'/'c' or hyphenated spoof)
    const lookalikeHost = /\u0430|[aeopcyxikmhbt]/.test(primaryKeyword)
      ? `${primaryKeyword.replace('a', '\u0430').replace('e', '\u0435').replace('o', '\u043e').replace('p', '\u0440').replace('c', '\u0441')}-secure.com`
      : `${primaryKeyword}-verify.xyz`;
    const uLook = engine.analyseUrl(`https://${lookalikeHost}/auth`);
    assert.ok(uLook.findings.some((f) => f.id === 'brandLookalike'), `Expected brandLookalike on ${lookalikeHost}`);

    // 4. Message brand mismatch
    const mismatchMsg = `Notice from ${primaryMention}: review details at https://unrelated-site.example/check`;
    const mRes = engine.analyse(mismatchMsg);
    assert.ok(mRes.findings.some((f) => f.id === 'brandMismatch'), `Expected brandMismatch for "${mismatchMsg}"`);
  });
});

runTest('Phase 5 dictionary word guard prevents false Delhivery lookalike on generic "delivery" domain', () => {
  const generic = engine.analyseUrl('https://food-delivery.example/track');
  assert.equal(generic.findings.some((f) => f.id === 'brandLookalike'), false);
});

runTest('Phase 5 feature flags: keywordStuffing & vishing remain OFF by default and fire when enabled', () => {
  const stuffMsg = 'Open https://account-alert.support/validate or https://parcel-status.icu/pay';
  const defStuff = engine.analyse(stuffMsg);
  assert.equal(defStuff.findings.some((f) => f.id === 'keywordStuffing'), false);
  const flagStuff = engine.analyse(stuffMsg, { flags: { keywordStuffing: true } });
  assert.ok(flagStuff.findings.some((f) => f.id === 'keywordStuffing'));

  // Trusted brand host must not be penalized as keywordStuffing
  const trustedCheck = engine.analyseUrl('https://netbanking.hdfcbank.com/login', { flags: { keywordStuffing: true } });
  assert.equal(trustedCheck.findings.some((f) => f.id === 'keywordStuffing'), false);

  const vishMsg = 'Your electricity supply will be disconnected tonight. Call 9876543210 immediately.';
  const defVish = engine.analyse(vishMsg);
  assert.equal(defVish.findings.some((f) => f.id === 'vishing'), false);
  const flagVish = engine.analyse(vishMsg, { flags: { vishing: true } });
  assert.ok(flagVish.findings.some((f) => f.id === 'vishing'));

  // Toll-free helpline or non-threat message must not trigger vishing
  const benignPhone = engine.analyse('Your appointment is confirmed. Call 9876543210 to reschedule.', { flags: { vishing: true } });
  assert.equal(benignPhone.findings.some((f) => f.id === 'vishing'), false);
});

runTest('Phase 5 localisation lexicon structure has active en/hinglish and empty hi_deva/ta stubs', () => {
  assert.equal(engine.CUE_LOCALES.en.status, 'active');
  assert.equal(engine.CUE_LOCALES.hinglish.status, 'active');
  assert.equal(engine.CUE_LOCALES.hi_deva.status, 'stub');
  assert.equal(engine.CUE_LOCALES.ta.status, 'stub');
  Object.values(engine.CUE_LOCALES.hi_deva.categories).forEach((arr) => assert.equal(arr.length, 0));
  Object.values(engine.CUE_LOCALES.ta.categories).forEach((arr) => assert.equal(arr.length, 0));
});

console.log(`\nUnit tests complete: ${passed} passed, ${failed} failed (total ${passed + failed})`);
if (failed > 0) process.exit(1);
