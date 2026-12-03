/**
 * PhishLens Scoring Pipeline
 * Combines URL checks, brand impersonation checks, and message cues with combos and safe credits.
 */
(function (root) {
  'use strict';

  var ns = root.PhishLens = root.PhishLens || {};

  function getEngineModules() {
    if (ns.extractUrls && ns.analyseUrl && ns.findBrandMentions && ns.checkBrandMismatch && ns.scanCues) {
      return ns;
    }
    if (typeof require === 'function') {
      require('./data.js');
      require('./urlParser.js');
      require('./brandMatch.js');
      require('./cues.js');
    }
    return ns;
  }

  var activeCalibratedRules = null;
  var activeFeatureFlags = { keywordStuffing: false, vishing: false };

  /**
   * Optionally configure calibrated weights (opt-in; defaults remain unchanged).
   */
  function setCalibratedRules(cfg) {
    activeCalibratedRules = cfg || null;
  }

  function getCalibratedRules() {
    return activeCalibratedRules;
  }

  function setFeatureFlags(flags) {
    activeFeatureFlags = Object.assign({ keywordStuffing: false, vishing: false }, flags || {});
    return activeFeatureFlags;
  }

  function getFeatureFlags() {
    return Object.assign({}, activeFeatureFlags);
  }

  /**
   * Determine risk level and colour token from clamped score (0-100).
   */
  function getRiskLevel(score, threshold) {
    var suspCut = typeof threshold === 'number' && !isNaN(threshold) ? threshold : 30;
    var highCut = Math.min(90, Math.max(60, suspCut + 30));
    if (score >= highCut) return { level: 'High risk', levelColor: 'red' };
    if (score >= suspCut) return { level: 'Suspicious', levelColor: 'amber' };
    return { level: 'Low', levelColor: 'green' };
  }

  /**
   * Deduplicate findings by rule id, keeping the highest point contribution per id.
   */
  function deduplicateFindings(rawFindings) {
    var byId = {};
    rawFindings.forEach(function (item) {
      var existing = byId[item.id];
      if (!existing) {
        byId[item.id] = {
          id: item.id,
          points: item.points,
          reason: item.reason,
          category: item.category || null,
          matches: item.matches ? item.matches.slice() : undefined
        };
      } else {
        if (item.points > existing.points) {
          existing.points = item.points;
          existing.reason = item.reason;
        }
        if (item.matches && item.matches.length) {
          existing.matches = (existing.matches || []).concat(item.matches);
        }
      }
    });
    return byId;
  }

  /**
   * Compute combo bonuses and safe credits on top of unique findings.
   */
  function computeAdjustments(byId, urls) {
    var adjustments = [];
    var hasUrl = urls.length > 0;
    var hasUrgency = !!byId.urgency;
    var hasCred = !!byId.cred;
    var hasMismatch = !!byId.brandMismatch;
    var hasLookalikeOrSub = !!(byId.brandLookalike || byId.brandSubdomain);
    var hasShortener = !!byId.shortener;
    var hasPressure = !!(byId.urgency || byId.threat || byId.kyc || byId.hinglish);

    if (hasUrgency && hasCred && hasUrl) {
      adjustments.push({
        id: 'comboUrgencyCredLink',
        points: 10,
        reason: 'High-risk combo: combines urgency, credential request, and a clickable link.',
        isCombo: true
      });
    }

    if (hasMismatch && hasLookalikeOrSub) {
      adjustments.push({
        id: 'comboBrandDeception',
        points: 10,
        reason: 'High-risk combo: brand mismatch paired with a look-alike or subdomain spoof link.',
        isCombo: true
      });
    }

    if (hasShortener && hasPressure) {
      adjustments.push({
        id: 'comboShortenerPressure',
        points: 5,
        reason: 'Risk combo: shortened URL combined with pressure wording.',
        isCombo: true
      });
    }

    if (!hasUrl && !hasCred) {
      adjustments.push({
        id: 'safeNoLinkNoCred',
        points: -10,
        reason: 'Safe context credit: no links and no request for OTP, PIN, or passwords.',
        isSafeCredit: true
      });
    }

    return adjustments;
  }

  /**
   * Run full offline analysis pipeline on pasted message/link text.
   * Accepts optional { weights, calibratedRules, threshold, useCalibrated } keeping
   * original hand-picked weights and threshold=30 as the default.
   */
  function analyse(text, options) {
    var engine = getEngineModules();
    var opts = options || {};
    var source = typeof text === 'string' ? text : '';
    var calCfg = opts.calibratedRules || (opts.useCalibrated ? activeCalibratedRules : null);
    var overrideWeights = opts.weights || (calCfg && calCfg.weights) || null;
    var activeThreshold = typeof opts.threshold === 'number'
      ? opts.threshold
      : (calCfg && typeof calCfg.threshold === 'number' ? calCfg.threshold : 30);
    var calibratedOn = (calCfg && typeof calCfg.trainedOnCount === 'number')
      ? calCfg.trainedOnCount
      : (typeof opts.calibratedOn === 'number' ? opts.calibratedOn : null);

    var urlSpans = engine.extractUrls(source);
    var activeFlags = Object.assign({}, activeFeatureFlags, opts.flags || {});
    var urls = [];
    var seenRawUrl = {};

    urlSpans.forEach(function (span) {
      var parsed = engine.analyseUrl(span.raw, { flags: activeFlags, brands: opts.brands });
      if (!parsed) return;
      parsed.span = { start: span.start, end: span.end };
      if (!seenRawUrl[parsed.raw]) {
        seenRawUrl[parsed.raw] = true;
        urls.push(parsed);
      }
    });

    var brandMentions = engine.findBrandMentions(source, urlSpans, { brands: opts.brands });
    var brandMismatchFinding = engine.checkBrandMismatch(brandMentions, urls);
    var cueFindings = engine.scanCues(source, urlSpans, { flags: activeFlags });

    var rawFindings = [];
    urls.forEach(function (u) {
      u.findings.forEach(function (f) {
        rawFindings.push(f);
      });
    });
    if (brandMismatchFinding) {
      rawFindings.push(brandMismatchFinding);
    }
    cueFindings.forEach(function (f) {
      rawFindings.push(f);
    });

    var byId = deduplicateFindings(rawFindings);
    var adjustments = computeAdjustments(byId, urls);

    var findings = Object.keys(byId).map(function (k) {
      var entry = byId[k];
      if (!entry.matches) delete entry.matches;
      return entry;
    }).concat(adjustments);

    if (overrideWeights) {
      findings.forEach(function (f) {
        if (Object.prototype.hasOwnProperty.call(overrideWeights, f.id)) {
          f.defaultPoints = f.points;
          f.points = Math.round(Number(overrideWeights[f.id]));
        }
      });
    }

    var total = findings.reduce(function (acc, f) {
      return acc + f.points;
    }, 0);
    var score = Math.max(0, Math.min(100, total));
    var levelInfo = getRiskLevel(score, activeThreshold);

    findings.sort(function (a, b) {
      var diff = Math.abs(b.points) - Math.abs(a.points);
      if (diff !== 0) return diff;
      if (b.points !== a.points) return b.points - a.points;
      return a.id < b.id ? -1 : a.id > b.id ? 1 : 0;
    });

    // Build non-overlapping highlights list for Phase 2 message bubble UI
    var allHighlights = [];
    cueFindings.forEach(function (cf) {
      (cf.matches || []).forEach(function (m) {
        allHighlights.push(m);
      });
    });
    brandMentions.forEach(function (bm) {
      var hasTrustedForBrand = urls.some(function (u) { return u.trustedBrandId === bm.brandId; });
      var reason = urls.length === 0
        ? 'Mentions ' + bm.brandName + ' (no link in message).'
        : hasTrustedForBrand
          ? 'Mentions ' + bm.brandName + ' (matches verified link).'
          : 'Mentions ' + bm.brandName + ', but no link goes to its official domain.';
      allHighlights.push({
        text: bm.text,
        start: bm.start,
        end: bm.end,
        category: 'brand',
        ruleId: hasTrustedForBrand ? 'trusted' : (urls.length ? 'brandMismatch' : 'brandMention'),
        reason: reason
      });
    });

    allHighlights.sort(function (a, b) {
      return a.start - b.start || (b.end - b.start) - (a.end - a.start);
    });
    var textHighlights = [];
    allHighlights.forEach(function (h) {
      var overlaps = textHighlights.some(function (prev) {
        return h.start < prev.end && h.end > prev.start;
      });
      if (!overlaps) textHighlights.push(h);
    });

    return {
      score: score,
      level: levelInfo.level,
      levelColor: levelInfo.levelColor,
      threshold: activeThreshold,
      calibrated: !!overrideWeights,
      calibratedOn: calibratedOn,
      findings: findings,
      urls: urls,
      textHighlights: textHighlights,
      brandMentions: brandMentions
    };
  }

  ns.analyse = analyse;
  ns.getRiskLevel = getRiskLevel;
  ns.setCalibratedRules = setCalibratedRules;
  ns.getCalibratedRules = getCalibratedRules;
  ns.setFeatureFlags = setFeatureFlags;
  ns.getFeatureFlags = getFeatureFlags;
  root.analyse = analyse;

  if (typeof module !== 'undefined' && module.exports) {
    module.exports = {
      analyse: analyse,
      getRiskLevel: getRiskLevel,
      setCalibratedRules: setCalibratedRules,
      getCalibratedRules: getCalibratedRules,
      setFeatureFlags: setFeatureFlags,
      getFeatureFlags: getFeatureFlags
    };
  }
})(typeof globalThis !== 'undefined' ? globalThis : window);
