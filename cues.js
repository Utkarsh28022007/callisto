/**
 * PhishLens Message Wording Cue Scanner
 * Strips genuine OTP safety-warning sentences before scanning 9 phishing cue categories.
 */
(function (root) {
  'use strict';

  var ns = root.PhishLens = root.PhishLens || {};

  var SAFETY_WARNING_PATTERNS = [
    /\b(?:do\s+not|don['’]?t|never|please\s+do\s+not|pls\s+don['’]?t)\s+(?:ever\s+)?(?:share|disclose|reveal|give|tell|forward|send)\b[^.!?\n]*/gi,
    /\b(?:we|bank|staff|employees|officials?|representatives?)\s+(?:will\s+)?never\s+ask\s+(?:you\s+)?(?:for|to\s+share)\b[^.!?\n]*/gi
  ];

  var CUE_RULES = [
    {
      id: 'cred',
      points: 25,
      category: 'cred',
      reason: 'Asks you to share, enter, or confirm sensitive credentials (OTP, PIN, CVV, password, or banking details).',
      patterns: [
        /\b(?:share|enter|confirm|verify|submit|provide|send|give|type|update|re-?enter|reply(?:\s+with)?|disclose)\b[^.!?\n]{0,45}\b(?:otp|one[- ]time\s+password|pin|m-?pin|atm\s*pin|cvv|cvc|password|passcode|card\s+details|debit\s+card|credit\s+card|net\s*banking|banking\s+details)\b/gi,
        /\b(?:otp|pin|cvv|password|card\s+details|banking\s+details|net\s*banking)\b[^.!?\n]{0,30}\b(?:required|needed|to\s+verify|to\s+confirm|to\s+update)\b/gi
      ]
    },
    {
      id: 'kyc',
      points: 15,
      category: 'urgency',
      reason: 'Pressures you about KYC, PAN, or Aadhaar verification.',
      patterns: [
        /\b(?:e-?kyc|re-?kyc|kyc|know\s+your\s+customer)\b/gi,
        /\b(?:pan|aadhaar|aadhar)\s+(?:card\s+)?(?:(?:is|has)\s+)?(?:update|link|verification|verify|pending|expir(?:e|ed|es|ing))\b/gi
      ]
    },
    {
      id: 'urgency',
      points: 15,
      category: 'urgency',
      reason: 'Uses artificial urgency or time pressure to make you act quickly.',
      patterns: [
        /\b(?:within\s+24\s+(?:hours?|hrs?)|within\s+\d+\s+(?:hours?|hrs?)|immediately|urgent(?:ly)?|final\s+notice|act\s+now|suspend(?:ed|ing)?|suspension|block(?:ed|ing)|expir(?:e|es|ed|ing)\s+today|tonight|last\s+warning|right\s+now)\b/gi
      ]
    },
    {
      id: 'threat',
      points: 12,
      category: 'urgency',
      reason: 'Threatens account closure, disconnection, penalties, or legal trouble.',
      patterns: [
        /\b(?:legal\s+action|police|arrest|warrant|account\s+closure|account\s+will\s+be\s+(?:closed|blocked|suspended|deactivated|frozen|terminated|restricted)|will\s+be\s+(?:disconnected|cut|terminated|deactivated|frozen)|electricity(?:\s+power)?\s+will\s+be\s+cut|penalt(?:y|ies)|court\s+notice|permanent(?:ly)?\s+(?:block(?:ed|ing)?|suspend(?:ed|ing)?|deactivat(?:ed|ing)?|clos(?:ed)?))\b/gi
      ]
    },
    {
      id: 'reward',
      points: 12,
      category: 'reward',
      reason: 'Promises an unexpected prize, cashback, gift, scholarship, or refund.',
      patterns: [
        /\b(?:you(?:\s+have|'ve)\s+won|congratulations|lucky\s+draw|cashback|gifts?|prizes?|claim|refunds?)\b/gi
      ]
    },
    {
      id: 'payment',
      points: 10,
      category: 'reward',
      reason: 'Requests a small rupee fee (e.g. redelivery, customs, or handling charge).',
      patterns: [
        /\b(?:fees?|charge|charges|redelivery|customs|handling|processing|registration|clearance)\b[^.!?\n]{0,30}(?:\b(?:rs\.?|inr)|₹)\s*\d{1,5}(?:[.,]\d{1,2})?|(?:\b(?:rs\.?|inr)|₹)\s*\d{1,5}(?:[.,]\d{1,2})?[^.!?\n]{0,30}\b(?:fees?|charge|charges|redelivery|customs|handling|processing|registration|clearance)\b/gi
      ]
    },
    {
      id: 'greeting',
      points: 6,
      category: 'other',
      reason: 'Uses a generic greeting ("Dear customer/user") common in mass phishing blasts.',
      patterns: [
        /\bdear\s+(?:valued\s+)?(?:customer|user|member|client|account\s*holder|subscriber|consumer)\b/gi
      ]
    },
    {
      id: 'cta',
      points: 8,
      category: 'urgency',
      reason: 'Pushes an immediate action ("click here", "tap the link", or "call now").',
      patterns: [
        /\b(?:click\s+here|tap\s+(?:(?:the|this)\s+)?link|call\s+now|click\s+(?:(?:the|this)\s+)?link|tap\s+here|open\s+(?:(?:the|this)\s+)?link)\b/gi
      ]
    },
    {
      id: 'hinglish',
      points: 15,
      category: 'urgency',
      reason: 'Contains urgent Hinglish panic cues ("aapka account band", "turant", "jaldi", "khata band").',
      patterns: [
        /\b(?:aapka\s+account\s+band|aapka\s+khata\s+band|khata\s+band|turant|jaldi|band\s+ho\s+jayega|band\s+kar\s+diya)\b/gi
      ]
    }
  ];

  /**
   * Mask character ranges with spaces so remaining text preserves exact character offsets.
   */
  function blankRanges(text, ranges) {
    var chars = text.split('');
    ranges.forEach(function (r) {
      for (var i = r.start; i < r.end && i < chars.length; i++) {
        chars[i] = ' ';
      }
    });
    return chars.join('');
  }

  /**
   * Strip safety-warning sentences and URL spans prior to message cue detection.
   */
  function stripSafetyAndUrls(text, urlSpans) {
    var ranges = (urlSpans || []).slice();
    SAFETY_WARNING_PATTERNS.forEach(function (re) {
      var copy = new RegExp(re.source, re.flags);
      var m;
      while ((m = copy.exec(text)) !== null) {
        ranges.push({ start: m.index, end: m.index + m[0].length });
      }
    });
    return blankRanges(text, ranges);
  }

  var VISHING_MOBILE_RE = /(?:^|[^\d])((?:\+?91[\s-]?)?[6-9]\d{4}[\s-]?\d{5})(?!\d)/g;
  var VISHING_THREAT_RE = /\b(?:disconnect(?:ed|ion)?|power\s+cut|cut\s+off|suspend(?:ed|ing)?|suspension|block(?:ed|ing)?|deactivat(?:ed|ing|e|ion)|terminat(?:ed|ing|e|ion)|freeze|frozen|legal\s+action|arrest|warrant|police|penalt(?:y|ies)|unpaid\s+bill)\b/gi;

  var CUE_LOCALES = {
    en: {
      code: 'en',
      name: 'English',
      status: 'active',
      ruleIds: ['cred', 'kyc', 'urgency', 'threat', 'reward', 'payment', 'greeting', 'cta']
    },
    hinglish: {
      code: 'hinglish',
      name: 'Hinglish (Romanized Hindi)',
      status: 'active',
      ruleIds: ['hinglish']
    },
    hi_deva: {
      code: 'hi_deva',
      name: 'Hindi (Devanagari)',
      status: 'stub',
      note: 'Lexicon structure reserved for verified Devanagari phishing phrases (none added without corpus justification).',
      categories: { cred: [], kyc: [], urgency: [], threat: [], reward: [], payment: [], greeting: [], cta: [] }
    },
    ta: {
      code: 'ta',
      name: 'Tamil',
      status: 'stub',
      note: 'Lexicon structure reserved for verified Tamil phishing phrases (none added without corpus justification).',
      categories: { cred: [], kyc: [], urgency: [], threat: [], reward: [], payment: [], greeting: [], cta: [] }
    }
  };

  function getCueLocale(code) {
    return CUE_LOCALES[code] || null;
  }

  /**
   * Scan message text for wording cues. Each category counts once and preserves match spans.
   */
  function scanCues(text, urlSpans, options) {
    if (!text || typeof text !== 'string') return [];
    var opts = options || {};
    var flags = opts.flags || {};
    var scannable = stripSafetyAndUrls(text, urlSpans);
    var findings = [];

    CUE_RULES.forEach(function (rule) {
      var matches = [];
      rule.patterns.forEach(function (pat) {
        var re = new RegExp(pat.source, pat.flags);
        var m;
        while ((m = re.exec(scannable)) !== null) {
          matches.push({
            text: text.slice(m.index, m.index + m[0].length),
            start: m.index,
            end: m.index + m[0].length,
            category: rule.category,
            ruleId: rule.id,
            reason: rule.reason
          });
        }
      });

      if (matches.length > 0) {
        // Deduplicate overlapping matches inside same cue category
        matches.sort(function (a, b) { return a.start - b.start; });
        var unique = [];
        matches.forEach(function (item) {
          var overlaps = unique.some(function (prev) {
            return item.start < prev.end && item.end > prev.start;
          });
          if (!overlaps) unique.push(item);
        });

        findings.push({
          id: rule.id,
          points: rule.points,
          reason: rule.reason,
          category: rule.category,
          matches: unique
        });
      }
    });

    // Feature-flagged experimental check: vishing (10-digit mobile number + disconnection/threat)
    if (flags.vishing) {
      var phoneMatches = [];
      var threatMatches = [];
      var pm;
      var pmRe = new RegExp(VISHING_MOBILE_RE.source, VISHING_MOBILE_RE.flags);
      while ((pm = pmRe.exec(scannable)) !== null) {
        var digitsOffset = pm[0].length - pm[1].length;
        var pStart = pm.index + digitsOffset;
        phoneMatches.push({
          text: text.slice(pStart, pStart + pm[1].length),
          start: pStart,
          end: pStart + pm[1].length,
          category: 'threat',
          ruleId: 'vishing',
          reason: 'Pairs an unverified 10-digit mobile callback number with disconnection or threat wording (vishing pattern).'
        });
      }
      if (phoneMatches.length > 0) {
        var tm;
        var tmRe = new RegExp(VISHING_THREAT_RE.source, VISHING_THREAT_RE.flags);
        while ((tm = tmRe.exec(scannable)) !== null) {
          threatMatches.push({
            text: text.slice(tm.index, tm.index + tm[0].length),
            start: tm.index,
            end: tm.index + tm[0].length,
            category: 'threat',
            ruleId: 'vishing',
            reason: 'Pairs an unverified 10-digit mobile callback number with disconnection or threat wording (vishing pattern).'
          });
        }
      }
      if (phoneMatches.length > 0 && threatMatches.length > 0) {
        findings.push({
          id: 'vishing',
          points: 15,
          reason: 'Pairs an unverified 10-digit mobile callback number with disconnection or threat wording (vishing pattern).',
          category: 'threat',
          matches: phoneMatches.concat(threatMatches).slice(0, 4)
        });
      }
    }

    return findings;
  }

  ns.scanCues = scanCues;
  ns.stripSafetyAndUrls = stripSafetyAndUrls;
  ns.CUE_LOCALES = CUE_LOCALES;
  ns.getCueLocale = getCueLocale;

  if (typeof module !== 'undefined' && module.exports) {
    module.exports = {
      scanCues: scanCues,
      stripSafetyAndUrls: stripSafetyAndUrls,
      CUE_LOCALES: CUE_LOCALES,
      getCueLocale: getCueLocale
    };
  }
})(typeof globalThis !== 'undefined' ? globalThis : window);
