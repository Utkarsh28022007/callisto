/**
 * PhishLens Brand Impersonation & Look-Alike Detection
 * Detects trusted domains, subdomain spoofing, homoglyph/Levenshtein look-alikes, and brand mismatch.
 */
(function (root) {
  'use strict';

  var ns = root.PhishLens = root.PhishLens || {};

  // Lazy accessor so CommonJS tests work even if modules load in any order
  function getBrands(overrideBrands) {
    if (Array.isArray(overrideBrands)) return overrideBrands;
    if (ns.BRANDS) return ns.BRANDS;
    if (typeof require === 'function') {
      return require('./data.js').BRANDS;
    }
    return [];
  }

  function getRegisteredDomainFn() {
    if (ns.registeredDomain) return ns.registeredDomain;
    if (typeof require === 'function') {
      return require('./urlParser.js').registeredDomain;
    }
    return function (h) { return h; };
  }

  var CONFUSABLE_MAP = {
    // Cyrillic look-alikes
    '\u0430': 'a', '\u0435': 'e', '\u043e': 'o', '\u0440': 'p',
    '\u0441': 'c', '\u0443': 'y', '\u0445': 'x', '\u0456': 'i',
    '\u0458': 'j', '\u0455': 's', '\u043a': 'k', '\u043c': 'm',
    '\u0442': 't', '\u043d': 'h', '\u0432': 'b',
    // Greek look-alikes
    '\u03b1': 'a', '\u03b5': 'e', '\u03bf': 'o', '\u03c1': 'p',
    '\u03c2': 'c', '\u03c5': 'y', '\u03c7': 'x', '\u03b9': 'i',
    '\u03ba': 'k', '\u03bd': 'v', '\u03c4': 't'
  };

  /**
   * Normalise visual look-alike characters (homoglyphs, 0->o, 1->l, 3->e, 5->s, rn->m, vv->w),
   * then strip hyphens and remaining digits.
   */
  function normaliseLookalike(input) {
    if (!input) return '';
    var lower = input.toLowerCase();
    var mapped = '';
    for (var i = 0; i < lower.length; i++) {
      var ch = lower.charAt(i);
      mapped += CONFUSABLE_MAP[ch] || ch;
    }
    return mapped
      .replace(/0/g, 'o')
      .replace(/1/g, 'l')
      .replace(/3/g, 'e')
      .replace(/5/g, 's')
      .replace(/rn/g, 'm')
      .replace(/vv/g, 'w')
      .replace(/[-\d]/g, '');
  }

  /**
   * Standard Levenshtein edit distance between two strings.
   */
  function levenshtein(a, b) {
    if (a === b) return 0;
    if (!a.length) return b.length;
    if (!b.length) return a.length;

    var prev = [];
    var curr = [];
    for (var j = 0; j <= b.length; j++) prev[j] = j;

    for (var i = 1; i <= a.length; i++) {
      curr[0] = i;
      for (var k = 1; k <= b.length; k++) {
        var cost = a.charAt(i - 1) === b.charAt(k - 1) ? 0 : 1;
        curr[k] = Math.min(
          curr[k - 1] + 1,
          prev[k] + 1,
          prev[k - 1] + cost
        );
      }
      var tmp = prev;
      prev = curr;
      curr = tmp;
    }
    return prev[b.length];
  }

  /**
   * Extract the primary label of a registered domain (e.g. "amaz0n-delivery" from "amaz0n-delivery.com",
   * or "youruni" from "youruni.ac.in").
   */
  function getRegLabel(reg) {
    if (!reg) return '';
    var parts = reg.split('.');
    if (parts.length <= 1) return reg;
    var multiPart = /^(?:co|ac|gov|org|net|nic)\.[a-z]{2}$|^(?:co\.uk|com\.au)$/;
    var lastTwo = parts.slice(-2).join('.');
    if (multiPart.test(lastTwo) && parts.length >= 3) {
      return parts.slice(0, -2).join('.');
    }
    return parts.slice(0, -1).join('.');
  }

  function hasNonAscii(str) {
    return /[^\x00-\x7F]/.test(str || '');
  }

  function matchesKeywordTokenOrFuzzy(rawLabel, keyword) {
    var tokens = rawLabel.split(/[.-]/).filter(Boolean);
    var normFull = normaliseLookalike(rawLabel);

    if (keyword.length <= 3) {
      // Short brands like "sbi" require exact token match after normalisation (or digit/confusable variant)
      for (var i = 0; i < tokens.length; i++) {
        var normTok = normaliseLookalike(tokens[i]);
        if (normTok === keyword) return { matched: true, dist: 0 };
        var altTok = tokens[i].toLowerCase().replace(/1/g, 'i').replace(/5/g, 's').replace(/0/g, 'o');
        if (altTok === keyword) return { matched: true, dist: 0 };
      }
      return { matched: false, dist: Infinity };
    }

    if (normFull.indexOf(keyword) !== -1) {
      return { matched: true, dist: 0 };
    }

    for (var j = 0; j < tokens.length; j++) {
      var tokNorm = normaliseLookalike(tokens[j]);
      if (!tokNorm || tokNorm.length < 3) continue;
      if (tokNorm.indexOf(keyword) !== -1) {
        return { matched: true, dist: 0 };
      }
      // Guard common English dictionary words from false fuzzy collisions (e.g. "delivery" vs "delhivery")
      if (tokNorm === 'delivery' && keyword === 'delhivery') continue;
      var dist = levenshtein(tokNorm, keyword);
      var maxDist = keyword.length >= 5 ? 2 : 1;
      if (dist >= 1 && dist <= maxDist && Math.abs(tokNorm.length - keyword.length) <= maxDist) {
        return { matched: true, dist: dist };
      }
    }
    return { matched: false, dist: Infinity };
  }

  /**
   * Check a parsed URL object for trusted brand domain, subdomain spoofing, or look-alike domain.
   * Mutates/augments urlObj with brandMatch metadata and returns newly discovered brand findings.
   */
  function checkUrlBrand(urlObj, options) {
    if (!urlObj || !urlObj.reg) return [];

    var brands = getBrands(options && options.brands);
    var regDomainFn = getRegisteredDomainFn();
    var findings = [];
    var reg = urlObj.reg;
    var rawHost = urlObj.rawHost || urlObj.host || '';
    var asciiClean = !hasNonAscii(rawHost) && urlObj.host.indexOf('xn--') === -1;

    // 1. Exact trusted registered-domain or exact trusted-host match (e.g. pay.google.com)
    if (asciiClean) {
      for (var i = 0; i < brands.length; i++) {
        var b = brands[i];
        if (b.domains.indexOf(reg) !== -1 || b.domains.indexOf(urlObj.host) !== -1) {
          urlObj.trustedBrandId = b.id;
          urlObj.trustedBrandName = b.name;
          findings.push({
            id: 'trusted',
            points: -20,
            reason: 'Verified official domain for ' + b.name + ' (' + (b.domains.indexOf(urlObj.host) !== -1 ? urlObj.host : reg) + ').'
          });
          return findings;
        }
      }
    }

    // Derive raw subdomains & raw registered domain label when rawHost has non-ASCII homoglyphs
    var rawReg = regDomainFn(rawHost);
    var rawSubs = '';
    if (rawHost.length > rawReg.length && rawHost.slice(-rawReg.length) === rawReg) {
      rawSubs = rawHost.slice(0, rawHost.length - rawReg.length - 1);
    }

    // 2. Brand keyword inside subdomain (but registered domain is NOT trusted)
    var subMatchedBrand = null;
    if (rawSubs) {
      for (var s = 0; s < brands.length; s++) {
        var sb = brands[s];
        for (var sk = 0; sk < sb.keywords.length; sk++) {
          var subHit = matchesKeywordTokenOrFuzzy(rawSubs, sb.keywords[sk]);
          if (subHit.matched) {
            subMatchedBrand = sb;
            break;
          }
        }
        if (subMatchedBrand) break;
      }
    }

    if (subMatchedBrand) {
      findings.push({
        id: 'brandSubdomain',
        points: 30,
        reason: 'Places "' + subMatchedBrand.name + '" in the subdomain while the real owner is ' + reg + '.'
      });
      urlObj.brandComparison = {
        type: 'brandSubdomain',
        brandName: subMatchedBrand.name,
        looksLike: subMatchedBrand.domains[0],
        fakeSegment: rawSubs,
        actually: reg
      };
    }

    // 3. Brand keyword or Levenshtein 1-2 look-alike in registered-domain label
    var regLabel = getRegLabel(rawReg);
    var lookalikeBrand = null;
    if (regLabel) {
      for (var l = 0; l < brands.length; l++) {
        var lb = brands[l];
        for (var lk = 0; lk < lb.keywords.length; lk++) {
          var hit = matchesKeywordTokenOrFuzzy(regLabel, lb.keywords[lk]);
          if (hit.matched) {
            lookalikeBrand = lb;
            break;
          }
        }
        if (lookalikeBrand) break;
      }
    }

    if (lookalikeBrand) {
      findings.push({
        id: 'brandLookalike',
        points: 30,
        reason: 'Domain "' + rawReg + '" looks like "' + lookalikeBrand.domains[0] + '" (' + lookalikeBrand.name + ') but is not genuine.'
      });
      if (!urlObj.brandComparison) {
        urlObj.brandComparison = {
          type: 'brandLookalike',
          brandName: lookalikeBrand.name,
          looksLike: lookalikeBrand.domains[0],
          fakeSegment: rawReg,
          actually: rawReg
        };
      }
    }

    return findings;
  }

  /**
   * Scan message text outside URL spans for mentioned brands.
   */
  function findBrandMentions(text, urlSpans, options) {
    if (!text) return [];
    var brands = getBrands(options && options.brands);
    var masked = text;

    // Blank out URL character spans to preserve original indices
    if (urlSpans && urlSpans.length) {
      var chars = text.split('');
      urlSpans.forEach(function (u) {
        for (var i = u.start; i < u.end && i < chars.length; i++) {
          chars[i] = ' ';
        }
      });
      masked = chars.join('');
    }

    var mentions = [];
    brands.forEach(function (brand) {
      brand.mentions.forEach(function (term) {
        var escaped = term.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
        var re = new RegExp('\\b' + escaped + '\\b', 'gi');
        var m;
        while ((m = re.exec(masked)) !== null) {
          mentions.push({
            brandId: brand.id,
            brandName: brand.name,
            domains: brand.domains,
            text: text.slice(m.index, m.index + m[0].length),
            start: m.index,
            end: m.index + m[0].length,
            category: 'brand'
          });
        }
      });
    });

    // Deduplicate overlapping mention spans (keep longest)
    mentions.sort(function (a, b) {
      return a.start - b.start || (b.end - b.start) - (a.end - a.start);
    });
    var deduped = [];
    mentions.forEach(function (item) {
      var overlaps = deduped.some(function (prev) {
        return item.start < prev.end && item.end > prev.start;
      });
      if (!overlaps) deduped.push(item);
    });
    return deduped;
  }

  /**
   * Detect brand mismatch: message names a brand and includes links, none going to that brand's real domain.
   */
  function checkBrandMismatch(mentions, parsedUrls) {
    if (!mentions || !mentions.length || !parsedUrls || !parsedUrls.length) return null;

    var mismatchedNames = [];
    var matchedSpans = [];
    var seenBrand = {};

    mentions.forEach(function (m) {
      if (seenBrand[m.brandId]) {
        if (seenBrand[m.brandId].mismatch) matchedSpans.push(m);
        return;
      }
      var hasTrustedUrl = parsedUrls.some(function (u) {
        return u.trustedBrandId === m.brandId;
      });
      seenBrand[m.brandId] = { mismatch: !hasTrustedUrl };
      if (!hasTrustedUrl) {
        mismatchedNames.push(m.brandName);
        matchedSpans.push(m);
      }
    });

    if (!mismatchedNames.length) return null;

    return {
      id: 'brandMismatch',
      points: 20,
      reason: 'Message mentions ' + mismatchedNames.join(', ') + ' but no link goes to its official domain.',
      matches: matchedSpans
    };
  }

  ns.normaliseLookalike = normaliseLookalike;
  ns.levenshtein = levenshtein;
  ns.checkUrlBrand = checkUrlBrand;
  ns.findBrandMentions = findBrandMentions;
  ns.checkBrandMismatch = checkBrandMismatch;

  if (typeof module !== 'undefined' && module.exports) {
    module.exports = {
      normaliseLookalike: normaliseLookalike,
      levenshtein: levenshtein,
      checkUrlBrand: checkUrlBrand,
      findBrandMentions: findBrandMentions,
      checkBrandMismatch: checkBrandMismatch
    };
  }
})(typeof globalThis !== 'undefined' ? globalThis : window);
