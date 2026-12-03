/**
 * PhishLens URL Extraction & Static URL Inspection
 * Text-only static parsing using built-in URL API. Never fetches or opens links.
 */
(function (root) {
  'use strict';

  var MULTI_PART_SUFFIXES = {
    'co.in': true,
    'ac.in': true,
    'gov.in': true,
    'org.in': true,
    'net.in': true,
    'nic.in': true,
    'co.uk': true,
    'com.au': true
  };

  var RISKY_TLDS = {
    xyz: true, top: true, click: true, tk: true,
    icu: true, buzz: true, zip: true, gq: true,
    ml: true, cf: true, monster: true, rest: true
  };

  var SHORTENERS = {
    'bit.ly': true,
    'tinyurl.com': true,
    't.co': true,
    'rb.gy': true,
    'cutt.ly': true,
    'is.gd': true,
    'goo.gl': true,
    'shorturl.at': true,
    'tiny.cc': true
  };

  var HOST_KEYWORDS = [
    'login', 'verify', 'secure', 'update',
    'kyc', 'wallet', 'confirm', 'claim'
  ];

  var HOST_STUFFING_TOKENS = [
    'account', 'alert', 'parcel', 'status', 'secure', 'login',
    'verify', 'validation', 'kyc', 'update', 'confirm', 'wallet',
    'claim', 'refund', 'reward', 'billing', 'portal', 'support',
    'service', 'unlock', 'suspend', 'blocked', 'delivery', 'pay'
  ];

  var STUFFING_COMPOUND_RE = /(?:account-?alert|parcel-?status|secure-?login|verify-?(?:kyc|account)|kyc-?update|billing-?portal|claim-?reward|delivery-?(?:status|update)|service-?(?:alert|restriction)|alert-?support)/;

  var IPV4_RE = /^(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?:\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$/;
  var CYRILLIC_RE = /[\u0400-\u04FF]/;
  var GREEK_RE = /[\u0370-\u03FF]/;
  var NON_ASCII_RE = /[^\x00-\x7F]/;

  function isIpHost(host) {
    if (!host) return false;
    return IPV4_RE.test(host) || (host.charAt(0) === '[' && host.indexOf(':') !== -1);
  }

  /**
   * Compute registered (registrable) domain for a hostname, handling multi-part TLDs.
   */
  function registeredDomain(host) {
    if (!host || typeof host !== 'string') return '';
    var clean = host.trim().toLowerCase().replace(/\.+$/, '');
    if (!clean) return '';
    if (isIpHost(clean)) return clean;

    var parts = clean.split('.').filter(Boolean);
    if (parts.length <= 2) return parts.join('.');

    var lastTwo = parts.slice(-2).join('.');
    if (MULTI_PART_SUFFIXES[lastTwo] && parts.length >= 3) {
      return parts.slice(-3).join('.');
    }
    return lastTwo;
  }

  /**
   * Strip trailing punctuation while preserving balanced parentheses in paths.
   */
  function stripTrailingPunctuation(token) {
    var result = token;
    while (result.length > 0) {
      var last = result.charAt(result.length - 1);
      if (last === ')') {
        var opens = (result.match(/\(/g) || []).length;
        var closes = (result.match(/\)/g) || []).length;
        if (closes > opens) {
          result = result.slice(0, -1);
          continue;
        }
        break;
      }
      if (/[.,!?;:'"\]]/.test(last) && result.slice(-3) !== '[.]') {
        result = result.slice(0, -1);
        continue;
      }
      break;
    }
    return result;
  }

  /**
   * Normalise defanged URL tokens (hxxp/hxxps, [.]) before parsing.
   */
  function defangToStandard(raw) {
    return raw
      .replace(/^hxxps:\/\//i, 'https://')
      .replace(/^hxxp:\/\//i, 'http://')
      .replace(/\[\.\]/g, '.');
  }

  /**
   * Extract protocol URLs, defanged URLs, and bare domain links from arbitrary text.
   */
  function extractUrls(text) {
    if (!text || typeof text !== 'string') return [];

    var matches = [];
    // 1. Explicit protocol URLs (http, https, hxxp, hxxps)
    var protoRe = /\b(?:https?|hxxps?):\/\/[^\s<>"'`]+/gi;
    var m;
    while ((m = protoRe.exec(text)) !== null) {
      var raw = stripTrailingPunctuation(m[0]);
      if (raw) {
        matches.push({ raw: raw, start: m.index, end: m.index + raw.length });
      }
    }

    // 2. Bare domains (including [.] defanged dots or IP:port/path) without protocol
    var bareRe = /(?:^|[\s(\[<"'])((?:(?:[a-z0-9\u0080-\uFFFF-]{1,63}(?:\[\.\]|\.)){1,}(?:[a-z]{2,24}|xn--[a-z0-9-]+)|(?:\d{1,3}(?:\[\.\]|\.)){3}\d{1,3})(?::\d{1,5})?(?:\/[^\s<>"'`]*)?)/gi;
    while ((m = bareRe.exec(text)) !== null) {
      var candidate = stripTrailingPunctuation(m[1]);
      if (!candidate) continue;
      var fullStart = m.index + (m[0].length - m[1].length);
      var fullEnd = fullStart + candidate.length;

      // Skip if preceded by @ or / (email address or path inside already-matched URL)
      var prevChar = fullStart > 0 ? text.charAt(fullStart - 1) : '';
      if (prevChar === '@' || prevChar === '/' || prevChar === '.') continue;

      // Skip overlaps with already captured protocol URLs
      var overlaps = matches.some(function (existing) {
        return fullStart < existing.end && fullEnd > existing.start;
      });
      if (overlaps) continue;

      matches.push({ raw: candidate, start: fullStart, end: fullEnd });
    }

    matches.sort(function (a, b) { return a.start - b.start; });
    return matches;
  }

  /**
   * Pull raw authority (userinfo, host, port) prior to WHATWG punycode conversion.
   */
  function extractRawAuthority(normalizedUrl) {
    var afterScheme = normalizedUrl.replace(/^[a-z]+:\/\//i, '');
    var slashIdx = afterScheme.search(/[/?#]/);
    var authority = slashIdx === -1 ? afterScheme : afterScheme.slice(0, slashIdx);
    var hasAt = authority.indexOf('@') !== -1;
    var userinfo = '';
    var hostPort = authority;
    if (hasAt) {
      var lastAt = authority.lastIndexOf('@');
      userinfo = authority.slice(0, lastAt);
      hostPort = authority.slice(lastAt + 1);
    }

    var rawHost = hostPort;
    var rawPort = '';
    if (hostPort.charAt(0) === '[') {
      var closeIdx = hostPort.indexOf(']');
      if (closeIdx !== -1) {
        rawHost = hostPort.slice(0, closeIdx + 1);
        var rest = hostPort.slice(closeIdx + 1);
        if (rest.charAt(0) === ':') rawPort = rest.slice(1);
      }
    } else {
      var colonIdx = hostPort.lastIndexOf(':');
      if (colonIdx !== -1 && /^\d+$/.test(hostPort.slice(colonIdx + 1))) {
        rawHost = hostPort.slice(0, colonIdx);
        rawPort = hostPort.slice(colonIdx + 1);
      }
    }

    return {
      hasAt: hasAt,
      userinfo: userinfo,
      rawHost: rawHost.toLowerCase(),
      rawPort: rawPort
    };
  }

  /**
   * Locate character positions inside rawHost that are visually deceptive or risky.
   */
  function collectSuspiciousChars(rawHost, hyphenCount) {
    var chars = [];
    for (var i = 0; i < rawHost.length; i++) {
      var ch = rawHost.charAt(i);
      if (CYRILLIC_RE.test(ch)) {
        chars.push({ index: i, char: ch, reason: 'Cyrillic homoglyph disguised as Latin letter' });
      } else if (GREEK_RE.test(ch)) {
        chars.push({ index: i, char: ch, reason: 'Greek homoglyph disguised as Latin letter' });
      } else if (NON_ASCII_RE.test(ch)) {
        chars.push({ index: i, char: ch, reason: 'Non-ASCII character in domain' });
      } else if (ch === '-' && hyphenCount >= 3) {
        chars.push({ index: i, char: ch, reason: 'Excessive hyphenation (' + hyphenCount + ' hyphens)' });
      } else if (/[0135]/.test(ch)) {
        // Flag digit-for-letter substitutions when surrounded by letters
        var prev = i > 0 ? rawHost.charAt(i - 1) : '';
        var next = i < rawHost.length - 1 ? rawHost.charAt(i + 1) : '';
        if (/[a-z]/i.test(prev) || /[a-z]/i.test(next)) {
          var swapMap = { '0': 'o', '1': 'l/i', '3': 'e', '5': 's' };
          chars.push({
            index: i,
            char: ch,
            reason: 'Digit "' + ch + '" looks like letter "' + swapMap[ch] + '"'
          });
        }
      }
    }
    return chars;
  }

  /**
   * Parse and evaluate a single URL string without making any network requests.
   */
  function analyseUrl(rawInput, options) {
    var opts = options || {};
    var cleaned = stripTrailingPunctuation((rawInput || '').trim());
    if (!cleaned) return null;

    var normalized = defangToStandard(cleaned);
    var hasExplicitProtocol = /^https?:\/\//i.test(normalized);
    var parseTarget = hasExplicitProtocol ? normalized : 'http://' + normalized;
    var rawAuth = extractRawAuthority(parseTarget);

    var parsed;
    try {
      parsed = new URL(parseTarget);
    } catch (e) {
      return null;
    }

    var host = (parsed.hostname || '').toLowerCase();
    var rawHost = rawAuth.rawHost || host;
    var protocol = parsed.protocol || 'http:';
    var port = parsed.port || rawAuth.rawPort || '';
    var reg = registeredDomain(host);
    var subs = '';
    if (!isIpHost(host) && host.length > reg.length && host.slice(-reg.length) === reg) {
      subs = host.slice(0, host.length - reg.length - 1);
    }

    // Preserve clean path display when no explicit slash/query/hash was supplied
    var afterAuthority = parseTarget.replace(/^[a-z]+:\/\/[^/?#]*/i, '');
    var path = afterAuthority || '';
    if (!path && (parsed.search || parsed.hash)) {
      path = parsed.pathname + parsed.search + parsed.hash;
    }

    var findings = [];
    var pushFinding = function (id, points, reason) {
      findings.push({ id: id, points: points, reason: reason });
    };

    if (protocol !== 'https:') {
      pushFinding(
        'noHttps',
        8,
        'Link does not use HTTPS (note: HTTPS alone never proves a site is safe).'
      );
    }

    if (isIpHost(host)) {
      pushFinding('ipHost', 20, 'Uses a raw IP address (' + host + ') instead of a registered brand domain.');
    }

    if (port !== '') {
      pushFinding('port', 10, 'Specifies an unusual network port (:' + port + ') in the link.');
    }

    if (rawAuth.hasAt || parsed.username !== '' || parsed.password !== '') {
      pushFinding('atSign', 25, 'Contains an @ sign before the real host to disguise the true destination.');
    }

    var subLabels = subs ? subs.split('.').filter(Boolean) : [];
    if (subLabels.length >= 3) {
      pushFinding(
        'subdomains',
        12,
        'Stacks ' + subLabels.length + ' subdomain labels (' + subs + ') to push the real owner off screen.'
      );
    }

    if (!isIpHost(host)) {
      var hostLabels = host.split('.').filter(Boolean);
      var tld = hostLabels.length > 0 ? hostLabels[hostLabels.length - 1] : '';
      if (RISKY_TLDS[tld]) {
        pushFinding('riskyTld', 12, 'Uses a high-risk domain extension (.' + tld + ') frequently abused in scams.');
      }
    }

    if (SHORTENERS[reg] || SHORTENERS[host]) {
      pushFinding('shortener', 10, 'Uses link shortener (' + reg + ') which hides the final destination.');
    }

    var hasPunycode = host.indexOf('xn--') !== -1 || NON_ASCII_RE.test(rawHost);
    if (hasPunycode) {
      pushFinding('punycode', 20, 'Domain contains Punycode (xn--) or non-ASCII characters that can spoof real brands.');
    }

    var hasMixedScript = CYRILLIC_RE.test(rawHost) || GREEK_RE.test(rawHost);
    if (hasMixedScript) {
      pushFinding('mixedScript', 25, 'Domain uses Cyrillic or Greek look-alike characters to mimic English letters.');
    }

    var hyphenMatches = rawHost.match(/-/g);
    var hyphenCount = hyphenMatches ? hyphenMatches.length : 0;
    if (hyphenCount >= 3) {
      pushFinding('hyphens', 8, 'Domain contains ' + hyphenCount + ' hyphens, a common pattern on scam sites.');
    }

    if (cleaned.length > 75) {
      pushFinding('longUrl', 5, 'Unusually long link (' + cleaned.length + ' chars), making the true domain harder to inspect.');
    }

    var matchedKeywords = HOST_KEYWORDS.filter(function (kw) {
      return rawHost.indexOf(kw) !== -1 || host.indexOf(kw) !== -1;
    });
    if (matchedKeywords.length > 0) {
      pushFinding(
        'keywords',
        8,
        'Hostname contains deceptive action keyword(s): ' + matchedKeywords.join(', ') + '.'
      );
    }

    var urlObj = {
      raw: cleaned,
      normalized: normalized,
      hasExplicitProtocol: hasExplicitProtocol,
      protocol: protocol,
      username: parsed.username || rawAuth.userinfo || '',
      host: host,
      rawHost: rawHost,
      reg: reg,
      subs: subs,
      port: port,
      path: path,
      suspiciousChars: collectSuspiciousChars(rawHost, hyphenCount),
      findings: findings
    };

    var brandChecker = ns.checkUrlBrand;
    if (!brandChecker && typeof require === 'function') {
      brandChecker = require('./brandMatch.js').checkUrlBrand;
    }
    if (typeof brandChecker === 'function') {
      var brandFindings = brandChecker(urlObj, opts);
      if (brandFindings && brandFindings.length) {
        urlObj.findings = urlObj.findings.concat(brandFindings);
      }
    }

    // Feature-flagged experimental check: hostname keyword stuffing (off by default)
    var flags = opts.flags || {};
    if (flags.keywordStuffing && !urlObj.trustedBrandId && !isIpHost(host)) {
      var hostStem = host.indexOf('.') !== -1 ? host.split('.').slice(0, -1).join('.') : host;
      var stemTokens = hostStem.split(/[-.]+/).filter(Boolean);
      var stuffed = [];
      stemTokens.forEach(function (tok) {
        if (HOST_STUFFING_TOKENS.indexOf(tok) !== -1 && stuffed.indexOf(tok) === -1) {
          stuffed.push(tok);
        }
      });
      if (stuffed.length >= 2 || STUFFING_COMPOUND_RE.test(hostStem)) {
        urlObj.findings.push({
          id: 'keywordStuffing',
          points: 12,
          reason: 'Hostname combines multiple bait words (' + (stuffed.length >= 2 ? stuffed.join('-') : hostStem) + ') outside any verified domain.'
        });
      }
    }

    return urlObj;
  }

  var ns = root.PhishLens = root.PhishLens || {};
  ns.registeredDomain = registeredDomain;
  ns.extractUrls = extractUrls;
  ns.analyseUrl = analyseUrl;
  ns.defangToStandard = defangToStandard;

  // Expose top-level helpers expected by spec verification calls
  root.registeredDomain = registeredDomain;
  root.analyseUrl = analyseUrl;

  if (typeof module !== 'undefined' && module.exports) {
    module.exports = {
      registeredDomain: registeredDomain,
      extractUrls: extractUrls,
      analyseUrl: analyseUrl,
      defangToStandard: defangToStandard
    };
  }
})(typeof globalThis !== 'undefined' ? globalThis : window);
