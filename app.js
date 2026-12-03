/**
 * PhishLens Phase 2 UI Controller
 * Renders gauge, link anatomy, highlighted message, score breakdown,
 * teaching carousel, 20-sample test runner, and quiz mode.
 * Zero network calls. Escapes all user text before DOM insertion.
 */
(function () {
  'use strict';

  var PL = window.PhishLens || {};
  var SAMPLES = PL.SAMPLES || [];
  var LESSONS = PL.LESSONS || {};

  var PLACEHOLDERS = [
    'Paste a suspicious SMS, WhatsApp forward, email, or link (even hxxp:// or [.] defanged)...',
    'Try: https://hdfcbank.com.secure-verify.xyz/login',
    'Try pasting an OTP message or KYC alert to inspect every red flag...'
  ];

  var FINDING_LABELS = {
    noHttps: 'No HTTPS',
    ipHost: 'IP address',
    port: 'Custom port',
    atSign: '@ credential trick',
    subdomains: 'Nested subdomains',
    riskyTld: 'Risky TLD',
    shortener: 'URL shortener',
    punycode: 'Punycode / non-ASCII',
    mixedScript: 'Cyrillic / Greek script',
    hyphens: '3+ hyphens',
    longUrl: 'Long URL (>75)',
    keywords: 'Bait keywords',
    brandSubdomain: 'Brand in subdomain',
    brandLookalike: 'Brand look-alike',
    brandMismatch: 'Brand mismatch',
    cred: 'Credential request',
    kyc: 'KYC bait',
    urgency: 'Urgency',
    threat: 'Threat',
    reward: 'Prize / reward',
    payment: 'Fee request',
    greeting: 'Generic greeting',
    cta: 'Pushy CTA',
    hinglish: 'Hinglish urgency',
    trusted: 'Trusted domain',
    comboUrgencyCredLink: 'Urgency + Cred + Link combo',
    comboBrandDeception: 'Brand spoof combo',
    comboShortenerPressure: 'Shortener + Pressure combo',
    safeNoLinkNoCred: 'No link & no cred'
  };

  var DEFAULT_FAILURE_DIAGNOSES = {
    P09: {
      why: 'Polite vendor invoice uses clean business phrasing, HTTPS, a standard .com domain (billing-portal-docs.com), and avoids urgency, brand spoofing, or credential requests.',
      fix: 'Add domain-age / WHOIS freshness lookup, attachment/file-extension lures (e.g. invoice portals), and sender-domain mismatch checks via external reputation feeds.'
    },
    P10: {
      why: 'Vishing messages with no URL trigger the -10 safe credit (no link, no credential request), which cancels out moderate urgency/threat cues when phrasing is concise.',
      fix: 'Detect phone-number vishing patterns ("call this mobile number" for utility disconnection) so linkless phone scams do not receive the full -10 safe credit.'
    }
  };

  // DOM References
  var els = {
    stickyHeader: document.getElementById('sticky-header'),
    stickyDemoBtn: document.getElementById('sticky-demo-btn'),
    stickyTopBtn: document.getElementById('sticky-top-btn'),
    stickyThemeBtn: document.getElementById('sticky-theme-btn'),
    themeToggle: document.getElementById('theme-toggle'),
    themeIcon: document.getElementById('theme-toggle-icon'),
    themeLabel: document.getElementById('theme-toggle-label'),

    navAnalyser: document.getElementById('nav-analyser'),
    navQuiz: document.getElementById('nav-quiz'),
    navTests: document.getElementById('nav-tests'),
    demoModeBtn: document.getElementById('demo-mode-btn'),

    viewAnalyser: document.getElementById('view-analyser'),
    teachingSection: document.getElementById('teaching-section'),
    viewQuiz: document.getElementById('view-quiz'),
    viewTests: document.getElementById('view-tests'),

    input: document.getElementById('message-input'),
    charCount: document.getElementById('char-count'),
    analyseBtn: document.getElementById('analyse-btn'),
    clearBtn: document.getElementById('clear-btn'),
    tryExampleBtn: document.getElementById('try-example-btn'),
    inlineQuizBtn: document.getElementById('inline-quiz-btn'),
    inlineTestBtn: document.getElementById('inline-test-btn'),

    resultsAnchor: document.getElementById('results-anchor'),
    emptyState: document.getElementById('empty-state'),
    skeletonState: document.getElementById('skeleton-state'),
    resultsContent: document.getElementById('results-content'),

    gaugeWrap: document.getElementById('gauge-wrap'),
    gaugeProgress: document.getElementById('gauge-progress'),
    gaugeScore: document.getElementById('gauge-score'),
    verdictPill: document.getElementById('verdict-pill'),
    verdictLine: document.getElementById('verdict-line'),
    verdictMeta: document.getElementById('verdict-meta'),
    copySummaryBtn: document.getElementById('copy-summary-btn'),

    linkAnatomyContainer: document.getElementById('link-anatomy-container'),
    stackedBarWrap: document.getElementById('stacked-bar-wrap'),
    reasonsList: document.getElementById('reasons-list'),
    reasonCountLabel: document.getElementById('reason-count-label'),
    toggleAllReasonsBtn: document.getElementById('toggle-all-reasons'),
    chatBubble: document.getElementById('chat-bubble'),

    teachingCards: document.getElementById('teaching-cards'),
    teachingSubtitle: document.getElementById('teaching-subtitle'),
    toggleAllLessonsBtn: document.getElementById('toggle-all-lessons-btn'),

    quizStreak: document.getElementById('quiz-streak'),
    quizScore: document.getElementById('quiz-score'),
    quizProgress: document.getElementById('quiz-progress'),
    quizMessageBox: document.getElementById('quiz-message-box'),
    quizChoiceRow: document.getElementById('quiz-choice-row'),
    quizBtnPhishing: document.getElementById('quiz-btn-phishing'),
    quizBtnLegit: document.getElementById('quiz-btn-legit'),
    quizFeedback: document.getElementById('quiz-feedback'),
    quizVerdictBanner: document.getElementById('quiz-verdict-banner'),
    quizAnalysisDetails: document.getElementById('quiz-analysis-details'),
    quizNextBtn: document.getElementById('quiz-next-btn'),
    quizResetBtn: document.getElementById('quiz-reset-btn'),
    quizBackBtn: document.getElementById('quiz-back-btn'),

    rerunTestsBtn: document.getElementById('rerun-tests-btn'),
    testsBackBtn: document.getElementById('tests-back-btn'),
    statAccuracy: document.getElementById('stat-accuracy'),
    statPrecision: document.getElementById('stat-precision'),
    statRecall: document.getElementById('stat-recall'),
    statSamples: document.getElementById('stat-samples'),
    cmTp: document.getElementById('cm-tp'),
    cmFn: document.getElementById('cm-fn'),
    cmFp: document.getElementById('cm-fp'),
    cmTn: document.getElementById('cm-tn'),
    evalTableBody: document.getElementById('eval-table-body'),
    failureAnalysisList: document.getElementById('failure-analysis-list'),
    resetNotesBtn: document.getElementById('reset-notes-btn'),

    toast: document.getElementById('toast')
  };

  var state = {
    currentResult: null,
    currentText: '',
    exampleCursor: 0,
    showAllReasons: false,
    showAllLessons: false,
    skeletonTimer: null,
    toastTimer: null,
    gaugeAnimId: null,
    placeholderIdx: 0,
    quiz: {
      deck: [],
      index: 0,
      streak: 0,
      correct: 0,
      answered: 0,
      hasAnsweredCurrent: false
    }
  };

  // =========================================================================
  // Security & Utility Helpers
  // =========================================================================

  function escapeHtml(str) {
    if (str === null || str === undefined) return '';
    return String(str)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  function prefersReducedMotion() {
    return window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches;
  }

  function defangLink(raw) {
    return String(raw || '')
      .replace(/^https:\/\//i, 'hxxps://')
      .replace(/^http:\/\//i, 'hxxp://')
      .replace(/\./g, '[.]');
  }

  function showToast(msg) {
    if (!els.toast) return;
    els.toast.textContent = msg;
    els.toast.classList.add('is-visible');
    clearTimeout(state.toastTimer);
    state.toastTimer = setTimeout(function () {
      els.toast.classList.remove('is-visible');
    }, 2200);
  }

  // Inline SVG icons only (shield, link, lock, warning, check, info, bell, sun, moon)
  function svgIcon(name, size) {
    var s = size || 18;
    var common = 'viewBox="0 0 24 24" width="' + s + '" height="' + s + '" fill="none" aria-hidden="true" class="icon"';
    switch (name) {
      case 'shield':
        return '<svg ' + common + '><path d="M12 3L4 6.5V12C4 17 7.5 21.2 12 22.5C16.5 21.2 20 17 20 12V6.5L12 3Z" stroke="currentColor" stroke-width="2" stroke-linejoin="round"/></svg>';
      case 'link':
        return '<svg ' + common + '><path d="M10 13a5 5 0 0 0 7.54.54l3-3a5 5 0 0 0-7.07-7.07l-1.72 1.71" stroke="currentColor" stroke-width="2" stroke-linecap="round"/><path d="M14 11a5 5 0 0 0-7.54-.54l-3 3a5 5 0 0 0 7.07 7.07l1.71-1.71" stroke="currentColor" stroke-width="2" stroke-linecap="round"/></svg>';
      case 'lockClosed':
        return '<svg ' + common + '><rect x="5" y="11" width="14" height="10" rx="2" stroke="currentColor" stroke-width="2"/><path d="M8 11V7a4 4 0 0 1 8 0v4" stroke="currentColor" stroke-width="2"/></svg>';
      case 'lockOpen':
        return '<svg ' + common + '><rect x="5" y="11" width="14" height="10" rx="2" stroke="currentColor" stroke-width="2"/><path d="M8 11V7a4 4 0 0 1 7.6-1.7" stroke="currentColor" stroke-width="2" stroke-linecap="round"/></svg>';
      case 'warning':
        return '<svg ' + common + '><path d="M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z" stroke="currentColor" stroke-width="2" stroke-linejoin="round"/><path d="M12 9v4" stroke="currentColor" stroke-width="2" stroke-linecap="round"/><circle cx="12" cy="17" r="1" fill="currentColor"/></svg>';
      case 'check':
        return '<svg ' + common + '><path d="M20 6L9 17L4 12" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/></svg>';
      case 'bell':
        return '<svg ' + common + '><path d="M18 8A6 6 0 0 0 6 8c0 7-3 9-3 9h18s-3-2-3-9" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/><path d="M13.73 21a2 2 0 0 1-3.46 0" stroke="currentColor" stroke-width="2" stroke-linecap="round"/></svg>';
      case 'sun':
        return '<svg ' + common + '><circle cx="12" cy="12" r="4" stroke="currentColor" stroke-width="2"/><path d="M12 2v2M12 20v2M4.93 4.93l1.41 1.41M17.66 17.66l1.41 1.41M2 12h2M20 12h2M6.34 17.66l-1.41 1.41M19.07 4.93l-1.41 1.41" stroke="currentColor" stroke-width="2" stroke-linecap="round"/></svg>';
      case 'moon':
        return '<svg ' + common + '><path d="M21 12.79A9 9 0 1 1 11.21 3a7 7 0 0 0 9.79 9.79z" stroke="currentColor" stroke-width="2" stroke-linejoin="round"/></svg>';
      case 'info':
      default:
        return '<svg ' + common + '><circle cx="12" cy="12" r="9" stroke="currentColor" stroke-width="2"/><path d="M12 10.5V16" stroke="currentColor" stroke-width="2" stroke-linecap="round"/><circle cx="12" cy="7.5" r="1" fill="currentColor"/></svg>';
    }
  }

  function iconForRuleId(id, points) {
    if (points < 0) return 'check';
    if (id === 'noHttps') return 'lockOpen';
    if (id === 'shortener' || id === 'ipHost' || id === 'port' || id === 'atSign' || id === 'subdomains' || id === 'riskyTld' || id === 'punycode' || id === 'mixedScript' || id === 'hyphens' || id === 'longUrl' || id === 'keywords') {
      return 'link';
    }
    if (id === 'urgency' || id === 'hinglish' || id === 'cta') return 'bell';
    if (id === 'cred' || id === 'brandSubdomain' || id === 'brandLookalike' || id === 'brandMismatch' || id === 'threat') return 'warning';
    return 'info';
  }

  // =========================================================================
  // Theme & Sticky Header
  // =========================================================================

  function syncThemeUI() {
    var current = document.documentElement.getAttribute('data-theme') || 'dark';
    var nextLabel = current === 'dark' ? 'Light' : 'Dark';
    var iconSvg = current === 'dark' ? svgIcon('sun', 17) : svgIcon('moon', 17);

    if (els.themeIcon) els.themeIcon.innerHTML = iconSvg;
    if (els.themeLabel) els.themeLabel.textContent = nextLabel;
    if (els.themeToggle) {
      els.themeToggle.setAttribute('aria-pressed', current === 'light' ? 'true' : 'false');
      els.themeToggle.setAttribute('aria-label', 'Switch to ' + nextLabel.toLowerCase() + ' theme');
    }
    var stickySlot = els.stickyThemeBtn && els.stickyThemeBtn.querySelector('.theme-icon-slot');
    if (stickySlot) stickySlot.innerHTML = iconSvg;
  }

  function toggleTheme() {
    var current = document.documentElement.getAttribute('data-theme') || 'dark';
    var next = current === 'dark' ? 'light' : 'dark';
    document.documentElement.setAttribute('data-theme', next);
    try {
      localStorage.setItem('phishlens-theme', next);
    } catch (e) {
      // Ignore storage error
    }
    syncThemeUI();
  }

  function handleStickyScroll() {
    if (!els.stickyHeader) return;
    var show = window.scrollY > 170;
    els.stickyHeader.classList.toggle('is-visible', show);
    els.stickyHeader.setAttribute('aria-hidden', show ? 'false' : 'true');
    var focusables = els.stickyHeader.querySelectorAll('button');
    for (var i = 0; i < focusables.length; i++) {
      focusables[i].setAttribute('tabindex', show ? '0' : '-1');
    }
  }

  // =========================================================================
  // Navigation / Views
  // =========================================================================

  function switchView(viewName) {
    var isAnalyser = viewName === 'analyser';
    var isQuiz = viewName === 'quiz';
    var isTests = viewName === 'tests';

    els.viewAnalyser.classList.toggle('hidden', !isAnalyser);
    els.teachingSection.classList.toggle('hidden', !isAnalyser);
    els.viewQuiz.classList.toggle('hidden', !isQuiz);
    els.viewTests.classList.toggle('hidden', !isTests);

    els.navAnalyser.classList.toggle('is-active', isAnalyser);
    els.navAnalyser.setAttribute('aria-pressed', isAnalyser ? 'true' : 'false');
    els.navQuiz.classList.toggle('is-active', isQuiz);
    els.navQuiz.setAttribute('aria-pressed', isQuiz ? 'true' : 'false');
    els.navTests.classList.toggle('is-active', isTests);
    els.navTests.setAttribute('aria-pressed', isTests ? 'true' : 'false');

    if (isQuiz && state.quiz.deck.length === 0) {
      initQuiz();
    }
    if (isTests) {
      renderTestRunner();
    }
  }

  // =========================================================================
  // Analyser Rendering
  // =========================================================================

  function updateCharCount() {
    if (!els.input || !els.charCount) return;
    var len = els.input.value.length;
    els.charCount.textContent = len + (len === 1 ? ' char' : ' chars');
  }

  function animateGauge(targetScore, levelColor) {
    if (!els.gaugeProgress || !els.gaugeScore || !els.gaugeWrap) return;

    var radius = 56;
    var circumference = 2 * Math.PI * radius;
    els.gaugeProgress.style.strokeDasharray = circumference.toFixed(2);

    els.gaugeWrap.classList.remove('level-green', 'level-amber', 'level-red');
    els.gaugeWrap.classList.add('level-' + levelColor);

    if (state.gaugeAnimId) {
      cancelAnimationFrame(state.gaugeAnimId);
      state.gaugeAnimId = null;
    }

    if (prefersReducedMotion()) {
      els.gaugeProgress.style.strokeDashoffset = (circumference * (1 - targetScore / 100)).toFixed(2);
      els.gaugeScore.textContent = String(targetScore);
      return;
    }

    var duration = 900;
    var start = null;
    els.gaugeProgress.style.strokeDashoffset = circumference.toFixed(2);
    els.gaugeScore.textContent = '0';

    function step(ts) {
      if (!start) start = ts;
      var elapsed = ts - start;
      var t = Math.min(1, elapsed / duration);
      // Ease-out cubic
      var eased = 1 - Math.pow(1 - t, 3);
      var currentVal = Math.round(eased * targetScore);
      var offset = circumference * (1 - (eased * targetScore) / 100);
      els.gaugeProgress.style.strokeDashoffset = offset.toFixed(2);
      els.gaugeScore.textContent = String(currentVal);
      if (t < 1) {
        state.gaugeAnimId = requestAnimationFrame(step);
      } else {
        els.gaugeScore.textContent = String(targetScore);
        state.gaugeAnimId = null;
      }
    }

    state.gaugeAnimId = requestAnimationFrame(step);
  }

  function renderVerdict(result) {
    var levelMap = {
      'High risk': {
        badge: 'HIGH RISK',
        verdict: 'Strong phishing indicators detected. Do not tap links or share details.'
      },
      'Suspicious': {
        badge: 'SUSPICIOUS',
        verdict: 'Several warning signs found. Verify independently via the official app or site.'
      },
      'Low': {
        badge: 'LOW RISK',
        verdict: 'No major phishing red flags detected in text or links (still verify sender context).'
      }
    };
    var info = levelMap[result.level] || levelMap.Low;

    els.verdictPill.textContent = info.badge;
    els.verdictPill.className = 'verdict-pill level-' + result.levelColor;
    els.verdictLine.textContent = info.verdict;

    var linkCount = result.urls.length;
    var signalCount = result.findings.filter(function (f) { return f.points > 0; }).length;
    els.verdictMeta.textContent =
      linkCount + (linkCount === 1 ? ' link inspected' : ' links inspected') +
      ' · ' +
      signalCount + (signalCount === 1 ? ' risk signal' : ' risk signals');
  }

  /**
   * Render host substring with individual suspicious characters underlined in red wavy underline.
   */
  function renderHostWithSuspiciousChars(textSegment, startOffsetInHost, suspiciousChars) {
    if (!textSegment) return '';
    if (!suspiciousChars || !suspiciousChars.length) {
      return escapeHtml(textSegment);
    }

    var map = {};
    suspiciousChars.forEach(function (sc) {
      map[sc.index] = sc.reason;
    });

    var html = '';
    for (var i = 0; i < textSegment.length; i++) {
      var globalIdx = startOffsetInHost + i;
      var ch = escapeHtml(textSegment.charAt(i));
      if (map[globalIdx]) {
        html += '<span class="sus-char has-tooltip" tabindex="0" data-tooltip="' +
          escapeHtml(map[globalIdx]) + '">' + ch + '</span>';
      } else {
        html += ch;
      }
    }
    return html;
  }

  function buildUrlSegmentHtml(cls, innerHtml, label, delayMs) {
    return (
      '<div class="url-seg-col ' + cls + '" style="--seg-delay:' + delayMs + 'ms">' +
        '<span class="url-seg-text">' + innerHtml + '</span>' +
        '<span class="url-seg-stem" aria-hidden="true"></span>' +
        '<span class="url-seg-label">' + escapeHtml(label) + '</span>' +
      '</div>'
    );
  }

  function renderLinkAnatomy(result) {
    if (!els.linkAnatomyContainer) return;
    if (!result.urls || !result.urls.length) {
      els.linkAnatomyContainer.innerHTML =
        '<div class="no-links-banner">' +
          svgIcon('info', 18) +
          '<span>No clickable links were found in this message. PhishLens evaluated wording cues and context instead.</span>' +
        '</div>';
      return;
    }

    var cardsHtml = result.urls.map(function (u, idx) {
      var isHttps = u.protocol === 'https:';
      var padlockClass = isHttps ? 'padlock-https' : 'padlock-http';
      var padlockIcon = isHttps ? svgIcon('lockClosed', 16) : svgIcon('lockOpen', 16);
      var padlockTip = isHttps
        ? "HTTPS doesn't mean safe — it only encrypts traffic; scammers get free certificates too."
        : 'Unencrypted link (no HTTPS). Never enter passwords or payment details here.';

      // Compute raw display slices aligned with u.rawHost so homoglyphs show visually
      var rawHost = u.rawHost || u.host || '';
      var regDisplay = u.reg || rawHost;
      var subsDisplay = u.subs || '';
      if (rawHost !== u.host && u.host.indexOf('xn--') !== -1 && typeof PL.registeredDomain === 'function') {
        var rawReg = PL.registeredDomain(rawHost);
        if (rawReg) {
          regDisplay = rawReg;
          subsDisplay = rawHost.length > rawReg.length ? rawHost.slice(0, rawHost.length - rawReg.length - 1) : '';
        }
      }

      var segDelay = 0;
      var segmentsHtml = '';

      // 1. Protocol
      var protoText = u.hasExplicitProtocol ? (u.protocol + '//') : '(no https://)';
      segmentsHtml += buildUrlSegmentHtml('url-seg-proto', escapeHtml(protoText), 'Protocol', segDelay);
      segDelay += 80;

      // 2. Userinfo (@)
      if (u.username) {
        segmentsHtml += buildUrlSegmentHtml('url-seg-user', escapeHtml(u.username + '@'), 'Hidden @ user', segDelay);
        segDelay += 80;
      }

      // 3. Subdomains
      var regOffset = 0;
      if (subsDisplay) {
        var subsHtml = renderHostWithSuspiciousChars(subsDisplay, 0, u.suspiciousChars) + '.';
        segmentsHtml += buildUrlSegmentHtml('url-seg-sub', subsHtml, 'Subdomains (decoration)', segDelay);
        regOffset = subsDisplay.length + 1;
        segDelay += 80;
      }

      // 4. Registered domain ("Real owner")
      var hasSuspectDomain = u.findings.some(function (f) {
        return f.id === 'brandSubdomain' || f.id === 'brandLookalike' || f.id === 'riskyTld' ||
          f.id === 'ipHost' || f.id === 'punycode' || f.id === 'mixedScript' || f.id === 'atSign';
      });
      var regStateClass = u.trustedBrandId ? 'reg-trusted' : (hasSuspectDomain ? 'reg-suspect' : 'reg-neutral');
      var regHtml = renderHostWithSuspiciousChars(regDisplay, regOffset, u.suspiciousChars);
      segmentsHtml += buildUrlSegmentHtml('url-seg-reg ' + regStateClass, regHtml, 'Real owner', segDelay);
      segDelay += 80;

      // 5. Port & Path
      var tailText = (u.port ? ':' + u.port : '') + (u.path || '');
      if (tailText) {
        var tailLabel = u.port ? 'Port & Path' : 'Path';
        segmentsHtml += buildUrlSegmentHtml('url-seg-path', escapeHtml(tailText), tailLabel, segDelay);
      }

      // Side-by-side brand comparison
      var compareHtml = '';
      if (u.brandComparison) {
        compareHtml =
          '<div class="brand-compare">' +
            '<div class="compare-side"><span class="compare-label">Looks like:</span>' +
              '<span class="compare-fake">' + escapeHtml(u.brandComparison.looksLike) + '</span>' +
            '</div>' +
            '<span class="compare-arrow" aria-hidden="true">&rarr;</span>' +
            '<div class="compare-side"><span class="compare-label">Actually:</span>' +
              '<span class="compare-real">' + escapeHtml(u.brandComparison.actually) + '</span>' +
            '</div>' +
          '</div>';
      }

      // URL finding pills
      var pillsHtml = '';
      if (u.findings && u.findings.length) {
        pillsHtml = '<div class="url-flag-pills">' + u.findings.map(function (f) {
          var pillCls = f.points < 0 ? 'flag-pill-safe' : (f.points >= 20 ? 'flag-pill-risk' : 'flag-pill-warn');
          var lbl = FINDING_LABELS[f.id] || f.id;
          var sign = f.points >= 0 ? '+' : '';
          return '<span class="flag-pill ' + pillCls + '">' + escapeHtml(lbl + ' (' + sign + f.points + ')') + '</span>';
        }).join('') + '</div>';
      } else {
        pillsHtml = '<div class="url-flag-pills"><span class="flag-pill flag-pill-safe">No URL flags</span></div>';
      }

      return (
        '<div class="anatomy-card">' +
          '<div class="browser-bar">' +
            '<div class="browser-chrome-row">' +
              '<div class="browser-dots" aria-hidden="true"><span></span><span></span><span></span></div>' +
              '<span class="muted-meta">Link ' + (idx + 1) + '</span>' +
            '</div>' +
            '<div class="browser-url-row">' +
              '<button type="button" class="padlock-btn ' + padlockClass + ' has-tooltip" ' +
                'data-tooltip="' + escapeHtml(padlockTip) + '" ' +
                'aria-label="' + escapeHtml(padlockTip) + '">' +
                padlockIcon +
              '</button>' +
              '<div class="url-segments-wrap">' + segmentsHtml + '</div>' +
            '</div>' +
          '</div>' +
          compareHtml +
          pillsHtml +
        '</div>'
      );
    }).join('');

    els.linkAnatomyContainer.innerHTML = cardsHtml;
  }

  function renderScoreBreakdown(result) {
    var findings = result.findings || [];
    var positiveFindings = findings.filter(function (f) { return f.points > 0; });
    var totalPos = positiveFindings.reduce(function (sum, f) { return sum + f.points; }, 0);

    // Horizontal stacked bar
    if (totalPos > 0) {
      var barHtml = positiveFindings.map(function (f) {
        var pct = (f.points / totalPos) * 100;
        var color = f.points >= 20 ? '#ef4444' : (f.points >= 10 ? '#f59e0b' : '#6366f1');
        var label = FINDING_LABELS[f.id] || f.id;
        return '<div class="stacked-seg has-tooltip" tabindex="0" ' +
          'style="width:' + pct.toFixed(2) + '%;background:' + color + '" ' +
          'data-tooltip="' + escapeHtml(label + ': +' + f.points + ' pts') + '" ' +
          'aria-label="' + escapeHtml(label + ': +' + f.points + ' points') + '"></div>';
      }).join('');

      var creditTotal = findings.filter(function (f) { return f.points < 0; })
        .reduce(function (sum, f) { return sum + f.points; }, 0);
      var captionText = 'Total risk signals: +' + totalPos + ' pts' +
        (creditTotal < 0 ? ' · Safety credits: ' + creditTotal + ' pts' : '') +
        ' · Final clamped score: ' + result.score + '/100';

      els.stackedBarWrap.innerHTML =
        '<div class="stacked-bar">' + barHtml + '</div>' +
        '<div class="stacked-bar-caption"><span>' + escapeHtml(captionText) + '</span><span>Hover bar segments for labels</span></div>';
    } else {
      els.stackedBarWrap.innerHTML =
        '<div class="stacked-bar-caption"><span>No positive risk points triggered (score ' + result.score + '/100).</span></div>';
    }

    // Reason rows (first 3 visible by default on first screen; expandable if > 3)
    if (!findings.length) {
      els.reasonCountLabel.textContent = '0 signals';
      els.reasonsList.innerHTML =
        '<li class="reason-row">' +
          '<div class="reason-left">' +
            '<span class="reason-icon is-safe">' + svgIcon('check', 18) + '</span>' +
            '<span class="reason-text">No phishing cues or suspicious link patterns matched.</span>' +
          '</div>' +
          '<span class="points-badge points-minus">0</span>' +
        '</li>';
      els.toggleAllReasonsBtn.classList.add('hidden');
      return;
    }

    els.reasonCountLabel.textContent = findings.length + (findings.length === 1 ? ' factor' : ' factors');
    var visibleCount = state.showAllReasons ? findings.length : Math.min(3, findings.length);

    els.reasonsList.innerHTML = findings.slice(0, visibleCount).map(function (f, idx) {
      var isPos = f.points > 0;
      var iconCls = !isPos ? 'is-safe' : (f.points >= 20 ? 'is-risk' : 'is-warn');
      var badgeCls = isPos ? 'points-plus' : 'points-minus';
      var sign = isPos ? '+' : '';
      return (
        '<li class="reason-row" style="--row-delay:' + (idx * 55) + 'ms">' +
          '<div class="reason-left">' +
            '<span class="reason-icon ' + iconCls + '">' + svgIcon(iconForRuleId(f.id, f.points), 18) + '</span>' +
            '<span class="reason-text">' + escapeHtml(f.reason) + '</span>' +
          '</div>' +
          '<span class="points-badge ' + badgeCls + '">' + escapeHtml(sign + f.points) + '</span>' +
        '</li>'
      );
    }).join('');

    if (findings.length > 3) {
      els.toggleAllReasonsBtn.classList.remove('hidden');
      els.toggleAllReasonsBtn.textContent = state.showAllReasons
        ? 'Show top 3 reasons'
        : 'Show all ' + findings.length + ' reasons';
    } else {
      els.toggleAllReasonsBtn.classList.add('hidden');
    }
  }

  function renderHighlightedMessage(text, result) {
    if (!els.chatBubble) return;
    var highlights = result.textHighlights || [];
    if (!highlights.length) {
      els.chatBubble.textContent = text;
      return;
    }

    var cursor = 0;
    var html = '';
    highlights.forEach(function (h) {
      if (h.start > cursor) {
        html += escapeHtml(text.slice(cursor, h.start));
      }
      var cat = h.category || 'other';
      var tip = h.reason || 'Flagged wording cue';
      html += '<span class="msg-hl msg-hl-' + escapeHtml(cat) + ' has-tooltip" tabindex="0" role="button" ' +
        'data-tooltip="' + escapeHtml(tip) + '" aria-label="' + escapeHtml(h.text + ' — ' + tip) + '">' +
        escapeHtml(text.slice(h.start, h.end)) +
      '</span>';
      cursor = h.end;
    });
    if (cursor < text.length) {
      html += escapeHtml(text.slice(cursor));
    }
    els.chatBubble.innerHTML = html;
  }

  function renderTeachingCards(result) {
    if (!els.teachingCards) return;

    var idsToShow = [];
    if (!state.showAllLessons && result && result.findings && result.findings.length) {
      result.findings.forEach(function (f) {
        if (LESSONS[f.id] && idsToShow.indexOf(f.id) === -1) {
          idsToShow.push(f.id);
        }
      });
    }

    if (state.showAllLessons || idsToShow.length === 0) {
      idsToShow = state.showAllLessons
        ? Object.keys(LESSONS)
        : ['brandSubdomain', 'brandLookalike', 'cred', 'urgency', 'riskyTld', 'noHttps'];
    }

    if (els.teachingSubtitle) {
      if (state.showAllLessons) {
        els.teachingSubtitle.textContent = 'Showing all ' + idsToShow.length + ' red-flag cards in the field guide.';
      } else if (result && result.findings && result.findings.some(function (f) { return !!LESSONS[f.id]; })) {
        els.teachingSubtitle.textContent = 'Guides tailored to the ' + idsToShow.length + ' signal(s) found in this message.';
      } else {
        els.teachingSubtitle.textContent = 'Essential red flags to recognize before clicking any link.';
      }
    }

    if (els.toggleAllLessonsBtn) {
      els.toggleAllLessonsBtn.textContent = state.showAllLessons ? 'Show relevant cards' : 'Browse all 25 cards';
    }

    els.teachingCards.innerHTML = idsToShow.map(function (id) {
      var card = LESSONS[id];
      if (!card) return '';
      var iconName = iconForRuleId(id, id === 'trusted' ? -20 : 10);
      return (
        '<article class="glass-card teaching-card">' +
          '<div class="lesson-header">' +
            '<span class="lesson-icon-pill">' + svgIcon(iconName, 18) + '</span>' +
            '<h3 class="lesson-title">' + escapeHtml(card.title) + '</h3>' +
          '</div>' +
          '<div class="lesson-block lesson-what"><strong>What it is</strong><p>' + escapeHtml(card.what) + '</p></div>' +
          '<div class="lesson-block lesson-why"><strong>Why attackers use it</strong><p>' + escapeHtml(card.why) + '</p></div>' +
          '<div class="lesson-block lesson-do"><strong>Do this instead</strong><p>' + escapeHtml(card.doInstead) + '</p></div>' +
        '</article>'
      );
    }).join('');
  }

  function runAnalysis(scrollToResult) {
    var text = (els.input.value || '').trim();
    if (!text) {
      showToast('Paste a message or link first.');
      els.input.focus();
      return;
    }

    clearTimeout(state.skeletonTimer);
    els.emptyState.classList.add('hidden');
    els.resultsContent.classList.add('hidden');
    els.skeletonState.classList.remove('hidden');

    if (scrollToResult && els.resultsAnchor) {
      els.resultsAnchor.scrollIntoView({
        behavior: prefersReducedMotion() ? 'auto' : 'smooth',
        block: 'start'
      });
    }

    var delay = prefersReducedMotion() ? 0 : 300;
    state.skeletonTimer = setTimeout(function () {
      var result = PL.analyse(text);
      state.currentResult = result;
      state.currentText = text;
      state.showAllReasons = false;

      els.skeletonState.classList.add('hidden');
      els.resultsContent.classList.remove('hidden');

      animateGauge(result.score, result.levelColor);
      renderVerdict(result);
      renderLinkAnatomy(result);
      renderScoreBreakdown(result);
      renderHighlightedMessage(text, result);
      renderTeachingCards(result);
    }, delay);
  }

  function clearAnalyser() {
    clearTimeout(state.skeletonTimer);
    els.input.value = '';
    updateCharCount();
    state.currentResult = null;
    state.currentText = '';
    els.skeletonState.classList.add('hidden');
    els.resultsContent.classList.add('hidden');
    els.emptyState.classList.remove('hidden');
    renderTeachingCards(null);
    els.input.focus();
  }

  function buildSafeSummary(text, result) {
    var topReasons = result.findings.slice(0, 3).map(function (f) {
      var sign = f.points >= 0 ? '+' : '';
      return '- (' + sign + f.points + ') ' + f.reason;
    });
    var defangedUrls = (result.urls || []).map(function (u) {
      return '- ' + defangLink(u.raw);
    });

    var lines = [
      'PhishLens Safety Check: ' + result.score + '/100 (' + result.level.toUpperCase() + ')',
      '',
      'Top reasons:'
    ];
    if (topReasons.length) {
      lines = lines.concat(topReasons);
    } else {
      lines.push('- No red flags found.');
    }
    if (defangedUrls.length) {
      lines.push('', 'Links inspected (defanged):');
      lines = lines.concat(defangedUrls);
    }
    lines.push('', 'Advisory: "Low" means no red flags were found, not guaranteed safe.');
    return lines.join('\n');
  }

  function copySafeSummary() {
    if (!state.currentResult) return;
    var summary = buildSafeSummary(state.currentText, state.currentResult);

    var fallbackCopy = function () {
      var ta = document.createElement('textarea');
      ta.value = summary;
      ta.setAttribute('readonly', '');
      ta.style.position = 'fixed';
      ta.style.opacity = '0';
      document.body.appendChild(ta);
      ta.select();
      try {
        document.execCommand('copy');
        showToast('Copied safe summary!');
      } catch (e) {
        showToast('Unable to copy automatically.');
      }
      document.body.removeChild(ta);
    };

    if (navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
      navigator.clipboard.writeText(summary).then(
        function () { showToast('Copied safe summary!'); },
        fallbackCopy
      );
    } else {
      fallbackCopy();
    }
  }

  // =========================================================================
  // Quiz Mode
  // =========================================================================

  function shuffleArray(arr) {
    var copy = arr.slice();
    for (var i = copy.length - 1; i > 0; i--) {
      var j = Math.floor(Math.random() * (i + 1));
      var tmp = copy[i];
      copy[i] = copy[j];
      copy[j] = tmp;
    }
    return copy;
  }

  function initQuiz() {
    state.quiz.deck = shuffleArray(SAMPLES);
    state.quiz.index = 0;
    state.quiz.streak = 0;
    state.quiz.correct = 0;
    state.quiz.answered = 0;
    renderQuizCard();
  }

  function renderQuizCard() {
    var q = state.quiz;
    var sample = q.deck[q.index];
    q.hasAnsweredCurrent = false;

    els.quizStreak.textContent = String(q.streak);
    els.quizScore.textContent = q.correct + ' / ' + q.answered;
    els.quizProgress.textContent = (q.index + 1) + ' / ' + q.deck.length;

    els.quizMessageBox.textContent = sample.text;
    els.quizFeedback.classList.add('hidden');
    els.quizBtnPhishing.disabled = false;
    els.quizBtnLegit.disabled = false;
    els.quizChoiceRow.classList.remove('hidden');
  }

  function handleQuizGuess(guessLabel) {
    var q = state.quiz;
    if (q.hasAnsweredCurrent) return;
    q.hasAnsweredCurrent = true;

    var sample = q.deck[q.index];
    var isCorrect = guessLabel === sample.label;
    q.answered += 1;
    if (isCorrect) {
      q.correct += 1;
      q.streak += 1;
    } else {
      q.streak = 0;
    }

    els.quizStreak.textContent = String(q.streak);
    els.quizScore.textContent = q.correct + ' / ' + q.answered;
    els.quizBtnPhishing.disabled = true;
    els.quizBtnLegit.disabled = true;

    var res = PL.analyse(sample.text);
    var actualLabelText = sample.label === 'phishing' ? 'Phishing' : 'Legitimate';

    els.quizVerdictBanner.className = 'quiz-verdict-banner ' + (isCorrect ? 'is-correct' : 'is-wrong');
    els.quizVerdictBanner.innerHTML =
      '<span>' + (isCorrect ? svgIcon('check', 18) : svgIcon('warning', 18)) + ' ' +
      escapeHtml(isCorrect ? 'Spot on!' : 'Not quite.') + ' Actual label: ' + escapeHtml(actualLabelText) +
      '</span>' +
      '<span>PhishLens score: ' + res.score + '/100 (' + escapeHtml(res.level) + ')</span>';

    var reasonsHtml = res.findings.slice(0, 4).map(function (f) {
      var sign = f.points >= 0 ? '+' : '';
      return '<li><strong>' + escapeHtml(sign + f.points) + ':</strong> ' + escapeHtml(f.reason) + '</li>';
    }).join('');
    if (!reasonsHtml) {
      reasonsHtml = '<li>No red-flag rules fired on this message.</li>';
    }
    els.quizAnalysisDetails.innerHTML =
      '<p class="section-subtitle"><strong>Sample:</strong> ' + escapeHtml(sample.title) + '</p>' +
      '<ul class="reasons-list" style="margin-top:8px">' + reasonsHtml + '</ul>';

    els.quizNextBtn.textContent = q.index >= q.deck.length - 1 ? 'Start new round' : 'Next message';
    els.quizFeedback.classList.remove('hidden');
  }

  // =========================================================================
  // 20-Sample Test Runner & Editable Failure Analysis
  // =========================================================================

  function animateStatValue(el, target, suffix) {
    if (!el) return;
    if (prefersReducedMotion()) {
      el.textContent = target + (suffix || '');
      return;
    }
    var duration = 600;
    var start = null;
    var isFloat = String(target).indexOf('.') !== -1;
    var numeric = parseFloat(target);

    function step(ts) {
      if (!start) start = ts;
      var t = Math.min(1, (ts - start) / duration);
      var eased = 1 - Math.pow(1 - t, 3);
      var val = eased * numeric;
      el.textContent = (isFloat ? val.toFixed(1) : Math.round(val)) + (suffix || '');
      if (t < 1) {
        requestAnimationFrame(step);
      } else {
        el.textContent = target + (suffix || '');
      }
    }
    requestAnimationFrame(step);
  }

  function loadFailureNotes() {
    try {
      var raw = localStorage.getItem('phishlens-failure-notes');
      return raw ? JSON.parse(raw) : {};
    } catch (e) {
      return {};
    }
  }

  function saveFailureNotes(notes) {
    try {
      localStorage.setItem('phishlens-failure-notes', JSON.stringify(notes));
    } catch (e) {
      // Ignore storage error
    }
  }

  function renderTestRunner() {
    var tp = 0;
    var tn = 0;
    var fp = 0;
    var fn = 0;
    var wrongCases = [];

    var rowsHtml = SAMPLES.map(function (s, idx) {
      var res = PL.analyse(s.text);
      var pred = res.score >= 30 ? 'phishing' : 'legit';
      var correct = pred === s.label;

      if (s.label === 'phishing' && pred === 'phishing') tp += 1;
      else if (s.label === 'legit' && pred === 'legit') tn += 1;
      else if (s.label === 'legit' && pred === 'phishing') fp += 1;
      else if (s.label === 'phishing' && pred === 'legit') fn += 1;

      var rulesStr = res.findings.length
        ? res.findings.map(function (f) { return f.id + '(' + (f.points >= 0 ? '+' : '') + f.points + ')'; }).join(', ')
        : '(none)';

      var statusBadge = correct
        ? '<span class="status-pill status-pass">PASS</span>'
        : '<span class="status-pill status-miss">' + (s.label === 'phishing' ? 'MISSED' : 'FALSE ALARM') + '</span>';

      if (!correct) {
        wrongCases.push({
          sample: s,
          score: res.score,
          level: res.level,
          rulesStr: rulesStr,
          missType: s.label === 'phishing' ? 'MISSED' : 'FALSE ALARM'
        });
      }

      return (
        '<tr class="' + (correct ? '' : 'eval-row-wrong') + '">' +
          '<td>' + (idx + 1) + '</td>' +
          '<td><strong>' + escapeHtml(s.id) + '</strong> — ' + escapeHtml(s.title) + '</td>' +
          '<td>' + escapeHtml(s.label) + '</td>' +
          '<td><strong>' + res.score + '</strong></td>' +
          '<td>' + escapeHtml(res.level) + '</td>' +
          '<td><code>' + escapeHtml(rulesStr) + '</code></td>' +
          '<td>' + statusBadge + '</td>' +
        '</tr>'
      );
    }).join('');

    var acc = ((tp + tn) / SAMPLES.length * 100).toFixed(1);
    var prec = (tp + fp) ? (tp / (tp + fp) * 100).toFixed(1) : '0.0';
    var rec = (tp + fn) ? (tp / (tp + fn) * 100).toFixed(1) : '0.0';

    animateStatValue(els.statAccuracy, acc, '%');
    animateStatValue(els.statPrecision, prec, '%');
    animateStatValue(els.statRecall, rec, '%');
    animateStatValue(els.statSamples, SAMPLES.length, '');

    els.cmTp.textContent = String(tp);
    els.cmFn.textContent = String(fn);
    els.cmFp.textContent = String(fp);
    els.cmTn.textContent = String(tn);
    els.evalTableBody.innerHTML = rowsHtml;

    renderFailureAnalysis(wrongCases);
  }

  function renderFailureAnalysis(wrongCases) {
    if (!els.failureAnalysisList) return;
    if (!wrongCases.length) {
      els.failureAnalysisList.innerHTML = '<p class="section-subtitle">No failed cases in the current run.</p>';
      return;
    }

    var savedNotes = loadFailureNotes();
    els.failureAnalysisList.innerHTML = wrongCases.map(function (item) {
      var id = item.sample.id;
      var defaults = DEFAULT_FAILURE_DIAGNOSES[id] || {
        why: 'Explain why the heuristics missed or over-scored this message.',
        fix: 'Describe what additional signal or architectural check would catch it.'
      };
      var note = savedNotes[id] || defaults;

      return (
        '<div class="failure-item" data-failure-id="' + escapeHtml(id) + '">' +
          '<div class="card-header-row" style="margin-bottom:4px">' +
            '<strong>' + escapeHtml(id + ': ' + item.sample.title) + '</strong>' +
            '<span class="status-pill status-miss">' + escapeHtml(item.missType + ' · Score ' + item.score + '/100') + '</span>' +
          '</div>' +
          '<p class="section-subtitle" style="margin:0"><strong>Sample:</strong> ' + escapeHtml(item.sample.text) + '</p>' +
          '<p class="section-subtitle" style="margin:0"><strong>Rules fired:</strong> <code>' + escapeHtml(item.rulesStr) + '</code></p>' +
          '<div class="failure-fields">' +
            '<div>' +
              '<label class="failure-field-label" for="fail-why-' + escapeHtml(id) + '">Why it failed</label>' +
              '<textarea id="fail-why-' + escapeHtml(id) + '" class="failure-textarea" data-field="why" data-id="' + escapeHtml(id) + '">' + escapeHtml(note.why) + '</textarea>' +
            '</div>' +
            '<div>' +
              '<label class="failure-field-label" for="fail-fix-' + escapeHtml(id) + '">What would fix it</label>' +
              '<textarea id="fail-fix-' + escapeHtml(id) + '" class="failure-textarea" data-field="fix" data-id="' + escapeHtml(id) + '">' + escapeHtml(note.fix) + '</textarea>' +
            '</div>' +
          '</div>' +
        '</div>'
      );
    }).join('');
  }

  // =========================================================================
  // Event Wiring
  // =========================================================================

  function bindEvents() {
    syncThemeUI();
    window.addEventListener('scroll', handleStickyScroll, { passive: true });
    handleStickyScroll();

    if (els.themeToggle) els.themeToggle.addEventListener('click', toggleTheme);
    if (els.stickyThemeBtn) els.stickyThemeBtn.addEventListener('click', toggleTheme);

    if (els.stickyTopBtn) {
      els.stickyTopBtn.addEventListener('click', function () {
        window.scrollTo({ top: 0, behavior: prefersReducedMotion() ? 'auto' : 'smooth' });
      });
    }

    var startDemo = function () {
      switchView('analyser');
      // P02 demonstrates subdomain spoofing, risky TLD, keywords, brand comparison & urgency
      var demoSample = SAMPLES[1] || SAMPLES[0];
      if (demoSample) {
        els.input.value = demoSample.text;
        updateCharCount();
        runAnalysis(true);
      }
    };

    if (els.demoModeBtn) els.demoModeBtn.addEventListener('click', startDemo);
    if (els.stickyDemoBtn) els.stickyDemoBtn.addEventListener('click', startDemo);

    els.navAnalyser.addEventListener('click', function () { switchView('analyser'); });
    els.navQuiz.addEventListener('click', function () { switchView('quiz'); });
    els.navTests.addEventListener('click', function () { switchView('tests'); });

    if (els.inlineQuizBtn) els.inlineQuizBtn.addEventListener('click', function () { switchView('quiz'); });
    if (els.inlineTestBtn) els.inlineTestBtn.addEventListener('click', function () { switchView('tests'); });

    if (els.input) {
      els.input.addEventListener('input', updateCharCount);
      els.input.addEventListener('keydown', function (e) {
        if ((e.ctrlKey || e.metaKey) && e.key === 'Enter') {
          e.preventDefault();
          runAnalysis(window.innerWidth < 900);
        }
      });
    }

    els.analyseBtn.addEventListener('click', function () {
      runAnalysis(window.innerWidth < 900);
    });
    els.clearBtn.addEventListener('click', clearAnalyser);

    els.tryExampleBtn.addEventListener('click', function () {
      if (!SAMPLES.length) return;
      var s = SAMPLES[state.exampleCursor % SAMPLES.length];
      state.exampleCursor += 1;
      els.input.value = s.text;
      updateCharCount();
      runAnalysis(window.innerWidth < 900);
    });

    // Quick-fill chips fill the textarea so user can inspect or edit before clicking Analyse
    var chipMap = {
      'bank-kyc': SAMPLES[0] ? SAMPLES[0].text : '',
      'parcel-fee': SAMPLES[3] ? SAMPLES[3].text : '',
      'real-otp': SAMPLES[11] ? SAMPLES[11].text : ''
    };
    var chips = document.querySelectorAll('.chip-btn');
    for (var i = 0; i < chips.length; i++) {
      chips[i].addEventListener('click', function () {
        var key = this.getAttribute('data-chip');
        if (chipMap[key]) {
          els.input.value = chipMap[key];
          updateCharCount();
          els.input.focus();
          showToast('Example loaded — click Analyse or press Ctrl+Enter.');
        }
      });
    }

    els.copySummaryBtn.addEventListener('click', copySafeSummary);

    els.toggleAllReasonsBtn.addEventListener('click', function () {
      state.showAllReasons = !state.showAllReasons;
      if (state.currentResult) renderScoreBreakdown(state.currentResult);
    });

    els.toggleAllLessonsBtn.addEventListener('click', function () {
      state.showAllLessons = !state.showAllLessons;
      renderTeachingCards(state.currentResult);
    });

    // Mobile/touch tooltip toggle support
    document.addEventListener('click', function (e) {
      var tipTarget = e.target.closest ? e.target.closest('.has-tooltip') : null;
      var openTips = document.querySelectorAll('.has-tooltip.is-open');
      for (var k = 0; k < openTips.length; k++) {
        if (openTips[k] !== tipTarget) {
          openTips[k].classList.remove('is-open');
        }
      }
      if (tipTarget) {
        tipTarget.classList.toggle('is-open');
      }
    });

    // Quiz bindings
    els.quizBtnPhishing.addEventListener('click', function () { handleQuizGuess('phishing'); });
    els.quizBtnLegit.addEventListener('click', function () { handleQuizGuess('legit'); });
    els.quizNextBtn.addEventListener('click', function () {
      if (state.quiz.index >= state.quiz.deck.length - 1) {
        initQuiz();
      } else {
        state.quiz.index += 1;
        renderQuizCard();
      }
    });
    els.quizResetBtn.addEventListener('click', initQuiz);
    els.quizBackBtn.addEventListener('click', function () { switchView('analyser'); });

    // Test runner bindings
    els.rerunTestsBtn.addEventListener('click', function () {
      renderTestRunner();
      showToast('Re-ran 20-sample benchmark.');
    });
    els.testsBackBtn.addEventListener('click', function () { switchView('analyser'); });

    els.failureAnalysisList.addEventListener('input', function (e) {
      var ta = e.target;
      if (!ta.classList.contains('failure-textarea')) return;
      var id = ta.getAttribute('data-id');
      var field = ta.getAttribute('data-field');
      var notes = loadFailureNotes();
      notes[id] = notes[id] || Object.assign({}, DEFAULT_FAILURE_DIAGNOSES[id] || { why: '', fix: '' });
      notes[id][field] = ta.value;
      saveFailureNotes(notes);
    });

    els.resetNotesBtn.addEventListener('click', function () {
      try {
        localStorage.removeItem('phishlens-failure-notes');
      } catch (e) {
        // Ignore storage error
      }
      renderTestRunner();
      showToast('Reset failure notes to defaults.');
    });

    // Animated placeholder cycling while textarea is empty & unfocused
    if (!prefersReducedMotion()) {
      setInterval(function () {
        if (!els.input || els.input.value.length > 0 || document.activeElement === els.input) return;
        state.placeholderIdx = (state.placeholderIdx + 1) % PLACEHOLDERS.length;
        els.input.setAttribute('placeholder', PLACEHOLDERS[state.placeholderIdx]);
      }, 3800);
    }

    // Initial render
    updateCharCount();
    renderTeachingCards(null);
  }

  bindEvents();
})();
