/* =========================================================
   PhishGuard AI – Frontend Application Controller
   ========================================================= */

(() => {
  "use strict";

  const VIEW_TITLES = {
    dashboard: "Dashboard",
    "analyse-message": "Analyse Message",
    "analyse-url": "Analyse URL",
    results: "Analysis Results",
    history: "History",
    awareness: "Security Awareness",
    assistant: "AI Assistant",
    about: "About Project",
  };

  const SAMPLE_MESSAGES = {
    bank_kyc:
      "URGENT: Your HDFC Bank account has been suspended due to incomplete KYC. Verify immediately at http://hdfc-kyc-update.top/login to avoid permanent freeze.",
    parcel_fee:
      "India Post: Your parcel is held at customs due to unpaid duty charges of Rs 49. Pay now to release delivery: https://indiapost-customs-fee.xyz/track",
    whatsapp_hr:
      "Hi, I am Sarah from HR Talent Partners. We are hiring part-time remote workers paying $150-$400 daily for simple app likes. Register urgently at http://easy-task-earn.top",
    m365_email:
      "Microsoft 365 Security: Your email password expires in 3 hours. Keep your current password by signing in at https://microsoft-owa-auth.top/verify",
    legit_otp:
      "Your HDFC Bank OTP for transaction of Rs 1,250 at Amazon is 482910. Valid for 10 mins. Do NOT share this OTP with anyone, including bank staff.",
    legit_chat:
      "Hi team, I uploaded the Q4 sprint slides to Google Drive. Please review section 3 before tomorrow's standup meeting at 10 AM.",
  };

  const SAMPLE_URLS = {
    subdomain_spoof: "https://sbi.co.in.verify-kyc.xyz/auth/login",
    typosquat: "http://paypa1-resolution-center.com/signin",
    ip_trap: "http://192.168.45.12/webscr/paypal/login.php",
    at_trick: "https://hdfcbank.com@evil-login-portal.ru/auth",
    shortener: "https://bit.ly/boa-unlock-now-urgent",
    legit_github: "https://github.com/scikit-learn/scikit-learn",
  };

  const AWARENESS_ARTICLES = [
    {
      tag: "URL Anatomy",
      title: "How to Read a Link Like a Security Analyst",
      summary:
        "Attackers hide malicious domains inside long URLs by placing trusted brand names in subdomains. On mobile screens, the real owner often gets pushed off-screen.",
      tips: [
        "Read right-to-left before the first single '/' to find the true Registered Domain (e.g., in sbi.co.in.verify-kyc.xyz, the real owner is verify-kyc.xyz).",
        "Watch out for lookalike substitutions like paypa1.com (1 instead of l) or xn-- Punycode domains.",
        "Ignore everything before '@' in URLs like https://bank.com@evil.ru—browsers open evil.ru.",
      ],
    },
    {
      tag: "Smishing & WhatsApp",
      title: "Why SMS & WhatsApp Scams Work So Well",
      summary:
        "Smishing (SMS phishing) and WhatsApp scams exploit personal trust and small mobile screens. Common lures include KYC suspension, unpaid parcel fees, and fake part-time job offers.",
      tips: [
        "Banks never ask for OTPs, ATM PINs, CVVs, or KYC updates via random links.",
        "Be skeptical of unsolicited WhatsApp job offers promising high daily pay for simple clicks.",
        "Even if a message comes from a friend's number, verify via voice call before sending money or gift cards.",
      ],
    },
    {
      tag: "Social Engineering",
      title: "Spotting Psychological Manipulation Cues",
      summary:
        "Phishers rarely rely on technical exploits alone—they manufacture panic, urgency, or greed so you click before thinking critically.",
      tips: [
        "Red-flag phrases: 'within 24 hours', 'permanently frozen', 'final notice', 'claim before midnight'.",
        "Genuine security alerts inform you of activity and tell you to open the official app directly.",
        "Never act immediately on threatening legal, tax, or electricity disconnection notices.",
      ],
    },
    {
      tag: "Safe Habits",
      title: "5-Second Verification Checklist Before You Click",
      summary:
        "Building a repeatable verification habit eliminates over 95% of credential-harvesting and payment scams.",
      tips: [
        "Instead of clicking links in messages, open a fresh browser tab or use the official mobile app.",
        "Enable app-based Multi-Factor Authentication (MFA) or passkeys instead of SMS-only codes.",
        "Paste suspicious messages or links into PhishGuard AI to inspect them safely with zero clicks.",
      ],
    },
  ];

  const PHISHING_EXAMPLES = [
    {
      channel: "SMS Phishing",
      title: "Fake Bank KYC Suspension",
      text: "URGENT: Your SBI YONO account will be blocked in 24 hours! Update KYC now at http://sbi.co.in.verify-kyc.xyz/auth",
      redFlags:
        "1) Artificial 24-hour panic deadline. 2) Unencrypted http://. 3) Subdomain spoofing: 'sbi.co.in' is just a subdomain of 'verify-kyc.xyz'.",
      type: "message",
    },
    {
      channel: "WhatsApp Scam",
      title: "Unpaid Customs Parcel Fee",
      text: "India Post: Your parcel is held at customs due to unpaid duty charges of Rs 49. Pay now: https://indiapost-customs-fee.xyz/track",
      redFlags:
        "1) Small urgent fee bait (Rs 49) designed to steal card/UPI details. 2) Lookalike domain 'indiapost-customs-fee.xyz' instead of official 'indiapost.gov.in'.",
      type: "message",
    },
    {
      channel: "Email Phishing",
      title: "Corporate Password Expiry Lure",
      text: "Microsoft 365 Security: Your email password expires in 3 hours. Keep your current password by signing in at https://microsoft-owa-auth.top/verify",
      redFlags:
        "1) 3-hour countdown pressure. 2) Risky '.top' domain impersonating Microsoft ('microsoft-owa-auth.top' instead of 'microsoftonline.com').",
      type: "message",
    },
    {
      channel: "Deceptive URL",
      title: "Typosquatting + Credential Path",
      text: "http://paypa1-resolution-center.com/signin",
      redFlags:
        "1) Digit '1' replaces 'l' in 'paypa1'. 2) Plain HTTP without TLS. 3) Not the official 'paypal.com' domain.",
      type: "url",
    },
  ];

  const QUIZ_QUESTIONS = [
    {
      prompt: "You receive this SMS on your phone. Is it Phishing or Legitimate?",
      sample:
        "HDFC Bank: Your OTP for Rs 1,499 at Amazon is 739104. Do NOT share this OTP with anyone, including bank staff.",
      answer: "legit",
      explanation:
        "Legitimate! It contains no external phishing link, specifies the exact transaction amount, and explicitly warns you never to share the OTP.",
    },
    {
      prompt: "Inspect this link carefully (do not click). Is it Phishing or Legitimate?",
      sample: "https://accounts.google.com.security-alert-check.xyz/signin",
      answer: "phishing",
      explanation:
        "Phishing! 'accounts.google.com' is only a subdomain. The real registered domain is 'security-alert-check.xyz' on a high-risk '.xyz' TLD.",
    },
    {
      prompt: "A WhatsApp message from an unknown number says:",
      sample:
        "Hi, I'm from HR Partners! Earn $250/day liking YouTube videos part-time. Register urgently with bank details at http://easy-task-earn.top",
      answer: "phishing",
      explanation:
        "Phishing / Task Scam! Unsolicited high-pay part-time offers asking you to register on '.top' domains are classic advance-fee and data-theft traps.",
    },
    {
      prompt: "Check this URL structure. Is it Phishing or Legitimate?",
      sample: "https://support.apple.com/en-us/HT204759",
      answer: "legit",
      explanation:
        "Legitimate! The registered domain before the first '/' is 'apple.com' using HTTPS, with 'support' as Apple's official subdomain.",
    },
    {
      prompt: "You receive an email with this link. Is it Phishing or Legitimate?",
      sample: "https://hdfcbank.com@evil-login-portal.ru/auth",
      answer: "phishing",
      explanation:
        "Phishing! The '@' symbol tricks users into looking at 'hdfcbank.com', but browsers ignore everything before '@' and navigate to 'evil-login-portal.ru'.",
    },
    {
      prompt: "An email from your bank states:",
      sample:
        "Chase Bank: Your monthly statement for November 2026 is ready. Open the official Chase app or visit chase.com directly to view it.",
      answer: "legit",
      explanation:
        "Legitimate! It uses no panic threats, asks for no passwords or PINs, and directs you to open the official app yourself.",
    },
  ];

  // Application State
  const state = {
    currentView: "dashboard",
    previousView: "dashboard",
    selectedChannel: "auto",
    lastResult: null,
    quizIndex: 0,
    quizScore: 0,
    quizAnswered: false,
    chatHistory: [],
    serverGeminiConfigured: false,
    resultVoiceLang: "en",
    isSpeaking: false,
  };

  // DOM Helpers
  const $ = (sel) => document.querySelector(sel);
  const $$ = (sel) => Array.from(document.querySelectorAll(sel));

  function escapeHtml(str) {
    return String(str)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function showToast(msg) {
    const el = $("#toast");
    el.textContent = msg;
    el.classList.remove("hidden");
    clearTimeout(showToast._timer);
    showToast._timer = setTimeout(() => el.classList.add("hidden"), 3000);
  }

  function formatRelativeTime(isoString) {
    if (!isoString) return "";
    const dt = new Date(isoString);
    if (Number.isNaN(dt.getTime())) return isoString;
    return dt.toLocaleString(undefined, {
      month: "short",
      day: "numeric",
      hour: "2-digit",
      minute: "2-digit",
    });
  }

  function riskBadgeClass(riskLevel) {
    if (riskLevel === "High Risk") return "risk-high";
    if (riskLevel === "Medium Risk") return "risk-medium";
    return "risk-low";
  }

  // Navigation
  function navigateTo(viewName) {
    if (!$(`#view-${viewName}`)) return;
    if (viewName !== "results" && state.currentView !== "results") {
      state.previousView = state.currentView;
    } else if (viewName !== "results" && state.currentView === "results") {
      state.previousView = viewName;
    }
    state.currentView = viewName;

    $$(".view").forEach((v) => v.classList.remove("active"));
    $(`#view-${viewName}`).classList.add("active");

    $$(".nav-item").forEach((btn) => {
      btn.classList.toggle("active", btn.dataset.view === viewName);
    });

    $("#topbarBreadcrumb").textContent = `PhishGuard AI / ${VIEW_TITLES[viewName] || "Dashboard"}`;

    // Close mobile sidebar if open
    $("#sidebar").classList.remove("open");
    $("#sidebarBackdrop").classList.remove("show");

    if (viewName === "dashboard") loadDashboardStats();
    if (viewName === "history") loadHistory();
    if (viewName === "assistant") refreshAssistantContextUI();
    if (viewName === "about") loadModelInfo();
    stopVoiceSpeech();
    window.scrollTo({ top: 0, behavior: "smooth" });
  }

  function initNavigation() {
    $$(".nav-item").forEach((btn) => {
      btn.addEventListener("click", () => navigateTo(btn.dataset.view));
    });

    $$("[data-goto]").forEach((el) => {
      el.addEventListener("click", () => navigateTo(el.dataset.goto));
      if (el.getAttribute("role") === "button") {
        el.addEventListener("keydown", (e) => {
          if (e.key === "Enter" || e.key === " ") {
            e.preventDefault();
            navigateTo(el.dataset.goto);
          }
        });
      }
    });

    $("#menuToggleBtn").addEventListener("click", () => {
      $("#sidebar").classList.toggle("open");
      $("#sidebarBackdrop").classList.toggle("show");
    });

    $("#sidebarBackdrop").addEventListener("click", () => {
      $("#sidebar").classList.remove("open");
      $("#sidebarBackdrop").classList.remove("show");
    });

    $("#resultsBackBtn").addEventListener("click", () => {
      navigateTo(state.previousView || "dashboard");
    });

    $("#resultsNewScanBtn").addEventListener("click", () => {
      const target =
        state.lastResult && state.lastResult.input_type === "url"
          ? "analyse-url"
          : "analyse-message";
      navigateTo(target);
    });
  }

  // Dashboard Stats & Recent Activity
  async function loadDashboardStats() {
    try {
      const res = await fetch("/api/stats");
      const data = await res.json();

      $("#statTotalScans").textContent = data.total_scans ?? 0;
      $("#statScanSplit").textContent = `${data.message_scans ?? 0} messages • ${data.url_scans ?? 0} URLs`;
      $("#statThreats").textContent = data.threats_detected ?? 0;
      $("#statThreatSplit").textContent = `${data.high_risk_count ?? 0} high risk • ${data.medium_risk_count ?? 0} medium risk`;
      $("#statSafe").textContent = data.safe_count ?? 0;
      $("#statAvgScore").textContent = Number(data.avg_risk_score ?? 0).toFixed(1);

      if (data.model_summary) {
        $("#statModelAcc").textContent = `ML CV: ${data.model_summary.message_accuracy}% Msg • ${data.model_summary.url_accuracy}% URL`;
      }

      renderRecentActivity(data.recent_activity || []);
    } catch (err) {
      console.error("Failed to load dashboard stats:", err);
    }
  }

  function renderRecentActivity(items) {
    const container = $("#recentActivityList");
    if (!items.length) {
      container.innerHTML = `
        <div class="empty-state">
          <p>No scans recorded yet. Click <strong>Run Demo Scan</strong> or paste a message/URL to run your first real ML analysis.</p>
        </div>
      `;
      return;
    }

    container.innerHTML = items
      .map(
        (item) => `
      <div class="recent-item" data-record-id="${item.id}" role="button" tabindex="0">
        <div class="recent-left">
          <span class="type-badge ${item.input_type === "url" ? "type-url" : "type-message"}">
            ${escapeHtml(item.input_type)}
          </span>
          <div style="min-width: 0;">
            <div class="recent-preview">${escapeHtml(item.input_preview)}</div>
            <div class="recent-time">${escapeHtml(formatRelativeTime(item.created_at))} • ${escapeHtml(item.detection_result)}</div>
          </div>
        </div>
        <div class="recent-right">
          <span class="risk-badge ${riskBadgeClass(item.risk_level)}">
            ${item.risk_score}/100 • ${escapeHtml(item.risk_level)}
          </span>
        </div>
      </div>
    `
      )
      .join("");

    container.querySelectorAll(".recent-item").forEach((row) => {
      const openItem = () => openHistoryResult(Number(row.dataset.recordId));
      row.addEventListener("click", openItem);
      row.addEventListener("keydown", (e) => {
        if (e.key === "Enter" || e.key === " ") {
          e.preventDefault();
          openItem();
        }
      });
    });
  }

  async function openHistoryResult(recordId) {
    try {
      const res = await fetch(`/api/history/${recordId}`);
      if (!res.ok) throw new Error("Unable to load analysis record.");
      const data = await res.json();
      state.previousView = state.currentView;
      renderResults(data);
      navigateTo("results");
    } catch (err) {
      showToast(err.message);
    }
  }

  // Demo Scan button on Dashboard (runs real backend ML analysis)
  function initDemoScan() {
    $("#demoScanBtn").addEventListener("click", async () => {
      const btn = $("#demoScanBtn");
      btn.disabled = true;
      btn.textContent = "Scanning...";
      try {
        const res = await fetch("/api/analyse/message", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            message: SAMPLE_MESSAGES.bank_kyc,
            channel: "sms",
          }),
        });
        const data = await res.json();
        if (!res.ok) throw new Error(data.error || "Demo scan failed.");
        state.previousView = "dashboard";
        renderResults(data);
        navigateTo("results");
        showToast("Real ML demo scan completed & saved to SQLite");
      } catch (err) {
        showToast(err.message);
      } finally {
        btn.disabled = false;
        btn.textContent = "Run Demo Scan";
      }
    });
  }

  // Message Analyser
  function initMessageAnalyser() {
    const textarea = $("#messageInput");
    const countEl = $("#messageCharCount");
    const errEl = $("#messageError");
    const loader = $("#messageLoading");
    const submitBtn = $("#analyseMessageBtn");

    $$(".channel-pills .pill-btn").forEach((pill) => {
      pill.addEventListener("click", () => {
        $$(".channel-pills .pill-btn").forEach((p) => p.classList.remove("active"));
        pill.classList.add("active");
        state.selectedChannel = pill.dataset.channel;
      });
    });

    textarea.addEventListener("input", () => {
      countEl.textContent = `${textarea.value.length.toLocaleString()} / 8,000`;
      errEl.classList.add("hidden");
    });

    $$("[data-sample-msg]").forEach((chip) => {
      chip.addEventListener("click", () => {
        const key = chip.dataset.sampleMsg;
        textarea.value = SAMPLE_MESSAGES[key] || "";
        countEl.textContent = `${textarea.value.length.toLocaleString()} / 8,000`;
        errEl.classList.add("hidden");
      });
    });

    $("#clearMessageBtn").addEventListener("click", () => {
      textarea.value = "";
      countEl.textContent = "0 / 8,000";
      errEl.classList.add("hidden");
      textarea.focus();
    });

    submitBtn.addEventListener("click", async () => {
      const msg = textarea.value.trim();
      errEl.classList.add("hidden");

      if (!msg) {
        errEl.textContent = "Please paste an SMS, WhatsApp, or email message to analyse.";
        errEl.classList.remove("hidden");
        return;
      }
      if (msg.length < 6) {
        errEl.textContent = "Message is too short. Enter at least 6 characters.";
        errEl.classList.remove("hidden");
        return;
      }

      submitBtn.disabled = true;
      loader.classList.remove("hidden");
      try {
        const res = await fetch("/api/analyse/message", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ message: msg, channel: state.selectedChannel }),
        });
        const data = await res.json();
        if (!res.ok) throw new Error(data.error || "Analysis failed.");

        state.previousView = "analyse-message";
        renderResults(data);
        navigateTo("results");
      } catch (err) {
        errEl.textContent = err.message;
        errEl.classList.remove("hidden");
      } finally {
        submitBtn.disabled = false;
        loader.classList.add("hidden");
      }
    });
  }

  // URL Analyser
  function initUrlAnalyser() {
    const input = $("#urlInput");
    const errEl = $("#urlError");
    const loader = $("#urlLoading");
    const submitBtn = $("#analyseUrlBtn");

    input.addEventListener("input", () => errEl.classList.add("hidden"));
    input.addEventListener("keydown", (e) => {
      if (e.key === "Enter") {
        e.preventDefault();
        submitBtn.click();
      }
    });

    $$("[data-sample-url]").forEach((chip) => {
      chip.addEventListener("click", () => {
        input.value = SAMPLE_URLS[chip.dataset.sampleUrl] || "";
        errEl.classList.add("hidden");
      });
    });

    $("#clearUrlBtn").addEventListener("click", () => {
      input.value = "";
      errEl.classList.add("hidden");
      input.focus();
    });

    submitBtn.addEventListener("click", async () => {
      const rawUrl = input.value.trim();
      errEl.classList.add("hidden");

      if (!rawUrl) {
        errEl.textContent = "Please paste a suspicious URL or domain to analyse.";
        errEl.classList.remove("hidden");
        return;
      }
      if (/\s/.test(rawUrl)) {
        errEl.textContent = "URLs cannot contain spaces. Paste a single link at a time.";
        errEl.classList.remove("hidden");
        return;
      }
      if (!rawUrl.includes(".") && !rawUrl.includes("[.]")) {
        errEl.textContent = "Please enter a valid URL or domain (e.g. https://example.com/login).";
        errEl.classList.remove("hidden");
        return;
      }

      submitBtn.disabled = true;
      loader.classList.remove("hidden");
      try {
        const res = await fetch("/api/analyse/url", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ url: rawUrl }),
        });
        const data = await res.json();
        if (!res.ok) throw new Error(data.error || "URL analysis failed.");

        state.previousView = "analyse-url";
        renderResults(data);
        navigateTo("results");
      } catch (err) {
        errEl.textContent = err.message;
        errEl.classList.remove("hidden");
      } finally {
        submitBtn.disabled = false;
        loader.classList.add("hidden");
      }
    });
  }

  // Render Results Page
  function renderHighlightedText(rawText, highlights) {
    if (!highlights || !highlights.length) {
      return escapeHtml(rawText);
    }
    const sorted = [...highlights].sort((a, b) => a.start - b.start);
    let out = "";
    let cursor = 0;

    for (const h of sorted) {
      if (h.start < cursor || h.start >= rawText.length) continue;
      const end = Math.min(h.end, rawText.length);
      if (h.start > cursor) {
        out += escapeHtml(rawText.slice(cursor, h.start));
      }
      const sevClass =
        h.severity === "high" ? "hl-high" : h.severity === "medium" ? "hl-medium" : "hl-low";
      out += `<mark class="hl-mark ${sevClass}" title="${escapeHtml(h.category)}: ${escapeHtml(h.reason)}">${escapeHtml(rawText.slice(h.start, end))}</mark>`;
      cursor = end;
    }

    if (cursor < rawText.length) {
      out += escapeHtml(rawText.slice(cursor));
    }
    return out;
  }

  function renderAnatomyBlock(anatomy) {
    return `
      <div class="anatomy-box">
        <div class="muted-text" style="font-size: 0.82rem;">Safe Defanged View (Non-Clickable): <code style="color:#22d3ee;">${escapeHtml(anatomy.defanged)}</code></div>
        <div class="anatomy-parts">
          <div class="anatomy-part">
            <small>Protocol</small>
            <strong>${escapeHtml(anatomy.scheme === "none" ? "Omitted" : anatomy.scheme + "://")}</strong>
          </div>
          <div class="anatomy-part">
            <small>Subdomains</small>
            <strong>${escapeHtml(anatomy.subdomains || "(none)")}</strong>
          </div>
          <div class="anatomy-part owner-highlight">
            <small>Real Registered Domain</small>
            <strong style="color:#22d3ee;">${escapeHtml(anatomy.registered_domain || anatomy.host)}</strong>
          </div>
          <div class="anatomy-part">
            <small>TLD / Suffix</small>
            <strong>${escapeHtml(anatomy.tld ? "." + anatomy.tld : "(none)")}</strong>
          </div>
          <div class="anatomy-part">
            <small>Path &amp; Query</small>
            <strong>${escapeHtml(anatomy.path_query || "/")}</strong>
          </div>
        </div>
      </div>
    `;
  }

  function renderResults(data) {
    state.lastResult = data;

    // Meta pill
    const typeLabel = data.input_type === "url" ? "URL Static Scan" : `Message • ${(data.channel || "auto").toUpperCase()}`;
    $("#resMetaBadge").textContent = `${typeLabel}${data.created_at ? " • " + formatRelativeTime(data.created_at) : ""}`;

    // Circular Risk Gauge Animation (r = 66 => circumference ≈ 414.69)
    const score = Math.max(0, Math.min(100, Number(data.risk_score || 0)));
    const circumference = 2 * Math.PI * 66;
    const progressEl = $("#gaugeProgress");
    const colorMap = {
      red: "#ef4444",
      yellow: "#eab308",
      green: "#22c55e",
    };
    const strokeColor = colorMap[data.risk_color] || "#22c55e";

    progressEl.style.stroke = strokeColor;
    progressEl.style.strokeDashoffset = String(circumference);
    requestAnimationFrame(() => {
      const offset = circumference * (1 - score / 100);
      progressEl.style.strokeDashoffset = String(offset);
    });

    const scoreEl = $("#resRiskScore");
    scoreEl.textContent = String(score);
    scoreEl.style.color = strokeColor;

    // Verdict badges & explanation
    const badgeEl = $("#resRiskLevelBadge");
    badgeEl.textContent = data.risk_level;
    badgeEl.className = `risk-badge ${riskBadgeClass(data.risk_level)}`;

    $("#resMlConfidence").textContent = `ML Probability: ${data.ml_probability}%`;
    $("#resDetectionTitle").textContent = data.detection_result;
    $("#resExplanation").textContent = data.explanation;

    // Highlighted text / URL (never rendered as clickable link!)
    const sourceText = data.input_text || "";
    $("#resHighlightedBox").innerHTML = renderHighlightedText(sourceText, data.highlights || []);
    if (data.input_type === "url") {
      $("#resHighlightedBox").classList.add("mono");
    } else {
      $("#resHighlightedBox").classList.remove("mono");
    }

    const legendEl = $("#resHighlightLegend");
    if (data.highlights && data.highlights.length) {
      const uniqueCats = [];
      const seen = new Set();
      for (const h of data.highlights) {
        const key = `${h.category}:${h.text.toLowerCase()}`;
        if (!seen.has(key)) {
          seen.add(key);
          uniqueCats.push(h);
        }
      }
      legendEl.innerHTML = uniqueCats
        .slice(0, 8)
        .map(
          (h) =>
            `<span class="legend-chip"><strong>${escapeHtml(h.text)}</strong> — ${escapeHtml(h.category)}</span>`
        )
        .join("");
    } else {
      legendEl.innerHTML = `<span class="legend-chip">No suspicious trigger words or deceptive URL segments highlighted.</span>`;
    }

    // URL Anatomy section
    const anatomyCard = $("#resUrlAnatomyCard");
    const anatomyBody = $("#resUrlAnatomyBody");
    if (data.input_type === "url" && data.url_anatomy) {
      anatomyCard.classList.remove("hidden");
      anatomyBody.innerHTML = renderAnatomyBlock(data.url_anatomy);
    } else if (data.embedded_urls && data.embedded_urls.length) {
      anatomyCard.classList.remove("hidden");
      anatomyBody.innerHTML = data.embedded_urls.map((u) => renderAnatomyBlock(u.anatomy)).join("");
    } else {
      anatomyCard.classList.add("hidden");
      anatomyBody.innerHTML = "";
    }

    // Suspicious elements tags & Reasons
    const tagsEl = $("#resSuspiciousTags");
    if (data.suspicious_elements && data.suspicious_elements.length) {
      tagsEl.innerHTML = data.suspicious_elements
        .map((s) => `<span class="susp-tag">${escapeHtml(s)}</span>`)
        .join("");
    } else {
      tagsEl.innerHTML = `<span class="risk-badge risk-low">No high-risk elements flagged</span>`;
    }

    $("#resReasonsList").innerHTML = (data.reasons || [])
      .map((r) => `<li>${escapeHtml(r)}</li>`)
      .join("");

    // Top ML features
    const mlEl = $("#resMlFeatures");
    if (data.ml_top_features && data.ml_top_features.length) {
      mlEl.innerHTML = data.ml_top_features
        .map(
          (f) =>
            `<span class="ml-feat-chip ${f.direction === "phishing" ? "ml-feat-phish" : "ml-feat-safe"}">${escapeHtml(f.feature)} (${f.contribution > 0 ? "+" : ""}${f.contribution})</span>`
        )
        .join("");
    } else {
      mlEl.innerHTML = `<span class="muted-text" style="font-size:0.82rem;">Baseline neutral token distribution.</span>`;
    }

    // Recommendations
    $("#resRecommendationsList").innerHTML = (data.recommendations || [])
      .map((rec) => `<li>${escapeHtml(rec)}</li>`)
      .join("");
  }

  function initCopyReport() {
    $("#copySafeReportBtn").addEventListener("click", async () => {
      if (!state.lastResult) return;
      const r = state.lastResult;
      const summary = [
        `[PhishGuard AI Security Report]`,
        `Type: ${r.input_type.toUpperCase()}`,
        `Risk Score: ${r.risk_score}/100 (${r.risk_level})`,
        `Verdict: ${r.detection_result}`,
        `ML Phishing Probability: ${r.ml_probability}%`,
        `Reasons:`,
        ...(r.reasons || []).map((x) => `- ${x}`),
        `Recommendations:`,
        ...(r.recommendations || []).map((x) => `- ${x}`),
      ].join("\n");

      try {
        await navigator.clipboard.writeText(summary);
        showToast("Safe summary copied to clipboard!");
      } catch {
        showToast("Clipboard permission unavailable in this browser context.");
      }
    });
  }

  // History Page
  async function loadHistory() {
    const q = $("#historySearchInput").value.trim();
    const type = $("#historyTypeFilter").value;
    const riskLevel = $("#historyRiskFilter").value;

    const params = new URLSearchParams();
    if (q) params.set("q", q);
    if (type) params.set("type", type);
    if (riskLevel) params.set("risk_level", riskLevel);

    try {
      const res = await fetch(`/api/history?${params.toString()}`);
      const data = await res.json();
      renderHistoryTable(data.items || []);
    } catch (err) {
      console.error("Failed to load history:", err);
    }
  }

  function renderHistoryTable(items) {
    const tbody = $("#historyTableBody");
    const emptyEl = $("#historyEmptyState");

    if (!items.length) {
      tbody.innerHTML = "";
      emptyEl.classList.remove("hidden");
      return;
    }

    emptyEl.classList.add("hidden");
    tbody.innerHTML = items
      .map(
        (item) => `
      <tr>
        <td style="white-space:nowrap; color:var(--text-secondary); font-size:0.8rem;">${escapeHtml(formatRelativeTime(item.created_at))}</td>
        <td><span class="type-badge ${item.input_type === "url" ? "type-url" : "type-message"}">${escapeHtml(item.input_type)}</span></td>
        <td class="preview-cell" title="${escapeHtml(item.input_preview)}">${escapeHtml(item.input_preview)}</td>
        <td><strong>${item.risk_score}</strong>/100</td>
        <td><span class="risk-badge ${riskBadgeClass(item.risk_level)}">${escapeHtml(item.risk_level)}</span></td>
        <td>${escapeHtml(item.detection_result)}</td>
        <td style="white-space:nowrap;">
          <button class="btn btn-outline btn-sm" data-view-id="${item.id}">View</button>
          <button class="btn btn-danger-outline btn-sm" data-del-id="${item.id}">Delete</button>
        </td>
      </tr>
    `
      )
      .join("");

    tbody.querySelectorAll("[data-view-id]").forEach((btn) => {
      btn.addEventListener("click", () => openHistoryResult(Number(btn.dataset.viewId)));
    });

    tbody.querySelectorAll("[data-del-id]").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const id = Number(btn.dataset.delId);
        const res = await fetch(`/api/history/${id}`, { method: "DELETE" });
        if (res.ok) {
          showToast("History entry deleted.");
          loadHistory();
        }
      });
    });
  }

  function initHistoryControls() {
    let searchTimer = null;
    $("#historySearchInput").addEventListener("input", () => {
      clearTimeout(searchTimer);
      searchTimer = setTimeout(loadHistory, 220);
    });
    $("#historyTypeFilter").addEventListener("change", loadHistory);
    $("#historyRiskFilter").addEventListener("change", loadHistory);

    $("#clearHistoryBtn").addEventListener("click", async () => {
      if (!window.confirm("Clear all saved analysis history from SQLite?")) return;
      const res = await fetch("/api/history", { method: "DELETE" });
      if (res.ok) {
        showToast("All analysis history cleared.");
        loadHistory();
        loadDashboardStats();
      }
    });
  }

  // Security Awareness Hub
  function initAwarenessHub() {
    // Tabs
    $$(".awareness-tabs .tab-btn").forEach((btn) => {
      btn.addEventListener("click", () => {
        $$(".awareness-tabs .tab-btn").forEach((b) => b.classList.remove("active"));
        $$(".tab-panel").forEach((p) => p.classList.remove("active"));
        btn.classList.add("active");
        $(`#tab-${btn.dataset.tab}`).classList.add("active");
      });
    });

    // Articles
    $("#articlesGrid").innerHTML = AWARENESS_ARTICLES.map(
      (art) => `
      <article class="glass-card article-card">
        <span class="article-tag">${escapeHtml(art.tag)}</span>
        <h3>${escapeHtml(art.title)}</h3>
        <p>${escapeHtml(art.summary)}</p>
        <ul class="article-tips">
          ${art.tips.map((t) => `<li>${escapeHtml(t)}</li>`).join("")}
        </ul>
      </article>
    `
    ).join("");

    // Examples
    $("#examplesGrid").innerHTML = PHISHING_EXAMPLES.map(
      (ex, idx) => `
      <article class="glass-card example-card">
        <span class="article-tag">${escapeHtml(ex.channel)}</span>
        <h3>${escapeHtml(ex.title)}</h3>
        <div class="example-snippet mono">${escapeHtml(ex.text)}</div>
        <div id="exFlags-${idx}" class="example-flags hidden">
          <strong>Red Flags:</strong> ${escapeHtml(ex.redFlags)}
        </div>
        <div class="example-actions">
          <button type="button" class="btn btn-outline btn-sm" data-toggle-flag="${idx}">Reveal Red Flags</button>
          <button type="button" class="btn btn-primary btn-sm" data-scan-example="${idx}">Test in Analyser</button>
        </div>
      </article>
    `
    ).join("");

    $$("[data-toggle-flag]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const box = $(`#exFlags-${btn.dataset.toggleFlag}`);
        const isHidden = box.classList.toggle("hidden");
        btn.textContent = isHidden ? "Reveal Red Flags" : "Hide Red Flags";
      });
    });

    $$("[data-scan-example]").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const ex = PHISHING_EXAMPLES[Number(btn.dataset.scanExample)];
        btn.disabled = true;
        btn.textContent = "Scanning...";
        try {
          const endpoint = ex.type === "url" ? "/api/analyse/url" : "/api/analyse/message";
          const payload = ex.type === "url" ? { url: ex.text } : { message: ex.text, channel: "auto" };
          const res = await fetch(endpoint, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify(payload),
          });
          const data = await res.json();
          if (!res.ok) throw new Error(data.error || "Scan failed");
          state.previousView = "awareness";
          renderResults(data);
          navigateTo("results");
        } catch (err) {
          showToast(err.message);
        } finally {
          btn.disabled = false;
          btn.textContent = "Test in Analyser";
        }
      });
    });

    renderQuizQuestion();
  }

  function renderQuizQuestion() {
    const container = $("#quizContainer");
    const total = QUIZ_QUESTIONS.length;

    if (state.quizIndex >= total) {
      const pct = Math.round((state.quizScore / total) * 100);
      const badgeClass = pct >= 80 ? "risk-low" : pct >= 50 ? "risk-medium" : "risk-high";
      container.innerHTML = `
        <div style="text-align:center; padding: 1rem 0;">
          <span class="risk-badge ${badgeClass}" style="margin-bottom:0.8rem;">Quiz Completed</span>
          <h2 style="font-size:1.75rem; margin-bottom:0.4rem;">Your Score: ${state.quizScore} / ${total} (${pct}%)</h2>
          <p class="muted-text" style="margin-bottom:1.4rem;">
            ${pct >= 80 ? "Sharp eye! You spotted social-engineering cues and deceptive domains reliably." : "Good practice! Review the Security Awareness articles and try again to sharpen your instincts."}
          </p>
          <button id="retakeQuizBtn" class="btn btn-primary">Retake Quiz</button>
        </div>
      `;
      $("#retakeQuizBtn").addEventListener("click", () => {
        state.quizIndex = 0;
        state.quizScore = 0;
        state.quizAnswered = false;
        renderQuizQuestion();
      });
      return;
    }

    const q = QUIZ_QUESTIONS[state.quizIndex];
    const progressPct = Math.round((state.quizIndex / total) * 100);

    container.innerHTML = `
      <div class="quiz-progress-row">
        <span>Question ${state.quizIndex + 1} of ${total}</span>
        <span>Score: <strong>${state.quizScore}</strong></span>
      </div>
      <div class="quiz-progress-bar">
        <div class="quiz-progress-fill" style="width:${progressPct}%"></div>
      </div>
      <h3>${escapeHtml(q.prompt)}</h3>
      <div class="quiz-sample-box mono">${escapeHtml(q.sample)}</div>
      <div class="quiz-options">
        <button type="button" class="quiz-opt-btn" data-choice="phishing">🚨 Phishing / Scam</button>
        <button type="button" class="quiz-opt-btn" data-choice="legit">✅ Legitimate / Safe</button>
      </div>
      <div id="quizFeedback" class="quiz-feedback hidden"></div>
      <div style="display:flex; justify-content:flex-end;">
        <button id="quizNextBtn" type="button" class="btn btn-cyan hidden">
          ${state.quizIndex === total - 1 ? "See Final Score →" : "Next Question →"}
        </button>
      </div>
    `;

    state.quizAnswered = false;
    container.querySelectorAll(".quiz-opt-btn").forEach((btn) => {
      btn.addEventListener("click", () => {
        if (state.quizAnswered) return;
        state.quizAnswered = true;
        const choice = btn.dataset.choice;
        const isCorrect = choice === q.answer;
        if (isCorrect) state.quizScore += 1;

        container.querySelectorAll(".quiz-opt-btn").forEach((b) => {
          b.disabled = true;
          if (b.dataset.choice === q.answer) b.classList.add("correct");
          else if (b === btn && !isCorrect) b.classList.add("wrong");
        });

        const fb = $("#quizFeedback");
        fb.classList.remove("hidden");
        fb.style.background = isCorrect ? "var(--green-bg)" : "var(--red-bg)";
        fb.style.border = `1px solid ${isCorrect ? "var(--green-border)" : "var(--red-border)"}`;
        fb.innerHTML = `<strong>${isCorrect ? "Correct!" : "Not quite."}</strong> ${escapeHtml(q.explanation)}`;
        $("#quizNextBtn").classList.remove("hidden");
      });
    });

    $("#quizNextBtn").addEventListener("click", () => {
      state.quizIndex += 1;
      renderQuizQuestion();
    });
  }

  // About Project: Load real Scikit-learn metrics
  async function loadModelInfo() {
    const container = $("#aboutModelMetrics");
    try {
      const res = await fetch("/api/model-info");
      const meta = await res.json();
      const models = [meta.models.message, meta.models.url];
      container.innerHTML = models
        .map(
          (m) => `
        <div class="model-card-mini">
          <h3>${escapeHtml(m.name)} (${m.total_samples} labeled samples)</h3>
          <div class="metrics-row">
            <div class="metric-pill"><strong>${m.cv_5fold.accuracy}%</strong><span>Accuracy</span></div>
            <div class="metric-pill"><strong>${m.cv_5fold.precision}%</strong><span>Precision</span></div>
            <div class="metric-pill"><strong>${m.cv_5fold.recall}%</strong><span>Recall</span></div>
            <div class="metric-pill"><strong>${m.cv_5fold.f1}%</strong><span>F1 Score</span></div>
          </div>
        </div>
      `
        )
        .join("");
    } catch {
      container.textContent = "Unable to load model metrics.";
    }
  }

  // Bilingual Voice Assistant (English & Hindi Text-to-Speech + Speech Input)
  const HINDI_FINDING_MAP = {
    trusted_domain: "यह डोमेन एक सत्यापित आधिकारिक वेबसाइट से मेल खाता है।",
    ip_host: "लिंक में वेबसाइट के नाम के बजाय सीधे आईपी एड्रेस का उपयोग किया गया है, जो अक्सर फिशिंग में होता है।",
    at_symbol: "यूआरएल में एट-द-रेट (@) चिह्न का उपयोग करके असली वेबसाइट को छुपाया गया है।",
    no_https: "यह लिंक सुरक्षित HTTPS के बजाय असुरक्षित HTTP का उपयोग करता है।",
    punycode: "डोमेन में प्यूनीकोड (xn--) का उपयोग है, जिसका इस्तेमाल नकली दिखने वाले नाम बनाने के लिए किया जाता है।",
    mixed_script: "डोमेन नाम में मिलते-जुलते नकली अक्षरों का उपयोग किया गया है।",
    url_shortener: "यह एक शॉर्ट लिंक है, जिससे असली वेबसाइट का पता छुपा हुआ है।",
    risky_tld: "इस लिंक में संदिग्ध और असुरक्षित डोमेन एक्सटेंशन का उपयोग किया गया है।",
    brand_subdomain: "सबडोमेन में किसी प्रसिद्ध ब्रांड का नाम लिखा है, लेकिन असली मालिक कोई और वेबसाइट है।",
    brand_lookalike: "यह डोमेन किसी भरोसेमंद ब्रांड के नाम की नकल करके बनाया गया है।",
    deceptive_host_keywords: "डोमेन नाम में लॉगिन, केवाईसी या वेरिफाई जैसे भ्रामक शब्द जोड़े गए हैं।",
    excessive_subdomains: "लिंक में बहुत अधिक सबडोमेन हैं, ताकि असली डोमेन छुपाया जा सके।",
    credential_request: "संदेश में पासवर्ड, ओटीपी, पिन या गोपनीय जानकारी मांगी जा रही है।",
    kyc_account_threat: "खाता बंद होने या केवाईसी निलंबित होने की धमकी देकर डराया जा रहा है।",
    urgency_pressure: "तुरंत कार्रवाई करने के लिए नकली जल्दबाजी और समय सीमा का दबाव बनाया गया है।",
    financial_lure: "संदिग्ध शुल्क, गिफ्ट कार्ड या भुगतान का दबाव डाला जा रहा है।",
    reward_bait: "इनाम, कैशबैक या आसान नौकरी का लालच दिया जा रहा है।",
    coercive_cta: "तुरंत लिंक पर क्लिक करके वेरिफाई करने के लिए कहा जा रहा है।",
    hinglish_scam: "संदेश में जल्दबाजी दिखाकर लिंक क्लिक या पिन डालने को कहा गया है।",
    safe_otp_warning: "संदेश में स्पष्ट चेतावनी दी गई है कि ओटीपी किसी के साथ साझा न करें, जो सुरक्षित संकेत है।",
  };

  function cleanTextForSpeech(rawText) {
    return String(rawText || "")
      .replace(/hxxps?:\/\//gi, "link ")
      .replace(/https?:\/\//gi, "")
      .replace(/\[\.\]/g, " dot ")
      .replace(/[`*_#>]/g, " ")
      .replace(/\s+/g, " ")
      .trim();
  }

  function hasDevanagari(text) {
    return /[\u0900-\u097F]/.test(text);
  }

  function pickVoiceForLang(langCode) {
    if (!("speechSynthesis" in window)) return null;
    const voices = window.speechSynthesis.getVoices() || [];
    if (!voices.length) return null;
    const prefix = langCode.split("-")[0].toLowerCase();
    // Prefer local OS voices first (remote Google voices fail silently in Brave/offline)
    return (
      voices.find((v) => v.localService && v.lang && v.lang.toLowerCase() === langCode.toLowerCase()) ||
      voices.find((v) => v.localService && v.lang && v.lang.toLowerCase().startsWith(prefix)) ||
      null
    );
  }

  let activeAudioPlayer = null;
  let activeAudioUrl = null;
  let activeSpeakTriggerBtn = null;

  function updateVoiceSpeakingUI(speaking, label = "") {
    state.isSpeaking = speaking;
    const resBtn = $("#speakResultBtn");
    const resLbl = $("#speakResultLabel");
    const resStatus = $("#resultVoiceStatus");
    const stopBtn = $("#stopVoiceBtn");

    if (resBtn && resLbl) {
      resLbl.textContent = speaking && state.currentView === "results" ? "Stop Voice" : "Explain Aloud";
    }
    if (resStatus) {
      if (speaking && state.currentView === "results" && label) {
        resStatus.textContent = label;
        resStatus.classList.remove("hidden");
      } else {
        resStatus.classList.add("hidden");
      }
    }
    if (stopBtn) {
      stopBtn.classList.toggle("hidden", !speaking);
    }
    if (!speaking && activeSpeakTriggerBtn) {
      activeSpeakTriggerBtn.textContent = "🔊 Read Aloud";
      activeSpeakTriggerBtn = null;
    }
  }

  function stopVoiceSpeech() {
    if ("speechSynthesis" in window) {
      window.speechSynthesis.cancel();
    }
    window.__pgUtterance = null;
    if (activeAudioPlayer) {
      try {
        activeAudioPlayer.pause();
        activeAudioPlayer.currentTime = 0;
      } catch {
        // ignore
      }
      activeAudioPlayer = null;
    }
    if (activeAudioUrl) {
      URL.revokeObjectURL(activeAudioUrl);
      activeAudioUrl = null;
    }
    updateVoiceSpeakingUI(false);
  }

  async function playServerAudioTts(cleanedText, targetLang, statusLabel, triggerBtn = null) {
    try {
      updateVoiceSpeakingUI(true, statusLabel || "Generating voice audio...");
      if (triggerBtn) {
        activeSpeakTriggerBtn = triggerBtn;
        triggerBtn.textContent = "⏳ Loading audio...";
      }
      const res = await fetch("/api/assistant/tts", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          text: cleanedText,
          lang: targetLang.startsWith("hi") ? "hi" : "en",
        }),
      });
      if (!res.ok) {
        const err = await res.json().catch(() => ({}));
        throw new Error(err.error || "Unable to generate speech audio.");
      }
      const blob = await res.blob();
      const url = URL.createObjectURL(blob);
      activeAudioUrl = url;
      const audio = new Audio(url);
      activeAudioPlayer = audio;

      audio.onplay = () => {
        const label = statusLabel || (targetLang.startsWith("hi") ? "हिंदी में समझाया जा रहा है..." : "Reading aloud...");
        updateVoiceSpeakingUI(true, label);
        if (triggerBtn) {
          activeSpeakTriggerBtn = triggerBtn;
          triggerBtn.textContent = "⏹ Stop";
        }
      };
      audio.onended = () => stopVoiceSpeech();
      audio.onerror = () => {
        stopVoiceSpeech();
        showToast("Audio playback failed in browser.");
      };
      await audio.play();
    } catch (err) {
      stopVoiceSpeech();
      showToast(err.message || "Read Aloud unavailable.");
    }
  }

  function speakText(rawText, langPref = "auto", statusLabel = "", triggerBtn = null) {
    const cleaned = cleanTextForSpeech(rawText);
    if (!cleaned) return;

    stopVoiceSpeech();

    let targetLang = "en-IN";
    if (langPref === "hi" || langPref === "hindi") {
      targetLang = "hi-IN";
    } else if (langPref === "auto" || langPref === "bilingual") {
      targetLang = hasDevanagari(cleaned) ? "hi-IN" : "en-IN";
    }

    const matchedLocalVoice = pickVoiceForLang(targetLang);
    // If no local OS voice is available (e.g. Brave or missing Hindi pack), use server MP3 TTS directly
    if (!("speechSynthesis" in window) || !matchedLocalVoice) {
      playServerAudioTts(cleaned, targetLang, statusLabel, triggerBtn);
      return;
    }

    // Short delay after cancel() avoids Chromium/Brave dropping the new utterance
    setTimeout(() => {
      const utterance = new SpeechSynthesisUtterance(cleaned);
      window.__pgUtterance = utterance;
      utterance.lang = targetLang;
      utterance.voice = matchedLocalVoice;
      utterance.rate = 0.97;
      utterance.pitch = 1.0;

      let started = false;
      const watchdog = setTimeout(() => {
        if (!started) {
          window.speechSynthesis.cancel();
          window.__pgUtterance = null;
          playServerAudioTts(cleaned, targetLang, statusLabel, triggerBtn);
        }
      }, 750);

      utterance.onstart = () => {
        started = true;
        clearTimeout(watchdog);
        const label = statusLabel || (targetLang === "hi-IN" ? "हिंदी में समझाया जा रहा है..." : "Explaining in English...");
        updateVoiceSpeakingUI(true, label);
        if (triggerBtn) {
          activeSpeakTriggerBtn = triggerBtn;
          triggerBtn.textContent = "⏹ Stop";
        }
      };
      utterance.onend = () => {
        clearTimeout(watchdog);
        window.__pgUtterance = null;
        updateVoiceSpeakingUI(false);
      };
      utterance.onerror = () => {
        clearTimeout(watchdog);
        window.__pgUtterance = null;
        if (!started) {
          playServerAudioTts(cleaned, targetLang, statusLabel, triggerBtn);
        } else {
          updateVoiceSpeakingUI(false);
        }
      };

      try {
        window.speechSynthesis.resume();
      } catch {
        // ignore
      }
      window.speechSynthesis.speak(utterance);
    }, 60);
  }

  function buildResultVoiceSummary(data, lang) {
    if (!data) return "";
    const score = Number(data.risk_score || 0);
    const findings = (data.findings || []).filter((f) => f.severity !== "safe");
    const domain = data.url_anatomy ? data.url_anatomy.registered_domain || data.url_anatomy.host : "";

    if (lang === "hi") {
      const riskHi =
        data.risk_level === "High Risk"
          ? "उच्च जोखिम यानी खतरनाक फिशिंग संकेत"
          : data.risk_level === "Medium Risk"
          ? "मध्यम जोखिम यानी संदिग्ध सामग्री"
          : "कम जोखिम और सुरक्षित";
      const typeHi = data.input_type === "url" ? "लिंक" : "संदेश";
      const parts = [
        `फिशगार्ड एआई विश्लेषण परिणाम। इस ${typeHi} का रिस्क स्कोर 100 में से ${score} है, जो ${riskHi} दर्शाता है।`,
      ];
      if (domain) {
        parts.push(`इस लिंक का असली पंजीकृत डोमेन ${domain} है।`);
      }
      if (findings.length) {
        const hiReasons = findings
          .slice(0, 3)
          .map((f) => HINDI_FINDING_MAP[f.id] || f.detail)
          .filter(Boolean);
        parts.push("मुख्य कारण: " + hiReasons.join(" "));
      } else {
        parts.push("मशीन लर्निंग मॉडल और जांच में कोई गंभीर फिशिंग संकेत नहीं मिला है।");
      }
      if (data.risk_level === "High Risk") {
        parts.push("सुरक्षा सलाह: इस लिंक पर बिल्कुल क्लिक न करें, और किसी भी हाल में अपना ओटीपी, पिन या पासवर्ड साझा न करें।");
      } else if (data.risk_level === "Medium Risk") {
        parts.push("सुरक्षा सलाह: कृपया सावधानी बरतें और आधिकारिक ऐप या वेबसाइट से पहले पुष्टि करें।");
      } else {
        parts.push("सुरक्षा सलाह: फिर भी किसी को अपना ओटीपी या पिन कभी न बताएं।");
      }
      return parts.join(" ");
    }

    const partsEn = [
      `PhishGuard AI analysis complete. This ${data.input_type === "url" ? "link" : "message"} received a risk score of ${score} out of 100, classified as ${data.risk_level}: ${data.detection_result}.`,
    ];
    if (domain) {
      partsEn.push(`The true registered domain is ${domain}.`);
    }
    if (data.reasons && data.reasons.length) {
      partsEn.push("Key reasons: " + data.reasons.slice(0, 3).join(" "));
    }
    if (data.recommendations && data.recommendations.length) {
      partsEn.push("Recommended action: " + data.recommendations[0]);
    }
    return partsEn.join(" ");
  }

  function initResultVoiceControls() {
    $$("[data-voice-lang]").forEach((btn) => {
      btn.addEventListener("click", () => {
        $$("[data-voice-lang]").forEach((b) => b.classList.remove("active"));
        btn.classList.add("active");
        state.resultVoiceLang = btn.dataset.voiceLang || "en";
        if (state.isSpeaking) {
          stopVoiceSpeech();
        }
      });
    });

    $("#speakResultBtn").addEventListener("click", () => {
      if (state.isSpeaking) {
        stopVoiceSpeech();
        return;
      }
      if (!state.lastResult) return;
      const summary = buildResultVoiceSummary(state.lastResult, state.resultVoiceLang);
      const label = state.resultVoiceLang === "hi" ? "हिंदी में समझाया जा रहा है..." : "Explaining in English...";
      speakText(summary, state.resultVoiceLang, label);
    });
  }

  // Google Gemini AI Cybersecurity Chat Assistant
  const GEMINI_KEY_STORAGE = "phishguard_gemini_api_key";
  const GEMINI_MODEL_STORAGE = "phishguard_gemini_model";
  const GEMINI_LANG_STORAGE = "phishguard_assistant_lang";

  function formatAssistantText(rawText) {
    // Escape HTML first, then apply lightweight safe markdown formatting
    const escaped = escapeHtml(rawText);
    const lines = escaped.split("\n");
    let html = "";
    let inList = false;

    for (const line of lines) {
      const trimmed = line.trim();
      const bulletMatch = trimmed.match(/^(?:[-*]|\d+\.)\s+(.*)$/);
      if (bulletMatch) {
        if (!inList) {
          html += "<ul>";
          inList = true;
        }
        html += `<li>${applyInlineMarkdown(bulletMatch[1])}</li>`;
      } else {
        if (inList) {
          html += "</ul>";
          inList = false;
        }
        if (trimmed) {
          html += `<p style="margin-bottom:0.45rem;">${applyInlineMarkdown(trimmed)}</p>`;
        }
      }
    }
    if (inList) html += "</ul>";
    return html || escaped;
  }

  function applyInlineMarkdown(str) {
    return str
      .replace(/`([^`]+)`/g, "<code>$1</code>")
      .replace(/\*\*([^*]+)\*\*/g, "<strong>$1</strong>");
  }

  function refreshAssistantContextUI() {
    const chk = $("#attachScanContextChk");
    const lbl = $("#attachScanContextLabel");
    if (!chk || !lbl) return;
    if (state.lastResult) {
      chk.disabled = false;
      lbl.textContent = `Attach latest scan (${state.lastResult.input_type.toUpperCase()} • ${state.lastResult.risk_score}/100 ${state.lastResult.risk_level})`;
    } else {
      chk.checked = false;
      chk.disabled = true;
      lbl.textContent = "Attach latest scan context (run a Message or URL scan first)";
    }
  }

  function updateGeminiStatusUI() {
    const badge = $("#geminiStatusBadge");
    const cfgCard = $("#geminiConfigCard");
    const savedKey = localStorage.getItem(GEMINI_KEY_STORAGE) || "";
    const isReady = Boolean(state.serverGeminiConfigured || savedKey);
    if (state.serverGeminiConfigured) {
      badge.textContent = "Gemini Server Key Active";
    } else if (savedKey) {
      badge.textContent = "Gemini Key Ready";
    } else {
      badge.textContent = "Enter Gemini API Key";
    }
    if (cfgCard) {
      cfgCard.classList.toggle("hidden", isReady);
    }
  }

  function renderChatWelcome() {
    const box = $("#chatMessages");
    box.innerHTML = `
      <div class="chat-msg chat-msg-ai">
        <div class="chat-msg-meta">PhishGuard AI Assistant • Gemini</div>
        <div class="chat-msg-body">
          <p>Hi! I'm your AI cybersecurity assistant. Ask me anything about suspicious SMS/WhatsApp/emails, deceptive links, OTP/UPI scams, or what to do if you already clicked a link.</p>
        </div>
      </div>
    `;
  }

  function appendChatBubble(role, text, modelName = "") {
    const box = $("#chatMessages");
    const div = document.createElement("div");
    div.className = `chat-msg ${role === "user" ? "chat-msg-user" : "chat-msg-ai"}`;
    const meta = role === "user" ? "You" : `PhishGuard AI Assistant${modelName ? " • " + modelName : ""}`;
    div.innerHTML = `
      <div class="chat-msg-meta">${escapeHtml(meta)}</div>
      <div class="chat-msg-body">${role === "user" ? escapeHtml(text).replace(/\n/g, "<br>") : formatAssistantText(text)}</div>
      ${
        role !== "user"
          ? `<div class="chat-msg-footer"><button type="button" class="speak-bubble-btn">🔊 Read Aloud</button></div>`
          : ""
      }
    `;
    if (role !== "user") {
      const speakBtn = div.querySelector(".speak-bubble-btn");
      speakBtn.addEventListener("click", () => {
        if (state.isSpeaking && activeSpeakTriggerBtn === speakBtn) {
          stopVoiceSpeech();
        } else {
          const langSel = ($("#assistantLangSelect") && $("#assistantLangSelect").value) || "auto";
          speakText(text, langSel, "", speakBtn);
        }
      });
    }
    box.appendChild(div);
    box.scrollTop = box.scrollHeight;
  }

  async function initAssistant() {
    const keyInput = $("#geminiApiKeyInput");
    const modelSelect = $("#geminiModelSelect");
    const langSelect = $("#assistantLangSelect");
    const chatInput = $("#chatInput");
    const sendBtn = $("#chatSendBtn");
    const micBtn = $("#voiceMicBtn");
    const micLabel = $("#voiceMicLabel");
    const errEl = $("#chatError");

    const savedKey = localStorage.getItem(GEMINI_KEY_STORAGE) || "";
    let savedModel = localStorage.getItem(GEMINI_MODEL_STORAGE) || "gemini-3.5-flash-lite";
    if (savedModel.startsWith("gemini-2.")) {
      savedModel = "gemini-3.5-flash-lite";
      localStorage.setItem(GEMINI_MODEL_STORAGE, savedModel);
    }
    const savedLang = localStorage.getItem(GEMINI_LANG_STORAGE) || "english";
    if (savedKey) keyInput.value = savedKey;
    if (modelSelect) modelSelect.value = savedModel;
    if (langSelect) langSelect.value = savedLang;

    if ("speechSynthesis" in window) {
      window.speechSynthesis.getVoices();
      window.speechSynthesis.onvoiceschanged = () => window.speechSynthesis.getVoices();
    }

    renderChatWelcome();
    refreshAssistantContextUI();

    try {
      const res = await fetch("/api/assistant/status");
      if (res.ok) {
        const info = await res.json();
        state.serverGeminiConfigured = Boolean(info.server_configured);
        if (state.serverGeminiConfigured) {
          $("#geminiConfigHint").textContent =
            "Server GEMINI_API_KEY is active. You can chat right away or override it with your own key above.";
        }
      }
    } catch {
      // Ignore status fetch failure
    }
    updateGeminiStatusUI();

    const toggleCfgBtn = $("#toggleGeminiConfigBtn");
    if (toggleCfgBtn) {
      toggleCfgBtn.addEventListener("click", () => {
        const cfgCard = $("#geminiConfigCard");
        if (cfgCard) cfgCard.classList.toggle("hidden");
      });
    }

    function cleanPastedKey(raw) {
      let k = String(raw || "").trim();
      if (k.toUpperCase().startsWith("GEMINI_API_KEY=")) {
        k = k.slice("GEMINI_API_KEY=".length).trim();
      }
      return k.replace(/^['"]+|['"]+$/g, "").trim();
    }

    $("#saveGeminiKeyBtn").addEventListener("click", () => {
      const k = cleanPastedKey(keyInput.value);
      if (!k) {
        showToast("Please paste a valid Gemini API key first.");
        return;
      }
      keyInput.value = k;
      localStorage.setItem(GEMINI_KEY_STORAGE, k);
      updateGeminiStatusUI();
      errEl.classList.add("hidden");
      showToast("Gemini API key saved in browser storage.");
    });

    $("#testGeminiKeyBtn").addEventListener("click", async () => {
      const k = cleanPastedKey(keyInput.value) || localStorage.getItem(GEMINI_KEY_STORAGE) || "";
      errEl.classList.add("hidden");
      const btn = $("#testGeminiKeyBtn");
      btn.disabled = true;
      btn.textContent = "Testing...";
      try {
        const res = await fetch("/api/assistant/verify-key", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ api_key: k }),
        });
        const data = await res.json();
        if (!res.ok) throw new Error(data.error || "API key check failed.");
        if (k) {
          keyInput.value = k;
          localStorage.setItem(GEMINI_KEY_STORAGE, k);
          updateGeminiStatusUI();
        }
        if (Array.isArray(data.models) && data.models.length && modelSelect) {
          const geminiModels = data.models.filter((m) => m.includes("gemini"));
          if (geminiModels.length) {
            const preferred =
              geminiModels.find((m) => m === "gemini-3.5-flash-lite") ||
              geminiModels.find((m) => m.includes("flash-lite")) ||
              geminiModels.find((m) => m.includes("flash")) ||
              geminiModels[0];
            modelSelect.innerHTML = geminiModels
              .map((m) => `<option value="${escapeHtml(m)}">${escapeHtml(m)}</option>`)
              .join("");
            modelSelect.value = preferred;
            localStorage.setItem(GEMINI_MODEL_STORAGE, preferred);
          }
        }
        showToast(`Gemini API key verified! (${data.available_models_count} models available)`);
      } catch (err) {
        errEl.textContent = err.message;
        errEl.classList.remove("hidden");
      } finally {
        btn.disabled = false;
        btn.textContent = "Test Key";
      }
    });

    $("#clearGeminiKeyBtn").addEventListener("click", () => {
      keyInput.value = "";
      localStorage.removeItem(GEMINI_KEY_STORAGE);
      updateGeminiStatusUI();
      showToast("Saved Gemini API key cleared.");
    });

    modelSelect.addEventListener("change", () => {
      localStorage.setItem(GEMINI_MODEL_STORAGE, modelSelect.value);
    });

    langSelect.addEventListener("change", () => {
      localStorage.setItem(GEMINI_LANG_STORAGE, langSelect.value);
    });

    $("#stopVoiceBtn").addEventListener("click", stopVoiceSpeech);

    $("#clearChatBtn").addEventListener("click", () => {
      state.chatHistory = [];
      errEl.classList.add("hidden");
      stopVoiceSpeech();
      renderChatWelcome();
    });

    // Voice Microphone Input (Web Speech API + single-hop MediaRecorder Gemini fallback)
    const SpeechRec = window.SpeechRecognition || window.webkitSpeechRecognition;
    let activeRecognition = null;
    let activeRecorder = null;
    let recordedChunks = [];
    let preferRecorderFallback = !SpeechRec || sessionStorage.getItem("pg_prefer_recorder") === "1";

    async function startMediaRecorderVoice() {
      if (!navigator.mediaDevices || !navigator.mediaDevices.getUserMedia || typeof MediaRecorder === "undefined") {
        errEl.textContent = "Your browser does not support microphone recording.";
        errEl.classList.remove("hidden");
        return;
      }

      const apiKey = cleanPastedKey(keyInput.value) || cleanPastedKey(localStorage.getItem(GEMINI_KEY_STORAGE)) || "";
      if (!apiKey && !state.serverGeminiConfigured) {
        errEl.textContent = "Browser speech service is blocked in this browser. Enter and save a valid Gemini API key above to use built-in voice Q&A.";
        errEl.classList.remove("hidden");
        return;
      }

      try {
        const stream = await navigator.mediaDevices.getUserMedia({ audio: true });
        recordedChunks = [];
        const mime = MediaRecorder.isTypeSupported("audio/webm;codecs=opus")
          ? "audio/webm;codecs=opus"
          : MediaRecorder.isTypeSupported("audio/webm")
          ? "audio/webm"
          : "audio/ogg";
        const recorder = new MediaRecorder(stream, {
          mimeType: mime,
          audioBitsPerSecond: 24000,
        });
        activeRecorder = recorder;

        recorder.ondataavailable = (e) => {
          if (e.data && e.data.size > 0) recordedChunks.push(e.data);
        };

        recorder.onstop = async () => {
          stream.getTracks().forEach((t) => t.stop());
          activeRecorder = null;
          micBtn.classList.remove("listening");
          micLabel.textContent = "Answering...";
          micBtn.disabled = true;

          const box = $("#chatMessages");
          const typingEl = document.createElement("div");
          typingEl.className = "chat-msg chat-msg-ai";
          typingEl.innerHTML = `<div class="chat-typing"><span></span><span></span><span></span> Listening &amp; answering with Gemini...</div>`;
          box.appendChild(typingEl);
          box.scrollTop = box.scrollHeight;

          try {
            const blob = new Blob(recordedChunks, { type: mime });
            const base64Audio = await new Promise((resolve, reject) => {
              const reader = new FileReader();
              reader.onloadend = () => {
                const resStr = String(reader.result || "");
                resolve(resStr.includes(",") ? resStr.split(",")[1] : resStr);
              };
              reader.onerror = reject;
              reader.readAsDataURL(blob);
            });

            const attachContext = $("#attachScanContextChk").checked && state.lastResult;
            const res = await fetch("/api/assistant/voice-chat", {
              method: "POST",
              headers: { "Content-Type": "application/json" },
              body: JSON.stringify({
                audio_base64: base64Audio,
                mime_type: mime,
                history: state.chatHistory,
                scan_context: attachContext ? state.lastResult : null,
                api_key: apiKey,
                language: langSelect.value,
                model: modelSelect.value,
              }),
            });
            const data = await res.json();
            typingEl.remove();
            if (!res.ok) throw new Error(data.error || "Voice assistant failed.");

            if (data.model && modelSelect) {
              localStorage.setItem(GEMINI_MODEL_STORAGE, data.model);
              if (Array.from(modelSelect.options).some((o) => o.value === data.model)) {
                modelSelect.value = data.model;
              }
            }

            appendChatBubble("user", data.transcript);
            state.chatHistory.push({ role: "user", text: data.transcript });
            state.chatHistory.push({ role: "model", text: data.reply });
            appendChatBubble("model", data.reply, data.model);

            if ($("#autoSpeakRepliesChk") && $("#autoSpeakRepliesChk").checked) {
              speakText(data.reply, langSelect.value);
            }
          } catch (err) {
            typingEl.remove();
            errEl.textContent = err.message;
            errEl.classList.remove("hidden");
          } finally {
            micBtn.disabled = false;
            micLabel.textContent = "Speak";
          }
        };

        recorder.start();
        micBtn.classList.add("listening");
        micLabel.textContent = "Send Voice";
        showToast("Recording... Click 'Send Voice' when done speaking.");
      } catch (permErr) {
        errEl.textContent =
          permErr.name === "NotAllowedError"
            ? "Microphone permission denied. Allow microphone access in browser settings."
            : `Microphone unavailable (${permErr.message || permErr.name}).`;
        errEl.classList.remove("hidden");
      }
    }

    if (micBtn) {
      micBtn.addEventListener("click", async () => {
        errEl.classList.add("hidden");
        if (activeRecorder) {
          activeRecorder.stop();
          return;
        }
        if (activeRecognition) {
          activeRecognition.stop();
          return;
        }
        stopVoiceSpeech();

        if (preferRecorderFallback) {
          await startMediaRecorderVoice();
          return;
        }

        // Pre-flight mic permission & hardware check
        if (navigator.mediaDevices && navigator.mediaDevices.getUserMedia) {
          try {
            const stream = await navigator.mediaDevices.getUserMedia({ audio: true });
            stream.getTracks().forEach((t) => t.stop());
          } catch (permErr) {
            const msg =
              permErr.name === "NotAllowedError"
                ? "Microphone permission blocked. Allow microphone access in your browser site settings (or Windows Privacy -> Microphone) and retry."
                : permErr.name === "NotFoundError"
                ? "No microphone device detected on this PC."
                : `Microphone unavailable (${permErr.message || permErr.name}).`;
            errEl.textContent = msg;
            errEl.classList.remove("hidden");
            return;
          }
        }

        const rec = new SpeechRec();
        activeRecognition = rec;
        rec.lang = langSelect.value === "hindi" ? "hi-IN" : "en-IN";
        rec.interimResults = false;
        rec.maxAlternatives = 1;

        micBtn.classList.add("listening");
        micLabel.textContent = "Listening...";

        rec.onresult = (event) => {
          const transcript = event.results[0][0].transcript;
          chatInput.value = (chatInput.value ? chatInput.value + " " : "") + transcript;
          chatInput.focus();
        };
        rec.onerror = async (ev) => {
          const code = ev.error || "unknown";
          if (code === "network" || code === "service-not-allowed") {
            preferRecorderFallback = true;
            sessionStorage.setItem("pg_prefer_recorder", "1");
            activeRecognition = null;
            micBtn.classList.remove("listening");
            micLabel.textContent = "Speak";
            showToast("Switching to fast built-in Gemini voice Q&A...");
            await startMediaRecorderVoice();
            return;
          }
          const friendly = {
            "not-allowed": "Microphone permission denied. Click the site-info icon in the address bar -> Allow Microphone.",
            "no-speech": "No speech heard. Please speak clearly into your microphone and try again.",
            "audio-capture": "No working microphone found. Check Windows Sound input settings.",
          };
          errEl.textContent = friendly[code] || `Mic error (${code}). Please check browser mic permissions or type your question.`;
          errEl.classList.remove("hidden");
        };
        rec.onend = () => {
          activeRecognition = null;
          if (!activeRecorder) {
            micBtn.classList.remove("listening");
            micLabel.textContent = "Speak";
          }
        };
        rec.start();
      });
    }

    $$("[data-chat-prompt]").forEach((chip) => {
      chip.addEventListener("click", () => {
        chatInput.value = chip.dataset.chatPrompt || "";
        chatInput.focus();
      });
    });

    $("#askAiFromResultBtn").addEventListener("click", () => {
      refreshAssistantContextUI();
      $("#attachScanContextChk").checked = Boolean(state.lastResult);
      navigateTo("assistant");
      if (state.lastResult) {
        chatInput.value = "Can you explain this scan result in simple steps and tell me what I should do next?";
        chatInput.focus();
      }
    });

    async function sendChatMessage() {
      const text = chatInput.value.trim();
      errEl.classList.add("hidden");

      if (!text) {
        errEl.textContent = "Please type a cybersecurity question before sending.";
        errEl.classList.remove("hidden");
        return;
      }

      const apiKey = cleanPastedKey(keyInput.value) || cleanPastedKey(localStorage.getItem(GEMINI_KEY_STORAGE)) || "";
      if (!apiKey && !state.serverGeminiConfigured) {
        errEl.textContent = "Please paste your Google Gemini API key above (from Google AI Studio) and click Save.";
        errEl.classList.remove("hidden");
        keyInput.focus();
        return;
      }

      if (apiKey) localStorage.setItem(GEMINI_KEY_STORAGE, apiKey);

      appendChatBubble("user", text);
      chatInput.value = "";
      sendBtn.disabled = true;

      const box = $("#chatMessages");
      const typingEl = document.createElement("div");
      typingEl.className = "chat-msg chat-msg-ai";
      typingEl.innerHTML = `<div class="chat-typing"><span></span><span></span><span></span> Thinking with Gemini...</div>`;
      box.appendChild(typingEl);
      box.scrollTop = box.scrollHeight;

      try {
        const attachContext = $("#attachScanContextChk").checked && state.lastResult;
        const res = await fetch("/api/assistant/chat", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            message: text,
            history: state.chatHistory,
            scan_context: attachContext ? state.lastResult : null,
            api_key: apiKey,
            model: modelSelect.value,
            language: langSelect.value,
          }),
        });
        const data = await res.json();
        typingEl.remove();
        if (!res.ok) throw new Error(data.error || "Gemini assistant request failed.");

        if (data.model && modelSelect) {
          localStorage.setItem(GEMINI_MODEL_STORAGE, data.model);
          if (Array.from(modelSelect.options).some((o) => o.value === data.model)) {
            modelSelect.value = data.model;
          }
        }
        state.chatHistory.push({ role: "user", text });
        state.chatHistory.push({ role: "model", text: data.reply });
        appendChatBubble("model", data.reply, data.model);
        if ($("#autoSpeakRepliesChk") && $("#autoSpeakRepliesChk").checked) {
          speakText(data.reply, langSelect.value);
        }
      } catch (err) {
        typingEl.remove();
        errEl.textContent = err.message;
        errEl.classList.remove("hidden");
      } finally {
        sendBtn.disabled = false;
        chatInput.focus();
      }
    }

    sendBtn.addEventListener("click", sendChatMessage);
    chatInput.addEventListener("keydown", (e) => {
      if (e.key === "Enter" && !e.shiftKey) {
        e.preventDefault();
        sendChatMessage();
      }
    });
  }

  // Bootstrap
  document.addEventListener("DOMContentLoaded", () => {
    initNavigation();
    initDemoScan();
    initMessageAnalyser();
    initUrlAnalyser();
    initCopyReport();
    initResultVoiceControls();
    initHistoryControls();
    initAwarenessHub();
    initAssistant();
    loadDashboardStats();
  });
})();
