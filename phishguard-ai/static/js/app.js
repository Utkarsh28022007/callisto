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
    if (viewName === "about") loadModelInfo();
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

  // Bootstrap
  document.addEventListener("DOMContentLoaded", () => {
    initNavigation();
    initDemoScan();
    initMessageAnalyser();
    initUrlAnalyser();
    initCopyReport();
    initHistoryControls();
    initAwarenessHub();
    loadDashboardStats();
  });
})();
