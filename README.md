# PhishLens

**Know WHY it's phishing, not just that it is.**

PhishLens is an offline, explainable phishing message and URL analyser built with plain HTML, CSS, and vanilla JavaScript. It inspects suspicious SMS forwards, WhatsApp messages, emails, and links entirely inside the browser—without external requests, frameworks, build tools, or ever opening a link.

---

## 1. The Problem

Phishing messages impersonating banks (HDFC Bank, SBI, Paytm), courier firms (India Post, Amazon delivery), and universities are often read quickly on small mobile screens. A binary "dangerous" warning tells users *what* to avoid, not *how* attackers disguised the message or link. On a 375px screen, deceptive tricks like `https://sbi.co.in.verify-user.top/login` push the true registered domain (`verify-user.top`) out of sight.

PhishLens gives users a fast, transparent breakdown of **link ownership**, **wording manipulation cues**, and **actionable lessons** so they learn to spot red flags on their own.

---

## 2. Approach & Architecture

PhishLens runs a deterministic 5-stage text-only pipeline completely on-device:

1. **URL Extraction & Static Inspection (`urlParser.js`)**
   - Extracts `http://`, `https://`, defanged `hxxp://` / `hxxps://` / `[.]` links, and bare domains without protocols while stripping trailing punctuation.
   - Computes `registeredDomain(host)` with multi-part public-suffix handling (`co.in`, `ac.in`, `gov.in`, `org.in`, `net.in`, `nic.in`, `co.uk`, `com.au`).
   - Flags 12 static link anomalies without making any network requests: `noHttps`, `ipHost`, `port`, `atSign`, `subdomains` (`3+` subdomain labels), `riskyTld`, `shortener`, `punycode`, `mixedScript` (Cyrillic/Greek homoglyphs), `hyphens` (`3+`), `longUrl` (`>75` chars), and deceptive `keywords` in the hostname.
2. **Brand Look-Alike Detection (`brandMatch.js`, `data.js`)**
   - Built-in brand registry (`HDFC Bank`, `SBI`, `Amazon`, `India Post`, `Paytm`, and customizable `Your University` on `youruni.ac.in`).
   - Detects exact trusted registered domains (`trusted`, `-20`), brand names stuffed into subdomains (`brandSubdomain`, `+30`), homoglyph/Levenshtein look-alikes (`0->o`, `1->l`, `3->e`, `5->s`, `rn->m`, `vv->w`, Cyrillic/Greek confusable mapping, hyphen/digit stripping; `brandLookalike`, `+30`), and message-to-link brand mismatches (`brandMismatch`, `+20`).
3. **Message Wording Cue Scan (`cues.js`)**
   - Masks genuine safety-warning sentences (e.g., *"Do not share this OTP with anyone"*) before scanning so legitimate OTP alerts are not penalized.
   - Scans 9 categories once each while recording exact character offsets for highlighting: `cred` (`+25`), `kyc` (`+15`), `urgency` (`+15`), `threat` (`+12`), `reward` (`+12`), `payment` (`+10`), `greeting` (`+6`), `cta` (`+8`), and `hinglish` (`+15`).
4. **Explainable Scoring (`scoring.js`)**
   - Deduplicates findings by rule ID (keeping the highest weight per ID), applies combo bonuses and safe-context deductions, clamps to `0–100`, and sorts reasons by absolute weight.
5. **Interactive UI & Learning Tools (`index.html`, `style.css`, `app.js`)**
   - **Score Gauge & Safe Summary:** Animated circular SVG meter, verdict badge, and WhatsApp-friendly defanged summary copier.
   - **Link Anatomy:** Browser address bar breaking links into protocol, subdomains (decoration), highlighted **Real owner**, and path, with wavy underlines on suspicious characters and side-by-side brand look-alike comparisons.
   - **Highlighted Message & Score Breakdown:** Category-coloured chat bubble and stacked horizontal bar above sorted reason rows.
   - **Red-Flag Field Guide:** Swipeable mobile carousel / desktop grid covering all 25 finding IDs plus a "Top 5 red flags to remember" panel.
   - **Quiz Mode & 20-Sample Test Runner:** Interactive spot-check quiz with streak counter, plus a live confusion-matrix benchmark and editable Failure Analysis card.

### Project Files

```text
phishlens/
├── index.html      # Semantic UI shell + inline SVG icons + classic <script> tags
├── style.css       # Mobile-first responsive CSS, dual themes (dark/light), WCAG AA tokens
├── data.js         # BRANDS registry and 25 LESSONS cards
├── urlParser.js    # Defanged/bare URL extraction, registeredDomain(), 12 URL checks
├── brandMatch.js   # Homoglyph normalisation, Levenshtein matching, brand spoofing checks
├── cues.js         # Safety-warning masking + 9 message wording rules
├── scoring.js      # Deduplication, combos, safe credits, risk levels, analyse()
├── samples.js      # 20 labelled evaluation samples (10 phishing, 10 legit)
├── app.js          # UI controller, link anatomy, quiz mode, test runner
└── README.md       # Project documentation and real evaluation report
```

---

## 3. How Scoring Works

$$\text{score} = \text{clamp}_{0}^{100}\!\left(\sum \text{unique rules} + \text{combos} + \text{safe credits}\right)$$

- **Unique Rules:** Each rule ID contributes at most once (highest weight kept).
- **Combo Bonuses:**
  - `urgency` + `cred` + any link: `+10`
  - `brandMismatch` + (`brandLookalike` or `brandSubdomain`): `+10`
  - `shortener` + any pressure cue (`urgency`, `threat`, `kyc`, or `hinglish`): `+5`
- **Safe Context Credit:**
  - No links and no credential request: `-10`
- **Risk Levels:**
  - `0–29`: **Low** (green)
  - `30–59`: **Suspicious** (amber) — classification threshold (`score >= 30`)
  - `60–100`: **High risk** (red)

---

## 4. How to Run

1. Open `phishlens/index.html` directly in any modern browser (double-click from your file manager via `file://`—no local server, build step, or internet connection required).
2. Click **Demo mode** to watch a full breakdown, use the quick-fill chips, or paste any message or link and press **Analyse** (`Ctrl+Enter` / `Cmd+Enter`).
3. Switch tabs to try **Quiz mode** or **Run 20-sample test**.

*(Optional CLI check in Node.js: run your own test or `analyse()` script importing `data.js`, `urlParser.js`, `brandMatch.js`, `cues.js`, `scoring.js`, and `samples.js`.)*

---

## 5. Evaluation & Demo Suite Results

> **Headline Benchmark Status — `PLACEHOLDER DATA - NOT A BENCHMARK`:** Headline benchmark accuracy, precision, recall, F1, FPR, and 95% Wilson confidence intervals require a real labelled held-out test set (`>= 300` messages/class prepared via `tools/build_dataset.md` and `tools/split_dataset.js`). Because no external labelled corpus has been supplied yet, real held-out test metrics are marked **`PLACEHOLDER DATA - NOT A BENCHMARK`** (see [DATA_EVALUATION.md](DATA_EVALUATION.md) and the statistical sweep report in [tools/report.html](tools/report.html)).

### Placeholder Split & Sweep Summary (`tools/metrics.js`, `PLACEHOLDER DATA - NOT A BENCHMARK`)

- **`data/design_set.csv` (`6` placeholder rows, `score >= 30`):** Accuracy `66.7%` (`4/6`, 95% Wilson CI `30.0%-90.3%`), Precision `100.0%` (`1/1`, CI `20.7%-100.0%`), Recall `33.3%` (`1/3`, CI `6.1%-79.2%`), FPR `0.0%` (`0/3`, CI `0.0%-56.1%`), F1 `50.0%` (`TP=1, FP=0, TN=3, FN=2`).
- **`data/val_set.csv`:** Missing until a real combined dataset is split with `node tools/split_dataset.js` (`tools/metrics.js` fell back to `data/design_set.csv` for its `0..100` preview sweep in `tools/threshold_sweep.csv` and `tools/report.html`).
- **`data/test_set.csv`:** `4` placeholder rows sealed until final Phase 6 rule freeze (`tools/run_test.js`).

### Demo Suite Results (`samples.js`, 20 samples — demo suite, not a benchmark)

The built-in **20-sample hackathon suite** (`10` phishing + `10` legit in `samples.js`) is a **demo suite, not a benchmark**. At `score >= 30`:

| Metric | Demo Suite Result (`samples.js`, `n=20`) | 95% Wilson CI |
|---|---:|---:|
| **True Positives / False Negatives** | `TP = 9`, `FN = 1` | — |
| **True Negatives / False Positives** | `TN = 10`, `FP = 0` | — |
| **Accuracy** | **95.0%** (`19 / 20`) | `76.4%–99.1%` |
| **Precision** | **100.0%** (`9 / 9`) | `70.1%–100.0%` |
| **Recall** | **90.0%** (`9 / 10`) | `59.6%–98.2%` |
| **False-Positive Rate** | **0.0%** (`0 / 10`) | `0.0%–27.8%` |
| **F1 Score** | **94.7%** | — |

### Complete Sample Breakdown

| # | ID | Label | Score | Level | Status |
|---|---|---|---:|---|---|
| 01 | `P01` HDFC KYC scam (.xyz + OTP) | phishing | 100 | High risk | PASS |
| 02 | `P02` SBI subdomain impersonation | phishing | 100 | High risk | PASS |
| 03 | `P03` Amazon typosquat delivery scam | phishing | 60 | High risk | PASS |
| 04 | `P04` Bit.ly parcel-fee scam | phishing | 48 | Suspicious | PASS |
| 05 | `P05` India Post redelivery on .top | phishing | 97 | High risk | PASS |
| 06 | `P06` Fake university scholarship (.click) | phishing | 99 | High risk | PASS |
| 07 | `P07` Prize scam with IP:port URL | phishing | 58 | Suspicious | PASS |
| 08 | `P08` Paytm homoglyph look-alike (paytrn) | phishing | 100 | High risk | PASS |
| 09 | `P09` HARD: Polite invoice on clean domain | phishing | **0** | Low | **MISSED (FN)** |
| 10 | `P10` HARD: Electricity cut call scam (no link) | phishing | 31 | Suspicious | PASS (borderline) |
| 11 | `L01` Genuine bank debit alert | legit | 0 | Low | PASS |
| 12 | `L02` Genuine OTP SMS with safety notice | legit | 0 | Low | PASS |
| 13 | `L03` TRICKY: Real urgent KYC branch reminder | legit | 20 | Low | PASS |
| 14 | `L04` Real Amazon.in tracking link | legit | 0 | Low | PASS |
| 15 | `L05` Friend sharing a casual bit.ly link | legit | 10 | Low | PASS |
| 16 | `L06` University announcement on .ac.in | legit | 0 | Low | PASS |
| 17 | `L07` Food delivery free-delivery promo | legit | 2 | Low | PASS |
| 18 | `L08` Telecom monthly bill reminder | legit | 0 | Low | PASS |
| 19 | `L09` Plain Wikipedia reference link | legit | 0 | Low | PASS |
| 20 | `L10` Casual chat with no link | legit | 0 | Low | PASS |

### Honest Failure Analysis

- **Missed Case — `P09` (Polite invoice on clean domain, score `0`, `Low`):**
  - *Why it failed:* The message uses calm business language (*"Hello, please find the updated vendor invoice #INV-4092 ready for your review..."*), an HTTPS link on a clean `.com` domain (`billing-portal-docs.com`), zero urgency or credential requests, and no impersonated consumer brand. Static keyword/URL heuristics alone cannot tell whether `billing-portal-docs.com` is a legitimate vendor or an invoice-phishing site registered yesterday.
  - *What would fix it:* Domain-age/WHOIS lookup (flagging newly registered domains), sender identity verification (SPF/DKIM/DMARC header inspection for emails), and landing-page / attachment analysis.
- **Borderline Case — `P10` (Linkless electricity disconnection scam, score `31`, `Suspicious`):**
  - *Observation:* Passed the `30` threshold by 1 point (`urgency +15`, `threat +12`, `cta +8`, `greeting +6`, `safeNoLinkNoCred -10`). A minimal vishing SMS omitting generic greetings and `"Call now"` would fall below `30` due to the `-10` linkless safe credit. Adding explicit phone-number vishing detection (e.g., unverified 10-digit mobile numbers paired with utility disconnection threats) would close that gap cleanly.

### Measured Browser & Accessibility Checks

- **Phase 1–2 Baseline Parity:** `0` score/level mismatches across all 20 samples (`verify` parity check).
- **Network Isolation:** Chrome DevTools Network inspection on `file://` recorded only the 9 local files (`0` external requests).
- **Responsive Overflow Check:** `scrollWidth <= innerWidth` verified at `375px`, `768px`, and `1280px` in both dark and light themes (`0` console errors).
- **Lighthouse Accessibility (`v13.7.0`):** **100 / 100** (`26` passed audits, `0` non-passing audits).

---

## 6. Limitations

- **Advisory only:** A `Low` score means no static red flags matched—not that a message or website is safe.
- **No live checks:** Cannot inspect domain registration age, SSL certificate history, DNS/WHOIS records, redirect chains behind URL shorteners, live webpage DOM/screenshots, or external blocklists.
- **Fixed brand list:** Only checks the 6 configured brands unless customized in `data.js`.
- **Regex scope:** Carefully crafted or novel phrasing outside the defined English and Hinglish patterns can evade text rules.

---


# Callisto - PhishGuard AI

## About the Project

Callisto - PhishGuard AI is a project focused on identifying and detecting potential phishing threats to improve online security.

## Project Objectives

- Identify suspicious URLs.
- Help detect potential phishing websites.
- Improve awareness about online security.
- Support safer internet browsing.

## Project Features

- Phishing detection
- Suspicious URL analysis
- User-friendly interface
- Website security awareness

## Installation

Clone the repository:

```bash
git clone https://github.com/Utkarsh28022007/callisto.git
```

Open the project:

```bash
cd callisto
code .
```

Follow the project's setup instructions to run it.

## Contribution

Contributions are welcome. Improvements to documentation, bug fixes, and new features can help make this project better.
