# PhishLens Dataset Collection & Preparation Guide

> **Status Warning (`PLACEHOLDER DATA - NOT A BENCHMARK`):**
> No external combined message dataset has been supplied yet. `data/design_set.csv` (`6` rows) and `data/test_set.csv` (`4` rows) currently contain `[PLACEHOLDER]` rows only. Do **not** treat metrics computed on placeholder files as a real benchmark.

---

## 1. Target Dataset Schema & Size

Prepare one combined UTF-8 CSV with exact columns:

```csv
text,label,source,language,category
```

- `text`: Full SMS, WhatsApp message, email body, or URL string (after PII redaction).
- `label`: `phishing` or `legit`.
- `source`: Provenance tag (e.g. `phishtank`, `openphish`, `uci_sms_spam`, `nazario`, `indian_smishing`, `consented_legit`).
- `language`: `en`, `hi_latn` (Hinglish), `hi`, `ta`, etc.
- `category`: Short scenario tag (e.g. `bank_kyc`, `parcel_fee`, `upi_vishing`, `hard_negative_bank_alert`, `hard_negative_otp`, `hard_negative_shortener`).

**Target Minimums:**
- At least **300 `phishing` messages** and **300 `legit` messages** (`>= 600` total after deduplication).
- Include a dedicated **hard-negative `legit` subset** (`>= 60` rows) covering:
  - Genuine urgent bank debit/fraud alerts
  - Genuine OTP SMS containing safety reminders (*"Do not share this OTP..."*)
  - Real courier tracking updates (India Post, BlueDart, Amazon)
  - Urgent-but-genuine KYC branch reminders from banks
  - Legitimate shortened links (`bit.ly`, `amzn.to`) shared by friends or verified accounts
  - Legitimate promotional cashback/discount SMS

---

## 2. Recommended Public & Consented Sources

1. **PhishTank & OpenPhish URL Feeds** (`phishing`, URLs):
   - Download verified active phishing URLs from OpenPhish (`openphish.com/feed.txt`) or PhishTank CSV dumps.
   - Wrap or test bare URLs cleanly; verify no internal/private IPs or test fixtures overlap.
2. **UCI SMS Spam Collection** (`archive.ics.uci.edu/dataset/228/sms+spam+collection`):
   - Extract genuine conversational ham (`legit`) and financial/prize smishing (`phishing`) rows (filter generic non-phishing telemarketing where appropriate).
3. **Nazario Phishing Email Corpus** (`monkey.org/~jose/phishing/`):
   - Extract subject + plain-text email body snippets representing credential, invoice, and account-suspension lures.
4. **Indian Smishing Reports** (`phishing`):
   - Collect anonymized India-specific SMS/WhatsApp forwards (banking KYC, SBI YONO, Paytm/UPI collect traps, India Post/customs fee lures, fake campus scholarships, Hinglish panic lures, electricity disconnection vishing) submitted via team/campus drives or public CyberDost/1930 advisories.
5. **Consented Legitimate Set** (`legit`):
   - Team-contributed consented SMS/email notifications (redacted bank alerts, OTP notifications, campus notices, delivery tracking, telecom bills, promos).

---

## 3. Pipeline Commands

### Step 1 — Redact PII
Remove personal phone numbers, emails, names, account/card digits, Aadhaar/PAN, OTPs, and transaction/reference IDs before saving or splitting:

```bash
node tools/redact_pii.js raw_combined.csv redacted_combined.csv
```

### Step 2 — Stratified, Deduplicated 60 / 20 / 20 Split
Split `redacted_combined.csv` into `data/design_set.csv` (60%), `data/val_set.csv` (20%), and `data/test_set.csv` (20%) with zero exact/normalized overlap across splits and `samples.js`:

```bash
node tools/split_dataset.js redacted_combined.csv --out-dir data --seed 20261203
```

`tools/split_dataset.js` writes split statistics and SHA-256 hashes to `DATA_SPLIT.txt` and warns loudly if either class has fewer than `300` rows.

### Step 3 — Keep `data/test_set.csv` Sealed
Never inspect `data/design_set.csv` rules against `data/test_set.csv`. Evaluate `data/test_set.csv` **only once** at the end of Phase 6 using `node tools/run_test.js`.
