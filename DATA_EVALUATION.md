# PhishLens Data & Holdout Evaluation Report

> **Important Notice:** No external labelled dataset was supplied, so both `data/design_set.csv` and `data/test_set.csv` contain only small `PLACEHOLDER` rows clearly marked `[PLACEHOLDER]` (`source=PLACEHOLDER`). No synthetic messages are presented as real-world data.
> **No model was trained.** PhishLens evaluates every message using the existing static, deterministic rule engine whose SHA-256 hashes are frozen in `RULES_FROZEN.txt`.

---

## 1. Dataset Sources & Row Counts

| File | Source | Total Rows | Phishing | Legit | Purpose |
|---|---|---:|---:|---:|---|
| `data/design_set.csv` | `PLACEHOLDER` (synthetic placeholders) | `6` | `3` | `3` | Pattern inspection (`tools/analyse_design.js`) |
| `data/test_set.csv` | `PLACEHOLDER` (held-out synthetic placeholders) | `4` | `2` | `2` | Frozen final evaluation (`tools/run_test.js`) |

*(The existing 20-sample hackathon suite in `samples.js` was kept completely untouched and evaluated separately in `baseline_scores.json`: `95%` accuracy, `100%` precision, `90%` recall, `TP=9, FN=1, FP=0, TN=10`.)*

---

## 2. PII Removal & Privacy Hygiene

- All rows in `data/design_set.csv` and `data/test_set.csv` are synthetic `PLACEHOLDER` entries and contain **no** real names, phone numbers, email addresses, bank account digits, Aadhaar/PAN IDs, or transaction references.
- When replacing these placeholders with real collected SMS/WhatsApp/email data, all PII (sender numbers, recipient names, last-4 card/account digits, OTP codes, and reference IDs) should be redacted or tokenized (e.g., `<PHONE>`, `<NAME>`, `<ACCT>`) before writing rows into `data/*.csv`.

---

## 3. Separation & Integrity Controls

1. **Disjoint Datasets:** Automated verification confirmed **0 overlapping rows** (exact or whitespace/case-normalized) between `data/test_set.csv`, `data/design_set.csv`, and `samples.js`.
2. **Script Isolation:** `tools/analyse_design.js` reads only `data/design_set.csv` and never opens or prints `data/test_set.csv`.
3. **Frozen Rules:** Before evaluating `data/test_set.csv`, `tools/run_test.js` wrote `RULES_FROZEN.txt` recording the SHA-256 hashes of `data.js`, `urlParser.js`, `brandMatch.js`, `cues.js`, `scoring.js`, and `samples.js`, and re-verifies those hashes on every subsequent run.

---

## 4. Real Measured Evaluation Results (`score >= 30` flagged)

### Held-Out Test Set (`data/test_set.csv` via `node tools/run_test.js`)

- **Accuracy:** `75.0%` (`3 / 4`)
- **Precision:** `100.0%` (`1 / 1`)
- **Recall:** `50.0%` (`1 / 2`)
- **Confusion Matrix:** `TP = 1`, `FN = 1`, `FP = 0`, `TN = 2`

#### Test Set Failure Explained
- **Row 2 (`MISS / FN`, score `0`, `Low`):**
  - *Text:* `[PLACEHOLDER] Polite reminder regarding supplier invoice #8821 available at https://docs-ledger-portal.com/view/8821`
  - *Rules fired:* `(none)`
  - *Why it failed:* The link uses HTTPS on a clean `.com` domain without risky TLDs, brand spoofing, urgency, or credential requests. A text-only heuristic analyser without domain-age/WHOIS lookup or sender reputation cannot distinguish a clean-looking phishing domain from a legitimate vendor portal.

### Design Set Summary (`data/design_set.csv` via `node tools/analyse_design.js`, read-only)

- **Accuracy:** `66.7%` (`4 / 6`)
- **Precision:** `100.0%` (`1 / 1`)
- **Recall:** `33.3%` (`1 / 3`)
- **Confusion Matrix:** `TP = 1`, `FN = 2`, `FP = 0`, `TN = 3`

#### Design Set Failures & Suggestions (Saved to `tools/suggestions.txt` & `tools/proposed_fixes.txt`)
- **Row 1 (`MISS / FN`, score `0`, `Low`):** `[PLACEHOLDER] Urgent account validation required now at https://account-alert.support/validate to stop service restriction.`
  - *Why it failed:* `.support` is not in `RISKY_TLDS`, `"account validation"` / `"service restriction"` are outside current cue regexes, and `urgently?` in `cues.js` matches `urgentl`/`urgently` rather than standalone `Urgent` (see suggested fix in `tools/proposed_fixes.txt`; no existing file was edited).
- **Row 2 (`MISS / FN`, score `28`, `Low`):** `[PLACEHOLDER] Dear customer, your parcel clearance payment of Rs 35 is pending. Open https://parcel-status.icu/pay to schedule delivery.`
  - *Why it failed:* Fired `riskyTld (+12)`, `payment (+10)`, and `greeting (+6)` for a total of `28`, just `2` points below the `30` threshold because no urgency keyword (`immediately`, `within 24 hours`) or shortener was present.
