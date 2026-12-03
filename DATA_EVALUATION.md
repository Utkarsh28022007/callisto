# PhishLens Data & Holdout Evaluation Report

> **Important Notice — PLACEHOLDER DATA - NOT A BENCHMARK:** No external labelled dataset was supplied, so `data/design_set.csv` (`6` rows) and `data/test_set.csv` (`4` rows) contain only tiny `PLACEHOLDER` samples clearly marked `[PLACEHOLDER]` (`source=PLACEHOLDER`), and `data/val_set.csv` is empty/absent until real data is split with `tools/split_dataset.js`. No synthetic placeholder figures should be treated as a real-world benchmark.
> **Static & Explainable Rules:** PhishLens evaluates every message using deterministic rules (`urlParser.js`, `brandMatch.js`, `cues.js`, `scoring.js`). Do **not** open or re-run `tools/run_test.js` on `data/test_set.csv` while rule development/calibration is in progress (Phases 1–5); final held-out evaluation runs once in Phase 6 after `RULES_FROZEN.txt` is regenerated.

---

## 1. Dataset Sources & Row Counts

| File | Status | Total Rows | Phishing | Legit | Purpose |
|---|---|---:|---:|---:|---|
| `data/design_set.csv` | `PLACEHOLDER DATA - NOT A BENCHMARK` | `6` | `3` | `3` | Pattern inspection (`tools/analyse_design.js`) & calibration design fit |
| `data/val_set.csv` | `MISSING` (awaiting `tools/split_dataset.js`) | `0` | `0` | `0` | Threshold sweep & ablation (`tools/metrics.js`) |
| `data/test_set.csv` | `PLACEHOLDER DATA - NOT A BENCHMARK` (sealed until Phase 6) | `4` | `2` | `2` | Single held-out evaluation (`tools/run_test.js` after Phase 6 rule freeze) |

*(Separately, `samples.js` holds 20 untouched examples evaluated in `baseline_scores.json` — **demo suite, not a benchmark**.)*

---

## 2. PII Removal & Privacy Hygiene

- See `tools/build_dataset.md` for instructions to obtain and combine external datasets (PhishTank/OpenPhish, UCI SMS Spam Collection, Nazario corpus, Indian smishing + consented legitimate alerts, target `>= 300` messages/class).
- Run `node tools/redact_pii.js` before splitting to tokenize phone numbers (`<PHONE>`), emails (`<EMAIL>`), account/card digits & Aadhaar/PAN (`<ACCT>`), OTPs (`<OTP>`), reference IDs (`<ID>`), and personal greetings (`<NAME>`), while keeping links intact.
- Run `node tools/split_dataset.js` to build a seeded 60/20/20 stratified, normalized-deduplicated split with zero overlap across `design_set.csv`, `val_set.csv`, `test_set.csv`, and `samples.js` (hashes recorded in `DATA_SPLIT.txt`).

---

## 3. Separation & Integrity Controls

1. **Disjoint Datasets:** Split generation enforces **0 overlapping rows** (exact or whitespace/case-normalized) across `design`, `val`, `test`, and `samples.js`.
2. **Script Isolation:** `tools/dataset_status.js`, `tools/analyse_design.js`, and `tools/metrics.js` never open or print `data/test_set.csv`.
3. **Held-Out Discipline:** `data/test_set.csv` remains sealed during Phases 1–5; `RULES_FROZEN.txt` must be regenerated before the single Phase 6 `tools/run_test.js` pass.

---

## 4. Measured Evaluation Results with 95% Wilson CIs (`score >= 30` flagged)

### Headline Held-Out Test Set (`data/test_set.csv`) — `PENDING PHASE 6 RULE FREEZE / PLACEHOLDER DATA - NOT A BENCHMARK`

- **Current Status:** Real held-out test metrics are **not available yet** because (1) no real external dataset has been supplied (`PLACEHOLDER DATA - NOT A BENCHMARK`) and (2) `data/test_set.csv` is intentionally kept sealed until Phase 6 rule freeze.
- *(Historical pre-Phase-1 baseline note on 4 placeholder rows before regex fixes: `Accuracy 75.0% (3/4, 95% CI 30.0%-95.4%)`, `Precision 100.0% (1/1, 95% CI 20.7%-100.0%)`, `Recall 50.0% (1/2, 95% CI 9.5%-90.5%)`, `TP=1, FP=0, TN=2, FN=1`. Marked `PLACEHOLDER DATA - NOT A BENCHMARK` and stale relative to Phase 1+ rule fixes until Phase 6.)*

### Statistical Report (`tools/metrics.js`, `PLACEHOLDER DATA - NOT A BENCHMARK`)

Because `data/val_set.csv` is absent prior to supplying real data, `tools/metrics.js` ran the `0..100` (step `1`) threshold sweep on `data/design_set.csv` as a placeholder preview and exported `tools/threshold_sweep.csv` + `tools/report.html`:

| Metric | `data/design_set.csv` (`n=6`, `PLACEHOLDER DATA - NOT A BENCHMARK`) | `samples.js` (`n=20`, **demo suite, not a benchmark**) |
|---|---:|---:|
| **Accuracy (95% Wilson CI)** | `66.7%` (`4/6`, CI `30.0%-90.3%`) | `95.0%` (`19/20`, CI `76.4%-99.1%`) |
| **Precision (95% Wilson CI)** | `100.0%` (`1/1`, CI `20.7%-100.0%`) | `100.0%` (`9/9`, CI `70.1%-100.0%`) |
| **Recall / TPR (95% Wilson CI)** | `33.3%` (`1/3`, CI `6.1%-79.2%`) | `90.0%` (`9/10`, CI `59.6%-98.2%`) |
| **False-Positive Rate (95% CI)** | `0.0%` (`0/3`, CI `0.0%-56.1%`) | `0.0%` (`0/10`, CI `0.0%-27.8%`) |
| **F1 Score** | `50.0%` | `94.7%` |
| **Confusion Matrix** | `TP=1, FP=0, TN=3, FN=2` | `TP=9, FP=0, TN=10, FN=1` |
| **Threshold Sweep ROC AUC** | `1.000` *(on 6 placeholder rows)* | — |

### Design Set Inspection Notes (`tools/analyse_design.js` after Phase 1 regex fix)
- **Row 1 (`MISS / FN`, score `15`, `Low`):** `[PLACEHOLDER] Urgent account validation required now at https://account-alert.support/validate to stop service restriction.`
  - *Progress vs pre-Phase-1:* Fixing `urgently?` -> `urgent(?:ly)?` in `cues.js` moved this row from `0` to `15` (`urgency`). Still below `30` because `.support` is not in `RISKY_TLDS` and `"account validation"` / `"service restriction"` are outside current rules.
- **Row 2 (`MISS / FN`, score `28`, `Low`):** `[PLACEHOLDER] Dear customer, your parcel clearance payment of Rs 35 is pending. Open https://parcel-status.icu/pay to schedule delivery.`
  - *Rules fired:* `riskyTld (+12)`, `payment (+10)`, `greeting (+6)` = `28`, just `2` points below `30`.
