"""
Offline TF-IDF + Logistic Regression Phishing & Banking Scam Classifier
Trained strictly on downloaded public datasets (outside phishlens/samples.js):
  1. Phishing_Email.csv (HuggingFace zefang-liu/phishing-email-dataset)
  2. SMSSpamCollection (UCI SMS Spam Collection #228)
  3. scam_hum_india.csv (HuggingFace anmolshrivastav/scam-ham-india, excluding
     bulk telecom/retail promo ads from spam_ham_india.csv so phishing=1 stays
     focused on actual fraud/scam messages rather than Airtel/Vi marketing blasts)

Exports lightweight JSON weights (vocab, idf, coef, intercept) usable in pure
offline vanilla JS without any backend or runtime dependencies.
"""
import json
import os
import re
import numpy as np
import pandas as pd
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.model_selection import train_test_split

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATA_DIR = os.path.join(BASE_DIR, "datasets")
ROOT_DIR = os.path.dirname(BASE_DIR)
MODEL_OUT = os.path.join(BASE_DIR, "phishlens_ml_weights.json")
METRICS_OUT = os.path.join(BASE_DIR, "training_metrics.json")

TOKEN_RE = re.compile(r"[a-z0-9]{2,}")
LEAK_NOISE_RE = re.compile(r"\b(?:enron|kaminski|vince|ect|hou|cc|subject|forwarded|199\d|20[0-2]\d)\b", re.I)
SAFETY_DISCL_RE = re.compile(
    r"\b(?:do\s+not|don['’]?t|never)\s+(?:ever\s+)?(?:share|disclose|reveal|give|forward)\b[^.!?\n]*",
    re.I,
)


def normalise_text(text):
    return re.sub(r"\s+", " ", str(text or "")).strip()


def preprocess_for_ml(text):
    cleaned = SAFETY_DISCL_RE.sub(" ", str(text or ""))
    cleaned = LEAK_NOISE_RE.sub(" ", cleaned)
    return re.sub(r"\s+", " ", cleaned).strip()


def load_corpora():
    records = []

    # 1. Phishing Email Dataset
    em_path = os.path.join(DATA_DIR, "Phishing_Email.csv")
    em = pd.read_csv(em_path).dropna(subset=["Email Text", "Email Type"])
    for _, row in em.iterrows():
        label = 1 if str(row["Email Type"]).strip() == "Phishing Email" else 0
        txt = normalise_text(row["Email Text"])
        if len(txt) >= 5:
            records.append({"text": txt, "label": label, "source": "phishing_email"})

    # 2. UCI SMS Spam Collection
    uci_path = os.path.join(DATA_DIR, "uci_sms", "SMSSpamCollection")
    uci = pd.read_csv(uci_path, sep="\t", header=None, names=["label", "text"])
    for _, row in uci.iterrows():
        label = 1 if str(row["label"]).strip().lower() == "spam" else 0
        txt = normalise_text(row["text"])
        if len(txt) >= 3:
            records.append({"text": txt, "label": label, "source": "uci_sms"})

    # 3. India Scam/Ham Dataset (keep all ham + targeted banking/KYC/UPI/OTP scams;
    #    exclude commercial marketing blasts carried over from spam_ham_india.csv)
    promo_path = os.path.join(DATA_DIR, "spam_ham_india.csv")
    promo_df = pd.read_csv(promo_path)
    promo_spam_texts = set(
        normalise_text(t)
        for t in promo_df[promo_df["Label"].str.lower() == "spam"]["Msg"].dropna()
    )

    ind_path = os.path.join(DATA_DIR, "scam_hum_india.csv")
    ind_df = pd.read_csv(ind_path).dropna(subset=["text", "label"])
    kept_india_scam = 0
    kept_india_ham = 0
    for _, row in ind_df.iterrows():
        txt = normalise_text(row["text"])
        lbl_str = str(row["label"]).strip().lower()
        if lbl_str == "ham":
            records.append({"text": txt, "label": 0, "source": "india_ham"})
            kept_india_ham += 1
        elif lbl_str == "spam":
            if txt in promo_spam_texts:
                continue  # skip Airtel/Vi/retail commercial promo ads
            records.append({"text": txt, "label": 1, "source": "india_scam"})
            kept_india_scam += 1

    print(
        f"Loaded raw rows -> email={len(em)}, uci_sms={len(uci)}, "
        f"india_ham={kept_india_ham}, india_scam={kept_india_scam}"
    )

    df = pd.DataFrame(records)
    df["norm_key"] = df["text"].str.lower()
    before_dedup = len(df)
    df = df.drop_duplicates(subset=["norm_key"]).drop(columns=["norm_key"]).reset_index(drop=True)
    print(f"After deduplication: {len(df)} unique messages (removed {before_dedup - len(df)} duplicates)")
    print("Class counts (0=legit, 1=phishing/scam):", df["label"].value_counts().to_dict())
    print("Source breakdown:", df["source"].value_counts().to_dict())
    return df


def extract_phishlens_samples():
    """Read phishlens/samples.js purely for out-of-distribution verification (never trained on)."""
    candidates = [
        os.path.join(ROOT_DIR, "samples.js"),
        os.path.join(ROOT_DIR, "phishlens", "samples.js"),
    ]
    samples_js = next((p for p in candidates if os.path.exists(p)), candidates[0])
    raw = open(samples_js, encoding="utf-8").read()
    pattern = re.compile(
        r"id:\s*'([^']+)',\s*title:\s*'([^']+)',\s*category:\s*'[^']+',\s*label:\s*'(phishing|legit)',\s*text:\s*'((?:\\'|[^'])*)'",
        re.S,
    )
    out = []
    for m in pattern.finditer(raw):
        txt = m.group(4).replace("\\'", "'")
        out.append({"id": m.group(1), "title": m.group(2), "label": m.group(3), "text": txt})
    return out


def main():
    df = load_corpora()

    # Stratified 80/20 split by combined (source, label) stratum
    strata = df["source"] + "_" + df["label"].astype(str)
    X_train, X_test, y_train, y_test, src_train, src_test = train_test_split(
        df["text"].values,
        df["label"].values,
        df["source"].values,
        test_size=0.20,
        random_state=42,
        stratify=strata.values,
    )

    vectorizer = TfidfVectorizer(
        lowercase=True,
        token_pattern=r"[a-z0-9]{2,}",
        ngram_range=(1, 2),
        min_df=3,
        max_features=3000,
        sublinear_tf=True,
        norm="l2",
    )

    X_tr_clean = [preprocess_for_ml(t) for t in X_train]
    X_te_clean = [preprocess_for_ml(t) for t in X_test]

    X_tr_vec = vectorizer.fit_transform(X_tr_clean)
    X_te_vec = vectorizer.transform(X_te_clean)

    clf = LogisticRegression(
        C=1.5,
        max_iter=1000,
        class_weight="balanced",
        random_state=42,
    )
    clf.fit(X_tr_vec, y_train)

    probs = clf.predict_proba(X_te_vec)[:, 1]
    preds = (probs >= 0.5).astype(int)

    acc = accuracy_score(y_test, preds)
    prec = precision_score(y_test, preds)
    rec = recall_score(y_test, preds)
    f1 = f1_score(y_test, preds)
    auc = roc_auc_score(y_test, probs)
    cm = confusion_matrix(y_test, preds)  # [[tn, fp], [fn, tp]]

    print("\n=== HELD-OUT 20% TEST SPLIT RESULTS ===")
    print(f"Train size: {len(X_train)} | Test size: {len(X_test)}")
    print(f"Accuracy  : {acc * 100:.2f}%")
    print(f"Precision : {prec * 100:.2f}%")
    print(f"Recall    : {rec * 100:.2f}%")
    print(f"F1-score  : {f1 * 100:.2f}%")
    print(f"ROC-AUC   : {auc:.4f}")
    print(f"Confusion Matrix -> TN={cm[0,0]}, FP={cm[0,1]}, FN={cm[1,0]}, TP={cm[1,1]}")

    print("\nPer-source test accuracy & recall:")
    per_source = {}
    for s_name in sorted(set(src_test)):
        mask = src_test == s_name
        s_acc = accuracy_score(y_test[mask], preds[mask])
        s_cnt = int(mask.sum())
        per_source[s_name] = {"count": s_cnt, "accuracy_pct": round(s_acc * 100, 2)}
        print(f"  - {s_name:15s}: n={s_cnt:4d}, acc={s_acc * 100:.2f}%")

    # Top predictive features
    feature_names = vectorizer.get_feature_names_out()
    coef = clf.coef_[0]
    top_pos_idx = np.argsort(coef)[-20:][::-1]
    top_neg_idx = np.argsort(coef)[:20]

    print("\nTop 15 Phishing/Scam indicator n-grams:", [(feature_names[i], round(float(coef[i]), 3)) for i in top_pos_idx[:15]])
    print("Top 15 Safe/Legit indicator n-grams:", [(feature_names[i], round(float(coef[i]), 3)) for i in top_neg_idx[:15]])

    # Out-of-distribution check on PhishLens's 20 benchmark samples
    pl_samples = extract_phishlens_samples()
    pl_texts = [preprocess_for_ml(s["text"]) for s in pl_samples]
    pl_probs = clf.predict_proba(vectorizer.transform(pl_texts))[:, 1]
    print("\n=== OUT-OF-DISTRIBUTION CHECK ON 20 PHISHLENS SAMPLES (ML ALONE, p >= 0.5) ===")
    pl_correct = 0
    pl_results = []
    for s, p in zip(pl_samples, pl_probs):
        pred = "phishing" if p >= 0.5 else "legit"
        ok = pred == s["label"]
        if ok:
            pl_correct += 1
        pl_results.append({
            "id": s["id"],
            "label": s["label"],
            "ml_prob": round(float(p), 4),
            "ml_pred": pred,
            "correct": ok,
        })
        print(f"  {s['id']} | label={s['label']:8s} | p={p:.3f} | pred={pred:8s} | {'PASS' if ok else 'MISS'} | {s['title']}")
    print(f"ML-only accuracy on 20 PhishLens samples: {pl_correct}/20 ({pl_correct/20*100:.1f}%)")

    # Export compact JSON model for potential pure-JS offline inference
    vocab_list = [str(t) for t in feature_names]
    model_payload = {
        "modelType": "TfidfLogisticRegression",
        "tokenPattern": "[a-z0-9]{2,}",
        "ngramRange": [1, 2],
        "sublinearTf": True,
        "vocab": {term: idx for idx, term in enumerate(vocab_list)},
        "idf": [round(float(x), 6) for x in vectorizer.idf_],
        "coef": [round(float(x), 6) for x in coef],
        "intercept": round(float(clf.intercept_[0]), 6),
    }
    with open(MODEL_OUT, "w", encoding="utf-8") as f:
        json.dump(model_payload, f, separators=(",", ":"))

    metrics_payload = {
        "totalUniqueRows": int(len(df)),
        "trainRows": int(len(X_train)),
        "testRows": int(len(X_test)),
        "testMetrics": {
            "accuracyPct": round(acc * 100, 2),
            "precisionPct": round(prec * 100, 2),
            "recallPct": round(rec * 100, 2),
            "f1Pct": round(f1 * 100, 2),
            "rocAuc": round(auc, 4),
            "tn": int(cm[0, 0]),
            "fp": int(cm[0, 1]),
            "fn": int(cm[1, 0]),
            "tp": int(cm[1, 1]),
        },
        "perSource": per_source,
        "phishlens20OutOfDistribution": pl_results,
        "exportedWeightsBytes": os.path.getsize(MODEL_OUT),
    }
    with open(METRICS_OUT, "w", encoding="utf-8") as f:
        json.dump(metrics_payload, f, indent=2)

    print(f"\nExported model weights -> {MODEL_OUT} ({os.path.getsize(MODEL_OUT):,} bytes)")
    print(f"Exported metrics       -> {METRICS_OUT}")


if __name__ == "__main__":
    main()
