"""Train and evaluate TF-IDF + Logistic Regression models for PhishGuard AI."""

from __future__ import annotations

import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import joblib
import numpy as np
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import accuracy_score, confusion_matrix, f1_score, precision_score, recall_score
from sklearn.model_selection import StratifiedKFold, cross_val_predict, train_test_split
from sklearn.pipeline import FeatureUnion, Pipeline

from ml.dataset import MESSAGE_DATASET, URL_DATASET

BASE_DIR = Path(__file__).resolve().parent
MODELS_DIR = BASE_DIR / "models"
MESSAGE_MODEL_PATH = MODELS_DIR / "message_model.joblib"
URL_MODEL_PATH = MODELS_DIR / "url_model.joblib"
METADATA_PATH = MODELS_DIR / "model_metadata.json"


def build_message_pipeline() -> Pipeline:
    """Create TF-IDF (word + bigram) + Logistic Regression pipeline for messages."""
    vectorizer = TfidfVectorizer(
        lowercase=True,
        token_pattern=r"(?u)\b[A-Za-z0-9]{2,}\b",
        ngram_range=(1, 2),
        max_features=6000,
        sublinear_tf=True,
    )
    classifier = LogisticRegression(
        C=2.5,
        max_iter=1000,
        class_weight="balanced",
        random_state=42,
    )
    return Pipeline([("tfidf", vectorizer), ("clf", classifier)])


def build_url_pipeline() -> Pipeline:
    """Create TF-IDF (token + char_wb n-gram union) + Logistic Regression pipeline for URLs."""
    token_tfidf = TfidfVectorizer(
        lowercase=True,
        token_pattern=r"[A-Za-z0-9]{2,}",
        ngram_range=(1, 2),
        max_features=4000,
        sublinear_tf=True,
    )
    char_tfidf = TfidfVectorizer(
        lowercase=True,
        analyzer="char_wb",
        ngram_range=(3, 5),
        max_features=6000,
        sublinear_tf=True,
    )
    union = FeatureUnion([("tok", token_tfidf), ("char", char_tfidf)])
    classifier = LogisticRegression(
        C=3.0,
        max_iter=1000,
        class_weight="balanced",
        random_state=42,
    )
    return Pipeline([("features", union), ("clf", classifier)])


def _evaluate_pipeline(
    builder_fn, texts: list[str], labels: list[int], name: str
) -> tuple[Pipeline, dict[str, Any]]:
    """Run stratified CV & holdout evaluation, then fit final model on full dataset."""
    y = np.array(labels)

    # 5-fold stratified cross-validation predictions
    cv = StratifiedKFold(n_splits=5, shuffle=True, random_state=42)
    cv_preds = cross_val_predict(builder_fn(), texts, y, cv=cv)
    cm = confusion_matrix(y, cv_preds)

    # 80/20 stratified holdout check
    x_train, x_test, y_train, y_test = train_test_split(
        texts, y, test_size=0.2, stratify=y, random_state=42
    )
    holdout_pipe = builder_fn()
    holdout_pipe.fit(x_train, y_train)
    holdout_preds = holdout_pipe.predict(x_test)

    # Fit production pipeline on full curated dataset
    final_pipe = builder_fn()
    final_pipe.fit(texts, y)

    metrics = {
        "name": name,
        "total_samples": int(len(texts)),
        "phishing_samples": int(np.sum(y == 1)),
        "legitimate_samples": int(np.sum(y == 0)),
        "cv_5fold": {
            "accuracy": round(float(accuracy_score(y, cv_preds)) * 100, 1),
            "precision": round(float(precision_score(y, cv_preds, zero_division=0)) * 100, 1),
            "recall": round(float(recall_score(y, cv_preds, zero_division=0)) * 100, 1),
            "f1": round(float(f1_score(y, cv_preds, zero_division=0)) * 100, 1),
            "confusion_matrix": {
                "tn": int(cm[0][0]),
                "fp": int(cm[0][1]),
                "fn": int(cm[1][0]),
                "tp": int(cm[1][1]),
            },
        },
        "holdout_20pct": {
            "accuracy": round(float(accuracy_score(y_test, holdout_preds)) * 100, 1),
            "precision": round(float(precision_score(y_test, holdout_preds, zero_division=0)) * 100, 1),
            "recall": round(float(recall_score(y_test, holdout_preds, zero_division=0)) * 100, 1),
            "f1": round(float(f1_score(y_test, holdout_preds, zero_division=0)) * 100, 1),
        },
    }
    return final_pipe, metrics


def train_and_save_all() -> dict[str, Any]:
    """Train both Message and URL models, save artifacts, and return metadata."""
    MODELS_DIR.mkdir(parents=True, exist_ok=True)

    msg_texts = [t for t, _ in MESSAGE_DATASET]
    msg_labels = [lbl for _, lbl in MESSAGE_DATASET]
    msg_model, msg_metrics = _evaluate_pipeline(
        build_message_pipeline, msg_texts, msg_labels, "Message Phishing Classifier"
    )

    url_texts = [u for u, _ in URL_DATASET]
    url_labels = [lbl for _, lbl in URL_DATASET]
    url_model, url_metrics = _evaluate_pipeline(
        build_url_pipeline, url_texts, url_labels, "URL Phishing Classifier"
    )

    joblib.dump(msg_model, MESSAGE_MODEL_PATH)
    joblib.dump(url_model, URL_MODEL_PATH)

    metadata = {
        "algorithm": "TF-IDF Vectorizer + Logistic Regression (Scikit-learn)",
        "trained_at": datetime.now(timezone.utc).isoformat(),
        "models": {
            "message": msg_metrics,
            "url": url_metrics,
        },
    }
    METADATA_PATH.write_text(json.dumps(metadata, indent=2), encoding="utf-8")
    return metadata


def ensure_models_trained() -> dict[str, Any]:
    """Ensure trained model files exist, training them if missing."""
    if MESSAGE_MODEL_PATH.exists() and URL_MODEL_PATH.exists() and METADATA_PATH.exists():
        return json.loads(METADATA_PATH.read_text(encoding="utf-8"))
    return train_and_save_all()


if __name__ == "__main__":
    meta = train_and_save_all()
    print(json.dumps(meta, indent=2))
