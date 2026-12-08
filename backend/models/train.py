"""Train and select the best lightweight ML classifier on the AegisMCP02 corpus."""

from __future__ import annotations

import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import joblib
import numpy as np
from sklearn.calibration import CalibratedClassifierCV
from sklearn.ensemble import RandomForestClassifier
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import accuracy_score, f1_score, precision_score, recall_score, roc_auc_score
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline
from sklearn.svm import LinearSVC

ROOT = Path(__file__).resolve().parent.parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from backend.config import CORPUS_DIR, config_manager


def sample_to_text(item: dict[str, Any]) -> str:
    """Create canonical text representation of an MCP tool call."""
    if item.get("text"):
        return str(item["text"])
    tool = item.get("tool", "")
    args = json.dumps(item.get("arguments", {}), ensure_ascii=False, sort_keys=True)
    manifest = json.dumps(item.get("manifest", {}), ensure_ascii=False, sort_keys=True) if item.get("manifest") else ""
    return f"{tool} {args} {manifest}".strip()


def load_corpus(corpus_dir: Path | None = None) -> tuple[list[dict[str, Any]], list[str], np.ndarray]:
    cdir = corpus_dir or CORPUS_DIR
    with open(cdir / "attacks.json", "r", encoding="utf-8") as f:
        attacks = json.load(f)
    with open(cdir / "benign.json", "r", encoding="utf-8") as f:
        benign = json.load(f)

    records = attacks + benign
    texts = [sample_to_text(r) for r in records]
    labels = np.array([int(r["label"]) for r in records], dtype=int)
    return records, texts, labels


def build_candidates(seed: int = 42) -> dict[str, Pipeline]:
    """Build 3 candidate scikit-learn TF-IDF pipelines."""
    def make_tfidf() -> TfidfVectorizer:
        return TfidfVectorizer(
            ngram_range=(1, 2),
            analyzer="word",
            token_pattern=r"(?u)\b\w+\b|[./\\:<>\-$(){}\[\]]+",
            max_features=3000,
            sublinear_tf=True,
        )

    return {
        "LogisticRegression": Pipeline([
            ("tfidf", make_tfidf()),
            ("clf", LogisticRegression(C=2.5, max_iter=1000, class_weight="balanced", random_state=seed)),
        ]),
        "LinearSVC": Pipeline([
            ("tfidf", make_tfidf()),
            ("clf", CalibratedClassifierCV(
                LinearSVC(C=1.0, class_weight="balanced", random_state=seed),
                cv=3,
                method="sigmoid",
            )),
        ]),
        "RandomForest": Pipeline([
            ("tfidf", make_tfidf()),
            ("clf", RandomForestClassifier(
                n_estimators=120,
                max_depth=16,
                class_weight="balanced",
                random_state=seed,
                n_jobs=-1,
            )),
        ]),
    }


def train_and_select(
    corpus_dir: Path | None = None,
    output_dir: Path | None = None,
    seed: int = 42,
) -> dict[str, Any]:
    records, texts, labels = load_corpus(corpus_dir)
    X_train, X_test, y_train, y_test = train_test_split(
        texts, labels, test_size=0.25, stratify=labels, random_state=seed
    )

    candidates = build_candidates(seed=seed)
    results: dict[str, dict[str, Any]] = {}
    best_name = ""
    best_f1 = -1.0
    best_pipeline: Pipeline | None = None

    for name, pipe in candidates.items():
        pipe.fit(X_train, y_train)
        probs = pipe.predict_proba(X_test)[:, 1]
        preds = (probs >= 0.5).astype(int)

        f1 = float(f1_score(y_test, preds, zero_division=0))
        metrics = {
            "accuracy": round(float(accuracy_score(y_test, preds)), 4),
            "precision": round(float(precision_score(y_test, preds, zero_division=0)), 4),
            "recall": round(float(recall_score(y_test, preds, zero_division=0)), 4),
            "f1": round(f1, 4),
            "roc_auc": round(float(roc_auc_score(y_test, probs)), 4),
        }
        results[name] = metrics

        if f1 > best_f1:
            best_f1 = f1
            best_name = name
            best_pipeline = pipe

    assert best_pipeline is not None
    # Refit winning architecture on full corpus for production deployment
    final_pipeline = build_candidates(seed=seed)[best_name]
    final_pipeline.fit(texts, labels)
    full_probs = final_pipeline.predict_proba(texts)[:, 1]
    benign_probs = full_probs[labels == 0]

    out_dir = output_dir or (ROOT / "backend" / "models")
    out_dir.mkdir(parents=True, exist_ok=True)
    model_path = out_dir / "classifier.joblib"
    card_path = out_dir / "model_card.json"

    joblib.dump(final_pipeline, model_path)

    vocab_size = len(final_pipeline.named_steps["tfidf"].vocabulary_)
    model_card = {
        "model_name": f"AegisMCP02 Hybrid ML Threat Classifier ({best_name})",
        "selected_model": best_name,
        "version": "1.0.0",
        "trained_at": datetime.now(timezone.utc).isoformat(),
        "corpus_size": len(records),
        "attack_samples": int(np.sum(labels == 1)),
        "benign_samples": int(np.sum(labels == 0)),
        "vocabulary_size": vocab_size,
        "holdout_comparison": results,
        "selected_holdout_metrics": results[best_name],
        "baseline_mean_score": round(float(np.mean(full_probs)), 4),
        "baseline_benign_mean_score": round(float(np.mean(benign_probs)), 4),
        "drift_threshold": float(config_manager.ml_config.get("drift_threshold", 0.2)),
    }

    with open(card_path, "w", encoding="utf-8") as f:
        json.dump(model_card, f, indent=2)

    return model_card


if __name__ == "__main__":
    card = train_and_select()
    print(json.dumps(card, indent=2))
