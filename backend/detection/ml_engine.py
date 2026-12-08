"""ML Threat Classifier with TF-IDF feature explainability and drift detection."""

from __future__ import annotations

import json
from collections import deque
from pathlib import Path
from typing import Any

import joblib
import numpy as np

from backend.config import config_manager


class MLEngine:
    """Loads trained TF-IDF pipeline and produces threat scores, top features, and drift alerts."""

    def __init__(
        self,
        model_path: Path | None = None,
        model_card_path: Path | None = None,
    ) -> None:
        ml_cfg = config_manager.ml_config
        self.model_path = Path(model_path or ml_cfg["model_path"])
        self.model_card_path = Path(model_card_path or ml_cfg["model_card_path"])
        self.drift_threshold = float(ml_cfg.get("drift_threshold", 0.2))
        self.drift_window_size = int(ml_cfg.get("drift_window_size", 25))
        self.recent_scores: deque[float] = deque(maxlen=self.drift_window_size)
        self.pipeline = None
        self.model_card: dict[str, Any] = {}
        self.baseline_mean: float = 0.35
        self.reload()

    def reload(self) -> None:
        if self.model_path.exists():
            self.pipeline = joblib.load(self.model_path)
        else:
            self.pipeline = None

        if self.model_card_path.exists():
            with open(self.model_card_path, "r", encoding="utf-8") as f:
                self.model_card = json.load(f)
            self.baseline_mean = float(self.model_card.get("baseline_mean_score", 0.35))
        else:
            self.model_card = {}
            self.baseline_mean = 0.35

    def _extract_coefficients(self) -> np.ndarray | None:
        if self.pipeline is None:
            return None
        clf = self.pipeline.named_steps.get("clf")
        if hasattr(clf, "coef_"):
            return np.asarray(clf.coef_[0], dtype=float)
        if hasattr(clf, "calibrated_classifiers_") and clf.calibrated_classifiers_:
            coefs = []
            for cal in clf.calibrated_classifiers_:
                est = getattr(cal, "estimator", None) or getattr(cal, "base_estimator", None)
                if est is not None and hasattr(est, "coef_"):
                    coefs.append(np.asarray(est.coef_[0], dtype=float))
            if coefs:
                return np.mean(coefs, axis=0)
        if hasattr(clf, "feature_importances_"):
            return np.asarray(clf.feature_importances_, dtype=float)
        return None

    def top_features(self, text: str, k: int = 5) -> list[dict[str, Any]]:
        """Compute top-k TF-IDF features driving the prediction score."""
        if self.pipeline is None:
            return []
        tfidf = self.pipeline.named_steps["tfidf"]
        vec = tfidf.transform([text])
        feature_names = tfidf.get_feature_names_out()
        coefs = self._extract_coefficients()

        # Use inverse_transform to identify active terms in the input
        active_tokens = tfidf.inverse_transform(vec)[0]
        if len(active_tokens) == 0:
            return []

        vocab = tfidf.vocabulary_
        contributions: list[dict[str, Any]] = []
        row_arr = vec.toarray()[0]

        for token in active_tokens:
            idx = vocab.get(token)
            if idx is None:
                continue
            tfidf_val = float(row_arr[idx])
            weight = float(coefs[idx]) if coefs is not None else 1.0
            contrib = float(tfidf_val * weight)
            contributions.append({
                "feature": str(token),
                "tfidf": round(tfidf_val, 4),
                "weight": round(weight, 4),
                "contribution": round(contrib, 4),
            })

        contributions.sort(key=lambda x: abs(x["contribution"]), reverse=True)
        return contributions[:k]

    def check_drift(self) -> dict[str, Any]:
        """Monitor rolling ML score distribution against baseline mean."""
        if len(self.recent_scores) < 5:
            return {
                "drift_detected": False,
                "window_count": len(self.recent_scores),
                "rolling_mean": round(float(np.mean(self.recent_scores)), 4) if self.recent_scores else 0.0,
                "baseline_mean": self.baseline_mean,
                "delta": 0.0,
                "threshold": self.drift_threshold,
            }
        rolling_mean = float(np.mean(self.recent_scores))
        delta = abs(rolling_mean - self.baseline_mean)
        return {
            "drift_detected": delta > self.drift_threshold,
            "window_count": len(self.recent_scores),
            "rolling_mean": round(rolling_mean, 4),
            "baseline_mean": self.baseline_mean,
            "delta": round(delta, 4),
            "threshold": self.drift_threshold,
        }

    def predict(self, text: str, track_drift: bool = True) -> dict[str, Any]:
        if self.pipeline is None:
            return {
                "ml_score": 0.0,
                "model_loaded": False,
                "selected_model": "none",
                "top_features": [],
                "drift": self.check_drift(),
            }

        prob = float(self.pipeline.predict_proba([text])[0, 1])
        prob = round(min(1.0, max(0.0, prob)), 4)
        if track_drift:
            self.recent_scores.append(prob)

        return {
            "ml_score": prob,
            "model_loaded": True,
            "selected_model": self.model_card.get("selected_model", "classifier"),
            "top_features": self.top_features(text, k=5),
            "drift": self.check_drift(),
        }
