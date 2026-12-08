"""Configurable score fusion combining deterministic rules and ML probability."""

from __future__ import annotations

from typing import Any

from backend.config import config_manager


class FusionEngine:
    """Combines rule_score and ml_score using configurable fusion modes."""

    VALID_MODES = ("weighted", "max", "rule_dominant")

    def __init__(
        self,
        mode: str | None = None,
        rule_weight: float | None = None,
        ml_weight: float | None = None,
    ) -> None:
        cfg = config_manager.fusion_config
        self.mode = mode or cfg.get("fusion_mode", "weighted")
        if self.mode not in self.VALID_MODES:
            self.mode = "weighted"
        weights = cfg.get("weights", {})
        self.rule_weight = float(rule_weight if rule_weight is not None else weights.get("rule", 0.6))
        self.ml_weight = float(ml_weight if ml_weight is not None else weights.get("ml", 0.4))

    def reload(self) -> None:
        cfg = config_manager.fusion_config
        mode = cfg.get("fusion_mode", "weighted")
        self.mode = mode if mode in self.VALID_MODES else "weighted"
        weights = cfg.get("weights", {})
        self.rule_weight = float(weights.get("rule", 0.6))
        self.ml_weight = float(weights.get("ml", 0.4))

    def combine(self, rule_score: float, ml_score: float) -> dict[str, Any]:
        r = min(1.0, max(0.0, float(rule_score)))
        m = min(1.0, max(0.0, float(ml_score)))

        if self.mode == "max":
            combined = max(r, m)
        elif self.mode == "rule_dominant":
            # Critical/high rule hits dominate immediately; otherwise fall back to weighted blend
            if r >= 0.7:
                combined = r
            else:
                total_w = self.rule_weight + self.ml_weight or 1.0
                combined = (self.rule_weight * r + self.ml_weight * m) / total_w
        else:  # weighted
            total_w = self.rule_weight + self.ml_weight or 1.0
            combined = (self.rule_weight * r + self.ml_weight * m) / total_w

        combined = round(min(1.0, max(0.0, combined)), 4)
        return {
            "rule_score": round(r, 4),
            "ml_score": round(m, 4),
            "combined": combined,
            "mode": self.mode,
            "weights": {"rule": self.rule_weight, "ml": self.ml_weight},
        }
