"""Tests for configurable score fusion modes in backend/detection/fusion.py."""

from __future__ import annotations

from backend.detection.fusion import FusionEngine


def test_fusion_weighted_mode():
    f = FusionEngine(mode="weighted", rule_weight=0.6, ml_weight=0.4)
    res = f.combine(0.8, 0.5)
    assert res["mode"] == "weighted"
    assert res["combined"] == round(0.6 * 0.8 + 0.4 * 0.5, 4)
    assert res["weights"] == {"rule": 0.6, "ml": 0.4}


def test_fusion_max_mode():
    f = FusionEngine(mode="max")
    res = f.combine(0.25, 0.91)
    assert res["mode"] == "max"
    assert res["combined"] == 0.91


def test_fusion_rule_dominant_mode():
    f = FusionEngine(mode="rule_dominant", rule_weight=0.6, ml_weight=0.4)
    high_rule = f.combine(0.85, 0.1)
    assert high_rule["combined"] == 0.85

    low_rule = f.combine(0.2, 0.9)
    assert low_rule["combined"] == round(0.6 * 0.2 + 0.4 * 0.9, 4)


def test_fusion_clamping():
    f = FusionEngine(mode="weighted", rule_weight=0.6, ml_weight=0.4)
    res = f.combine(1.5, -0.3)
    assert res["rule_score"] == 1.0
    assert res["ml_score"] == 0.0
    assert res["combined"] == 0.6
