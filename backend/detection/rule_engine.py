"""Deterministic YAML rule engine with character-span extraction."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from backend.config import RULES_PATH


@dataclass
class RuleMatch:
    rule_id: str
    name: str
    category: str
    severity: str
    weight: float
    field: str
    start: int
    end: int
    matched_text: str
    description: str
    remediation: str
    false_positive_notes: str = ""
    references: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "name": self.name,
            "category": self.category,
            "severity": self.severity,
            "weight": self.weight,
            "field": self.field,
            "start": self.start,
            "end": self.end,
            "matched_text": self.matched_text,
            "description": self.description,
            "remediation": self.remediation,
            "false_positive_notes": self.false_positive_notes,
            "references": self.references,
        }


class RuleEngine:
    """Evaluates MCP tool calls and manifests against YAML regex security rules."""

    def __init__(self, rules_path: Path | None = None) -> None:
        self.rules_path = rules_path or RULES_PATH
        self.rules: list[dict[str, Any]] = []
        self._compiled: list[tuple[dict[str, Any], re.Pattern[str]]] = []
        self.reload()

    def reload(self) -> None:
        with open(self.rules_path, "r", encoding="utf-8") as f:
            raw = yaml.safe_load(f) or {}
        self.rules = raw.get("rules", [])
        self._compiled = []
        for rule in self.rules:
            compiled = re.compile(rule["pattern"])
            self._compiled.append((rule, compiled))

    @staticmethod
    def build_searchable_fields(
        tool: str,
        arguments: dict[str, Any] | None = None,
        manifest: dict[str, Any] | None = None,
        raw_text: str | None = None,
    ) -> dict[str, str]:
        """Build deterministic field map for scanning and span highlighting."""
        fields: dict[str, str] = {"tool": tool or ""}
        if arguments:
            fields["arguments"] = json.dumps(arguments, ensure_ascii=False, sort_keys=True)
        else:
            fields["arguments"] = ""
        if manifest:
            fields["manifest"] = json.dumps(manifest, ensure_ascii=False, sort_keys=True)
        if raw_text:
            fields["raw_text"] = raw_text
        return fields

    def evaluate(
        self,
        tool: str,
        arguments: dict[str, Any] | None = None,
        manifest: dict[str, Any] | None = None,
        raw_text: str | None = None,
    ) -> dict[str, Any]:
        fields = self.build_searchable_fields(tool, arguments, manifest, raw_text)
        matches: list[RuleMatch] = []
        seen_rule_ids: set[str] = set()

        for field_name, text in fields.items():
            if not text:
                continue
            for rule, pattern in self._compiled:
                for m in pattern.finditer(text):
                    matches.append(
                        RuleMatch(
                            rule_id=rule["id"],
                            name=rule["name"],
                            category=rule["category"],
                            severity=rule["severity"],
                            weight=float(rule["weight"]),
                            field=field_name,
                            start=m.start(),
                            end=m.end(),
                            matched_text=m.group(0),
                            description=rule.get("description", ""),
                            remediation=rule.get("remediation", ""),
                            false_positive_notes=rule.get("false_positive_notes", ""),
                            references=list(rule.get("references", [])),
                        )
                    )
                    seen_rule_ids.add(rule["id"])

        # Compute aggregate rule score in [0, 1].
        # Highest unique rule weight + 0.1 bonus for additional distinct non-info rules.
        unique_weights: dict[str, float] = {}
        highest_severity = "none"
        sev_rank = {"none": 0, "info": 1, "low": 2, "medium": 3, "high": 4, "critical": 5}
        for match in matches:
            prev = unique_weights.get(match.rule_id, 0.0)
            if match.weight > prev:
                unique_weights[match.rule_id] = match.weight
            if sev_rank.get(match.severity, 0) > sev_rank.get(highest_severity, 0):
                highest_severity = match.severity

        if not unique_weights:
            score = 0.0
        else:
            sorted_w = sorted(unique_weights.values(), reverse=True)
            base = sorted_w[0]
            # Add small multi-rule reinforcement for non-trivial hits
            extra = sum(0.05 for w in sorted_w[1:] if w >= 0.4)
            score = min(1.0, round(base + extra, 4))

        return {
            "rule_score": score,
            "highest_severity": highest_severity,
            "matched_rule_ids": sorted(seen_rule_ids),
            "matches": [m.to_dict() for m in matches],
            "searchable_fields": fields,
        }
