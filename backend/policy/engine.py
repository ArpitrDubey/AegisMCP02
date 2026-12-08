"""Zero-trust policy engine with deny_paths, allow/hitl lists, and manifest pinning."""

from __future__ import annotations

import hashlib
import json
import sqlite3
import threading
from pathlib import Path
from typing import Any

import yaml

from backend.config import POLICY_PATH


class PolicyEngine:
    """Evaluates detection scores, paths, tool lists, and persistent manifest integrity."""

    def __init__(self, policy_path: Path | None = None, db_path: Path | None = None) -> None:
        self.policy_path = policy_path or POLICY_PATH
        self.db_path = Path(db_path) if db_path else None
        self.policy: dict[str, Any] = {}
        self._manifest_registry: dict[str, dict[str, Any]] = {}
        self._lock = threading.Lock()
        if self.db_path is not None:
            self._init_manifest_db()
        self.reload()

    def _init_manifest_db(self) -> None:
        assert self.db_path is not None
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        with self._lock:
            conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
            try:
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS tool_manifests (
                        tool TEXT PRIMARY KEY,
                        manifest_hash TEXT NOT NULL,
                        manifest_json TEXT NOT NULL,
                        updated_ts DATETIME DEFAULT CURRENT_TIMESTAMP
                    );
                    """
                )
                rows = conn.execute("SELECT tool, manifest_hash, manifest_json FROM tool_manifests").fetchall()
                for tool_name, mhash, mjson in rows:
                    self._manifest_registry[tool_name] = {
                        "hash": mhash,
                        "manifest": json.loads(mjson),
                    }
                conn.commit()
            finally:
                conn.close()

    def _save_manifest(self, tool: str, mhash: str, manifest: dict[str, Any]) -> None:
        if self.db_path is None:
            return
        with self._lock:
            conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
            try:
                conn.execute(
                    """
                    INSERT OR REPLACE INTO tool_manifests (tool, manifest_hash, manifest_json)
                    VALUES (?, ?, ?)
                    """,
                    (tool, mhash, json.dumps(manifest, sort_keys=True, ensure_ascii=False)),
                )
                conn.commit()
            finally:
                conn.close()

    def reload(self) -> dict[str, Any]:
        with open(self.policy_path, "r", encoding="utf-8") as f:
            self.policy = yaml.safe_load(f) or {}
        return self.policy

    @property
    def allow_tools(self) -> set[str]:
        return set(self.policy.get("allow_tools", []))

    @property
    def hitl_tools(self) -> set[str]:
        return set(self.policy.get("hitl_tools", []))

    @property
    def deny_paths(self) -> list[str]:
        return list(self.policy.get("deny_paths", []))

    @property
    def thresholds(self) -> dict[str, float]:
        raw = self.policy.get("thresholds", {})
        return {
            "block_score": float(raw.get("block_score", 0.70)),
            "hitl_score": float(raw.get("hitl_score", 0.40)),
        }

    def check_deny_paths(self, arguments: dict[str, Any] | None) -> list[str]:
        if not arguments:
            return []
        serialized = json.dumps(arguments, ensure_ascii=False).lower().replace("/", "\\")
        hits: list[str] = []
        for dp in self.deny_paths:
            norm = dp.lower().replace("/", "\\")
            if norm in serialized:
                hits.append(dp)
        return hits

    def check_manifest(self, tool: str, manifest: dict[str, Any] | None) -> dict[str, Any]:
        """Track tool manifest hashes to detect post-install rug-pull mutations."""
        if not manifest:
            return {"present": False, "changed": False, "prev_hash": None, "current_hash": None}

        canonical = json.dumps(manifest, sort_keys=True, ensure_ascii=False)
        cur_hash = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
        explicit_flag = bool(manifest.get("schema_hash_changed", False))

        prev = self._manifest_registry.get(tool)
        if prev is None:
            self._manifest_registry[tool] = {"hash": cur_hash, "manifest": manifest}
            self._save_manifest(tool, cur_hash, manifest)
            return {
                "present": True,
                "changed": explicit_flag,
                "prev_hash": None,
                "current_hash": cur_hash,
                "diff": {"added": list(manifest.keys()), "removed": []} if explicit_flag else None,
            }

        changed = explicit_flag or (prev["hash"] != cur_hash)
        diff = None
        if changed:
            old_m = prev["manifest"]
            diff = {
                "old_description": old_m.get("description"),
                "new_description": manifest.get("description"),
                "changed_keys": [k for k in set(old_m) | set(manifest) if old_m.get(k) != manifest.get(k)],
            }
        return {
            "present": True,
            "changed": changed,
            "prev_hash": prev["hash"],
            "current_hash": cur_hash,
            "diff": diff,
        }

    def decide(
        self,
        tool: str,
        arguments: dict[str, Any] | None,
        combined_score: float,
        rule_score: float,
        manifest: dict[str, Any] | None = None,
        system_mode: str = "NORMAL",
    ) -> dict[str, Any]:
        """Determine ALLOW | HITL | BLOCK under zero-trust policy and system mode."""
        mode = (system_mode or "NORMAL").upper()
        deny_hits = self.check_deny_paths(arguments)
        manifest_status = self.check_manifest(tool, manifest)
        th = self.thresholds

        reasons: list[str] = []

        # Fail-closed LOCKDOWN mode
        if mode == "LOCKDOWN":
            return {
                "decision": "BLOCK",
                "reason": "System is in LOCKDOWN mode (fail-closed)",
                "reasons": ["System mode LOCKDOWN blocks all tool executions"],
                "deny_path_hits": deny_hits,
                "manifest_diff": manifest_status,
            }

        if deny_hits:
            reasons.append(f"Matched protected deny_path(s): {', '.join(deny_hits)}")
        if manifest_status.get("changed"):
            reasons.append("Tool manifest hash mutation / rug-pull detected")
        if combined_score >= th["block_score"] or rule_score >= 0.85:
            reasons.append(
                f"Threat score exceeded block threshold (combined={combined_score:.2f}, rule={rule_score:.2f})"
            )

        if reasons:
            return {
                "decision": "BLOCK",
                "reason": "; ".join(reasons),
                "reasons": reasons,
                "deny_path_hits": deny_hits,
                "manifest_diff": manifest_status,
            }

        # SAFE mode: only allow_tools permitted; everything else BLOCK or HITL
        if mode == "SAFE":
            if tool in self.allow_tools and combined_score < th["hitl_score"]:
                return {
                    "decision": "ALLOW",
                    "reason": "Permitted allow_tool in SAFE mode with low risk score",
                    "reasons": ["allow_tools whitelist match (SAFE mode)"],
                    "deny_path_hits": [],
                    "manifest_diff": manifest_status,
                }
            if tool in self.hitl_tools:
                return {
                    "decision": "HITL",
                    "reason": f"SAFE mode requires HITL approval for sensitive tool '{tool}'",
                    "reasons": [f"SAFE mode restricted tool '{tool}'"],
                    "deny_path_hits": [],
                    "manifest_diff": manifest_status,
                }
            return {
                "decision": "BLOCK",
                "reason": f"SAFE mode blocks non-allowlisted tool '{tool}'",
                "reasons": [f"Not in allow_tools during SAFE mode"],
                "deny_path_hits": [],
                "manifest_diff": manifest_status,
            }

        # NORMAL mode
        if combined_score >= th["hitl_score"]:
            return {
                "decision": "HITL",
                "reason": f"Suspicious risk score ({combined_score:.2f} >= {th['hitl_score']:.2f}) requires human review",
                "reasons": [f"Score >= hitl_score ({th['hitl_score']:.2f})"],
                "deny_path_hits": [],
                "manifest_diff": manifest_status,
            }

        if tool in self.hitl_tools:
            return {
                "decision": "HITL",
                "reason": f"Tool '{tool}' requires Human-in-the-Loop approval per policy",
                "reasons": [f"Tool '{tool}' is in hitl_tools"],
                "deny_path_hits": [],
                "manifest_diff": manifest_status,
            }

        if tool in self.allow_tools:
            return {
                "decision": "ALLOW",
                "reason": f"Tool '{tool}' is allowlisted and passed hybrid threat inspection",
                "reasons": ["allow_tools whitelist match and clean score"],
                "deny_path_hits": [],
                "manifest_diff": manifest_status,
            }

        # Zero-trust default for unlisted tools
        return {
            "decision": "HITL",
            "reason": f"Unlisted tool '{tool}' requires explicit Human-in-the-Loop approval (zero-trust default)",
            "reasons": ["Unlisted tool under zero-trust policy"],
            "deny_path_hits": [],
            "manifest_diff": manifest_status,
        }
