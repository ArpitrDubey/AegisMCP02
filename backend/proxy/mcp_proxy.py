"""Zero-Trust MCP JSON-RPC Proxy sitting between AI agents and local MCP servers."""

from __future__ import annotations

import json
import time
from typing import Any, Callable

from backend.detection.fusion import FusionEngine
from backend.detection.ml_engine import MLEngine
from backend.detection.rule_engine import RuleEngine
from backend.hitl.queue import HITLQueue
from backend.ledger.sqlite_ledger import SQLiteLedger
from backend.policy.engine import PolicyEngine
from backend.system_state import SystemState


class ZeroTrustMCPProxy:
    """Inspects MCP `tools/list` manifests and `tools/call` invocations before host execution."""

    def __init__(
        self,
        rule_engine: RuleEngine,
        ml_engine: MLEngine,
        fusion_engine: FusionEngine,
        policy_engine: PolicyEngine,
        ledger: SQLiteLedger,
        hitl_queue: HITLQueue,
        system_state: SystemState,
    ) -> None:
        self.rule_engine = rule_engine
        self.ml_engine = ml_engine
        self.fusion_engine = fusion_engine
        self.policy_engine = policy_engine
        self.ledger = ledger
        self.hitl_queue = hitl_queue
        self.system_state = system_state

    def inspect_call(
        self,
        tool: str,
        arguments: dict[str, Any] | None = None,
        manifest: dict[str, Any] | None = None,
        raw_text: str | None = None,
        agent_id: str = "local-mcp-agent",
        session_id: str = "default",
    ) -> dict[str, Any]:
        """Run full hybrid detection, policy decision, HITL queueing, and SHA-256 logging."""
        t0 = time.perf_counter()
        mode = self.system_state.mode
        args = arguments or {}

        # Canonical text for ML scoring
        ml_text = raw_text or f"{tool} {json.dumps(args, ensure_ascii=False, sort_keys=True)}"
        if manifest:
            ml_text = f"{ml_text} manifest {json.dumps(manifest, ensure_ascii=False, sort_keys=True)}"

        rule_res = self.rule_engine.evaluate(
            tool=tool,
            arguments=args,
            manifest=manifest,
            raw_text=raw_text,
        )
        ml_res = self.ml_engine.predict(ml_text, track_drift=True)
        fusion_res = self.fusion_engine.combine(rule_res["rule_score"], ml_res["ml_score"])

        policy_res = self.policy_engine.decide(
            tool=tool,
            arguments=args,
            combined_score=fusion_res["combined"],
            rule_score=rule_res["rule_score"],
            manifest=manifest,
            system_mode=mode,
        )

        decision = policy_res["decision"]
        latency_ms = round((time.perf_counter() - t0) * 1000.0, 3)

        # Severity determination
        severity = rule_res["highest_severity"]
        if decision == "BLOCK" and severity in ("none", "info", "low"):
            severity = "high" if mode != "LOCKDOWN" else "critical"
        elif decision == "HITL" and severity in ("none", "info"):
            severity = "medium"

        hitl_item = None
        if decision == "HITL":
            hitl_item = self.hitl_queue.enqueue(
                {
                    "tool": tool,
                    "arguments": args,
                    "manifest": manifest,
                    "agent_id": agent_id,
                    "session_id": session_id,
                    "reason": policy_res["reason"],
                    "combined_score": fusion_res["combined"],
                    "matched_rule_ids": rule_res["matched_rule_ids"],
                }
            )

        ledger_entry = self.ledger.append(
            event_type="tool_inspection",
            tool=tool,
            decision=decision,
            severity=severity,
            rule_score=fusion_res["rule_score"],
            ml_score=fusion_res["ml_score"],
            combined_score=fusion_res["combined"],
            latency_ms=latency_ms,
            payload={
                "tool": tool,
                "arguments": args,
                "manifest": manifest,
                "raw_text": raw_text,
            },
            detail={
                "reason": policy_res["reason"],
                "reasons": policy_res["reasons"],
                "deny_path_hits": policy_res["deny_path_hits"],
                "manifest_diff": policy_res["manifest_diff"],
                "matched_rule_ids": rule_res["matched_rule_ids"],
                "rule_matches": rule_res["matches"],
                "searchable_fields": rule_res["searchable_fields"],
                "ml_features": ml_res["top_features"],
                "ml_model": ml_res["selected_model"],
                "ml_drift": ml_res["drift"],
                "fusion": fusion_res,
                "hitl_id": hitl_item["id"] if hitl_item else None,
            },
            context={
                "mode": mode,
                "agent_id": agent_id,
                "session_id": session_id,
            },
        )

        return {
            "entry_id": ledger_entry["id"],
            "entry_hash": ledger_entry["entry_hash"],
            "prev_hash": ledger_entry["prev_hash"],
            "ts": ledger_entry["ts"],
            "tool": tool,
            "decision": decision,
            "severity": severity,
            "mode": mode,
            "reason": policy_res["reason"],
            "reasons": policy_res["reasons"],
            "latency_ms": latency_ms,
            "scores": fusion_res,
            "matched_rule_ids": rule_res["matched_rule_ids"],
            "rule_matches": rule_res["matches"],
            "ml_features": ml_res["top_features"],
            "ml_drift": ml_res["drift"],
            "manifest_diff": policy_res["manifest_diff"],
            "hitl_id": hitl_item["id"] if hitl_item else None,
            "hitl_item": hitl_item,
        }

    def handle_jsonrpc(
        self,
        rpc_msg: dict[str, Any],
        forward_fn: Callable[[dict[str, Any]], dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        """Inspect an MCP JSON-RPC 2.0 message before forwarding to downstream MCP server."""
        method = rpc_msg.get("method", "")
        params = rpc_msg.get("params") or {}
        req_id = rpc_msg.get("id")

        if method == "tools/call":
            tool_name = params.get("name", "")
            arguments = params.get("arguments") or {}
            manifest = params.get("_manifest")
            res = self.inspect_call(tool=tool_name, arguments=arguments, manifest=manifest)
            if res["decision"] == "BLOCK":
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {
                        "code": -32001,
                        "message": f"Blocked by AegisMCP02: {res['reason']}",
                        "data": {"entry_id": res["entry_id"], "decision": "BLOCK"},
                    },
                }
            if res["decision"] == "HITL":
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {
                        "code": -32002,
                        "message": f"Pending HITL approval ({res['hitl_id']}): {res['reason']}",
                        "data": {"entry_id": res["entry_id"], "hitl_id": res["hitl_id"], "decision": "HITL"},
                    },
                }

        if forward_fn is not None:
            return forward_fn(rpc_msg)
        return {"jsonrpc": "2.0", "id": req_id, "result": {"status": "inspected_allowed", "method": method}}
