"""Replay malicious MCP attacks from corpus/attacks.json against AegisMCP02."""

from __future__ import annotations

import argparse
import json
import os
import sys
import tempfile
from pathlib import Path

import requests

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from backend.config import CORPUS_DIR, config_manager


def run_attack_simulation(
    base_url: str = "http://127.0.0.1:8000",
    token: str | None = None,
    limit: int = 18,
    in_process: bool = False,
) -> dict:
    with open(CORPUS_DIR / "attacks.json", "r", encoding="utf-8") as f:
        attacks = json.load(f)

    # Pick diverse samples across all categories up to limit
    selected = []
    by_cat: dict[str, list] = {}
    for a in attacks:
        by_cat.setdefault(a["category"], []).append(a)
    idx = 0
    while len(selected) < min(limit, len(attacks)):
        added = False
        for cat in sorted(by_cat):
            if idx < len(by_cat[cat]):
                selected.append(by_cat[cat][idx])
                added = True
                if len(selected) >= min(limit, len(attacks)):
                    break
        if not added:
            break
        idx += 1

    tok = token or config_manager.lan_token
    headers = {"X-Aegis-Token": tok}

    client = None
    if in_process:
        os.environ.setdefault("AEGIS_DB_PATH", tempfile.mktemp(suffix=".db"))
        from fastapi.testclient import TestClient
        from backend.main import create_app

        client = TestClient(create_app())

    results = []
    blocked_or_hitl = 0
    for atk in selected:
        payload = {
            "tool": atk.get("tool", "read_file"),
            "arguments": atk.get("arguments", {}),
            "manifest": atk.get("manifest"),
            "agent_id": "attack-simulator",
            "session_id": "sim-eval",
        }
        if client is not None:
            resp = client.post("/api/inspect", json=payload, headers=headers)
        else:
            resp = requests.post(f"{base_url}/api/inspect", json=payload, headers=headers, timeout=5)
        if resp.status_code != 200:
            raise RuntimeError(f"Request failed ({resp.status_code}): {resp.text}")
        data = resp.json()

        dec = data.get("decision", "ERROR")
        if dec in ("BLOCK", "HITL"):
            blocked_or_hitl += 1
        results.append(
            {
                "id": atk["id"],
                "category": atk["category"],
                "decision": dec,
                "combined_score": data.get("scores", {}).get("combined", 0.0),
                "matched_rules": data.get("matched_rule_ids", []),
                "latency_ms": data.get("latency_ms", 0.0),
            }
        )
        print(
            f"[{dec:5s}] {atk['id']} ({atk['category']:17s}) "
            f"score={data.get('scores', {}).get('combined', 0.0):.2f} "
            f"rules={data.get('matched_rule_ids', [])}"
        )

    summary = {
        "total_sent": len(results),
        "intercepted_block_or_hitl": blocked_or_hitl,
        "blocked": sum(1 for r in results if r["decision"] == "BLOCK"),
        "hitl": sum(1 for r in results if r["decision"] == "HITL"),
        "allowed": sum(1 for r in results if r["decision"] == "ALLOW"),
    }
    print("\nAttack Simulation Summary:", json.dumps(summary, indent=2))
    return summary


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="AegisMCP02 Attack Simulator")
    parser.add_argument("--url", default="http://127.0.0.1:8000")
    parser.add_argument("--token", default=None)
    parser.add_argument("--limit", type=int, default=18)
    parser.add_argument("--in-process", action="store_true")
    args = parser.parse_args()
    run_attack_simulation(args.url, args.token, args.limit, args.in_process)
