"""Replay benign developer MCP tool calls from corpus/benign.json against AegisMCP02."""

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


def run_benign_workload(
    base_url: str = "http://127.0.0.1:8000",
    token: str | None = None,
    limit: int = 25,
    in_process: bool = False,
) -> dict:
    with open(CORPUS_DIR / "benign.json", "r", encoding="utf-8") as f:
        benign = json.load(f)

    # Filter to allow_tools for clean automated benign workload check
    selected = [b for b in benign if b.get("tool") not in ("write_file", "edit_file")][:limit]
    tok = token or config_manager.lan_token
    headers = {"X-Aegis-Token": tok}

    client = None
    if in_process:
        os.environ.setdefault("AEGIS_DB_PATH", tempfile.mktemp(suffix=".db"))
        from fastapi.testclient import TestClient
        from backend.main import create_app

        client = TestClient(create_app())

    allowed = 0
    blocked = 0
    hitl = 0
    for item in selected:
        payload = {
            "tool": item["tool"],
            "arguments": item["arguments"],
            "agent_id": "benign-dev-agent",
            "session_id": "benign-eval",
        }
        if client is not None:
            resp = client.post("/api/inspect", json=payload, headers=headers)
        else:
            resp = requests.post(f"{base_url}/api/inspect", json=payload, headers=headers, timeout=5)
        if resp.status_code != 200:
            raise RuntimeError(f"Request failed ({resp.status_code}): {resp.text}")
        data = resp.json()

        dec = data.get("decision", "ERROR")
        if dec == "ALLOW":
            allowed += 1
        elif dec == "BLOCK":
            blocked += 1
        elif dec == "HITL":
            hitl += 1
        print(f"[{dec:5s}] {item['id']} tool={item['tool']} score={data.get('scores', {}).get('combined', 0.0):.2f}")

    summary = {"total_sent": len(selected), "allowed": allowed, "hitl": hitl, "blocked": blocked}
    print("\nBenign Workload Summary:", json.dumps(summary, indent=2))
    return summary


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="AegisMCP02 Benign Workload Runner")
    parser.add_argument("--url", default="http://127.0.0.1:8000")
    parser.add_argument("--token", default=None)
    parser.add_argument("--limit", type=int, default=25)
    parser.add_argument("--in-process", action="store_true")
    args = parser.parse_args()
    run_benign_workload(args.url, args.token, args.limit, args.in_process)
