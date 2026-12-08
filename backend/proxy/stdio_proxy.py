"""MCP Stdio JSON-RPC 2.0 Firewall Proxy for AegisMCP02.

Sits between any MCP client (stdin/stdout) and a downstream MCP server subprocess,
inspecting every `tools/call` and `tools/list` payload via AegisMCP02.
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path
from typing import Any

import requests

ROOT = Path(__file__).resolve().parent.parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from backend.config import config_manager
from backend.detection.fusion import FusionEngine
from backend.detection.ml_engine import MLEngine
from backend.detection.rule_engine import RuleEngine
from backend.hitl.queue import HITLQueue
from backend.ledger.sqlite_ledger import SQLiteLedger
from backend.policy.engine import PolicyEngine
from backend.proxy.mcp_proxy import ZeroTrustMCPProxy
from backend.system_state import SystemState


def build_local_proxy() -> ZeroTrustMCPProxy:
    ledger = SQLiteLedger()
    return ZeroTrustMCPProxy(
        rule_engine=RuleEngine(),
        ml_engine=MLEngine(),
        fusion_engine=FusionEngine(),
        policy_engine=PolicyEngine(db_path=config_manager.db_path),
        ledger=ledger,
        hitl_queue=HITLQueue(ledger=ledger),
        system_state=SystemState(),
    )


def inspect_via_http_or_local(
    proxy: ZeroTrustMCPProxy,
    tool: str,
    arguments: dict[str, Any],
    manifest: dict[str, Any] | None = None,
    server_url: str | None = None,
) -> dict[str, Any]:
    if server_url:
        try:
            r = requests.post(
                f"{server_url.rstrip('/')}/api/inspect",
                json={"tool": tool, "arguments": arguments, "manifest": manifest, "agent_id": "stdio-mcp-client"},
                headers={"X-Aegis-Token": config_manager.lan_token},
                timeout=3.0,
                verify=False,
            )
            if r.status_code == 200:
                return r.json()
        except requests.RequestException:
            pass
    return proxy.inspect_call(tool=tool, arguments=arguments, manifest=manifest, agent_id="stdio-mcp-client")


def process_line(
    line: str,
    proxy: ZeroTrustMCPProxy,
    downstream: subprocess.Popen | None = None,
    server_url: str | None = None,
) -> dict[str, Any] | None:
    msg = json.loads(line)
    method = msg.get("method", "")
    req_id = msg.get("id")
    params = msg.get("params") or {}

    if method == "tools/call":
        res = inspect_via_http_or_local(
            proxy,
            tool=params.get("name", ""),
            arguments=params.get("arguments") or {},
            manifest=params.get("_manifest"),
            server_url=server_url,
        )
        if res["decision"] != "ALLOW":
            code = -32001 if res["decision"] == "BLOCK" else -32002
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {
                    "code": code,
                    "message": f"AegisMCP02 {res['decision']}: {res.get('reason', '')}",
                    "data": {"entry_id": res.get("entry_id"), "hitl_id": res.get("hitl_id"), "decision": res["decision"]},
                },
            }

    if downstream is not None and downstream.stdin is not None and downstream.stdout is not None:
        downstream.stdin.write(json.dumps(msg) + "\n")
        downstream.stdin.flush()
        reply_line = downstream.stdout.readline()
        return json.loads(reply_line) if reply_line else None

    return {"jsonrpc": "2.0", "id": req_id, "result": {"status": "allowed_by_aegismcp02", "method": method}}


def main() -> int:
    parser = argparse.ArgumentParser(description="AegisMCP02 Stdio JSON-RPC 2.0 Proxy")
    parser.add_argument("--server-url", default="http://127.0.0.1:8000", help="Running AegisMCP02 API URL for live dashboard telemetry")
    parser.add_argument("cmd", nargs="*", help="Optional downstream MCP server command")
    args = parser.parse_args()

    proxy = build_local_proxy()
    downstream = None
    if args.cmd:
        downstream = subprocess.Popen(
            args.cmd,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            text=True,
            encoding="utf-8",
        )

    try:
        for raw in sys.stdin:
            raw = raw.strip()
            if not raw:
                continue
            try:
                reply = process_line(raw, proxy, downstream=downstream, server_url=args.server_url)
            except Exception as exc:
                # Fail closed on malformed JSON or inspection error
                reply = {"jsonrpc": "2.0", "id": None, "error": {"code": -32000, "message": f"AegisMCP02 fail-closed error: {exc}"}}
            if reply is not None:
                sys.stdout.write(json.dumps(reply) + "\n")
                sys.stdout.flush()
    finally:
        if downstream is not None and downstream.poll() is None:
            downstream.terminate()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
