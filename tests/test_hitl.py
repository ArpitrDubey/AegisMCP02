"""Tests for SQLite-persisted HITL queue, TTL auto-deny, X-Aegis-Token auth, and rate limiting."""

from __future__ import annotations

import time
from pathlib import Path

from backend.hitl.queue import HITLQueue
from backend.ledger.sqlite_ledger import SQLiteLedger


def test_hitl_persistence_and_ttl_auto_deny(temp_db_path: Path):
    ledger = SQLiteLedger(db_path=temp_db_path)
    q = HITLQueue(db_path=temp_db_path, ledger=ledger, ttl_seconds=1)

    item = q.enqueue({"tool": "write_file", "arguments": {"path": "a.txt"}}, ttl_seconds=1)
    assert item["status"] == "PENDING"

    # Re-open queue to prove SQLite persistence
    q2 = HITLQueue(db_path=temp_db_path, ledger=ledger, ttl_seconds=1)
    loaded = q2.get(item["id"])
    assert loaded is not None
    assert loaded["status"] == "PENDING"

    time.sleep(1.15)
    expired = q2.sweep_expired()
    assert len(expired) == 1
    assert expired[0]["id"] == item["id"]
    assert expired[0]["status"] == "DENIED"
    assert expired[0]["resolved_by"] == "ttl_sweeper"
    assert ledger.verify_chain()["valid"] is True


def test_hitl_auth_and_rate_limit(client, auth_headers):
    # Create a HITL item
    r = client.post(
        "/api/inspect",
        json={"tool": "write_file", "arguments": {"path": "demo.txt", "content": "hi"}},
        headers=auth_headers,
    )
    assert r.status_code == 200
    hid = r.json()["hitl_id"]
    assert hid is not None

    # Unauthenticated approval must return 401
    unauth = client.post(f"/api/approve/{hid}", json={"reason": "no token"})
    assert unauth.status_code == 401

    # Authenticated approval succeeds
    ok = client.post(f"/api/approve/{hid}", json={"reason": "looks safe"}, headers=auth_headers)
    assert ok.status_code == 200
    assert ok.json()["item"]["status"] == "APPROVED"

    # Trigger rate limit (10 req/min per IP)
    statuses = []
    for _ in range(11):
        resp = client.post(f"/api/deny/{hid}", json={"reason": "spam"}, headers=auth_headers)
        statuses.append(resp.status_code)
    assert 429 in statuses
