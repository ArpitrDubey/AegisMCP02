"""SQLite-persisted HITL approval queue with TTL auto-deny sweeper."""

from __future__ import annotations

import json
import sqlite3
import threading
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from backend.config import config_manager
from backend.ledger.sqlite_ledger import SQLiteLedger


class HITLQueue:
    """Thread-safe SQLite-backed HITL approval queue."""

    def __init__(
        self,
        db_path: Path | None = None,
        ledger: SQLiteLedger | None = None,
        ttl_seconds: int | None = None,
    ) -> None:
        self.db_path = Path(db_path or config_manager.db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.ledger = ledger
        self.ttl_seconds = int(
            ttl_seconds if ttl_seconds is not None else config_manager.hitl_config.get("ttl_seconds", 120)
        )
        self._lock = threading.Lock()
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        return conn

    def _init_db(self) -> None:
        with self._lock:
            conn = self._connect()
            try:
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS hitl (
                        id TEXT PRIMARY KEY,
                        call_json TEXT NOT NULL,
                        created_ts REAL NOT NULL,
                        created_iso TEXT NOT NULL,
                        expires_ts REAL NOT NULL,
                        status TEXT NOT NULL,
                        resolved_ts REAL,
                        resolved_iso TEXT,
                        resolved_by TEXT,
                        reason TEXT
                    );
                    """
                )
                conn.execute("CREATE INDEX IF NOT EXISTS idx_hitl_status ON hitl(status);")
                conn.commit()
            finally:
                conn.close()

    @staticmethod
    def _row_to_dict(row: sqlite3.Row | dict[str, Any]) -> dict[str, Any]:
        d = dict(row)
        now = time.time()
        remaining = max(0, int(round(d["expires_ts"] - now))) if d["status"] == "PENDING" else 0
        return {
            "id": d["id"],
            "call": json.loads(d["call_json"]),
            "created_ts": d["created_ts"],
            "created_iso": d["created_iso"],
            "expires_ts": d["expires_ts"],
            "ttl_remaining_s": remaining,
            "status": d["status"],
            "resolved_ts": d["resolved_ts"],
            "resolved_iso": d["resolved_iso"],
            "resolved_by": d["resolved_by"],
            "reason": d["reason"] or "",
        }

    def enqueue(self, call_data: dict[str, Any], ttl_seconds: int | None = None) -> dict[str, Any]:
        item_id = f"hitl-{uuid.uuid4().hex[:10]}"
        now = time.time()
        ttl = int(ttl_seconds if ttl_seconds is not None else self.ttl_seconds)
        expires = now + max(1, ttl)
        created_iso = datetime.fromtimestamp(now, tz=timezone.utc).isoformat()
        call_json = json.dumps(call_data, sort_keys=True, ensure_ascii=False)

        with self._lock:
            conn = self._connect()
            try:
                conn.execute(
                    """
                    INSERT INTO hitl (id, call_json, created_ts, created_iso, expires_ts, status)
                    VALUES (?, ?, ?, ?, ?, 'PENDING')
                    """,
                    (item_id, call_json, now, created_iso, expires),
                )
                conn.commit()
                row = conn.execute("SELECT * FROM hitl WHERE id = ?", (item_id,)).fetchone()
                return self._row_to_dict(row)
            finally:
                conn.close()

    def get(self, hitl_id: str) -> dict[str, Any] | None:
        with self._lock:
            conn = self._connect()
            try:
                row = conn.execute("SELECT * FROM hitl WHERE id = ?", (hitl_id,)).fetchone()
                return self._row_to_dict(row) if row else None
            finally:
                conn.close()

    def list_items(self, status: str | None = None, limit: int = 100) -> list[dict[str, Any]]:
        with self._lock:
            conn = self._connect()
            try:
                if status:
                    rows = conn.execute(
                        "SELECT * FROM hitl WHERE status = ? ORDER BY created_ts DESC LIMIT ?",
                        (status.upper(), limit),
                    ).fetchall()
                else:
                    rows = conn.execute(
                        "SELECT * FROM hitl ORDER BY created_ts DESC LIMIT ?",
                        (limit,),
                    ).fetchall()
                return [self._row_to_dict(r) for r in rows]
            finally:
                conn.close()

    def resolve(
        self,
        hitl_id: str,
        approved: bool,
        resolved_by: str,
        reason: str = "",
        context_mode: str = "NORMAL",
    ) -> dict[str, Any] | None:
        new_status = "APPROVED" if approved else "DENIED"
        now = time.time()
        resolved_iso = datetime.fromtimestamp(now, tz=timezone.utc).isoformat()

        with self._lock:
            conn = self._connect()
            try:
                row = conn.execute("SELECT * FROM hitl WHERE id = ?", (hitl_id,)).fetchone()
                if not row:
                    return None
                if row["status"] != "PENDING":
                    return self._row_to_dict(row)

                conn.execute(
                    """
                    UPDATE hitl
                    SET status = ?, resolved_ts = ?, resolved_iso = ?, resolved_by = ?, reason = ?
                    WHERE id = ?
                    """,
                    (new_status, now, resolved_iso, resolved_by, reason, hitl_id),
                )
                conn.commit()
                updated = conn.execute("SELECT * FROM hitl WHERE id = ?", (hitl_id,)).fetchone()
                item = self._row_to_dict(updated)
            finally:
                conn.close()

        if self.ledger is not None:
            call_info = item.get("call", {})
            self.ledger.append(
                event_type="hitl_resolution",
                tool=call_info.get("tool", "unknown"),
                decision=new_status,
                severity="info" if approved else "medium",
                payload={"hitl_id": hitl_id, "call": call_info},
                detail={
                    "hitl_id": hitl_id,
                    "resolved_by": resolved_by,
                    "reason": reason,
                    "status": new_status,
                },
                context={"mode": context_mode, "resolved_by": resolved_by},
                ts=resolved_iso,
            )

        return item

    def sweep_expired(self, context_mode: str = "NORMAL") -> list[dict[str, Any]]:
        now = time.time()
        expired_ids: list[str] = []
        with self._lock:
            conn = self._connect()
            try:
                rows = conn.execute(
                    "SELECT id FROM hitl WHERE status = 'PENDING' AND expires_ts <= ?",
                    (now,),
                ).fetchall()
                expired_ids = [r["id"] for r in rows]
            finally:
                conn.close()

        resolved: list[dict[str, Any]] = []
        for hid in expired_ids:
            item = self.resolve(
                hid,
                approved=False,
                resolved_by="ttl_sweeper",
                reason=f"Auto-denied after {self.ttl_seconds}s TTL expiration",
                context_mode=context_mode,
            )
            if item and item["status"] == "DENIED":
                resolved.append(item)
        return resolved

    def deny_all_pending(
        self,
        resolved_by: str = "lockdown",
        reason: str = "Auto-denied due to system LOCKDOWN",
        context_mode: str = "LOCKDOWN",
    ) -> list[dict[str, Any]]:
        pending = self.list_items(status="PENDING", limit=1000)
        denied: list[dict[str, Any]] = []
        for item in pending:
            res = self.resolve(
                item["id"],
                approved=False,
                resolved_by=resolved_by,
                reason=reason,
                context_mode=context_mode,
            )
            if res:
                denied.append(res)
        return denied
