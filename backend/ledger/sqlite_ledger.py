"""SQLite SHA-256 hash-chained audit ledger for AegisMCP02."""

from __future__ import annotations

import csv
import hashlib
import io
import json
import sqlite3
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from backend.config import config_manager

GENESIS_HASH = "GENESIS"


def compute_entry_hash(record: dict[str, Any]) -> str:
    """Compute canonical SHA-256 hash over an audit ledger entry."""
    canonical = json.dumps(
        {
            "ts": record["ts"],
            "event_type": record["event_type"],
            "tool": record["tool"],
            "decision": record["decision"],
            "severity": record["severity"],
            "rule_score": round(float(record["rule_score"]), 6),
            "ml_score": round(float(record["ml_score"]), 6),
            "combined_score": round(float(record["combined_score"]), 6),
            "latency_ms": round(float(record["latency_ms"]), 6),
            "payload_json": record["payload_json"],
            "detail_json": record["detail_json"],
            "context_json": record["context_json"],
            "prev_hash": record["prev_hash"],
        },
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


class SQLiteLedger:
    """Thread-safe, append-only, SHA-256 hash-chained SQLite audit ledger."""

    def __init__(self, db_path: Path | None = None) -> None:
        self.db_path = Path(db_path or config_manager.db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA synchronous=NORMAL;")
        return conn

    def _init_db(self) -> None:
        with self._lock:
            conn = self._connect()
            try:
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS ledger (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        ts TEXT NOT NULL,
                        event_type TEXT NOT NULL,
                        tool TEXT NOT NULL,
                        decision TEXT NOT NULL,
                        severity TEXT NOT NULL,
                        rule_score REAL NOT NULL,
                        ml_score REAL NOT NULL,
                        combined_score REAL NOT NULL,
                        latency_ms REAL NOT NULL,
                        payload_json TEXT NOT NULL,
                        detail_json TEXT NOT NULL,
                        context_json TEXT NOT NULL,
                        prev_hash TEXT NOT NULL,
                        entry_hash TEXT NOT NULL
                    );
                    """
                )
                conn.execute("CREATE INDEX IF NOT EXISTS idx_ledger_ts ON ledger(ts DESC);")
                conn.execute("CREATE INDEX IF NOT EXISTS idx_ledger_decision ON ledger(decision);")
                conn.commit()
            finally:
                conn.close()

    def append(
        self,
        event_type: str,
        tool: str,
        decision: str,
        severity: str = "info",
        rule_score: float = 0.0,
        ml_score: float = 0.0,
        combined_score: float = 0.0,
        latency_ms: float = 0.0,
        payload: dict[str, Any] | None = None,
        detail: dict[str, Any] | None = None,
        context: dict[str, Any] | None = None,
        ts: str | None = None,
    ) -> dict[str, Any]:
        ts_val = ts or datetime.now(timezone.utc).isoformat()
        payload_json = json.dumps(payload or {}, sort_keys=True, ensure_ascii=False)
        detail_json = json.dumps(detail or {}, sort_keys=True, ensure_ascii=False)
        context_json = json.dumps(context or {}, sort_keys=True, ensure_ascii=False)

        with self._lock:
            conn = self._connect()
            try:
                row = conn.execute("SELECT entry_hash FROM ledger ORDER BY id DESC LIMIT 1").fetchone()
                prev_hash = row["entry_hash"] if row else GENESIS_HASH

                record = {
                    "ts": ts_val,
                    "event_type": event_type,
                    "tool": tool,
                    "decision": decision,
                    "severity": severity,
                    "rule_score": round(float(rule_score), 6),
                    "ml_score": round(float(ml_score), 6),
                    "combined_score": round(float(combined_score), 6),
                    "latency_ms": round(float(latency_ms), 6),
                    "payload_json": payload_json,
                    "detail_json": detail_json,
                    "context_json": context_json,
                    "prev_hash": prev_hash,
                }
                entry_hash = compute_entry_hash(record)
                cur = conn.execute(
                    """
                    INSERT INTO ledger (
                        ts, event_type, tool, decision, severity,
                        rule_score, ml_score, combined_score, latency_ms,
                        payload_json, detail_json, context_json, prev_hash, entry_hash
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        record["ts"],
                        record["event_type"],
                        record["tool"],
                        record["decision"],
                        record["severity"],
                        record["rule_score"],
                        record["ml_score"],
                        record["combined_score"],
                        record["latency_ms"],
                        record["payload_json"],
                        record["detail_json"],
                        record["context_json"],
                        record["prev_hash"],
                        entry_hash,
                    ),
                )
                conn.commit()
                entry_id = cur.lastrowid
                return self._format_row({**record, "id": entry_id, "entry_hash": entry_hash})
            finally:
                conn.close()

    @staticmethod
    def _format_row(row: sqlite3.Row | dict[str, Any]) -> dict[str, Any]:
        d = dict(row)
        return {
            "id": d["id"],
            "ts": d["ts"],
            "event_type": d["event_type"],
            "tool": d["tool"],
            "decision": d["decision"],
            "severity": d["severity"],
            "rule_score": d["rule_score"],
            "ml_score": d["ml_score"],
            "combined_score": d["combined_score"],
            "latency_ms": d["latency_ms"],
            "payload": json.loads(d["payload_json"]),
            "detail": json.loads(d["detail_json"]),
            "context": json.loads(d["context_json"]),
            "prev_hash": d["prev_hash"],
            "entry_hash": d["entry_hash"],
        }

    def list_events(
        self,
        limit: int = 100,
        offset: int = 0,
        decision: str | None = None,
        severity: str | None = None,
        event_type: str | None = None,
        date_prefix: str | None = None,
    ) -> list[dict[str, Any]]:
        clauses: list[str] = []
        params: list[Any] = []
        if decision:
            clauses.append("decision = ?")
            params.append(decision.upper())
        if severity:
            clauses.append("severity = ?")
            params.append(severity.lower())
        if event_type:
            clauses.append("event_type = ?")
            params.append(event_type)
        if date_prefix:
            clauses.append("ts LIKE ?")
            params.append(f"{date_prefix}%")

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        sql = f"SELECT * FROM ledger {where_sql} ORDER BY id DESC LIMIT ? OFFSET ?"
        params.extend([limit, offset])

        with self._lock:
            conn = self._connect()
            try:
                rows = conn.execute(sql, params).fetchall()
                return [self._format_row(r) for r in rows]
            finally:
                conn.close()

    def verify_chain(self) -> dict[str, Any]:
        """Verify every SHA-256 link from GENESIS to the latest entry."""
        with self._lock:
            conn = self._connect()
            try:
                rows = conn.execute("SELECT * FROM ledger ORDER BY id ASC").fetchall()
            finally:
                conn.close()

        expected_prev = GENESIS_HASH
        broken_ids: list[int] = []
        head_hash = GENESIS_HASH

        for r in rows:
            d = dict(r)
            recomputed = compute_entry_hash(d)
            link_ok = (d["prev_hash"] == expected_prev) and (d["entry_hash"] == recomputed)
            if not link_ok:
                broken_ids.append(int(d["id"]))
            expected_prev = d["entry_hash"]
            head_hash = d["entry_hash"]

        return {
            "valid": len(broken_ids) == 0,
            "count": len(rows),
            "genesis": GENESIS_HASH,
            "head_hash": head_hash,
            "broken_at_id": broken_ids[0] if broken_ids else None,
            "broken_ids": broken_ids,
        }

    def get_entry_forensics(self, entry_id: int) -> dict[str, Any] | None:
        """Return full forensic details and prev->entry->next cryptographic proof."""
        with self._lock:
            conn = self._connect()
            try:
                rows = conn.execute("SELECT * FROM ledger ORDER BY id ASC").fetchall()
            finally:
                conn.close()

        expected_prev = GENESIS_HASH
        target_idx = None
        entry_validity: dict[int, bool] = {}

        for idx, r in enumerate(rows):
            d = dict(r)
            recomputed = compute_entry_hash(d)
            ok = (d["prev_hash"] == expected_prev) and (d["entry_hash"] == recomputed)
            entry_validity[int(d["id"])] = ok
            expected_prev = d["entry_hash"]
            if int(d["id"]) == entry_id:
                target_idx = idx

        if target_idx is None:
            return None

        cur_raw = dict(rows[target_idx])
        cur = self._format_row(cur_raw)
        next_raw = dict(rows[target_idx + 1]) if target_idx + 1 < len(rows) else None
        prev_raw = dict(rows[target_idx - 1]) if target_idx > 0 else None

        recomputed_cur = compute_entry_hash(cur_raw)
        self_hash_valid = cur_raw["entry_hash"] == recomputed_cur
        prev_link_valid = cur_raw["prev_hash"] == (prev_raw["entry_hash"] if prev_raw else GENESIS_HASH)
        next_link_valid = True
        if next_raw is not None:
            next_link_valid = (
                next_raw["prev_hash"] == cur_raw["entry_hash"]
                and next_raw["entry_hash"] == compute_entry_hash(next_raw)
            )

        detail = cur.get("detail", {})
        return {
            "entry": cur,
            "payload": cur.get("payload", {}),
            "manifest_diff": detail.get("manifest_diff"),
            "rule_matches": detail.get("rule_matches", []),
            "searchable_fields": detail.get("searchable_fields", {}),
            "ml_features": detail.get("ml_features", []),
            "fusion": detail.get("fusion", {}),
            "chain_proof": {
                "prev_hash": cur["prev_hash"],
                "entry_hash": cur["entry_hash"],
                "recomputed_hash": recomputed_cur,
                "next_entry_id": next_raw["id"] if next_raw else None,
                "next_hash": next_raw["entry_hash"] if next_raw else None,
                "next_prev_hash": next_raw["prev_hash"] if next_raw else None,
                "self_hash_valid": self_hash_valid,
                "prev_link_valid": prev_link_valid,
                "next_link_valid": next_link_valid,
                "chain_valid": entry_validity[entry_id] and next_link_valid,
            },
        }

    def get_metrics(self) -> dict[str, Any]:
        with self._lock:
            conn = self._connect()
            try:
                rows = conn.execute(
                    "SELECT event_type, decision, severity, latency_ms, ts FROM ledger"
                ).fetchall()
            finally:
                conn.close()

        total = len(rows)
        counts = {"ALLOW": 0, "BLOCK": 0, "HITL": 0, "APPROVED": 0, "DENIED": 0, "OTHER": 0}
        severities = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0, "none": 0}
        latencies: list[float] = []
        for r in rows:
            dec = str(r["decision"]).upper()
            if dec in counts:
                counts[dec] += 1
            else:
                counts["OTHER"] += 1
            sev = str(r["severity"]).lower()
            severities[sev] = severities.get(sev, 0) + 1
            if r["event_type"] == "tool_inspection":
                latencies.append(float(r["latency_ms"]))

        avg_lat = round(sum(latencies) / len(latencies), 3) if latencies else 0.0
        verification = self.verify_chain()
        return {
            "total_events": total,
            "decisions": counts,
            "severities": severities,
            "avg_latency_ms": avg_lat,
            "chain_valid": verification["valid"],
            "head_hash": verification["head_hash"],
        }

    def export_json(self) -> str:
        events = self.list_events(limit=100000, offset=0)
        events.reverse()  # chronological order from GENESIS
        return json.dumps(events, indent=2, ensure_ascii=False)

    def export_csv(self) -> str:
        events = self.list_events(limit=100000, offset=0)
        events.reverse()
        buf = io.StringIO()
        fieldnames = [
            "id",
            "ts",
            "event_type",
            "tool",
            "decision",
            "severity",
            "rule_score",
            "ml_score",
            "combined_score",
            "latency_ms",
            "prev_hash",
            "entry_hash",
            "payload_json",
            "detail_json",
            "context_json",
        ]
        writer = csv.DictWriter(buf, fieldnames=fieldnames)
        writer.writeheader()
        for e in events:
            writer.writerow({
                "id": e["id"],
                "ts": e["ts"],
                "event_type": e["event_type"],
                "tool": e["tool"],
                "decision": e["decision"],
                "severity": e["severity"],
                "rule_score": e["rule_score"],
                "ml_score": e["ml_score"],
                "combined_score": e["combined_score"],
                "latency_ms": e["latency_ms"],
                "prev_hash": e["prev_hash"],
                "entry_hash": e["entry_hash"],
                "payload_json": json.dumps(e["payload"], ensure_ascii=False),
                "detail_json": json.dumps(e["detail"], ensure_ascii=False),
                "context_json": json.dumps(e["context"], ensure_ascii=False),
            })
        return buf.getvalue()
