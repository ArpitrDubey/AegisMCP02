"""Tests for SHA-256 hash-chained SQLite audit ledger, tamper detection, forensics, and export."""

from __future__ import annotations

import csv
import io
import json
import sqlite3
from pathlib import Path

from backend.ledger.sqlite_ledger import GENESIS_HASH, SQLiteLedger


def test_ledger_chain_validity_and_forensics(temp_db_path: Path):
    ledger = SQLiteLedger(db_path=temp_db_path)
    e1 = ledger.append("tool_inspection", "read_file", "ALLOW", severity="info", payload={"p": 1})
    e2 = ledger.append("tool_inspection", "execute_command", "BLOCK", severity="critical", payload={"p": 2})
    e3 = ledger.append("privacy_event", "privacy_guard:camera", "LOCKED", severity="high", payload={"locked": True})

    assert e1["prev_hash"] == GENESIS_HASH
    assert e2["prev_hash"] == e1["entry_hash"]
    assert e3["prev_hash"] == e2["entry_hash"]

    ver = ledger.verify_chain()
    assert ver["valid"] is True
    assert ver["count"] == 3
    assert ver["broken_at_id"] is None

    forensics = ledger.get_entry_forensics(e2["id"])
    assert forensics is not None
    proof = forensics["chain_proof"]
    assert proof["prev_hash"] == e1["entry_hash"]
    assert proof["entry_hash"] == e2["entry_hash"]
    assert proof["next_hash"] == e3["entry_hash"]
    assert proof["chain_valid"] is True


def test_ledger_tamper_detection(temp_db_path: Path):
    ledger = SQLiteLedger(db_path=temp_db_path)
    for i in range(4):
        ledger.append("tool_inspection", "execute_command", "BLOCK", severity="critical", payload={"i": i})

    conn = sqlite3.connect(str(temp_db_path))
    conn.execute("UPDATE ledger SET decision = 'ALLOW' WHERE id = 2")
    conn.commit()
    conn.close()

    ver = ledger.verify_chain()
    assert ver["valid"] is False
    assert ver["broken_at_id"] == 2
    assert 2 in ver["broken_ids"]


def test_ledger_export_json_and_csv(temp_db_path: Path):
    ledger = SQLiteLedger(db_path=temp_db_path)
    ledger.append("tool_inspection", "read_file", "ALLOW", payload={"path": "a.txt"})
    ledger.append("tool_inspection", "write_file", "HITL", payload={"path": "b.txt"})

    exported_json = json.loads(ledger.export_json())
    assert len(exported_json) == 2
    assert exported_json[0]["id"] == 1

    exported_csv = ledger.export_csv()
    rows = list(csv.DictReader(io.StringIO(exported_csv)))
    assert len(rows) == 2
    assert rows[1]["decision"] == "HITL"
