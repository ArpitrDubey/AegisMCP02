"""Demonstrate SHA-256 hash-chain tamper detection on an isolated SQLite audit ledger."""

from __future__ import annotations

import json
import sqlite3
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from backend.ledger.sqlite_ledger import SQLiteLedger


def run_tamper_demo() -> dict:
    with tempfile.TemporaryDirectory() as tmpdir:
        db_path = Path(tmpdir) / "tamper_demo.db"
        ledger = SQLiteLedger(db_path=db_path)

        for i in range(1, 6):
            ledger.append(
                event_type="tool_inspection",
                tool="read_file" if i % 2 else "execute_command",
                decision="ALLOW" if i % 2 else "BLOCK",
                severity="info" if i % 2 else "critical",
                payload={"sample": i},
                context={"mode": "NORMAL"},
            )

        before = ledger.verify_chain()
        print("1) Before tampering:", json.dumps(before, indent=2))
        assert before["valid"] is True

        # Simulate malicious SQL modification of entry #2 (BLOCK -> ALLOW) without recomputing chain
        conn = sqlite3.connect(str(db_path))
        conn.execute("UPDATE ledger SET decision = 'ALLOW', severity = 'info' WHERE id = 2")
        conn.commit()
        conn.close()

        after = ledger.verify_chain()
        print("2) After modifying row #2:", json.dumps(after, indent=2))
        assert after["valid"] is False
        assert after["broken_at_id"] == 2

        return {"before": before, "after": after, "tamper_detected": not after["valid"]}


if __name__ == "__main__":
    run_tamper_demo()
