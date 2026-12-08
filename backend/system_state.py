"""Global system mode management: NORMAL | SAFE | LOCKDOWN."""

from __future__ import annotations

import threading
from datetime import datetime, timezone
from typing import Any

from backend.ledger.sqlite_ledger import SQLiteLedger

VALID_MODES = ("NORMAL", "SAFE", "LOCKDOWN")


class SystemState:
    """Thread-safe holder for AegisMCP02 global operating mode."""

    def __init__(self, initial_mode: str = "NORMAL") -> None:
        self._lock = threading.Lock()
        self._mode = initial_mode if initial_mode in VALID_MODES else "NORMAL"
        self._last_changed: str = datetime.now(timezone.utc).isoformat()
        self._changed_by: str = "startup"

    @property
    def mode(self) -> str:
        with self._lock:
            return self._mode

    def status(self) -> dict[str, Any]:
        with self._lock:
            return {
                "mode": self._mode,
                "last_changed": self._last_changed,
                "changed_by": self._changed_by,
            }

    def set_mode(
        self,
        new_mode: str,
        actor: str = "dashboard",
        ledger: SQLiteLedger | None = None,
        privacy_guard: Any = None,
        hitl_queue: Any = None,
    ) -> dict[str, Any]:
        normalized = new_mode.upper().strip()
        if normalized not in VALID_MODES:
            raise ValueError(f"Invalid system mode '{new_mode}'. Expected one of {VALID_MODES}")

        ts = datetime.now(timezone.utc).isoformat()
        with self._lock:
            prev_mode = self._mode
            self._mode = normalized
            self._last_changed = ts
            self._changed_by = actor

        side_effects: dict[str, Any] = {"hardware_locked": [], "hitl_denied": 0}

        if normalized == "LOCKDOWN":
            if privacy_guard is not None:
                locked = privacy_guard.lock_all(actor=f"lockdown:{actor}", context_mode="LOCKDOWN")
                side_effects["hardware_locked"] = [r["device"] for r in locked]
            if hitl_queue is not None:
                denied = hitl_queue.deny_all_pending(
                    resolved_by=f"lockdown:{actor}",
                    reason="Auto-denied due to LOCKDOWN mode activation",
                    context_mode="LOCKDOWN",
                )
                side_effects["hitl_denied"] = len(denied)

        if ledger is not None:
            ledger.append(
                event_type="system_mode_change",
                tool="system_state",
                decision=normalized,
                severity="critical" if normalized == "LOCKDOWN" else ("high" if normalized == "SAFE" else "info"),
                payload={"previous_mode": prev_mode, "new_mode": normalized, "actor": actor},
                detail={"previous_mode": prev_mode, "new_mode": normalized, "side_effects": side_effects},
                context={"mode": normalized, "actor": actor},
                ts=ts,
            )

        return {
            "previous_mode": prev_mode,
            "mode": normalized,
            "last_changed": ts,
            "changed_by": actor,
            "side_effects": side_effects,
        }
