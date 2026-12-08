"""Real Windows 10/11 OS-level hardware privacy guard via CapabilityAccessManager ConsentStore."""

from __future__ import annotations

import getpass
import logging
import os
import threading
import time
from datetime import datetime, timezone
from typing import Any, Callable

import psutil

from backend.ledger.sqlite_ledger import SQLiteLedger
from backend.privacy.process_attrib import _read_active_consent_apps, get_active_privacy_holders

try:
    import winreg
except ImportError:  # pragma: no cover
    winreg = None  # type: ignore[assignment]

try:
    import win32api
except ImportError:  # pragma: no cover
    win32api = None  # type: ignore[assignment]


logger = logging.getLogger("aegismcp02.privacy")

CONSENT_ROOT = r"Software\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore"
APP_PRIVACY_POLICY = r"Software\Policies\Microsoft\Windows\AppPrivacy"
CAMERA_APP_EXES = {"windowscamera.exe"}
PROTECTED_SYSTEM_EXES = {
    "system",
    "smss.exe",
    "csrss.exe",
    "wininit.exe",
    "services.exe",
    "lsass.exe",
    "svchost.exe",
    "explorer.exe",
    "dwm.exe",
    "python.exe",
    "aegismcp02.exe",
}
DEVICE_TO_REG_KEY = {
    "camera": "webcam",
    "webcam": "webcam",
    "microphone": "microphone",
    "mic": "microphone",
    "screen": "screen",
}


def _current_user() -> str:
    if win32api is not None:
        try:
            return str(win32api.GetUserName())
        except Exception:
            pass
    try:
        return getpass.getuser()
    except Exception:
        return os.environ.get("USERNAME", "unknown")


def _current_process_info() -> tuple[int, str]:
    pid = os.getpid()
    try:
        name = psutil.Process(pid).name()
    except Exception:
        name = "python.exe"
    return pid, name


class WindowsPrivacyGuard:
    """Enforces Windows camera/microphone locks via ConsentStore winreg + active camera enforcer."""

    SUPPORTED_DEVICES = ("camera", "microphone", "screen")

    def __init__(
        self,
        ledger: SQLiteLedger | None = None,
        enable_enforcer: bool = False,
        on_enforcement_event: Callable[[dict[str, Any]], None] | None = None,
    ) -> None:
        self.ledger = ledger
        self._lock = threading.Lock()
        self._saved_subkey_values: dict[str, str] = {}
        self._on_enforcement_event = on_enforcement_event
        self._stop_enforcer = threading.Event()
        self._enforcer_thread: threading.Thread | None = None
        self._recently_blocked: dict[int, float] = {}
        self._state: dict[str, dict[str, Any]] = {
            "camera": self._initial_device_state("camera"),
            "microphone": self._initial_device_state("microphone"),
            "screen": {
                "device": "screen",
                "locked": False,
                "value": "Allow",
                "enforced": False,
                "mode": "detection_only",
                "note": "Screen capture is monitored via EnumWindows + GetWindowThreadProcessId (Windows has no ConsentStore lock key for screen).",
                "last_updated": None,
            },
        }
        self._audit_log: list[dict[str, Any]] = []
        if enable_enforcer:
            self.start_enforcer()

    def start_enforcer(self) -> None:
        if self._enforcer_thread is not None and self._enforcer_thread.is_alive():
            return
        self._stop_enforcer.clear()
        self._enforcer_thread = threading.Thread(
            target=self._enforcer_loop,
            name="AegisMCP02-PrivacyEnforcer",
            daemon=True,
        )
        self._enforcer_thread.start()

    def stop_enforcer(self) -> None:
        self._stop_enforcer.set()
        if self._enforcer_thread is not None and self._enforcer_thread.is_alive():
            self._enforcer_thread.join(timeout=1.5)

    def _enforcer_loop(self) -> None:
        while not self._stop_enforcer.is_set():
            try:
                if self._state["camera"]["locked"]:
                    self.enforce_locked_camera_once()
            except Exception as exc:
                logger.warning("Privacy enforcer tick error: %s", exc)
            self._stop_enforcer.wait(0.35)

    def enforce_locked_camera_once(self) -> list[dict[str, Any]]:
        """Block active Windows Camera / webcam consumer processes when camera is locked."""
        with self._lock:
            if not self._state["camera"]["locked"]:
                return []

        active_cam_paths = {p.lower() for p in _read_active_consent_apps("webcam")}
        blocked_events: list[dict[str, Any]] = []
        now = time.time()

        for proc in psutil.process_iter(["pid", "name", "exe"]):
            try:
                pid = proc.info["pid"]
                pname = (proc.info.get("name") or "").lower()
                exe = (proc.info.get("exe") or "").lower()
                if not pname or pname in PROTECTED_SYSTEM_EXES or pid == os.getpid():
                    continue

                is_camera_app = pname in CAMERA_APP_EXES
                is_active_webcam = any(
                    (exe and (exe == p or os.path.basename(exe) in p)) or (pname in p)
                    for p in active_cam_paths
                )
                if not (is_camera_app or is_active_webcam):
                    continue

                last_hit = self._recently_blocked.get(pid, 0.0)
                if now - last_hit < 2.0:
                    continue
                self._recently_blocked[pid] = now

                proc.terminate()
                try:
                    proc.wait(timeout=1.0)
                except psutil.TimeoutExpired:
                    proc.kill()

                evt = {
                    "device": "camera",
                    "action": "PROCESS_TERMINATED",
                    "pid": pid,
                    "process_name": proc.info.get("name"),
                    "exe_path": proc.info.get("exe") or "",
                    "timestamp": datetime.now(timezone.utc).isoformat(),
                    "reason": "Camera is LOCKED by AegisMCP02 Privacy Guard",
                }
                blocked_events.append(evt)
                logger.warning("Blocked locked camera access by %s (pid=%s)", evt["process_name"], pid)
                if self.ledger is not None:
                    self.ledger.append(
                        event_type="privacy_event",
                        tool="privacy_enforcer:camera",
                        decision="BLOCK",
                        severity="critical",
                        payload=evt,
                        detail=evt,
                        context={"mode": "PRIVACY_ENFORCER"},
                    )
                if self._on_enforcement_event is not None:
                    self._on_enforcement_event(evt)
            except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                continue
        return blocked_events

    @staticmethod
    def normalize_device(device: str) -> str:
        norm = DEVICE_TO_REG_KEY.get(device.lower().strip())
        if norm == "webcam":
            return "camera"
        if norm == "microphone":
            return "microphone"
        if norm == "screen":
            return "screen"
        raise ValueError(f"Unsupported privacy device: {device}")

    def _read_consent_value(self, reg_device: str) -> tuple[str | None, bool]:
        if winreg is None:
            return None, False
        subkey = f"{CONSENT_ROOT}\\{reg_device}"
        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, subkey, 0, winreg.KEY_READ) as key:
                val, _ = winreg.QueryValueEx(key, "Value")
                return str(val), True
        except FileNotFoundError:
            return None, False
        except OSError as exc:
            logger.warning("Unable to read ConsentStore key %s: %s", subkey, exc)
            return None, False

    def _initial_device_state(self, device: str) -> dict[str, Any]:
        reg_dev = "webcam" if device == "camera" else "microphone"
        val, readable = self._read_consent_value(reg_dev)
        locked = str(val).lower() == "deny" if val else False
        return {
            "device": device,
            "locked": locked,
            "value": val or ("Deny" if locked else "Allow"),
            "enforced": readable and winreg is not None,
            "mode": "winreg_consent_store" if (readable and winreg is not None) else "degraded_stub",
            "last_updated": None,
        }

    def _write_consent_store(self, reg_device: str, new_value: str) -> tuple[str | None, bool, list[str]]:
        """Write Value=Allow|Deny to ConsentStore\\<device>, packaged app subkeys, and NonPackaged subkeys."""
        if winreg is None:
            logger.warning("winreg unavailable; degrading privacy lock for %s to enforced=False", reg_device)
            return None, False, []

        previous_value, _ = self._read_consent_value(reg_device)
        updated_keys: list[str] = []
        dev_root = f"{CONSENT_ROOT}\\{reg_device}"
        target_paths = [
            dev_root,
            f"{dev_root}\\NonPackaged",
        ]

        try:
            # 1) Write main device ConsentStore key & NonPackaged root
            for path in target_paths:
                try:
                    with winreg.CreateKeyEx(
                        winreg.HKEY_CURRENT_USER, path, 0, winreg.KEY_SET_VALUE | winreg.KEY_READ
                    ) as k:
                        winreg.SetValueEx(k, "Value", 0, winreg.REG_SZ, new_value)
                        updated_keys.append(path)
                except OSError as exc:
                    logger.warning("Failed writing ConsentStore key %s: %s", path, exc)
                    if path == target_paths[0]:
                        return previous_value, False, updated_keys

            # 2) Propagate to packaged UWP app subkeys directly under ConsentStore\<device>\*
            #    (e.g., Microsoft.WindowsCamera_8wekyb3d8bbwe, MSTeams_8wekyb3d8bbwe)
            try:
                with winreg.OpenKey(
                    winreg.HKEY_CURRENT_USER, dev_root, 0, winreg.KEY_READ | winreg.KEY_ENUMERATE_SUB_KEYS
                ) as root_k:
                    idx = 0
                    while True:
                        try:
                            child = winreg.EnumKey(root_k, idx)
                            idx += 1
                            if child == "NonPackaged":
                                continue
                            child_path = f"{dev_root}\\{child}"
                            try:
                                with winreg.OpenKey(
                                    winreg.HKEY_CURRENT_USER,
                                    child_path,
                                    0,
                                    winreg.KEY_READ | winreg.KEY_SET_VALUE,
                                ) as ck:
                                    try:
                                        cur_val, _ = winreg.QueryValueEx(ck, "Value")
                                        cur_val_str = str(cur_val)
                                    except OSError:
                                        cur_val_str = None

                                    if new_value == "Deny":
                                        if cur_val_str is not None and child_path not in self._saved_subkey_values:
                                            self._saved_subkey_values[child_path] = cur_val_str
                                        if cur_val_str is not None:
                                            winreg.SetValueEx(ck, "Value", 0, winreg.REG_SZ, "Deny")
                                            updated_keys.append(child_path)
                                    else:
                                        restore_val = self._saved_subkey_values.pop(child_path, cur_val_str or "Allow")
                                        if restore_val == "Deny":
                                            restore_val = "Allow"
                                        if cur_val_str is not None:
                                            winreg.SetValueEx(ck, "Value", 0, winreg.REG_SZ, restore_val)
                                            updated_keys.append(child_path)
                            except OSError:
                                continue
                        except OSError:
                            break
            except OSError:
                pass

            # 3) Propagate to all existing NonPackaged\* desktop app subkeys
            for np_root in (f"{dev_root}\\NonPackaged", f"{CONSENT_ROOT}\\NonPackaged"):
                try:
                    with winreg.OpenKey(
                        winreg.HKEY_CURRENT_USER, np_root, 0, winreg.KEY_READ | winreg.KEY_ENUMERATE_SUB_KEYS
                    ) as root_k:
                        idx = 0
                        while True:
                            try:
                                child = winreg.EnumKey(root_k, idx)
                                idx += 1
                                child_path = f"{np_root}\\{child}"
                                try:
                                    with winreg.OpenKey(
                                        winreg.HKEY_CURRENT_USER, child_path, 0, winreg.KEY_SET_VALUE
                                    ) as ck:
                                        winreg.SetValueEx(ck, "Value", 0, winreg.REG_SZ, new_value)
                                        updated_keys.append(child_path)
                                except OSError:
                                    continue
                            except OSError:
                                break
                except OSError:
                    continue

            # 4) Update LastSetTime FILETIME + best-effort HKLM & AppPrivacy policy (if elevated)
            filetime_now = (int(time.time()) + 11644473600) * 10_000_000
            try:
                with winreg.OpenKey(winreg.HKEY_CURRENT_USER, dev_root, 0, winreg.KEY_SET_VALUE) as rk:
                    winreg.SetValueEx(rk, "LastSetTime", 0, winreg.REG_QWORD, filetime_now)
            except OSError:
                pass

            try:
                with winreg.OpenKey(
                    winreg.HKEY_LOCAL_MACHINE, dev_root, 0, winreg.KEY_SET_VALUE
                ) as hklm_k:
                    winreg.SetValueEx(hklm_k, "Value", 0, winreg.REG_SZ, new_value)
                    winreg.SetValueEx(hklm_k, "LastSetTime", 0, winreg.REG_QWORD, filetime_now)
                    updated_keys.append(f"HKLM\\{dev_root}")
            except OSError:
                pass

            policy_name = "LetAppsAccessCamera" if reg_device == "webcam" else "LetAppsAccessMicrophone"
            policy_val = 2 if new_value == "Deny" else 0
            try:
                with winreg.CreateKeyEx(
                    winreg.HKEY_LOCAL_MACHINE, APP_PRIVACY_POLICY, 0, winreg.KEY_SET_VALUE
                ) as pk:
                    winreg.SetValueEx(pk, policy_name, 0, winreg.REG_DWORD, policy_val)
                    updated_keys.append(f"HKLM\\{APP_PRIVACY_POLICY}\\{policy_name}")
            except OSError:
                pass

            return previous_value or "Allow", True, updated_keys
        except OSError as exc:
            logger.warning("Access denied or registry failure for %s: %s", reg_device, exc)
            return previous_value, False, updated_keys

    def set_lock(
        self,
        device: str,
        locked: bool,
        actor: str = "dashboard",
        context_mode: str = "NORMAL",
    ) -> dict[str, Any]:
        norm_device = self.normalize_device(device)
        new_value = "Deny" if locked else "Allow"
        ts = datetime.now(timezone.utc).isoformat()
        pid, pname = _current_process_info()
        user = _current_user()

        with self._lock:
            prev_state = self._state[norm_device]
            prev_val = prev_state.get("value", "Allow")
            updated_keys: list[str] = []

            if norm_device in ("camera", "microphone"):
                reg_dev = "webcam" if norm_device == "camera" else "microphone"
                reg_prev, enforced, updated_keys = self._write_consent_store(reg_dev, new_value)
                if reg_prev is not None:
                    prev_val = reg_prev
            else:
                # Screen guard is detection-only at the Windows OS ConsentStore level
                enforced = False

            record = {
                "device": norm_device,
                "locked": bool(locked),
                "previous_value": prev_val,
                "new_value": new_value,
                "enforced": enforced,
                "mode": "winreg_consent_store" if (enforced and norm_device != "screen") else (
                    "detection_only" if norm_device == "screen" else "degraded_stub"
                ),
                "timestamp": ts,
                "process_id": pid,
                "process_name": pname,
                "user": user,
                "actor": actor,
                "registry_keys_updated": len(updated_keys),
            }

            self._state[norm_device].update(
                {
                    "locked": bool(locked),
                    "value": new_value,
                    "enforced": enforced,
                    "mode": record["mode"],
                    "last_updated": ts,
                }
            )
            self._audit_log.append(record)

        logger.info(
            "Privacy toggle device=%s locked=%s prev=%s new=%s enforced=%s pid=%s proc=%s user=%s",
            norm_device,
            locked,
            prev_val,
            new_value,
            enforced,
            pid,
            pname,
            user,
        )

        if self.ledger is not None:
            self.ledger.append(
                event_type="privacy_event",
                tool=f"privacy_guard:{norm_device}",
                decision="LOCKED" if locked else "UNLOCKED",
                severity="high" if locked else "info",
                payload={"device": norm_device, "locked": locked, "actor": actor},
                detail=record,
                context={"mode": context_mode, "user": user},
                ts=ts,
            )

        if norm_device == "camera" and locked:
            self.enforce_locked_camera_once()

        return record

    def lock_all(self, actor: str = "panic", context_mode: str = "LOCKDOWN") -> list[dict[str, Any]]:
        return [self.set_lock(dev, True, actor=actor, context_mode=context_mode) for dev in self.SUPPORTED_DEVICES]

    def get_status(self) -> dict[str, Any]:
        with self._lock:
            # Refresh hardware values from registry if readable
            for dev, reg_dev in (("camera", "webcam"), ("microphone", "microphone")):
                val, readable = self._read_consent_value(reg_dev)
                if readable and val is not None:
                    self._state[dev]["value"] = val
                    self._state[dev]["locked"] = val.lower() == "deny"
                    self._state[dev]["enforced"] = True
                    self._state[dev]["mode"] = "winreg_consent_store"
            return {
                "devices": {k: dict(v) for k, v in self._state.items()},
                "recent_operations": list(self._audit_log[-20:]),
            }

    def get_active_processes(self) -> dict[str, Any]:
        holders = get_active_privacy_holders()
        return {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "active": holders,
            "counts": {k: len(v) for k, v in holders.items()},
            "devices": self.get_status()["devices"],
        }
