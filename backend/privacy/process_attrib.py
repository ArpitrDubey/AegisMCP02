"""Enumerate running processes accessing camera, microphone, or screen-capture APIs on Windows."""

from __future__ import annotations

import ctypes
import ctypes.wintypes
import os
import sys
from datetime import datetime, timezone
from typing import Any

import psutil

from backend.config import config_manager

try:
    import winreg
except ImportError:  # pragma: no cover - non-Windows fallback
    winreg = None  # type: ignore[assignment]


CONSENT_BASE = r"Software\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore"

SCREEN_CAPTURE_KEYWORDS = (
    "screen capture",
    "screen recorder",
    "snipping tool",
    "obs studio",
    "sharex",
    "bandicam",
    "camtasia",
    "loom",
    "greenshot",
    "lightshot",
    "screenclipping",
)


def _format_started_at(create_time: float | None) -> str:
    if not create_time:
        return ""
    return datetime.fromtimestamp(create_time, tz=timezone.utc).isoformat()


def _proc_record(proc: psutil.Process, device: str, method: str, detail: str = "") -> dict[str, Any] | None:
    try:
        with proc.oneshot():
            pid = proc.pid
            name = proc.name()
            try:
                exe_path = proc.exe()
            except (psutil.AccessDenied, psutil.NoSuchProcess):
                exe_path = ""
            try:
                started_at = _format_started_at(proc.create_time())
            except (psutil.AccessDenied, psutil.NoSuchProcess):
                started_at = ""
        return {
            "pid": pid,
            "name": name,
            "exe_path": exe_path,
            "started_at": started_at,
            "device": device,
            "detection_method": method,
            "detail": detail,
        }
    except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
        return None


def _read_active_consent_apps(device_key: str) -> list[str]:
    """Check Windows CapabilityAccessManager ConsentStore for apps with LastUsedTimeStop == 0."""
    if winreg is None:
        return []
    active_paths: list[str] = []
    subpaths = [
        f"{CONSENT_BASE}\\{device_key}\\NonPackaged",
        f"{CONSENT_BASE}\\{device_key}",
    ]
    for sub in subpaths:
        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, sub, 0, winreg.KEY_READ) as root_key:
                idx = 0
                while True:
                    try:
                        child_name = winreg.EnumKey(root_key, idx)
                        idx += 1
                        if child_name == "NonPackaged":
                            continue
                        try:
                            with winreg.OpenKey(root_key, child_name, 0, winreg.KEY_READ) as ck:
                                start_val, _ = winreg.QueryValueEx(ck, "LastUsedTimeStart")
                                stop_val, _ = winreg.QueryValueEx(ck, "LastUsedTimeStop")
                                if int(start_val) > 0 and int(stop_val) == 0:
                                    # NonPackaged keys encode '#' instead of '\'
                                    active_paths.append(child_name.replace("#", "\\"))
                        except OSError:
                            continue
                    except OSError:
                        break
        except OSError:
            continue
    return active_paths


def _detect_screen_capture_windows() -> list[dict[str, Any]]:
    """Use EnumWindows + GetWindowThreadProcessId to detect visible screen capture tools."""
    if sys.platform != "win32":
        return []

    results: list[dict[str, Any]] = []
    seen_pids: set[int] = set()
    cfg_procs = {
        p.lower()
        for p in config_manager.privacy_config.get(
            "screen_capture_processes",
            ["obs64.exe", "snippingtool.exe", "sharex.exe", "ffmpeg.exe", "screenclippinghost.exe"],
        )
    }

    try:
        user32 = ctypes.windll.user32
        EnumWindowsProc = ctypes.WINFUNCTYPE(ctypes.c_bool, ctypes.wintypes.HWND, ctypes.wintypes.LPARAM)
        pid_windows: dict[int, list[str]] = {}

        def callback(hwnd: int, lparam: int) -> bool:
            if not user32.IsWindowVisible(hwnd):
                return True
            length = user32.GetWindowTextLengthW(hwnd)
            title = ""
            if length > 0:
                buf = ctypes.create_unicode_buffer(length + 1)
                user32.GetWindowTextW(hwnd, buf, length + 1)
                title = buf.value
            pid_val = ctypes.wintypes.DWORD()
            user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid_val))
            if pid_val.value:
                pid_windows.setdefault(pid_val.value, []).append(title)
            return True

        user32.EnumWindows(EnumWindowsProc(callback), 0)
    except Exception:
        pid_windows = {}

    for proc in psutil.process_iter(["pid", "name", "exe", "create_time"]):
        try:
            pid = proc.info["pid"]
            pname = (proc.info.get("name") or "").lower()
            titles = pid_windows.get(pid, [])
            title_blob = " | ".join(t for t in titles if t).lower()

            matched = False
            reason = ""
            if pname in cfg_procs:
                matched = True
                reason = f"Known screen-capture binary ({pname})"
            elif any(kw in title_blob for kw in SCREEN_CAPTURE_KEYWORDS):
                matched = True
                reason = f"Window title match ({title_blob[:80]})"
            else:
                # Check cmdline for ffmpeg gdigrab / ddagrab / mss / dxcam
                try:
                    cmdline = " ".join(proc.cmdline()).lower()
                    if any(tok in cmdline for tok in ("gdigrab", "ddagrab", "desktop-capture", "dxcam", "mss")):
                        matched = True
                        reason = "Capture API/argument detected in process command line"
                except (psutil.AccessDenied, psutil.NoSuchProcess):
                    pass

            if matched and pid not in seen_pids:
                rec = _proc_record(proc, device="screen", method="EnumWindows+psutil", detail=reason)
                if rec:
                    seen_pids.add(pid)
                    results.append(rec)
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            continue

    return results


def get_active_privacy_holders() -> dict[str, list[dict[str, Any]]]:
    """Return processes currently holding camera, microphone, or screen-capture handles."""
    active: dict[str, list[dict[str, Any]]] = {
        "camera": [],
        "microphone": [],
        "screen": _detect_screen_capture_windows(),
    }

    cam_apps = _read_active_consent_apps("webcam")
    mic_apps = _read_active_consent_apps("microphone")

    # Map running processes against active ConsentStore app paths & open device handles
    procs = list(psutil.process_iter(["pid", "name", "exe", "create_time"]))

    for device_name, app_identifiers in (("camera", cam_apps), ("microphone", mic_apps)):
        seen_pids: set[int] = set()
        for app_id in app_identifiers:
            app_lower = app_id.lower()
            matched_proc = False
            for proc in procs:
                try:
                    exe = (proc.info.get("exe") or "").lower()
                    pname = (proc.info.get("name") or "").lower()
                    if (exe and (exe == app_lower or os.path.basename(exe) in app_lower)) or (
                        pname and pname in app_lower
                    ):
                        if proc.pid not in seen_pids:
                            rec = _proc_record(
                                proc,
                                device=device_name,
                                method="ConsentStore+psutil",
                                detail=f"Active ConsentStore session ({app_id})",
                            )
                            if rec:
                                seen_pids.add(proc.pid)
                                active[device_name].append(rec)
                                matched_proc = True
                except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                    continue
            if not matched_proc:
                # UWP / packaged app may not match directly by exe path
                active[device_name].append(
                    {
                        "pid": None,
                        "name": app_id.split("_")[0],
                        "exe_path": app_id,
                        "started_at": "",
                        "device": device_name,
                        "detection_method": "ConsentStore",
                        "detail": "Packaged/UWP active capability session",
                    }
                )

    return active
