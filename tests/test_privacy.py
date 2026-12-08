"""Tests for Windows privacy enforcement, graceful degradation, and active process detection."""

from __future__ import annotations

from pathlib import Path
from unittest.mock import MagicMock

import pytest

from backend.ledger.sqlite_ledger import SQLiteLedger
from backend.privacy import process_attrib, windows_guard


def test_privacy_toggle_with_mocked_winreg(temp_db_path: Path, monkeypatch: pytest.MonkeyPatch):
    written: dict[tuple[str, str], str] = {}

    class FakeKey:
        def __init__(self, path: str) -> None:
            self.path = path

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

    fake_winreg = MagicMock()
    fake_winreg.HKEY_CURRENT_USER = 1
    fake_winreg.KEY_READ = 1
    fake_winreg.KEY_SET_VALUE = 2
    fake_winreg.KEY_ENUMERATE_SUB_KEYS = 8
    fake_winreg.REG_SZ = 1

    def open_key(root, subkey, reserved=0, access=0):
        return FakeKey(subkey)

    def create_key_ex(root, subkey, reserved=0, access=0):
        return FakeKey(subkey)

    def query_val(key, name):
        return (written.get((key.path, name), "Allow"), 1)

    def set_val(key, name, reserved, typ, value):
        written[(key.path, name)] = value

    def enum_key(key, idx):
        if key.path.endswith("\\webcam") and idx == 0:
            return "Microsoft.WindowsCamera_8wekyb3d8bbwe"
        raise OSError("no more keys")

    written[(r"Software\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\webcam\Microsoft.WindowsCamera_8wekyb3d8bbwe", "Value")] = "Allow"

    fake_winreg.OpenKey.side_effect = open_key
    fake_winreg.CreateKeyEx.side_effect = create_key_ex
    fake_winreg.QueryValueEx.side_effect = query_val
    fake_winreg.SetValueEx.side_effect = set_val
    fake_winreg.EnumKey.side_effect = enum_key

    monkeypatch.setattr(windows_guard, "winreg", fake_winreg)
    ledger = SQLiteLedger(db_path=temp_db_path)
    guard = windows_guard.WindowsPrivacyGuard(ledger=ledger)

    rec_lock = guard.set_lock("camera", True, actor="pytest")
    assert rec_lock["device"] == "camera"
    assert rec_lock["locked"] is True
    assert rec_lock["new_value"] == "Deny"
    assert rec_lock["enforced"] is True
    assert rec_lock["process_id"] > 0
    assert written[(r"Software\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\webcam\Microsoft.WindowsCamera_8wekyb3d8bbwe", "Value")] == "Deny"

    rec_unlock = guard.set_lock("camera", False, actor="pytest")
    assert rec_unlock["locked"] is False
    assert rec_unlock["new_value"] == "Allow"
    assert written[(r"Software\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\webcam\Microsoft.WindowsCamera_8wekyb3d8bbwe", "Value")] == "Allow"

    events = ledger.list_events(event_type="privacy_event")
    assert len(events) == 2
    assert ledger.verify_chain()["valid"] is True


def test_privacy_graceful_degradation_on_access_denied(temp_db_path: Path, monkeypatch: pytest.MonkeyPatch):
    fake_winreg = MagicMock()
    fake_winreg.HKEY_CURRENT_USER = 1
    fake_winreg.KEY_READ = 1
    fake_winreg.KEY_SET_VALUE = 2
    fake_winreg.OpenKey.side_effect = PermissionError("Access denied")
    fake_winreg.CreateKeyEx.side_effect = PermissionError("Access denied")

    monkeypatch.setattr(windows_guard, "winreg", fake_winreg)
    guard = windows_guard.WindowsPrivacyGuard(ledger=SQLiteLedger(db_path=temp_db_path))
    rec = guard.set_lock("microphone", True, actor="pytest")
    assert rec["locked"] is True
    assert rec["enforced"] is False
    assert rec["mode"] == "degraded_stub"


def test_active_process_detection_mocked(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr(process_attrib, "_read_active_consent_apps", lambda dev: ["C:\\Program Files\\Zoom\\Zoom.exe"] if dev == "webcam" else [])
    fake_proc = MagicMock()
    fake_proc.pid = 4242
    fake_proc.info = {"pid": 4242, "name": "Zoom.exe", "exe": "C:\\Program Files\\Zoom\\Zoom.exe", "create_time": 1700000000.0}
    fake_proc.name.return_value = "Zoom.exe"
    fake_proc.exe.return_value = "C:\\Program Files\\Zoom\\Zoom.exe"
    fake_proc.create_time.return_value = 1700000000.0
    fake_proc.oneshot.return_value.__enter__ = lambda s: None
    fake_proc.oneshot.return_value.__exit__ = lambda s, *a: False

    monkeypatch.setattr(process_attrib.psutil, "process_iter", lambda attrs=None: [fake_proc])
    monkeypatch.setattr(process_attrib, "_detect_screen_capture_windows", lambda: [])

    holders = process_attrib.get_active_privacy_holders()
    assert len(holders["camera"]) == 1
    assert holders["camera"][0]["pid"] == 4242
    assert holders["camera"][0]["name"] == "Zoom.exe"


def test_locked_camera_enforcer_terminates_camera_app(temp_db_path: Path, monkeypatch: pytest.MonkeyPatch):
    ledger = SQLiteLedger(db_path=temp_db_path)
    monkeypatch.setattr(windows_guard, "winreg", None)
    guard = windows_guard.WindowsPrivacyGuard(ledger=ledger, enable_enforcer=False)

    fake_cam = MagicMock()
    fake_cam.info = {"pid": 9999, "name": "WindowsCamera.exe", "exe": "C:\\Windows\\WindowsCamera.exe"}
    monkeypatch.setattr(windows_guard.psutil, "process_iter", lambda attrs=None: [fake_cam])
    monkeypatch.setattr(windows_guard, "_read_active_consent_apps", lambda dev: [])

    guard.set_lock("camera", True, actor="pytest")
    fake_cam.terminate.assert_called_once()
    events = ledger.list_events(decision="BLOCK", event_type="privacy_event")
    assert len(events) == 1
    assert events[0]["tool"] == "privacy_enforcer:camera"
    assert ledger.verify_chain()["valid"] is True
