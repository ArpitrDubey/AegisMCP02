"""Shared pytest fixtures for AegisMCP02."""

from __future__ import annotations

import os
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from backend.config import config_manager
from backend.main import create_app


@pytest.fixture()
def temp_db_path(tmp_path: Path) -> Path:
    return tmp_path / "test_aegismcp02.db"


@pytest.fixture()
def client(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    db_file = tmp_path / "api_test.db"
    monkeypatch.setenv("AEGIS_DB_PATH", str(db_file))
    app = create_app()
    with TestClient(app) as tc:
        yield tc


@pytest.fixture()
def auth_headers() -> dict[str, str]:
    return {"X-Aegis-Token": config_manager.lan_token}
