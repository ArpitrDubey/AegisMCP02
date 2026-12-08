"""Central configuration and path resolution for AegisMCP02."""

from __future__ import annotations

import os
import secrets
import sys
from pathlib import Path
from typing import Any

import yaml


def get_bundle_dir() -> Path:
    """Return the base directory for bundled read-only resources."""
    if getattr(sys, "frozen", False) and hasattr(sys, "_MEIPASS"):
        return Path(sys._MEIPASS)
    return Path(__file__).resolve().parent.parent


def get_runtime_dir() -> Path:
    """Return writable base directory for data, logs, and generated assets."""
    if getattr(sys, "frozen", False):
        local_app_data = os.environ.get("LOCALAPPDATA") or str(Path.home())
        base = Path(local_app_data) / "AegisMCP02"
        base.mkdir(parents=True, exist_ok=True)
        return base
    return Path(__file__).resolve().parent.parent


BUNDLE_DIR = get_bundle_dir()
RUNTIME_DIR = get_runtime_dir()

CONFIG_PATH = BUNDLE_DIR / "config.yaml"
POLICY_PATH = BUNDLE_DIR / "policy.yaml"
RULES_PATH = BUNDLE_DIR / "backend" / "detection" / "rules.yaml"
FRONTEND_DIR = BUNDLE_DIR / "frontend"
CORPUS_DIR = BUNDLE_DIR / "corpus"
DOCS_DIR = RUNTIME_DIR / "docs"


def _resolve_runtime_path(raw_path: str) -> Path:
    p = Path(raw_path)
    if p.is_absolute():
        return p
    return RUNTIME_DIR / p


def _resolve_bundle_path(raw_path: str) -> Path:
    p = Path(raw_path)
    if p.is_absolute():
        return p
    candidate = RUNTIME_DIR / p
    if candidate.exists():
        return candidate
    return BUNDLE_DIR / p


class ConfigManager:
    """Thread-safe configuration loader and token manager."""

    def __init__(self, config_path: Path | None = None) -> None:
        self.config_path = config_path or CONFIG_PATH
        self._config: dict[str, Any] = {}
        self.reload()

    def reload(self) -> dict[str, Any]:
        with open(self.config_path, "r", encoding="utf-8") as f:
            self._config = yaml.safe_load(f) or {}
        # Allow runtime override of lan_token via persisted file in RUNTIME_DIR
        token_file = RUNTIME_DIR / "data" / "lan_token.txt"
        if token_file.exists():
            override = token_file.read_text(encoding="utf-8").strip()
            if override:
                self._config["lan_token"] = override
        return self._config

    @property
    def data(self) -> dict[str, Any]:
        return self._config

    @property
    def app_name(self) -> str:
        return str(self._config.get("app_name", "AegisMCP02"))

    @property
    def version(self) -> str:
        return str(self._config.get("version", "1.0.0"))

    @property
    def host(self) -> str:
        return str(self._config.get("host", "0.0.0.0"))

    @property
    def port(self) -> int:
        return int(self._config.get("port", 8000))

    @property
    def lan_token(self) -> str:
        return str(self._config.get("lan_token", "aegismcp02-default-token"))

    def regenerate_lan_token(self) -> str:
        new_token = f"aegismcp02-{secrets.token_hex(12)}"
        self._config["lan_token"] = new_token
        token_file = RUNTIME_DIR / "data" / "lan_token.txt"
        token_file.parent.mkdir(parents=True, exist_ok=True)
        token_file.write_text(new_token, encoding="utf-8")
        return new_token

    @property
    def db_path(self) -> Path:
        env_db = os.environ.get("AEGIS_DB_PATH")
        if env_db:
            p = Path(env_db)
            p.parent.mkdir(parents=True, exist_ok=True)
            return p
        p = _resolve_runtime_path(self._config.get("db_path", "data/aegismcp02.db"))
        p.parent.mkdir(parents=True, exist_ok=True)
        return p

    @property
    def fusion_config(self) -> dict[str, Any]:
        return dict(
            self._config.get(
                "fusion",
                {"fusion_mode": "weighted", "weights": {"rule": 0.6, "ml": 0.4}},
            )
        )

    @property
    def hitl_config(self) -> dict[str, Any]:
        return dict(
            self._config.get(
                "hitl",
                {"ttl_seconds": 120, "sweep_interval_seconds": 5, "rate_limit_per_min": 10},
            )
        )

    @property
    def ml_config(self) -> dict[str, Any]:
        raw = dict(self._config.get("ml", {}))
        raw["model_path"] = str(
            _resolve_bundle_path(raw.get("model_path", "backend/models/classifier.joblib"))
        )
        raw["model_card_path"] = str(
            _resolve_bundle_path(raw.get("model_card_path", "backend/models/model_card.json"))
        )
        raw.setdefault("drift_threshold", 0.2)
        raw.setdefault("drift_window_size", 25)
        return raw

    @property
    def privacy_config(self) -> dict[str, Any]:
        return dict(self._config.get("privacy", {}))


config_manager = ConfigManager()
