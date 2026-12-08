# AegisMCP02 — Zero-Trust MCP Security Firewall & Endpoint Privacy Guard

> **Local-first, zero-trust firewall for Model Context Protocol (MCP) AI agents on Windows — combining hybrid YAML + ML threat inspection, cross-device QR HITL approvals, real OS hardware privacy locks, animated kill-chain telemetry, and a tamper-evident SHA-256 SQLite audit ledger.**

---

## 60-Second Quickstart

```powershell
# 1. Install dependencies
pip install -r requirements.txt

# 2. (Optional) Retrain ML model & regenerate evaluation plots/docs
python backend/models/train.py
python backend/detection/evaluate.py

# 3. Launch Desktop App (starts FastAPI + system tray + opens browser)
python desktop_app.py

# OR run the FastAPI server directly in your terminal:
python -m uvicorn backend.main:app --host 0.0.0.0 --port 8000

# OR run with auto-generated self-signed HTTPS/TLS for encrypted LAN:
.\Start_AegisMCP02_HTTPS.bat
```

Then run simulations in a second PowerShell window:

```powershell
python tools/protection_demo.py
python tools/attack_simulator.py
python tools/benign_workload.py
python tools/tamper_demo.py
```

Or build the standalone Windows executable (`dist\AegisMCP02.exe`):

```powershell
.\build_exe.bat
```

---

## Feature Checklist

- [x] **Zero-Trust MCP Proxy (`backend/proxy/mcp_proxy.py`, `backend/proxy/stdio_proxy.py`):** Intercepts HTTP and stdio JSON-RPC 2.0 `tools/call` & `tools/list` manifests, persists SHA-256 manifest hashes in SQLite to catch rug-pulls across restarts, enforces `deny_paths`, and compares Protection OFF vs ON (`tools/protection_demo.py`).
- [x] **Hybrid Detection Engine (`backend/detection/`):** 24 YAML rules (6 attack categories + `info` observational rules) with character-span extraction + calibrated `LinearSVC` TF-IDF classifier + top-5 feature explainability + rolling drift detection + strictly unseen holdout dataset (`corpus/unseen_eval.json`).
- [x] **Real Windows Privacy Guard (`backend/privacy/`):** Toggles `HKCU\...\ConsentStore\webcam` and `\microphone` (plus packaged UWP app subkeys like `Microsoft.WindowsCamera_*` and `NonPackaged\*`) via `winreg`, attributes active camera/mic/screen processes via `psutil` + `EnumWindows`, and logs every change to the SHA-256 ledger.
- [x] **Cross-Device HITL + Auth + TLS + QR (`backend/hitl/`, `backend/api/`):** SQLite-persisted HITL queue with background TTL auto-deny sweeper, `X-Aegis-Token` auth middleware + Wi-Fi Login modal, optional self-signed HTTPS/WSS (`backend/api/tls_util.py`), 10 req/min IP rate limiting, WebSocket `/ws/telemetry`, and LAN QR code (`frontend/qr.png`).
- [x] **Panic Lockdown & Safe Mode (`backend/system_state.py`):** Instant `NORMAL` / `SAFE` / `LOCKDOWN` mode switching; `LOCKDOWN` fails closed, locks all hardware, and auto-denies pending HITL.
- [x] **7-Tab Dark-Theme Dashboard (`frontend/`):** Overview (with 60s sparkline), Threats, HITL (with mobile-responsive pop-up banner), Privacy, Forensics (with span highlighting & chain proof modal), Kill-Chain (animated SVG packet flow), and Settings.
- [x] **SHA-256 Hash-Chained Ledger (`backend/ledger/`):** `GENESIS`-anchored SQLite WAL ledger with full verification and JSON/CSV export.
- [x] **Portable Packaging (`desktop_app.py`, `AegisMCP02.spec`):** One-click `.exe` with `pystray` system tray integration.

## Architecture One-Liner

`AI Agent` → `AegisMCP02 Proxy (Auth + Mode Gate)` → `Hybrid YAML Rules + TF-IDF LinearSVC + Manifest Pinning` → `Policy (ALLOW / HITL / BLOCK)` → `Host OS & SHA-256 SQLite Ledger` → `WebSocket Telemetry & Windows Privacy Guard`.

## Documentation

- [Architecture & Design Trade-offs](docs/ARCHITECTURE.md)
- [Threat Model & STRIDE Analysis](docs/THREAT_MODEL.md)
- [Detection Evaluation (Auto-Generated Metrics, CM & ROC)](docs/EVALUATION.md)
- [ML Model Card](docs/MODEL_CARD.md)
- [8-Minute Live Demo Script](docs/DEMO_SCRIPT.md)
- [Academic Viva Q&A (20 Questions)](docs/VIVA_QA.md)
- [Limitations & Future Work](docs/LIMITATIONS.md)

## License

MIT License — built for academic research and local AI agent security evaluation.
