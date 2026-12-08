# AegisMCP02 — System Architecture

## 1. High-Level Architecture

AegisMCP02 is a local-first, zero-trust security firewall and OS-level endpoint privacy guard for Model Context Protocol (MCP) AI agents on Windows.

```text
+-------------------+        JSON-RPC / HTTP        +--------------------------------------+
|   MCP AI Agent    | ----------------------------> |        AegisMCP02 Proxy (:8000)      |
| (Claude/IDE/Bot)  |                               |  [X-Aegis-Token Auth + Mode Gate]    |
+-------------------+                               +------------------+-------------------+
                                                                       |
                         +---------------------------------------------+--------------------------------------------+
                         |                                             |                                            |
                         v                                             v                                            v
             +-----------------------+                     +-----------------------+                    +-----------------------+
             |  YAML Rule Engine     |                     |  TF-IDF + LinearSVC   |                    |  Manifest Pinning &   |
             | (24 rules + spans)    |                     |  ML + Top-5 Features  |                    |  Deny-Path Checker    |
             +-----------+-----------+                     +-----------+-----------+                    +-----------+-----------+
                         |                                             |                                            |
                         +---------------------------------------------+--------------------------------------------+
                                                                       |
                                                                       v
                                                       +-------------------------------+
                                                       |  Fusion & Policy Engine       |
                                                       |  ALLOW | HITL | BLOCK         |
                                                       +---+-----------+-----------+---+
                                                           |           |           |
                          +--------------------------------+           |           +---------------------------+
                          | ALLOW                                      | HITL                                  | BLOCK
                          v                                            v                                       v
                +-------------------+                      +-----------------------+                 +-------------------+
                | Forward to Host   |                      | SQLite HITL Queue     |                 | Fail-Closed Drop  |
                | OS / MCP Server   |                      | (TTL + Phone QR UI)   |                 | & Alert Broadcast |
                +-------------------+                      +-----------+-----------+                 +---------+---------+
                                                                       |                                       |
                                                                       +-------------------+-------------------+
                                                                                           |
                                                                                           v
+---------------------------+     winreg ConsentStore      +----------------------------------------------------+
| Windows Privacy Guard     | ---------------------------> | SHA-256 Hash-Chained SQLite Ledger (GENESIS -> H_n)|
| (Cam / Mic / EnumWindows) |                              +----------------------------------------------------+
+---------------------------+                                                      |
                                                                                   v
                                                           +----------------------------------------------------+
                                                           | WebSocket /ws/telemetry -> Desktop & Phone UI      |
                                                           +----------------------------------------------------+
```

## 2. Inspection Data Flow (Mermaid)

```mermaid
flowchart LR
    A[AI Agent] -->|POST /api/inspect| B[Auth & System Mode Gate]
    B -->|LOCKDOWN| X[Immediate BLOCK]
    B -->|NORMAL / SAFE| C[YAML Rule Engine + Span Extractor]
    B -->|NORMAL / SAFE| D[TF-IDF + LinearSVC + Drift Monitor]
    C --> E[Score Fusion Engine]
    D --> E
    E --> F[Zero-Trust Policy Engine]
    F -->|ALLOW| G[Host OS / MCP Tool]
    F -->|HITL| H[SQLite HITL Queue + TTL Sweeper]
    F -->|BLOCK| X
    H -->|QR Phone / Desktop Approve| G
    H -->|Deny or TTL Expired| X
    G --> L[(SHA-256 SQLite Ledger)]
    X --> L
    L -->|WebSocket /ws/telemetry| UI[7-Tab Dashboard & Kill-Chain]
```

## 3. SHA-256 Audit Chain Structure

```mermaid
flowchart LR
    G["GENESIS"] --> E1["Entry #1 (prev_hash=GENESIS, H1=SHA256)"]
    E1 --> E2["Entry #2 (prev_hash=H1, H2=SHA256)"]
    E2 --> E3["Entry #3 (prev_hash=H2, H3=SHA256)"]
```

## 4. Component Responsibilities

| Component | Module Path | Responsibility |
| --- | --- | --- |
| Configuration & Paths | `backend/config.py` | Loads `config.yaml`, resolves PyInstaller `_MEIPASS` vs runtime paths, manages LAN token rotation. |
| Rule Engine | `backend/detection/rule_engine.py` | Evaluates 24 YAML regex rules across tool, arguments, and manifest, extracting exact character spans. |
| ML Engine | `backend/detection/ml_engine.py` | Runs `LinearSVC` (selected over LogReg/RF), computes top-5 TF-IDF features, detects rolling score drift. |
| Fusion Engine | `backend/detection/fusion.py` | Combines rule and ML scores via `weighted` (`0.6*rule + 0.4*ml`), `max`, or `rule_dominant` mode. |
| Policy Engine | `backend/policy/engine.py` | Enforces `allow_tools`, `hitl_tools`, `deny_paths`, manifest SHA-256 pinning, and mode constraints. |
| SQLite Ledger | `backend/ledger/sqlite_ledger.py` | Append-only SHA-256 hash-chained log with GENESIS verification, forensic proofs, and JSON/CSV export. |
| HITL Queue | `backend/hitl/queue.py` | SQLite-backed `hitl` queue with background asyncio TTL auto-deny sweeper and IP/UA attribution. |
| Windows Privacy Guard | `backend/privacy/windows_guard.py` | Toggles HKCU `ConsentStore` `webcam`/`microphone` via `winreg`, detects screen capture, logs to ledger. |
| Process Attribution | `backend/privacy/process_attrib.py` | Identifies active camera/mic/screen process holders via `ConsentStore`, `psutil`, and `EnumWindows`. |
| Auth & Rate Limit | `backend/api/auth_middleware.py` | Requires `X-Aegis-Token` on all mutating endpoints and enforces 10 req/min per-IP HITL rate limit. |
| System State | `backend/system_state.py` | Manages `NORMAL`, `SAFE`, and fail-closed `LOCKDOWN` operating modes. |
| Desktop Wrapper | `desktop_app.py` | Spawns uvicorn subprocess, polls `/health`, opens dashboard, and exposes a `pystray` system tray menu. |

## 5. Key Design Decisions & Trade-offs

- **Why Hybrid (Rules + ML) instead of Rules-Only or ML-Only?**
  Deterministic rules catch exact signatures (e.g., `certutil`, `<IMPORTANT>`, `SAM` hive paths) with zero ambiguity and highlight exact character spans for forensics. Lightweight ML generalizes to paraphrased prompt injections and unseen token combinations. Combined (`0.6*rule + 0.4*ml`), hybrid achieves higher F1 (`0.9916`) than either alone (`0.9831` rules, `0.9655` ML).
- **Why Local-First (Zero Cloud)?**
  Inspecting AI agent payloads may expose source code, file paths, or credentials. Sending telemetry to external cloud LLM judges introduces privacy leakage and network latency. Local execution keeps latency under ~7 ms (p95) and works air-gapped.
- **Why SHA-256 instead of SHA-3?**
  SHA-256 is hardware-accelerated on modern x86-64 CPUs, universally supported across Python `hashlib` and forensic verification tools, and collision-resistant for sequential audit chaining.
- **Why SQLite (WAL) instead of PostgreSQL?**
  AegisMCP02 targets single-workstation portable deployment (`AegisMCP02.exe`). SQLite requires zero daemon installation, supports concurrent reads/writes under WAL mode, and stores both the ledger and HITL queue in one portable file.
- **Why TF-IDF + LinearSVC instead of BERT/Transformers?**
  BERT inference on CPU adds 40–150 ms per call and inflates PyInstaller executables by >500 MB (PyTorch). TF-IDF + calibrated `LinearSVC` achieves sub-7 ms latency, packs in kilobytes, and provides transparent linear feature weights.
