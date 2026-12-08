# AegisMCP02 — Academic Viva / Defense Q&A (20 Questions)

### 1. Why not just use Windows Defender?
Windows Defender inspects executable binaries, known malware signatures, and file-system writes *after* an untrusted command or script touches disk. It does **not** understand Model Context Protocol (MCP) JSON-RPC semantics, cannot parse indirect prompt injections inside benign `.txt` files, cannot detect MCP tool-manifest rug-pulls (`<IMPORTANT>` directives), and has no Human-in-the-Loop approval gate or SHA-256 chain proving why an AI agent took an action. AegisMCP02 sits at the **agent-to-OS boundary** before execution.

### 2. How is your ML classifier different from simple regex?
Regex rules match exact patterns (`certutil -urlcache`, `../../../../Windows/System32`), which are fast and explainable with character spans, but brittle against paraphrased prompt injections or novel combinations. Our TF-IDF `(1,2)`-gram + calibrated `LinearSVC` classifier scores continuous lexical & structural risk across 1,985 features, improving hybrid recall (`0.9833`) over rules alone (`0.9667`) while keeping false positives at `0` on our 110-sample benign corpus.

### 3. What is your false positive rate?
On our 110-sample Windows developer benign corpus evaluated via 5-fold out-of-fold validation (`backend/detection/evaluate.py`), the hybrid engine achieved **0 false positives (`FPR = 0.0000`, Precision = `1.0000`)**. Early regex prototypes had 5 false positives on `.env` discussions, URLs, and relative paths—which we eliminated using `info`-severity observational rules (`INF-001`, `INF-002`), multi-hop thresholds, and weighted fusion (`0.6*rule + 0.4*ml`).

### 4. Can an attacker bypass AegisMCP02?
Yes, if an attacker achieves out-of-band execution outside the MCP proxy (e.g., an agent using an unproxied OS shell, or a kernel rootkit). Within the MCP boundary, attackers might attempt multi-layer encoding or novel zero-day phrasing. AegisMCP02 mitigates this via defense-in-depth: zero-trust default (`HITL` for unlisted tools), `deny_paths`, `SAFE` mode, `LOCKDOWN` fail-closed mode, and drift detection.

### 5. Is the LAN dashboard secure?
All mutating HTTP endpoints (`POST`, `PUT`, `DELETE`, `PATCH`) enforce `X-Aegis-Token` authentication using constant-time comparison (`hmac.compare_digest`), returning `401` if missing or invalid. `/api/approve` and `/api/deny` are additionally rate-limited to `10 req/min` per IP. The pairing QR code embeds the token only for physical LAN pairing and can be rotated anytime from Settings or the system tray. Because LAN traffic uses HTTP by default, AegisMCP02 is intended for trusted local Wi-Fi/host-only networks (or behind a local TLS reverse proxy in enterprise setups).

### 6. Why did you choose LinearSVC over LogisticRegression or RandomForest?
`backend/models/train.py` benchmarks all three on a stratified holdout split. `LinearSVC` (with Platt calibration) achieved the highest holdout F1 (`0.8571`) and `0.9381` ROC AUC compared to `LogisticRegression` (`0.8148`) and `RandomForest` (`0.5714`), while still exposing linear feature weights for top-5 TF-IDF explainability.

### 7. How does the SHA-256 audit ledger prevent tampering?
Every ledger row computes `entry_hash = SHA256(canonical_json(ts, event_type, tool, decision, severity, scores, latency, payload, detail, context, prev_hash))`, starting from `prev_hash = "GENESIS"`. Modifying or deleting any historical row invalidates its own `entry_hash` and breaks every subsequent row's `prev_hash` link.

### 8. Can an attacker rewrite the entire SQLite ledger from GENESIS?
If an attacker has full local write access to the SQLite database file and re-hashes every row from `#1` to `#N`, local-only hashing cannot prevent a full-chain rewrite unless the head hash is anchored externally (e.g., periodic signed checkpoint or hardware TPM seal). This is documented in `docs/LIMITATIONS.md` as future work.

### 9. How does real Windows privacy enforcement work without a kernel driver?
Windows 10/11 stores per-capability and per-app privacy permissions in `HKCU\Software\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\webcam` and `\microphone` (plus `NonPackaged\*`). Setting `Value = "Deny"` immediately blocks Windows Camera, browsers, and desktop apps from opening the device.

### 10. Why is the Screen Capture guard marked "detection-only"?
Windows `CapabilityAccessManager\ConsentStore` provides OS-enforced `Allow`/`Deny` toggles for `webcam` and `microphone`, but does not expose an equivalent user-mode registry kill switch for screen capture (`DXGI Desktop Duplication` / `GDI BitBlt`). Rather than faking enforcement, AegisMCP02 honestly reports `mode="detection_only"` and detects active capture tools via `EnumWindows` + `GetWindowThreadProcessId` + `psutil`.

### 11. What happens if `winreg` fails or runs under restricted permissions?
`WindowsPrivacyGuard` catches `OSError` / `PermissionError`, logs a structured warning, sets `enforced=False` and `mode="degraded_stub"`, and never crashes the server (fail-safe graceful degradation).

### 12. How do you detect MCP Tool Poisoning and Rug-Pull attacks?
First, rules `TP-001..TP-003` scan tool manifests (`description`, `parameters`) for covert directives (`<IMPORTANT>`, `[HIDDEN_DIRECTIVE]`, cross-tool shadowing). Second, `PolicyEngine.check_manifest()` pins the SHA-256 hash of each tool's manifest on first sight and raises a `BLOCK` if the schema mutates mid-session.

### 13. What is the runtime latency overhead of AegisMCP02?
Measured live across 50 sequential inspections, median (`p50`) latency is **~6.14 ms** and `p95` is **~7.05 ms**—imperceptible compared to LLM inference times (500–3,000 ms).

### 14. How does the HITL TTL sweeper prevent stalled agent workflows?
Every `HITL` item is persisted in SQLite with `expires_ts = created_ts + ttl_seconds` (default 120s). An asyncio background task sweeps expired `PENDING` items every 5s, transitions them to `DENIED` (`resolved_by="ttl_sweeper"`), logs to the SHA-256 ledger, and broadcasts the expiry via WebSocket.

### 15. Explain the difference between `NORMAL`, `SAFE`, and `LOCKDOWN` modes.
- **NORMAL:** Standard hybrid inspection + policy (`allow_tools` → `ALLOW`, `hitl_tools` → `HITL`, threats/deny_paths → `BLOCK`).
- **SAFE:** Strict containment—only clean `allow_tools` are permitted; unknown tools are blocked and `hitl_tools` require approval.
- **LOCKDOWN:** Fail-closed panic mode—all `/api/inspect` calls return `BLOCK`, all hardware privacy locks are engaged, and all pending HITL items are auto-denied.

### 16. How does ML drift detection work?
`MLEngine` maintains a rolling window of the last 25 prediction probabilities. If `|rolling_mean - baseline_mean| > 0.20`, `check_drift()` flags `drift_detected = true` and displays a warning on the Overview dashboard.

### 17. Why SQLite WAL mode?
Multiple threads (FastAPI request handlers, background TTL sweeper, WebSocket status queries) read and write simultaneously. SQLite `PRAGMA journal_mode=WAL` plus `threading.Lock()` prevents `database is locked` errors while preserving zero-dependency portability.

### 18. How is the PyInstaller `.exe` structured to avoid path/subprocess bugs?
`backend/config.py` distinguishes `BUNDLE_DIR` (`sys._MEIPASS` for read-only bundled assets like `frontend/`, `corpus/`, `rules.yaml`) from `RUNTIME_DIR` (`%LOCALAPPDATA%\AegisMCP02` for writable SQLite DB, logs, and rotated tokens). `desktop_app.py` supports `--serve` so the frozen `.exe` can spawn itself as a clean uvicorn subprocess.

### 19. How does forensic span highlighting work?
`RuleEngine.evaluate()` captures exact regex `m.start()` and `m.end()` offsets alongside the canonical field name (`tool`, `arguments`, `manifest`). `frontend/js/forensics.js` wraps those exact character slices in `<mark class="rule-span">` tags inside the inspection modal.

### 20. What are the next research steps for AegisMCP02?
Adding TPM/hardware-backed signing of ledger checkpoints, an ETW (Event Tracing for Windows) kernel-assisted screen-capture blocker, mTLS for LAN pairing, and embedding-based semantic prompt-injection detection via ONNX Runtime.
