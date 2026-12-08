# AegisMCP02 — Limitations & Future Work

## Current Limitations

1. **Windows 10/11 Target:** Hardware privacy enforcement (`winreg` CapabilityAccessManager `ConsentStore`) and `EnumWindows` screen-capture detection are specific to Windows. On non-Windows hosts or restricted accounts, `WindowsPrivacyGuard` degrades gracefully to `enforced=False`.
2. **Screen Capture is Detection-Only:** Windows does not provide a user-mode ConsentStore kill switch for screen capture APIs (`DXGI`/`GDI`). AegisMCP02 detects and alerts on active screen-capture tools rather than kernel-blocking framebuffers.
3. **In-Process & Out-of-Band Bypass Out of Scope:** AegisMCP02 inspects calls routed through the MCP proxy. An AI agent or malicious script executing outside the proxy (or a ring-0 rootkit) bypasses inspection.
4. **Corpus Size & Lightweight ML:** The current corpus contains 170 curated samples (60 attacks, 110 benign). While TF-IDF + `LinearSVC` achieves sub-7 ms latency and high accuracy on known attack classes, unseen adversarial obfuscations could evade ML without corresponding YAML rules.
5. **LAN HTTP Transport:** The local dashboard and mobile QR pairing operate over HTTP on port `8000` protected by `X-Aegis-Token`. On untrusted public Wi-Fi, an on-path attacker could sniff tokens in transit.
6. **Local-Only Ledger Anchor:** The SHA-256 chain detects partial SQLite tampering, but an attacker with full disk write access could recompute the entire chain from `GENESIS` unless head hashes are periodically anchored externally.

## Future Work Roadmap

- **TLS / mTLS LAN Mode:** Auto-generate a local self-signed CA/cert for HTTPS + WSS on LAN.
- **Windows Service & ETW Telemetry:** Monitor child processes spawned by MCP servers using Event Tracing for Windows.
- **TPM Ledger Sealing:** Periodically sign `head_hash` checkpoints using Windows TPM / CNG keys.
- **ONNX Micro-Transformer Tier:** Optional local 20 MB quantized DeBERTa/MiniLM fallback for borderline `HITL` cases.
- **MCP Client Integrations:** Pre-built stdio/SSE adapters for Claude Desktop, Cursor, and Antigravity IDE.
