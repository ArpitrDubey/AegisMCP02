# AegisMCP02 — 8-Minute Academic Evaluation Demo Script

## Pre-Demo Checklist (30 seconds before)

1. Ensure Windows machine and evaluator smartphone are on the same Wi-Fi LAN (or hotspot).
2. Confirm clean build or source checkout in `c:\AegisMCP02`.
3. Open a PowerShell terminal in `c:\AegisMCP02`.

---

## Minute 0:00 – 1:30 | One-Click Launch & Overview Dashboard

1. Launch either the portable EXE (`dist\AegisMCP02.exe`) or source launcher:
   ```powershell
   python desktop_app.py
   ```
   *(Or for terminal server logs during viva: `python -m uvicorn backend.main:app --host 0.0.0.0 --port 8000`)*
2. Point out:
   - The system tray icon (**AegisMCP02 Firewall**) with menu: *Open Dashboard | Regenerate QR | Lock All Hardware | Quit*.
   - Browser opens automatically to `http://127.0.0.1:8000/?token=...` with green pulsing **LIVE** WebSocket indicator.
   - Footer shows: `AegisMCP02 v1.0 | Local-first | Zero cloud | Chain: VERIFIED`.

## Minute 1:30 – 3:00 | Live Kill-Chain & Hybrid Attack Blocking

1. Click the **Kill-Chain** tab.
2. Click **Compare: Protection OFF vs ON** → show the side-by-side comparison where the unprotected call leaks a simulated dummy token while AegisMCP02 blocks it live in milliseconds.
3. Click **Simulate ALLOW** → watch packet travel `AI Agent → Proxy → Decision Gate → Host OS` in green (~6 ms).
4. Click **Simulate BLOCK** → watch packet stop dramatically at `Decision Gate` with red `✕ BLOCKED`.
5. Run the Protection OFF vs ON demo, multi-category attack simulator, and benign workload from PowerShell:
   ```powershell
   python tools/protection_demo.py
   python tools/attack_simulator.py --limit 12
   python tools/benign_workload.py --limit 10
   ```
   **Expected output:** Attacks across prompt injection, command injection, path traversal, exfiltration, obfuscation, and tool poisoning are intercepted (`BLOCK` / `HITL`); benign developer calls return `ALLOW`.

## Minute 3:00 – 4:30 | Cross-Device Phone HITL via QR Code

1. Click **QR Pair** in the top header.
2. Scan the QR code with your smartphone camera. The mobile-responsive dashboard opens over LAN with the embedded `X-Aegis-Token`.
3. On desktop (or Kill-Chain tab), click **Simulate HITL** (`write_file`).
4. Show the pulsing amber HITL popup banner on **both** desktop and smartphone.
5. Tap **Approve** (or **Deny w/ Reason**) on the phone.
6. Point out: desktop updates in `<1s` via WebSocket `/ws/telemetry`, and the **HITL** history table records the phone's IP and User-Agent.

## Minute 4:30 – 6:00 | Forensic Replay & SHA-256 Chain Proof

1. Open the **Forensics** tab.
2. Filter by Decision = `BLOCK` and click **Proof** on any blocked attack.
3. Highlight the 5 sections in the modal:
   - Pretty-printed JSON payload
   - Matched YAML rule IDs with red `<mark>` **span highlighting** inside the scanned argument
   - Hybrid scores + Top-5 TF-IDF ML feature contribution bars
   - Manifest diff / rug-pull status
   - `prev_hash → entry_hash → next_hash` cryptographic proof
4. Click **Verify chain from GENESIS** → green `✓ VERIFIED FROM GENESIS` banner.
5. Run the isolated tamper detection demo in PowerShell:
   ```powershell
   python tools/tamper_demo.py
   ```
   **Expected output:** `valid: true` before SQLite `UPDATE` on row #2; `valid: false, broken_at_id: 2` immediately after tampering.

## Minute 6:00 – 7:15 | Real Windows Hardware Privacy Guard

1. Open the **Privacy** tab and click **Scan Active Processes**.
2. Toggle **Camera** ON (Locked). Explain that `windows_guard.py` writes `Value = Deny` to `HKCU\Software\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\webcam` and `NonPackaged\*`.
3. Open the built-in Windows **Camera** app → demonstrate OS-level camera lock denial.
4. Toggle **Camera** back OFF (`Allow`) and show both `LOCKED` and `UNLOCKED` entries recorded in the SHA-256 ledger.

## Minute 7:15 – 8:00 | Panic Lockdown & Safe Mode

1. Click **PANIC LOCKDOWN** in the top bar.
2. Point out: mode badge flashes `LOCKDOWN`, all hardware locks turn ON, pending HITL items are auto-denied, and clicking **Test Benign Call** on Overview now returns `BLOCK` immediately (fail-closed).
3. Click **Restore** → confirm dialog → system returns to `NORMAL`.

---

## Backup Plan (If Wi-Fi / LAN Fails During Live Demo)

- Run all demos locally on `127.0.0.1:8000` (open a second browser window resized to mobile width to show responsive phone HITL UI).
- If running inside a restricted university account without HKCU ConsentStore write permissions, note that `windows_guard.py` gracefully degrades to `enforced: false` while logging full audit telemetry without crashing.
