"""LAN IP discovery and QR code generator for cross-device HITL dashboard."""

from __future__ import annotations

import socket
from pathlib import Path
from typing import Any

import qrcode

from backend.config import FRONTEND_DIR, RUNTIME_DIR, config_manager


def detect_lan_ip() -> str:
    """Determine the local Wi-Fi/LAN IPv4 address without sending network traffic."""
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(0.5)
        sock.connect(("8.8.8.8", 80))
        ip = sock.getsockname()[0]
        sock.close()
        if ip and not ip.startswith("127."):
            return ip
    except OSError:
        pass
    try:
        ip = socket.gethostbyname(socket.gethostname())
        if ip and not ip.startswith("127."):
            return ip
    except OSError:
        pass
    return "127.0.0.1"


def generate_lan_qr(
    port: int | None = None,
    token: str | None = None,
    use_https: bool | None = None,
) -> dict[str, Any]:
    """Generate QR PNG pointing to LAN dashboard with embedded auth token."""
    lan_ip = detect_lan_ip()
    srv_port = port or config_manager.port
    lan_token = token or config_manager.lan_token
    tls_enabled = bool(
        use_https if use_https is not None else config_manager.data.get("tls", {}).get("enabled", False)
    )
    scheme = "https" if tls_enabled else "http"
    lan_url = f"{scheme}://{lan_ip}:{srv_port}/?token={lan_token}"
    local_url = f"{scheme}://127.0.0.1:{srv_port}/?token={lan_token}"

    qr = qrcode.QRCode(
        version=None,
        error_correction=qrcode.constants.ERROR_CORRECT_M,
        box_size=8,
        border=3,
    )
    qr.add_data(lan_url)
    qr.make(fit=True)
    img = qr.make_image(fill_color="#0a0e1a", back_color="#ffffff")

    targets = [FRONTEND_DIR / "qr.png"]
    runtime_qr = RUNTIME_DIR / "data" / "qr.png"
    if runtime_qr != FRONTEND_DIR / "qr.png":
        targets.append(runtime_qr)

    saved_path = targets[0]
    for path in targets:
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            img.save(str(path))
            saved_path = path
        except OSError:
            continue

    return {
        "lan_ip": lan_ip,
        "port": srv_port,
        "lan_url": lan_url,
        "local_url": local_url,
        "qr_path": str(saved_path),
    }
