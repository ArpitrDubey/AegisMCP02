"""AegisMCP02 Portable Desktop Launcher with System Tray and Uvicorn Subprocess."""

from __future__ import annotations

import logging
import os
import subprocess
import sys
import time
import webbrowser
from pathlib import Path

import requests

# Configure persistent logging in %LOCALAPPDATA%\AegisMCP02\logs\app.log
LOCAL_APP_DATA = Path(os.environ.get("LOCALAPPDATA") or Path.home())
LOG_DIR = LOCAL_APP_DATA / "AegisMCP02" / "logs"
LOG_DIR.mkdir(parents=True, exist_ok=True)
LOG_FILE = LOG_DIR / "app.log"

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    handlers=[
        logging.FileHandler(LOG_FILE, encoding="utf-8"),
        logging.StreamHandler(sys.stdout),
    ],
)
logger = logging.getLogger("aegismcp02.desktop")


def run_backend_server(use_ssl: bool = False) -> None:
    """Entry point when launched with --serve to run uvicorn (HTTP or HTTPS)."""
    import uvicorn
    from backend.config import config_manager
    from backend.main import app

    if sys.stdout is None:
        sys.stdout = open(LOG_DIR / "uvicorn_stdout.log", "a", encoding="utf-8")
    if sys.stderr is None:
        sys.stderr = open(LOG_DIR / "uvicorn_stderr.log", "a", encoding="utf-8")

    kwargs = {
        "host": config_manager.host,
        "port": config_manager.port,
        "log_level": "info",
        "use_colors": False,
    }
    tls_enabled = use_ssl or bool(config_manager.data.get("tls", {}).get("enabled", False))
    if tls_enabled:
        from backend.api.tls_util import ensure_self_signed_cert

        cert_path, key_path = ensure_self_signed_cert()
        kwargs["ssl_certfile"] = str(cert_path)
        kwargs["ssl_keyfile"] = str(key_path)
        logger.info("Starting uvicorn with TLS enabled (%s)", cert_path)

    uvicorn.run(app, **kwargs)


def _bundle_root() -> Path:
    if getattr(sys, "frozen", False) and hasattr(sys, "_MEIPASS"):
        return Path(sys._MEIPASS)
    return Path(__file__).resolve().parent


def _load_tray_image():
    from PIL import Image

    ico_path = _bundle_root() / "aegismcp02.ico"
    if ico_path.exists():
        return Image.open(str(ico_path))
    img = Image.new("RGBA", (64, 64), (10, 14, 26, 255))
    return img


def wait_for_health(base_url: str, timeout_s: float = 10.0) -> bool:
    deadline = time.time() + timeout_s
    while time.time() < deadline:
        try:
            r = requests.get(f"{base_url}/health", timeout=0.8, verify=False)
            if r.status_code == 200:
                return True
        except requests.RequestException:
            pass
        time.sleep(0.25)
    return False


def main() -> None:
    use_ssl = "--ssl" in sys.argv
    if "--serve" in sys.argv:
        run_backend_server(use_ssl=use_ssl)
        return

    from backend.config import config_manager

    tls_enabled = use_ssl or bool(config_manager.data.get("tls", {}).get("enabled", False))
    scheme = "https" if tls_enabled else "http"
    port = config_manager.port
    token = config_manager.lan_token
    base_url = f"{scheme}://127.0.0.1:{port}"
    dashboard_url = f"{base_url}/?token={token}"

    extra_flags = ["--serve"] + (["--ssl"] if tls_enabled else [])
    if getattr(sys, "frozen", False):
        cmd = [sys.executable] + extra_flags
    else:
        cmd = [sys.executable, str(Path(__file__).resolve())] + extra_flags

    creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    logger.info("Starting AegisMCP02 backend subprocess: %s", cmd)
    proc = subprocess.Popen(
        cmd,
        stdout=open(LOG_DIR / "server_stdout.log", "a", encoding="utf-8"),
        stderr=open(LOG_DIR / "server_stderr.log", "a", encoding="utf-8"),
        creationflags=creationflags,
    )

    try:
        ready = wait_for_health(base_url, timeout_s=10.0)
        if not ready:
            logger.error("Backend /health did not respond within 10s.")
        else:
            logger.info("Backend healthy at %s. Opening dashboard.", base_url)
            webbrowser.open(dashboard_url)

        import pystray

        def current_headers() -> dict[str, str]:
            try:
                r = requests.get(f"{base_url}/api/settings", timeout=2.0)
                tok = r.json().get("lan_token", token)
            except Exception:
                tok = token
            return {"X-Aegis-Token": tok}

        def on_open_dashboard(icon, item) -> None:
            try:
                r = requests.get(f"{base_url}/api/settings", timeout=2.0)
                tok = r.json().get("lan_token", token)
            except Exception:
                tok = token
            webbrowser.open(f"{base_url}/?token={tok}")

        def on_regen_qr(icon, item) -> None:
            try:
                requests.post(f"{base_url}/api/settings/token/regenerate", headers=current_headers(), timeout=3.0)
                logger.info("Regenerated LAN token and QR code from tray.")
            except Exception as exc:
                logger.error("Failed regenerating QR: %s", exc)

        def on_lock_all(icon, item) -> None:
            try:
                headers = current_headers()
                for dev in ("camera", "microphone", "screen"):
                    requests.post(
                        f"{base_url}/api/privacy/{dev}",
                        json={"locked": True, "actor": "tray"},
                        headers=headers,
                        timeout=3.0,
                    )
                logger.info("Locked all hardware privacy devices from tray.")
            except Exception as exc:
                logger.error("Failed locking hardware: %s", exc)

        def on_quit(icon, item) -> None:
            logger.info("Quit requested from system tray.")
            icon.stop()

        menu = pystray.Menu(
            pystray.MenuItem("Open Dashboard", on_open_dashboard, default=True),
            pystray.MenuItem("Regenerate QR", on_regen_qr),
            pystray.MenuItem("Lock All Hardware", on_lock_all),
            pystray.Menu.SEPARATOR,
            pystray.MenuItem("Quit", on_quit),
        )
        tray = pystray.Icon("AegisMCP02", _load_tray_image(), "AegisMCP02 Firewall", menu)
        tray.run()
    except Exception as exc:
        logger.exception("Desktop app encountered fatal error: %s", exc)
    finally:
        logger.info("Shutting down uvicorn subprocess (pid=%s)...", proc.pid)
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=4)
            except subprocess.TimeoutExpired:
                proc.kill()


if __name__ == "__main__":
    main()
