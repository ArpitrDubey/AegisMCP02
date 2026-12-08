"""Self-signed TLS certificate generator for encrypted LAN HTTPS / WSS mode."""

from __future__ import annotations

import ipaddress
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Tuple

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from backend.api.qr_util import detect_lan_ip
from backend.config import RUNTIME_DIR


def ensure_self_signed_cert(
    cert_path: Path | None = None,
    key_path: Path | None = None,
) -> Tuple[Path, Path]:
    """Generate a self-signed X.509 cert + RSA key for localhost and the local LAN IP."""
    c_path = cert_path or (RUNTIME_DIR / "data" / "cert.pem")
    k_path = key_path or (RUNTIME_DIR / "data" / "key.pem")
    if c_path.exists() and k_path.exists():
        return c_path, k_path

    c_path.parent.mkdir(parents=True, exist_ok=True)
    k_path.parent.mkdir(parents=True, exist_ok=True)

    lan_ip = detect_lan_ip()
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)

    subject = issuer = x509.Name(
        [
            x509.NameAttribute(NameOID.COUNTRY_NAME, "US"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "AegisMCP02 Local Security"),
            x509.NameAttribute(NameOID.COMMON_NAME, f"AegisMCP02 ({lan_ip})"),
        ]
    )

    san_entries: list[x509.GeneralName] = [
        x509.DNSName("localhost"),
        x509.IPAddress(ipaddress.ip_address("127.0.0.1")),
    ]
    try:
        ip_obj = ipaddress.ip_address(lan_ip)
        if lan_ip != "127.0.0.1":
            san_entries.append(x509.IPAddress(ip_obj))
    except ValueError:
        pass

    now = datetime.now(timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=365))
        .add_extension(x509.SubjectAlternativeName(san_entries), critical=False)
        .sign(key, hashes.SHA256())
    )

    k_path.write_bytes(
        key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.TraditionalOpenSSL,
            encryption_algorithm=serialization.NoEncryption(),
        )
    )
    c_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    return c_path, k_path
