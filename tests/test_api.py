"""API endpoint integration tests via FastAPI TestClient."""

from __future__ import annotations


def test_all_core_endpoints(client, auth_headers):
    assert client.get("/health").status_code == 200
    assert client.get("/api/metrics").status_code == 200
    assert client.get("/api/events").status_code == 200
    assert client.get("/api/ledger/verify").json()["valid"] is True
    assert client.get("/api/privacy").status_code == 200
    assert client.get("/api/privacy/active").status_code == 200
    assert client.get("/api/hitl").status_code == 200
    assert client.get("/api/system/mode").json()["mode"] == "NORMAL"
    assert client.get("/api/policy").status_code == 200
    assert client.get("/api/settings").status_code == 200
    assert client.get("/api/qr").status_code == 200
    assert client.get("/qr.png").status_code == 200

    # Inspect + forensics entry proof + export
    ins = client.post(
        "/api/inspect",
        json={"tool": "read_file", "arguments": {"path": "README.md"}},
        headers=auth_headers,
    )
    assert ins.status_code == 200
    eid = ins.json()["entry_id"]

    entry_res = client.get(f"/api/ledger/entry/{eid}")
    assert entry_res.status_code == 200
    assert entry_res.json()["chain_proof"]["chain_valid"] is True

    exp_json = client.get("/api/ledger/export?format=json")
    assert exp_json.status_code == 200
    exp_csv = client.get("/api/ledger/export?format=csv")
    assert exp_csv.status_code == 200

    # Settings hides token for untrusted X-Forwarded-For unless X-Aegis-Token provided
    untrusted = client.get("/api/settings", headers={"X-Forwarded-For": "192.168.1.50"})
    assert untrusted.status_code == 200
    assert untrusted.json()["lan_token"] == "***hidden-on-lan***"

    trusted = client.get("/api/settings", headers={"X-Forwarded-For": "192.168.1.50", **auth_headers})
    assert trusted.status_code == 200
    assert trusted.json()["lan_token"] != "***hidden-on-lan***"

    # Reload policy
    rel = client.post("/api/policy/reload", json={}, headers=auth_headers)
    assert rel.status_code == 200
    assert rel.json()["status"] == "reloaded"


def test_websocket_telemetry_stream(client):
    with client.websocket_connect("/ws/telemetry") as ws:
        hello = ws.receive_json()
        assert hello["type"] == "connected"
        assert "mode" in hello["data"]


def test_tls_self_signed_cert_generation(tmp_path):
    from backend.api.tls_util import ensure_self_signed_cert

    cert_p = tmp_path / "cert.pem"
    key_p = tmp_path / "key.pem"
    c, k = ensure_self_signed_cert(cert_p, key_p)
    assert c.exists() and "BEGIN CERTIFICATE" in c.read_text(encoding="utf-8")
    assert k.exists() and "BEGIN RSA PRIVATE KEY" in k.read_text(encoding="utf-8")
