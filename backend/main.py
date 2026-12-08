"""AegisMCP02 FastAPI Application — Zero-Trust MCP Security Firewall & Endpoint Privacy Guard."""

from __future__ import annotations

import asyncio
import logging
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any, Optional

from fastapi import FastAPI, HTTPException, Query, Request, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse, PlainTextResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from backend.api.auth_middleware import SlidingWindowRateLimiter, TokenAuthMiddleware
from backend.api.qr_util import generate_lan_qr
from backend.api.ws import TelemetryHub
from backend.config import FRONTEND_DIR, RUNTIME_DIR, config_manager
from backend.detection.fusion import FusionEngine
from backend.detection.ml_engine import MLEngine
from backend.detection.rule_engine import RuleEngine
from backend.hitl.queue import HITLQueue
from backend.ledger.sqlite_ledger import SQLiteLedger
from backend.privacy.windows_guard import WindowsPrivacyGuard
from backend.policy.engine import PolicyEngine
from backend.proxy.mcp_proxy import ZeroTrustMCPProxy
from backend.system_state import SystemState

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger("aegismcp02.api")


class InspectRequest(BaseModel):
    tool: str = Field(..., description="Name of the MCP tool being invoked")
    arguments: dict[str, Any] = Field(default_factory=dict, description="Tool arguments dictionary")
    manifest: Optional[dict[str, Any]] = Field(default=None, description="Optional MCP tool manifest for poisoning/rug-pull check")
    raw_text: Optional[str] = Field(default=None, description="Optional raw context text")
    agent_id: str = Field(default="local-mcp-agent", description="Identifier of calling AI agent")
    session_id: str = Field(default="default", description="Session identifier")


class PrivacyToggleRequest(BaseModel):
    locked: bool = Field(..., description="True to lock device (Deny), False to unlock (Allow)")
    actor: str = Field(default="dashboard", description="Source actor triggering privacy change")


class HITLDecisionRequest(BaseModel):
    reason: str = Field(default="", description="Optional operator reason for approval or denial")


class SystemModeRequest(BaseModel):
    mode: str = Field(..., description="Target operating mode: NORMAL | SAFE | LOCKDOWN")
    actor: str = Field(default="dashboard", description="Actor requesting the mode change")


class AegisContainer:
    """Holds initialized runtime services for dependency access and testing."""

    def __init__(self) -> None:
        self.ledger = SQLiteLedger()
        self.rule_engine = RuleEngine()
        self.ml_engine = MLEngine()
        self.fusion_engine = FusionEngine()
        self.policy_engine = PolicyEngine(db_path=config_manager.db_path)
        self.hitl_queue = HITLQueue(ledger=self.ledger)
        self.privacy_guard = WindowsPrivacyGuard(ledger=self.ledger, enable_enforcer=False)
        self.system_state = SystemState(initial_mode="NORMAL")
        self.proxy = ZeroTrustMCPProxy(
            rule_engine=self.rule_engine,
            ml_engine=self.ml_engine,
            fusion_engine=self.fusion_engine,
            policy_engine=self.policy_engine,
            ledger=self.ledger,
            hitl_queue=self.hitl_queue,
            system_state=self.system_state,
        )
        self.ws_hub = TelemetryHub()
        hitl_rate = int(config_manager.hitl_config.get("rate_limit_per_min", 10))
        self.hitl_rate_limiter = SlidingWindowRateLimiter(max_requests=hitl_rate, window_seconds=60)
        self.qr_info: dict[str, Any] = {}


def create_app() -> FastAPI:
    services = AegisContainer()

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        # Startup: generate LAN QR, start active privacy enforcer & TTL sweeper
        services.privacy_guard.start_enforcer()
        services.qr_info = generate_lan_qr()
        logger.info("=" * 64)
        logger.info("AegisMCP02 Zero-Trust Firewall Started")
        logger.info("Local URL : %s", services.qr_info.get("local_url"))
        logger.info("LAN URL   : %s", services.qr_info.get("lan_url"))
        logger.info("QR Image  : %s", services.qr_info.get("qr_path"))
        logger.info("=" * 64)

        stop_event = asyncio.Event()
        sweep_interval = int(config_manager.hitl_config.get("sweep_interval_seconds", 5))

        async def ttl_sweeper_loop() -> None:
            while not stop_event.is_set():
                try:
                    expired = services.hitl_queue.sweep_expired(context_mode=services.system_state.mode)
                    for item in expired:
                        await services.ws_hub.broadcast(
                            "hitl",
                            {"action": "expired", "item": item},
                        )
                except Exception as exc:
                    logger.warning("HITL TTL sweeper error: %s", exc)
                try:
                    await asyncio.wait_for(stop_event.wait(), timeout=sweep_interval)
                except asyncio.TimeoutError:
                    continue

        sweeper_task = asyncio.create_task(ttl_sweeper_loop())
        try:
            yield
        finally:
            services.privacy_guard.stop_enforcer()
            stop_event.set()
            sweeper_task.cancel()
            try:
                await sweeper_task
            except asyncio.CancelledError:
                pass

    app = FastAPI(
        title="AegisMCP02",
        description="Local-first, zero-trust security firewall and OS privacy guard for Model Context Protocol (MCP) AI agents.",
        version=config_manager.version,
        lifespan=lifespan,
    )
    app.state.services = services

    app.add_middleware(TokenAuthMiddleware)
    app.add_middleware(
        CORSMiddleware,
        allow_origins=["*"],
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    def _client_ip(request: Request) -> str:
        fwd = request.headers.get("X-Forwarded-For")
        if fwd:
            return fwd.split(",")[0].strip()
        return request.client.host if request.client else "unknown"

    def _actor_label(request: Request) -> str:
        ip = _client_ip(request)
        ua = request.headers.get("User-Agent", "unknown")[:60]
        return f"{ip} ({ua})"

    # ==================== HEALTH ====================
    @app.get(
        "/health",
        summary="Health check",
        description="Returns service liveness, AegisMCP02 version, current operating mode, and ledger chain status.",
        tags=["System"],
    )
    async def health() -> dict[str, Any]:
        return {
            "status": "ok",
            "app": config_manager.app_name,
            "version": config_manager.version,
            "mode": services.system_state.mode,
            "ws_clients": services.ws_hub.client_count,
        }

    # ==================== CORE INSPECTION ====================
    @app.post(
        "/api/inspect",
        summary="Inspect MCP tool call",
        description="Intercepts and evaluates an MCP tool invocation using the hybrid YAML rule engine, TF-IDF ML classifier, policy engine, and global operating mode, appending a SHA-256 ledger entry.",
        tags=["Firewall"],
    )
    async def inspect_tool(req: InspectRequest) -> dict[str, Any]:
        res = services.proxy.inspect_call(
            tool=req.tool,
            arguments=req.arguments,
            manifest=req.manifest,
            raw_text=req.raw_text,
            agent_id=req.agent_id,
            session_id=req.session_id,
        )
        await services.ws_hub.broadcast("decision", res)
        if res.get("hitl_item"):
            await services.ws_hub.broadcast("hitl", {"action": "created", "item": res["hitl_item"]})
        return res

    # ==================== EVENTS & METRICS ====================
    @app.get(
        "/api/events",
        summary="List ledger events",
        description="Returns recent security, privacy, HITL, and system-mode events from the SHA-256 ledger with optional filters.",
        tags=["Telemetry"],
    )
    async def list_events(
        limit: int = Query(100, ge=1, le=1000, description="Maximum number of events to return"),
        offset: int = Query(0, ge=0, description="Pagination offset"),
        decision: Optional[str] = Query(None, description="Filter by decision (ALLOW, BLOCK, HITL, APPROVED, DENIED, etc.)"),
        severity: Optional[str] = Query(None, description="Filter by severity (critical, high, medium, low, info, none)"),
        event_type: Optional[str] = Query(None, description="Filter by event type"),
        date: Optional[str] = Query(None, description="Filter by ISO date prefix (YYYY-MM-DD)"),
    ) -> dict[str, Any]:
        events = services.ledger.list_events(
            limit=limit,
            offset=offset,
            decision=decision,
            severity=severity,
            event_type=event_type,
            date_prefix=date,
        )
        return {"events": events, "count": len(events), "limit": limit, "offset": offset}

    @app.get(
        "/api/metrics",
        summary="Get dashboard metrics",
        description="Returns aggregated firewall decision counts, latency averages, SHA-256 chain verification status, ML drift status, HITL counts, and hardware privacy states.",
        tags=["Telemetry"],
    )
    async def get_metrics() -> dict[str, Any]:
        metrics = services.ledger.get_metrics()
        pending_hitl = services.hitl_queue.list_items(status="PENDING", limit=500)
        metrics.update(
            {
                "mode": services.system_state.status(),
                "ml_drift": services.ml_engine.check_drift(),
                "pending_hitl_count": len(pending_hitl),
                "privacy": services.privacy_guard.get_status()["devices"],
                "ws_clients": services.ws_hub.client_count,
            }
        )
        return metrics

    # ==================== LEDGER & FORENSICS ====================
    @app.get(
        "/api/ledger/verify",
        summary="Verify SHA-256 audit chain",
        description="Recomputes and verifies every SHA-256 hash link from GENESIS to the head of the SQLite audit ledger.",
        tags=["Ledger"],
    )
    async def verify_ledger() -> dict[str, Any]:
        return services.ledger.verify_chain()

    @app.get(
        "/api/ledger/entry/{entry_id}",
        summary="Get forensic proof for a ledger entry",
        description="Returns full forensic details for a ledger entry: raw payload, manifest diff, rule matches with span indices, top-5 ML features, and prev/entry/next SHA-256 chain proof.",
        tags=["Forensics"],
    )
    async def get_ledger_entry(entry_id: int) -> dict[str, Any]:
        forensics = services.ledger.get_entry_forensics(entry_id)
        if forensics is None:
            raise HTTPException(status_code=404, detail=f"Ledger entry {entry_id} not found")
        return forensics

    @app.get(
        "/api/ledger/export",
        summary="Export entire SHA-256 audit ledger",
        description="Exports the complete chronological audit ledger in JSON or CSV format.",
        tags=["Forensics"],
    )
    async def export_ledger(
        format: str = Query("json", pattern="^(json|csv)$", description="Export format: json or csv"),
    ) -> Response:
        if format == "csv":
            csv_data = services.ledger.export_csv()
            return PlainTextResponse(
                content=csv_data,
                media_type="text/csv",
                headers={"Content-Disposition": 'attachment; filename="aegismcp02_ledger.csv"'},
            )
        json_data = services.ledger.export_json()
        return Response(
            content=json_data,
            media_type="application/json",
            headers={"Content-Disposition": 'attachment; filename="aegismcp02_ledger.json"'},
        )

    # ==================== PRIVACY GUARD ====================
    @app.get(
        "/api/privacy/active",
        summary="List active camera/mic/screen process holders",
        description="Enumerates running Windows processes currently accessing camera, microphone, or screen-capture APIs using ConsentStore telemetry, psutil, and EnumWindows.",
        tags=["Privacy"],
    )
    async def get_active_privacy() -> dict[str, Any]:
        return services.privacy_guard.get_active_processes()

    @app.get(
        "/api/privacy",
        summary="Get hardware privacy lock states",
        description="Returns current lock/unlock states and enforcement metadata for camera, microphone, and screen.",
        tags=["Privacy"],
    )
    async def get_privacy_status() -> dict[str, Any]:
        return services.privacy_guard.get_status()

    @app.post(
        "/api/privacy/{device}",
        summary="Toggle hardware privacy lock",
        description="Locks or unlocks camera, microphone, or screen guard via Windows ConsentStore winreg and logs the operation to the SHA-256 ledger.",
        tags=["Privacy"],
    )
    async def toggle_privacy(device: str, req: PrivacyToggleRequest) -> dict[str, Any]:
        try:
            record = services.privacy_guard.set_lock(
                device=device,
                locked=req.locked,
                actor=req.actor,
                context_mode=services.system_state.mode,
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        await services.ws_hub.broadcast("privacy", record)
        return record

    # ==================== HITL QUEUE ====================
    @app.get(
        "/api/hitl",
        summary="List HITL approval queue",
        description="Returns pending and recently resolved Human-in-the-Loop tool call requests persisted in SQLite.",
        tags=["HITL"],
    )
    async def list_hitl() -> dict[str, Any]:
        pending = services.hitl_queue.list_items(status="PENDING", limit=200)
        all_items = services.hitl_queue.list_items(limit=100)
        history = [i for i in all_items if i["status"] != "PENDING"]
        return {
            "pending": pending,
            "history": history,
            "ttl_seconds": services.hitl_queue.ttl_seconds,
        }

    async def _handle_hitl_decision(
        hitl_id: str,
        approved: bool,
        request: Request,
        body: Optional[HITLDecisionRequest],
    ) -> dict[str, Any]:
        ip = _client_ip(request)
        allowed, retry_after = services.hitl_rate_limiter.allow(ip)
        if not allowed:
            raise HTTPException(
                status_code=429,
                detail=f"Rate limit exceeded (max 10 req/min). Retry after {retry_after}s.",
                headers={"Retry-After": str(retry_after)},
            )

        existing = services.hitl_queue.get(hitl_id)
        if existing is None:
            raise HTTPException(status_code=404, detail=f"HITL request '{hitl_id}' not found")
        if existing["status"] != "PENDING":
            raise HTTPException(
                status_code=409,
                detail=f"HITL request '{hitl_id}' already resolved as {existing['status']}",
            )

        actor = _actor_label(request)
        reason = body.reason if body else ""
        updated = services.hitl_queue.resolve(
            hitl_id=hitl_id,
            approved=approved,
            resolved_by=actor,
            reason=reason,
            context_mode=services.system_state.mode,
        )
        await services.ws_hub.broadcast(
            "hitl",
            {"action": "resolved", "item": updated},
        )
        return {"status": "ok", "item": updated}

    @app.post(
        "/api/approve/{hitl_id}",
        summary="Approve pending HITL call",
        description="Approves a pending HITL request (rate-limited to 10 req/min per IP), logs to the SHA-256 ledger, and broadcasts over WebSocket.",
        tags=["HITL"],
    )
    async def approve_hitl(
        hitl_id: str,
        request: Request,
        body: Optional[HITLDecisionRequest] = None,
    ) -> dict[str, Any]:
        return await _handle_hitl_decision(hitl_id, True, request, body)

    @app.post(
        "/api/deny/{hitl_id}",
        summary="Deny pending HITL call",
        description="Denies a pending HITL request with an optional reason (rate-limited to 10 req/min per IP), logs to the SHA-256 ledger, and broadcasts over WebSocket.",
        tags=["HITL"],
    )
    async def deny_hitl(
        hitl_id: str,
        request: Request,
        body: Optional[HITLDecisionRequest] = None,
    ) -> dict[str, Any]:
        return await _handle_hitl_decision(hitl_id, False, request, body)

    @app.post(
        "/api/hitl/{hitl_id}/approve",
        summary="Approve pending HITL call (alias)",
        description="Alias for POST /api/approve/{hitl_id}.",
        tags=["HITL"],
    )
    async def approve_hitl_alias(
        hitl_id: str,
        request: Request,
        body: Optional[HITLDecisionRequest] = None,
    ) -> dict[str, Any]:
        return await _handle_hitl_decision(hitl_id, True, request, body)

    @app.post(
        "/api/hitl/{hitl_id}/deny",
        summary="Deny pending HITL call (alias)",
        description="Alias for POST /api/deny/{hitl_id}.",
        tags=["HITL"],
    )
    async def deny_hitl_alias(
        hitl_id: str,
        request: Request,
        body: Optional[HITLDecisionRequest] = None,
    ) -> dict[str, Any]:
        return await _handle_hitl_decision(hitl_id, False, request, body)

    # ==================== SYSTEM MODES ====================
    @app.get(
        "/api/system/mode",
        summary="Get system operating mode",
        description="Returns current global operating mode (NORMAL, SAFE, or LOCKDOWN).",
        tags=["System"],
    )
    async def get_system_mode() -> dict[str, Any]:
        return services.system_state.status()

    @app.post(
        "/api/system/mode",
        summary="Set system operating mode",
        description="Switches global operating mode between NORMAL, SAFE, and LOCKDOWN. LOCKDOWN locks all hardware, auto-denies pending HITL items, and fails closed on all inspections.",
        tags=["System"],
    )
    async def set_system_mode(req: SystemModeRequest, request: Request) -> dict[str, Any]:
        try:
            result = services.system_state.set_mode(
                new_mode=req.mode,
                actor=f"{req.actor}@{_client_ip(request)}",
                ledger=services.ledger,
                privacy_guard=services.privacy_guard,
                hitl_queue=services.hitl_queue,
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

        await services.ws_hub.broadcast("system_mode", result)
        if result["mode"] == "LOCKDOWN":
            await services.ws_hub.broadcast("privacy", {"lockdown": True, "devices": services.privacy_guard.get_status()["devices"]})
        return result

    # ==================== POLICY & SETTINGS & QR ====================
    @app.get(
        "/api/policy",
        summary="Get active security policy and rules summary",
        description="Returns active policy.yaml configuration, loaded YAML detection rules metadata, and fusion weights.",
        tags=["Settings"],
    )
    async def get_policy() -> dict[str, Any]:
        return {
            "policy": services.policy_engine.policy,
            "fusion": config_manager.fusion_config,
            "rules_count": len(services.rule_engine.rules),
            "rules": [
                {
                    "id": r["id"],
                    "name": r["name"],
                    "category": r["category"],
                    "severity": r["severity"],
                    "weight": r["weight"],
                    "description": r.get("description", ""),
                }
                for r in services.rule_engine.rules
            ],
        }

    @app.post(
        "/api/policy/reload",
        summary="Hot-reload policy, rules, and config",
        description="Reloads policy.yaml, rules.yaml, config.yaml, and fusion settings from disk without restarting the server.",
        tags=["Settings"],
    )
    async def reload_policy() -> dict[str, Any]:
        config_manager.reload()
        services.policy_engine.reload()
        services.rule_engine.reload()
        services.fusion_engine.reload()
        services.ml_engine.reload()
        return {
            "status": "reloaded",
            "rules_count": len(services.rule_engine.rules),
            "fusion": config_manager.fusion_config,
        }

    def _is_trusted_token_viewer(request: Request) -> bool:
        ip = _client_ip(request)
        provided = request.headers.get("X-Aegis-Token", "")
        if ip in ("127.0.0.1", "::1", "localhost", "testclient"):
            return True
        return bool(provided and provided == config_manager.lan_token)

    @app.get(
        "/api/settings",
        summary="Get system settings, LAN QR metadata, and ML model card",
        description="Returns LAN connection details, ML model card metrics, and fusion settings (token visible only to localhost or authenticated clients).",
        tags=["Settings"],
    )
    async def get_settings(request: Request) -> dict[str, Any]:
        if not services.qr_info:
            services.qr_info = generate_lan_qr()
        trusted = _is_trusted_token_viewer(request)
        qr_payload = dict(services.qr_info)
        if not trusted:
            qr_payload["lan_url"] = f"http://{qr_payload.get('lan_ip')}:{qr_payload.get('port')}/"
            qr_payload["local_url"] = f"http://127.0.0.1:{qr_payload.get('port')}/"
        return {
            "app_name": config_manager.app_name,
            "version": config_manager.version,
            "lan_token": config_manager.lan_token if trusted else "***hidden-on-lan***",
            "qr": qr_payload,
            "fusion": config_manager.fusion_config,
            "hitl": config_manager.hitl_config,
            "model_card": services.ml_engine.model_card,
            "ml_drift": services.ml_engine.check_drift(),
        }

    @app.post(
        "/api/settings/token/regenerate",
        summary="Regenerate LAN authentication token and QR code",
        description="Generates a new random X-Aegis-Token, persists it, and regenerates the LAN pairing QR PNG.",
        tags=["Settings"],
    )
    async def regenerate_token() -> dict[str, Any]:
        new_token = config_manager.regenerate_lan_token()
        services.qr_info = generate_lan_qr(token=new_token)
        return {"lan_token": new_token, "qr": services.qr_info}

    @app.get(
        "/api/qr",
        summary="Get LAN QR pairing details",
        description="Returns the LAN dashboard URL and QR image path.",
        tags=["Settings"],
    )
    async def get_qr_info(request: Request) -> dict[str, Any]:
        if not services.qr_info:
            services.qr_info = generate_lan_qr()
        qr_payload = dict(services.qr_info)
        if not _is_trusted_token_viewer(request):
            qr_payload["lan_url"] = f"http://{qr_payload.get('lan_ip')}:{qr_payload.get('port')}/"
            qr_payload["local_url"] = f"http://127.0.0.1:{qr_payload.get('port')}/"
        return qr_payload

    @app.get(
        "/qr.png",
        summary="Serve LAN pairing QR image",
        description="Serves the generated QR code PNG for scanning from a mobile phone on the same Wi-Fi LAN.",
        tags=["Settings"],
    )
    async def serve_qr_png() -> Response:
        candidates = [
            FRONTEND_DIR / "qr.png",
            RUNTIME_DIR / "data" / "qr.png",
        ]
        for p in candidates:
            if p.exists():
                return FileResponse(str(p), media_type="image/png")
        info = generate_lan_qr()
        services.qr_info = info
        return FileResponse(info["qr_path"], media_type="image/png")

    # ==================== WEBSOCKET TELEMETRY ====================
    @app.websocket("/ws/telemetry")
    async def ws_telemetry(websocket: WebSocket) -> None:
        await services.ws_hub.connect(websocket)
        try:
            await websocket.send_json(
                {
                    "type": "connected",
                    "ts": services.system_state.status()["last_changed"],
                    "data": {
                        "mode": services.system_state.mode,
                        "metrics": services.ledger.get_metrics(),
                    },
                }
            )
            while True:
                # Keepalive / ignore client pings
                await websocket.receive_text()
        except WebSocketDisconnect:
            await services.ws_hub.disconnect(websocket)
        except Exception:
            await services.ws_hub.disconnect(websocket)

    # ==================== FRONTEND STATIC ====================
    if FRONTEND_DIR.exists():
        css_dir = FRONTEND_DIR / "css"
        js_dir = FRONTEND_DIR / "js"
        if css_dir.exists():
            app.mount("/css", StaticFiles(directory=str(css_dir)), name="css")
        if js_dir.exists():
            app.mount("/js", StaticFiles(directory=str(js_dir)), name="js")

    @app.get("/favicon.ico", include_in_schema=False)
    async def favicon() -> Response:
        ico = FRONTEND_DIR.parent / "aegismcp02.ico"
        if ico.exists():
            return FileResponse(str(ico), media_type="image/x-icon")
        return Response(status_code=204)

    @app.get("/", include_in_schema=False)
    async def index() -> Response:
        idx = FRONTEND_DIR / "index.html"
        if idx.exists():
            return FileResponse(str(idx))
        return JSONResponse({"app": "AegisMCP02", "status": "frontend not yet built"})

    return app


app = create_app()
