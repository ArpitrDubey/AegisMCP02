"""Authentication middleware (X-Aegis-Token) and per-IP rate limiting."""

from __future__ import annotations

import hmac
import threading
import time
from collections import defaultdict, deque

from fastapi import Request
from fastapi.responses import JSONResponse
from starlette.middleware.base import BaseHTTPMiddleware

from backend.config import config_manager

MUTATING_METHODS = {"POST", "PUT", "DELETE", "PATCH"}


class TokenAuthMiddleware(BaseHTTPMiddleware):
    """Requires X-Aegis-Token header on all mutating HTTP requests (POST/PUT/DELETE/PATCH)."""

    async def dispatch(self, request: Request, call_next):
        if request.method.upper() in MUTATING_METHODS:
            provided = request.headers.get("X-Aegis-Token", "")
            expected = config_manager.lan_token
            if not provided or not hmac.compare_digest(provided, expected):
                return JSONResponse(
                    status_code=401,
                    content={"detail": "Unauthorized: missing or invalid X-Aegis-Token header"},
                )
        return await call_next(request)


class SlidingWindowRateLimiter:
    """In-memory per-IP sliding window rate limiter for sensitive HITL endpoints."""

    def __init__(self, max_requests: int = 10, window_seconds: int = 60) -> None:
        self.max_requests = max_requests
        self.window_seconds = window_seconds
        self._hits: dict[str, deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()

    def allow(self, client_ip: str) -> tuple[bool, int]:
        now = time.time()
        cutoff = now - self.window_seconds
        with self._lock:
            q = self._hits[client_ip]
            while q and q[0] <= cutoff:
                q.popleft()
            if len(q) >= self.max_requests:
                retry_after = max(1, int(self.window_seconds - (now - q[0])))
                return False, retry_after
            q.append(now)
            return True, 0
