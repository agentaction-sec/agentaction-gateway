"""Security, tracing, size-limiting, and audit middleware components."""

import time
from datetime import datetime, timezone
from uuid import uuid4

from fastapi import Request, Response
from fastapi.responses import JSONResponse
from starlette.middleware.base import BaseHTTPMiddleware, RequestResponseEndpoint

from audit import compute_sha256_hash
from config import Settings
from logging_setup import get_logger, request_id_ctx

logger = get_logger(__name__)


class RequestIdMiddleware(BaseHTTPMiddleware):
    """Assigns or propagates an immutable X-Request-ID for every incoming request."""

    async def dispatch(self, request: Request, call_next: RequestResponseEndpoint) -> Response:
        req_id = request.headers.get("X-Request-ID")
        if not req_id or len(req_id) > 128:
            req_id = str(uuid4())

        token = request_id_ctx.set(req_id)
        request.state.request_id = req_id

        try:
            response = await call_next(request)
            response.headers["X-Request-ID"] = req_id
            return response
        finally:
            request_id_ctx.reset(token)


class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    """Injects defensive HTTP security headers into every outbound response."""

    async def dispatch(self, request: Request, call_next: RequestResponseEndpoint) -> Response:
        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Strict-Transport-Security"] = "max-age=63072000; includeSubDomains"
        response.headers["Content-Security-Policy"] = "default-src 'none'"
        response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, max-age=0"
        response.headers["Pragma"] = "no-cache"
        response.headers["Referrer-Policy"] = "no-referrer"
        return response


class BodySizeLimitMiddleware(BaseHTTPMiddleware):
    """Enforces strict body size constraints before processing payloads."""

    def __init__(self, app, max_body_bytes: int = 1_048_576) -> None:
        super().__init__(app)
        self.max_body_bytes = max_body_bytes

    async def dispatch(self, request: Request, call_next: RequestResponseEndpoint) -> Response:
        content_length_header = request.headers.get("Content-Length")
        if content_length_header:
            try:
                content_length = int(content_length_header)
                if content_length > self.max_body_bytes:
                    req_id = getattr(request.state, "request_id", str(uuid4()))
                    return JSONResponse(
                        status_code=413,
                        content={
                            "error": {
                                "code": "payload_too_large",
                                "message": f"Request body exceeds maximum size of {self.max_body_bytes} bytes.",
                                "request_id": req_id,
                                "timestamp": datetime.now(timezone.utc).isoformat(),
                            }
                        },
                    )
            except ValueError:
                pass

        return await call_next(request)


class StructuredAccessLoggingMiddleware(BaseHTTPMiddleware):
    """Emits structured audit access logs without leaking sensitive headers or payload contents."""

    async def dispatch(self, request: Request, call_next: RequestResponseEndpoint) -> Response:
        start_time = time.monotonic()
        req_id = getattr(request.state, "request_id", "unknown")

        client_host = request.client.host if request.client else "unknown"
        user_agent = request.headers.get("user-agent", "unknown")

        client_ip_hash = compute_sha256_hash(client_host)
        user_agent_hash = compute_sha256_hash(user_agent)

        response = await call_next(request)
        elapsed_ms = (time.monotonic() - start_time) * 1000.0

        logger.info(
            "HTTP request completed",
            extra_fields={
                "request_id": req_id,
                "method": request.method,
                "path": request.url.path,
                "status_code": response.status_code,
                "duration_ms": round(elapsed_ms, 2),
                "client_ip_hash": client_ip_hash,
                "user_agent_hash": user_agent_hash,
            },
        )
        return response
