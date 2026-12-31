"""FastAPI application providing the HTTP authorization gateway for AI agents."""

from datetime import datetime, timezone
from decimal import Decimal
import hmac
import json
import os
import re
from typing import Any, Dict, Optional

from fastapi import FastAPI, Header, HTTPException, Request, status
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from agentaction_gateway.audit import AuditStore
from agentaction_gateway.config import GatewayConfig, LicenseConfig
from agentaction_gateway.events import emit_decision_event
from agentaction_gateway.money import format_canonical_money
from agentaction_gateway.policy import PolicyEngine
from agentaction_gateway.schemas import (
    AuditRecord,
    AuthorizeRequest,
    AuthorizeResponse,
    HealthResponse,
)

GATEWAY_VERSION = "1.1.0"
MAX_REQUEST_BODY_BYTES = 65_536
_SENSITIVE_KEY_PARTS = (
    "api_key",
    "token",
    "secret",
    "password",
    "authorization",
    "private_key",
    "license_key",
    "cookie",
)
_QUOTED_VALUE_RE = re.compile(r"'[^']*'")


def _redact_metadata(obj: Any) -> Any:
    """Recursively redact sensitive metadata values before audit logging."""
    if isinstance(obj, dict):
        redacted: Dict[str, Any] = {}
        for key, value in obj.items():
            key_lower = str(key).lower()
            if any(part in key_lower for part in _SENSITIVE_KEY_PARTS):
                redacted[key] = "[REDACTED]"
            else:
                redacted[key] = _redact_metadata(value)
        return redacted
    if isinstance(obj, list):
        return [_redact_metadata(item) for item in obj]
    return obj


class _BodySizeLimitMiddleware:
    """Pure ASGI middleware enforcing a strict request body byte limit (HTTP 413)."""

    def __init__(self, app: Any, max_bytes: int = MAX_REQUEST_BODY_BYTES) -> None:
        self.app = app
        self.max_bytes = max_bytes

    async def __call__(self, scope: Dict[str, Any], receive: Any, send: Any) -> None:
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return

        headers = {k.lower(): v for k, v in scope.get("headers", [])}
        cl_raw = headers.get(b"content-length")
        if cl_raw is not None:
            try:
                if int(cl_raw) > self.max_bytes:
                    resp = JSONResponse(
                        status_code=413,
                        content={"error": f"Request body exceeds maximum allowed size of {self.max_bytes} bytes."},
                    )
                    await resp(scope, receive, send)
                    return
            except ValueError:
                resp = JSONResponse(status_code=400, content={"error": "Invalid Content-Length header."})
                await resp(scope, receive, send)
                return

        if scope.get("method") in ("POST", "PUT", "PATCH"):
            chunks = []
            total = 0
            while True:
                message = await receive()
                if message["type"] != "http.request":
                    break
                chunk = message.get("body", b"")
                total += len(chunk)
                if total > self.max_bytes:
                    resp = JSONResponse(
                        status_code=413,
                        content={"error": f"Request body exceeds maximum allowed size of {self.max_bytes} bytes."},
                    )
                    await resp(scope, receive, send)
                    return
                chunks.append(chunk)
                if not message.get("more_body", False):
                    break

            full_body = b"".join(chunks)
            sent = False

            async def _replay_receive() -> Dict[str, Any]:
                nonlocal sent
                if not sent:
                    sent = True
                    return {"type": "http.request", "body": full_body, "more_body": False}
                return {"type": "http.disconnect"}

            await self.app(scope, _replay_receive, send)
            return

        await self.app(scope, receive, send)


def create_app(
    config: GatewayConfig,
    audit_store: Optional[AuditStore] = None,
    allow_isolated_simulation: bool = False,
) -> FastAPI:
    """
    Construct and configure the AgentAction Gateway FastAPI application.
    
    Security Controls:
    - Loopback binding by default.
    - Explicit CORS origin whitelist (no wildcards).
    - Hardened error handling preventing stack trace leaks.
    - Synchronous transactional persistence of all decisions before responding.
    """
    if audit_store is None:
        audit_store = AuditStore(config.storage.resolved_path)

    license_cfg = config.license
    # If YAML does not already specify a verified commercial key, check SQLite license_state
    # so `agentaction license activate <key>` takes effect on Community or empty configs too.
    if license_cfg.verified_payload is None:
        local_lic = audit_store.get_license_state()
        if local_lic and local_lic.get("license_key"):
            candidate = LicenseConfig(
                license_key=local_lic["license_key"],
                tier=local_lic.get("tier", "business"),
                max_agents=local_lic.get("max_agents", 15),
            )
            if candidate.verified_payload is not None:
                license_cfg = candidate

    policy_engine = PolicyEngine(
        config=config.policy,
        spend_provider=audit_store,
        agent_provider=audit_store,
        license_config=license_cfg,
        simulation_mode=allow_isolated_simulation,
    )

    app = FastAPI(
        title="AgentAction Gateway",
        description="Local policy enforcement point and audit store for autonomous AI agents.",
        version=GATEWAY_VERSION,
        docs_url=None,  # Disabled by default in production; terminal-first architecture
        redoc_url=None,
    )

    # Attach shared dependencies to app state
    app.state.config = config
    app.state.audit_store = audit_store
    app.state.policy_engine = policy_engine

    # Restrictive CORS configuration
    app.add_middleware(
        CORSMiddleware,
        allow_origins=config.gateway.cors_origins,
        allow_credentials=True,
        allow_methods=["GET", "POST", "OPTIONS"],
        allow_headers=["Content-Type", "Authorization"],
    )
    app.add_middleware(_BodySizeLimitMiddleware, max_bytes=MAX_REQUEST_BODY_BYTES)

    # Hardened error handlers: prevent tracebacks and raw inputs from leaking in API responses
    @app.exception_handler(RequestValidationError)
    async def validation_exception_handler(request: Request, exc: RequestValidationError) -> JSONResponse:
        errors = []
        for err in exc.errors():
            loc = " -> ".join(str(p) for p in err.get("loc", []))
            msg = str(err.get("msg", "Invalid value"))
            # Strip quoted offending input fragments so secrets never echo back
            sanitized_msg = _QUOTED_VALUE_RE.sub("'[REDACTED]'", msg)
            errors.append(f"{loc}: {sanitized_msg}")
        return JSONResponse(
            status_code=422,
            content={
                "error": "Malformed or invalid request payload",
                "details": errors,
            },
        )

    @app.exception_handler(HTTPException)
    async def http_exception_handler(request: Request, exc: HTTPException) -> JSONResponse:
        return JSONResponse(
            status_code=exc.status_code,
            content={"error": exc.detail},
        )

    @app.exception_handler(Exception)
    async def generic_exception_handler(request: Request, exc: Exception) -> JSONResponse:
        # Sanitize internal errors; never leak stack traces
        return JSONResponse(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            content={"error": "An internal error occurred during policy evaluation."},
        )

    @app.get("/health", response_model=HealthResponse, tags=["Operational"])
    async def health_check() -> HealthResponse:
        """Health check endpoint for liveness and database connectivity."""
        db_healthy = app.state.audit_store.check_health()
        return HealthResponse(
            status="ok" if db_healthy else "degraded",
            version=GATEWAY_VERSION,
            database_ok=db_healthy,
        )

    @app.post(
        "/v1/authorize",
        response_model=AuthorizeResponse,
        status_code=status.HTTP_200_OK,
        tags=["Authorization"],
    )
    async def authorize_action(
        payload: AuthorizeRequest,
        authorization: Optional[str] = Header(default=None, alias="authorization"),
    ) -> AuthorizeResponse:
        """
        Authorize or block an action requested by an autonomous AI agent.
        
        Evaluates policies deterministically and commits an append-only audit record
        to SQLite before returning the decision to the calling agent.
        """
        expected_token = (config.gateway.api_token or os.getenv("AGENTACTION_API_TOKEN") or "").strip()
        if expected_token:
            supplied_token = ""
            if authorization:
                parts = authorization.strip().split(" ", 1)
                if len(parts) == 2 and parts[0].lower() == "bearer":
                    supplied_token = parts[1].strip()
            if not supplied_token or not hmac.compare_digest(supplied_token, expected_token):
                raise HTTPException(
                    status_code=status.HTTP_401_UNAUTHORIZED,
                    detail="Unauthorized: Missing or invalid Bearer API token.",
                )

        now_utc = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
        redacted_meta = _redact_metadata(payload.metadata) if payload.metadata else None
        metadata_json = json.dumps(redacted_meta) if redacted_meta else None
        base_engine: PolicyEngine = app.state.policy_engine

        # Evaluate policy and persist audit record atomically in one BEGIN IMMEDIATE transaction
        def _eval_with_tx(tx_provider) -> AuditRecord:
            tx_engine = PolicyEngine(
                config=base_engine.config,
                spend_provider=tx_provider,
                agent_provider=tx_provider,
                license_config=base_engine.license_config,
                simulation_mode=base_engine.simulation_mode,
                monthly_action_provider=base_engine.monthly_action_provider,
            )
            result = tx_engine.evaluate(
                agent_id=payload.agent_id,
                action=payload.action,
                raw_amount=payload.amount,
                raw_currency=payload.currency,
                timestamp=now_utc,
            )
            amount_str = format_canonical_money(result.amount)
            return AuditRecord(
                timestamp=result.timestamp,
                agent_id=payload.agent_id,
                action=payload.action,
                amount=amount_str,
                currency=result.currency,
                decision=result.decision,
                reason=result.reason,
                metadata=metadata_json,
            )

        persisted_record = app.state.audit_store.evaluate_and_append(_eval_with_tx)

        # Broadcast event to active terminal monitor
        emit_decision_event(persisted_record)

        return AuthorizeResponse(
            decision=persisted_record.decision,
            reason=persisted_record.reason,
            agent_id=persisted_record.agent_id,
            action=persisted_record.action,
            amount=persisted_record.amount,
            currency=persisted_record.currency,
            timestamp=persisted_record.timestamp,
        )

    return app
