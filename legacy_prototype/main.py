"""AgentAction Gateway - Enterprise Runtime Policy Enforcement Point (PEP)."""

import hashlib
import time
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from typing import Annotated, Any, Dict
from uuid import uuid4

import jwt
from fastapi import Depends, FastAPI, HTTPException, Request, status
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from pydantic import ValidationError

from audit import AuditSink, LocalFileAuditSink, compute_sha256_hash
from config import Settings
from dependencies import (
    get_audit_sink,
    get_key_provider,
    get_policy_engine,
    get_rate_limiter,
    get_replay_store,
    get_request_id,
    get_security_manager,
    get_settings,
    get_tenant_context,
    require_policy_scope,
    set_dependencies,
)
from exceptions import (
    AuditSinkError,
    AuthenticationError,
    GatewayException,
    KeyProviderError,
    PayloadTooLargeError,
    PolicyDeniedError,
    RateLimitError,
    ReplayDetectedError,
    TenantIsolationError,
)
from fingerprinting import compute_action_fingerprint
from keys import KeyProvider, LocalFileKeyProvider
from logging_setup import get_logger, setup_logging
from middleware import (
    BodySizeLimitMiddleware,
    RequestIdMiddleware,
    SecurityHeadersMiddleware,
    StructuredAccessLoggingMiddleware,
)
from policy import PolicyEngine
from rate_limit import InMemoryTokenBucketRateLimiter, RateLimiter
from replay import InMemoryReplayStore, ReplayStore
from schemas import (
    ActionType,
    AgentActionRequest,
    ApprovedActionResponse,
    HealthResponse,
    PolicyMetadataResponse,
    VerifyActionTokenRequest,
    VerifyActionTokenResponse,
    AuditEvent,
)
from security import SecurityManager, TenantContext

APP_VERSION = "1.0.0"
APP_NAME = "AgentAction Gateway"
STARTUP_TIME = time.monotonic()

logger = get_logger(__name__)


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Application startup and graceful shutdown lifecycle management."""
    global STARTUP_TIME
    STARTUP_TIME = time.monotonic()

    settings = get_settings()
    setup_logging(settings.log_level)
    logger.info("Initializing AgentAction Gateway", extra_fields={"environment": settings.environment})

    # Validate essential runtime paths
    settings.validate_runtime_paths()

    # Instantiate singletons
    key_provider = LocalFileKeyProvider(settings.key_dir)
    replay_store = InMemoryReplayStore()
    rate_limiter = InMemoryTokenBucketRateLimiter(
        rps=settings.rate_limit_rps,
        burst=settings.rate_limit_burst,
    )
    audit_sink = LocalFileAuditSink(settings.audit_dir)
    policy_engine = PolicyEngine(settings)
    security_manager = SecurityManager(settings, key_provider)

    set_dependencies(
        key_provider=key_provider,
        replay_store=replay_store,
        rate_limiter=rate_limiter,
        audit_sink=audit_sink,
        policy_engine=policy_engine,
        security_manager=security_manager,
    )

    logger.info(
        "AgentAction Gateway started successfully",
        extra_fields={"policy_version": settings.policy_version},
    )
    yield

    logger.info("Shutting down AgentAction Gateway")
    await replay_store.clear()
    await rate_limiter.clear()


app = FastAPI(
    title=APP_NAME,
    version=APP_VERSION,
    lifespan=lifespan,
    docs_url=None,  # Disabled by default for hardened security posture
    redoc_url=None,
    openapi_url=None,
)

# ---------------------------------------------------------------------------
# Middleware Registration (Order: innermost executed first on response)
# ---------------------------------------------------------------------------
settings = get_settings()

app.add_middleware(SecurityHeadersMiddleware)
app.add_middleware(StructuredAccessLoggingMiddleware)
app.add_middleware(BodySizeLimitMiddleware, max_body_bytes=settings.max_body_bytes)
app.add_middleware(RequestIdMiddleware)

if settings.allowed_origins:
    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.allowed_origins,
        allow_credentials=True,
        allow_methods=["GET", "POST", "OPTIONS"],
        allow_headers=["*"],
    )


# ---------------------------------------------------------------------------
# Global Exception Handlers
# ---------------------------------------------------------------------------
@app.exception_handler(PolicyDeniedError)
async def policy_denied_exception_handler(request: Request, exc: PolicyDeniedError) -> JSONResponse:
    """Format HTTP 403 policy denial response matching exact schema requirements."""
    req_id = exc.request_id or getattr(request.state, "request_id", str(uuid4()))
    return JSONResponse(
        status_code=403,
        content={
            "error": {
                "code": exc.code,
                "message": exc.message,
                "policy_rule_id": exc.policy_rule_id,
                "policy_version": exc.policy_version,
                "action_type": exc.action_type,
                "agent_id": exc.agent_id,
                "tenant_id": exc.tenant_id,
                "request_id": req_id,
            }
        },
    )


@app.exception_handler(AuthenticationError)
async def authentication_exception_handler(request: Request, exc: AuthenticationError) -> JSONResponse:
    req_id = getattr(request.state, "request_id", str(uuid4()))
    return JSONResponse(
        status_code=401,
        content={
            "error": {
                "code": exc.code,
                "message": exc.message,
                "request_id": req_id,
                "timestamp": datetime.now(timezone.utc).isoformat(),
            }
        },
    )


@app.exception_handler(TenantIsolationError)
async def tenant_isolation_exception_handler(request: Request, exc: TenantIsolationError) -> JSONResponse:
    req_id = getattr(request.state, "request_id", str(uuid4()))
    return JSONResponse(
        status_code=403,
        content={
            "error": {
                "code": exc.code,
                "message": exc.message,
                "request_id": req_id,
                "timestamp": datetime.now(timezone.utc).isoformat(),
            }
        },
    )


@app.exception_handler(ReplayDetectedError)
async def replay_detected_exception_handler(request: Request, exc: ReplayDetectedError) -> JSONResponse:
    req_id = getattr(request.state, "request_id", str(uuid4()))
    return JSONResponse(
        status_code=403,
        content={
            "error": {
                "code": exc.code,
                "message": exc.message,
                "request_id": req_id,
                "timestamp": datetime.now(timezone.utc).isoformat(),
            }
        },
    )


@app.exception_handler(RateLimitError)
async def rate_limit_exception_handler(request: Request, exc: RateLimitError) -> JSONResponse:
    req_id = getattr(request.state, "request_id", str(uuid4()))
    return JSONResponse(
        status_code=429,
        content={
            "error": {
                "code": exc.code,
                "message": exc.message,
                "request_id": req_id,
                "timestamp": datetime.now(timezone.utc).isoformat(),
            }
        },
    )


@app.exception_handler(PayloadTooLargeError)
async def payload_size_exception_handler(request: Request, exc: PayloadTooLargeError) -> JSONResponse:
    req_id = getattr(request.state, "request_id", str(uuid4()))
    return JSONResponse(
        status_code=413,
        content={
            "error": {
                "code": exc.code,
                "message": exc.message,
                "request_id": req_id,
                "timestamp": datetime.now(timezone.utc).isoformat(),
            }
        },
    )


@app.exception_handler(AuditSinkError)
@app.exception_handler(KeyProviderError)
async def infrastructure_exception_handler(request: Request, exc: GatewayException) -> JSONResponse:
    req_id = getattr(request.state, "request_id", str(uuid4()))
    return JSONResponse(
        status_code=exc.status_code,
        content={
            "error": {
                "code": exc.code,
                "message": exc.message,
                "request_id": req_id,
                "timestamp": datetime.now(timezone.utc).isoformat(),
            }
        },
    )


@app.exception_handler(RequestValidationError)
@app.exception_handler(ValidationError)
async def validation_exception_handler(request: Request, exc: Exception) -> JSONResponse:
    req_id = getattr(request.state, "request_id", str(uuid4()))
    message = "Request validation failed"
    if isinstance(exc, (RequestValidationError, ValidationError)):
        errors = exc.errors()
        if errors:
            first_err = errors[0]
            loc = " -> ".join(str(item) for item in first_err.get("loc", []))
            msg = first_err.get("msg", "")
            message = f"Validation failed at '{loc}': {msg}"

    return JSONResponse(
        status_code=422,
        content={
            "error": {
                "code": "validation_error",
                "message": message,
                "request_id": req_id,
                "timestamp": datetime.now(timezone.utc).isoformat(),
            }
        },
    )


@app.exception_handler(jwt.PyJWTError)
async def jwt_generic_exception_handler(request: Request, exc: jwt.PyJWTError) -> JSONResponse:
    req_id = getattr(request.state, "request_id", str(uuid4()))
    return JSONResponse(
        status_code=401,
        content={
            "error": {
                "code": "invalid_token",
                "message": f"JWT processing error: {str(exc)}",
                "request_id": req_id,
                "timestamp": datetime.now(timezone.utc).isoformat(),
            }
        },
    )


@app.exception_handler(Exception)
async def generic_unhandled_exception_handler(request: Request, exc: Exception) -> JSONResponse:
    req_id = getattr(request.state, "request_id", str(uuid4()))
    logger.exception(
        "Unhandled exception caught in global exception handler",
        extra_fields={"request_id": req_id, "error": str(exc)},
    )
    return JSONResponse(
        status_code=500,
        content={
            "error": {
                "code": "internal_error",
                "message": "An unexpected internal server error occurred.",
                "request_id": req_id,
                "timestamp": datetime.now(timezone.utc).isoformat(),
            }
        },
    )


# ---------------------------------------------------------------------------
# API Route Handlers
# ---------------------------------------------------------------------------
@app.get(
    "/healthz",
    response_model=HealthResponse,
    status_code=status.HTTP_200_OK,
    summary="Health check endpoint",
)
async def healthz(
    settings: Annotated[Settings, Depends(get_settings)],
) -> HealthResponse:
    """Return health status, service version, uptime, and active policy version."""
    uptime = time.monotonic() - STARTUP_TIME
    return HealthResponse(
        service=APP_NAME,
        version=APP_VERSION,
        status="healthy",
        uptime_seconds=round(uptime, 2),
        policy_version=settings.policy_version,
    )


@app.get(
    "/readyz",
    status_code=status.HTTP_200_OK,
    summary="Readiness probe endpoint",
)
async def readyz(
    settings: Annotated[Settings, Depends(get_settings)],
    audit_sink: Annotated[AuditSink, Depends(get_audit_sink)],
) -> Dict[str, str]:
    """Verify runtime dependencies, key store accessibility, and audit persistence readiness."""
    try:
        settings.validate_runtime_paths()
        return {"status": "ready"}
    except Exception as exc:
        logger.error("Readiness check failed", extra_fields={"error": str(exc)})
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Service dependencies not ready",
        )


@app.post(
    "/v1/agent-actions/authorize",
    response_model=ApprovedActionResponse,
    status_code=status.HTTP_200_OK,
    summary="Intercept, evaluate policy, sign approved action, and write audit trail",
)
async def authorize_action(
    request: Request,
    action_request: AgentActionRequest,
    tenant_context: Annotated[TenantContext, Depends(get_tenant_context)],
    settings: Annotated[Settings, Depends(get_settings)],
    policy_engine: Annotated[PolicyEngine, Depends(get_policy_engine)],
    security_manager: Annotated[SecurityManager, Depends(get_security_manager)],
    key_provider: Annotated[KeyProvider, Depends(get_key_provider)],
    audit_sink: Annotated[AuditSink, Depends(get_audit_sink)],
    replay_store: Annotated[ReplayStore, Depends(get_replay_store)],
) -> ApprovedActionResponse:
    """
    Main PEP entrypoint:
    1. Authenticates caller & verifies tenant isolation
    2. Strictly validates inbound payload schema
    3. Normalizes payload & computes canonical SHA-256 fingerprint
    4. Evaluates deterministic policy rules
    5. Deduplicates idempotency key against replay window
    6. If denied: writes audit event and returns HTTP 403 Forbidden
    7. If approved: signs action token, writes immutable audit event, returns HTTP 200 OK
    """
    req_id = get_request_id(request)
    client_host = request.client.host if request.client else "unknown"
    user_agent = request.headers.get("user-agent", "unknown")
    client_ip_hash = compute_sha256_hash(client_host)
    user_agent_hash = compute_sha256_hash(user_agent)

    # Compute idempotency key hash
    idempotency_hash = hashlib.sha256(action_request.idempotency_key.encode("utf-8")).hexdigest()

    # Compute canonical action fingerprint
    action_fingerprint = compute_action_fingerprint(
        tenant_id=tenant_context.tenant_id,
        agent_id=action_request.agent_id,
        action_type=action_request.action_type.value,
        destination_api=action_request.destination_api,
        idempotency_key=action_request.idempotency_key,
        amount=action_request.amount,
        currency=action_request.currency,
        metadata=action_request.metadata,
    )

    # Step 4: Evaluate deterministic policy rules
    policy_decision = policy_engine.evaluate(action_request, tenant_context)

    # Retrieve tenant-scoped signing credentials
    key_id = await key_provider.get_key_id(tenant_context.tenant_id)
    audit_signing_key = await key_provider.get_audit_signing_key(tenant_context.tenant_id)

    raw_body = await request.body()
    payload_size_bytes = len(raw_body)

    # Step 5: If initial policy rules denied the action
    if policy_decision.decision == "denied":
        denial_code = "policy_denied"
        if policy_decision.policy_rule_id == "AGENT_ACTION_MAX_WALLET_SPEND_100":
            denial_code = "wallet_spend_limit_exceeded"
        elif policy_decision.policy_rule_id == "AGENT_ACTION_SCOPE_REQUIREMENT":
            denial_code = "insufficient_scope"
        elif policy_decision.policy_rule_id == "AGENT_ACTION_DESTINATION_ALLOWLIST":
            denial_code = "destination_not_allowed"
        elif policy_decision.policy_rule_id == "AGENT_ACTION_DESTINATION_TENANT_ISOLATION":
            denial_code = "cross_tenant_destination_denied"
        elif policy_decision.policy_rule_id == "AGENT_ACTION_TIMESTAMP_WINDOW":
            denial_code = "timestamp_out_of_bounds"
        elif policy_decision.policy_rule_id == "AGENT_ACTION_AGENT_IDENTITY_MATCH":
            denial_code = "agent_identity_mismatch"

        # Emit immutable audit event for denied action
        denied_event = AuditEvent(
            audit_id=uuid4(),
            request_id=req_id,
            occurred_at=datetime.now(timezone.utc),
            tenant_id=tenant_context.tenant_id,
            agent_id=tenant_context.agent_id,
            subject=tenant_context.subject,
            action_type=action_request.action_type.value,
            destination_api=action_request.destination_api,
            idempotency_key_hash=idempotency_hash,
            action_fingerprint=action_fingerprint,
            policy_version=policy_engine.policy_version,
            policy_rule_ids_evaluated=policy_decision.rules_evaluated,
            policy_decision="denied",
            denial_reason=policy_decision.reason,
            denial_code=denial_code,
            authenticated=True,
            token_id=tenant_context.token_id,
            approval_token_id=None,
            signature_algorithm="RS256",
            key_id=key_id,
            payload_size_bytes=payload_size_bytes,
            client_ip_hash=client_ip_hash,
            user_agent_hash=user_agent_hash,
        )
        await audit_sink.record_event(denied_event, audit_signing_key)

        raise PolicyDeniedError(
            message=policy_decision.reason or "Policy denial",
            code=denial_code,
            policy_rule_id=policy_decision.policy_rule_id or "UNKNOWN_RULE",
            policy_version=policy_engine.policy_version,
            action_type=action_request.action_type.value,
            agent_id=tenant_context.agent_id,
            tenant_id=tenant_context.tenant_id,
            request_id=req_id,
        )

    # Step 6: Enforce replay protection for idempotency key
    is_fresh = await replay_store.check_and_record_idempotency_key(
        tenant_id=tenant_context.tenant_id,
        agent_id=tenant_context.agent_id,
        idempotency_key=action_request.idempotency_key,
        window_seconds=settings.replay_window_seconds,
    )
    if not is_fresh:
        replay_event = AuditEvent(
            audit_id=uuid4(),
            request_id=req_id,
            occurred_at=datetime.now(timezone.utc),
            tenant_id=tenant_context.tenant_id,
            agent_id=tenant_context.agent_id,
            subject=tenant_context.subject,
            action_type=action_request.action_type.value,
            destination_api=action_request.destination_api,
            idempotency_key_hash=idempotency_hash,
            action_fingerprint=action_fingerprint,
            policy_version=policy_engine.policy_version,
            policy_rule_ids_evaluated=policy_decision.rules_evaluated + ["AGENT_ACTION_IDEMPOTENCY_REPLAY"],
            policy_decision="denied",
            denial_reason="Duplicate idempotency key submitted within sliding replay window.",
            denial_code="replay_detected",
            authenticated=True,
            token_id=tenant_context.token_id,
            approval_token_id=None,
            signature_algorithm="RS256",
            key_id=key_id,
            payload_size_bytes=payload_size_bytes,
            client_ip_hash=client_ip_hash,
            user_agent_hash=user_agent_hash,
        )
        await audit_sink.record_event(replay_event, audit_signing_key)
        raise ReplayDetectedError(
            message="Duplicate idempotency key submitted within sliding replay window.",
            code="replay_detected",
        )

    # Step 7: Issue signed action approval token
    approval_token, jti, expires_at = await security_manager.issue_approval_token(
        tenant_context=tenant_context,
        action_type=action_request.action_type.value,
        destination_api=action_request.destination_api,
        action_fingerprint=action_fingerprint,
        request_id=req_id,
        policy_version=policy_engine.policy_version,
        amount=action_request.amount,
        currency=action_request.currency,
    )

    # Step 8: Persist immutable audit event (Fail-closed on storage error)
    approved_event = AuditEvent(
        audit_id=uuid4(),
        request_id=req_id,
        occurred_at=datetime.now(timezone.utc),
        tenant_id=tenant_context.tenant_id,
        agent_id=tenant_context.agent_id,
        subject=tenant_context.subject,
        action_type=action_request.action_type.value,
        destination_api=action_request.destination_api,
        idempotency_key_hash=idempotency_hash,
        action_fingerprint=action_fingerprint,
        policy_version=policy_engine.policy_version,
        policy_rule_ids_evaluated=policy_decision.rules_evaluated,
        policy_decision="approved",
        denial_reason=None,
        denial_code=None,
        authenticated=True,
        token_id=tenant_context.token_id,
        approval_token_id=jti,
        signature_algorithm="RS256",
        key_id=key_id,
        payload_size_bytes=payload_size_bytes,
        client_ip_hash=client_ip_hash,
        user_agent_hash=user_agent_hash,
    )

    persisted_event = await audit_sink.record_event(approved_event, audit_signing_key)

    # Step 9: Return structured approval response
    return ApprovedActionResponse(
        decision="approved",
        request_id=req_id,
        action_fingerprint=action_fingerprint,
        approval_token=approval_token,
        approval_token_expires_at=expires_at,
        policy_version=policy_engine.policy_version,
        policy_rule_ids_evaluated=policy_decision.rules_evaluated,
        audit_id=persisted_event.audit_id,
        audit_record_hash=persisted_event.audit_record_hash or "",
    )


@app.post(
    "/v1/agent-actions/verify",
    response_model=VerifyActionTokenResponse,
    status_code=status.HTTP_200_OK,
    summary="Verify an issued approval token for downstream execution adapters",
)
async def verify_action_token(
    request: Request,
    verify_req: VerifyActionTokenRequest,
    tenant_context: Annotated[TenantContext, Depends(get_tenant_context)],
    security_manager: Annotated[SecurityManager, Depends(get_security_manager)],
    replay_store: Annotated[ReplayStore, Depends(get_replay_store)],
) -> VerifyActionTokenResponse:
    """
    Downstream execution adapters call this endpoint to independently verify an approval token
    before executing the action on downstream resources.
    Replays of the same approval token JTI are strictly forbidden.
    """
    claims = await security_manager.verify_approval_token(
        token=verify_req.approval_token,
        expected_fingerprint=verify_req.expected_action_fingerprint,
    )

    # Prevent cross-tenant verification
    if claims.get("tenant_id") != tenant_context.tenant_id:
        raise TenantIsolationError(
            "Approval token does not belong to the calling tenant context.",
            code="cross_tenant_token_verification",
        )

    # Enforce JTI replay protection on approval tokens
    jti = str(claims["jti"])
    exp = int(claims["exp"])
    ttl_remaining = max(1, exp - int(time.time()))

    is_novel = await replay_store.check_and_record_token_jti(jti, ttl_remaining)
    if not is_novel:
        raise ReplayDetectedError(
            message="Action approval token has already been presented/executed (JTI replay).",
            code="approval_token_replayed",
        )

    amount = None
    if "amount" in claims and claims["amount"] is not None:
        amount = claims["amount"]

    return VerifyActionTokenResponse(
        valid=True,
        tenant_id=claims["tenant_id"],
        agent_id=claims["agent_id"],
        action_type=claims["action_type"],
        destination_api=claims["destination_api"],
        action_fingerprint=claims["action_fingerprint"],
        policy_decision=claims["policy_decision"],
        policy_version=claims["policy_version"],
        jti=jti,
        expires_at=datetime.fromtimestamp(exp, tz=timezone.utc),
        amount=amount,
        currency=claims.get("currency"),
    )


@app.get(
    "/v1/agent-actions/policies",
    response_model=PolicyMetadataResponse,
    status_code=status.HTTP_200_OK,
    summary="Retrieve non-secret runtime policy configuration",
)
async def get_policies(
    policy_engine: Annotated[PolicyEngine, Depends(get_policy_engine)],
    tenant_context: Annotated[TenantContext, Depends(require_policy_scope)],
) -> PolicyMetadataResponse:
    """Return active deterministic rules, versions, and scope requirements to administrators."""
    return policy_engine.get_metadata()
