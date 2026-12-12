"""FastAPI dependency injection providers for AgentAction Gateway."""

from functools import lru_cache
from typing import Annotated, Optional

from fastapi import Depends, Header, Request

from audit import AuditSink, LocalFileAuditSink
from config import Settings
from exceptions import AuthenticationError
from keys import KeyProvider, LocalFileKeyProvider
from policy import PolicyEngine
from rate_limit import InMemoryTokenBucketRateLimiter, RateLimiter
from replay import InMemoryReplayStore, ReplayStore
from security import SecurityManager, TenantContext


@lru_cache()
def get_settings() -> Settings:
    """Provide singleton validated application settings."""
    settings = Settings()
    settings.validate_runtime_paths()
    return settings


# Global shared async resource instances (initialized during app lifespan)
_key_provider: Optional[KeyProvider] = None
_replay_store: Optional[ReplayStore] = None
_rate_limiter: Optional[RateLimiter] = None
_audit_sink: Optional[AuditSink] = None
_policy_engine: Optional[PolicyEngine] = None
_security_manager: Optional[SecurityManager] = None


def set_dependencies(
    key_provider: KeyProvider,
    replay_store: ReplayStore,
    rate_limiter: RateLimiter,
    audit_sink: AuditSink,
    policy_engine: PolicyEngine,
    security_manager: SecurityManager,
) -> None:
    """Lifecycle setter for dependency singletons."""
    global _key_provider, _replay_store, _rate_limiter, _audit_sink, _policy_engine, _security_manager
    _key_provider = key_provider
    _replay_store = replay_store
    _rate_limiter = rate_limiter
    _audit_sink = audit_sink
    _policy_engine = policy_engine
    _security_manager = security_manager


def get_key_provider(settings: Annotated[Settings, Depends(get_settings)]) -> KeyProvider:
    global _key_provider
    if _key_provider is None:
        _key_provider = LocalFileKeyProvider(settings.key_dir)
    return _key_provider


def get_replay_store() -> ReplayStore:
    global _replay_store
    if _replay_store is None:
        _replay_store = InMemoryReplayStore()
    return _replay_store


def get_rate_limiter(settings: Annotated[Settings, Depends(get_settings)]) -> RateLimiter:
    global _rate_limiter
    if _rate_limiter is None:
        _rate_limiter = InMemoryTokenBucketRateLimiter(
            rps=settings.rate_limit_rps,
            burst=settings.rate_limit_burst,
        )
    return _rate_limiter


def get_audit_sink(settings: Annotated[Settings, Depends(get_settings)]) -> AuditSink:
    global _audit_sink
    if _audit_sink is None:
        _audit_sink = LocalFileAuditSink(settings.audit_dir)
    return _audit_sink


def get_policy_engine(settings: Annotated[Settings, Depends(get_settings)]) -> PolicyEngine:
    global _policy_engine
    if _policy_engine is None:
        _policy_engine = PolicyEngine(settings)
    return _policy_engine


def get_security_manager(
    settings: Annotated[Settings, Depends(get_settings)],
    key_provider: Annotated[KeyProvider, Depends(get_key_provider)],
) -> SecurityManager:
    global _security_manager
    if _security_manager is None:
        _security_manager = SecurityManager(settings, key_provider)
    return _security_manager


def get_request_id(request: Request) -> str:
    """Retrieve the unique request identifier populated by middleware."""
    return getattr(request.state, "request_id", "unknown")


async def get_tenant_context(
    request: Request,
    security_manager: Annotated[SecurityManager, Depends(get_security_manager)],
    rate_limiter: Annotated[RateLimiter, Depends(get_rate_limiter)],
    authorization: Optional[str] = Header(None, description="Bearer JWT token"),
) -> TenantContext:
    """
    Authenticate the caller, enforce token algorithms, and return verified TenantContext.
    Enforces per-actor token bucket rate limiting.
    """
    if not authorization:
        raise AuthenticationError(
            message="Missing required 'Authorization' header.",
            code="missing_authorization",
        )

    context = await security_manager.verify_agent_token(authorization)

    # Enforce rate limit per tenant + agent
    rate_key = f"{context.tenant_id}:{context.agent_id}"
    await rate_limiter.acquire(rate_key)

    request.state.tenant_id = context.tenant_id
    request.state.agent_id = context.agent_id
    return context


async def require_policy_scope(
    context: Annotated[TenantContext, Depends(get_tenant_context)],
) -> TenantContext:
    """Validate that the authenticated caller has administrative or policy reading rights."""
    allowed_scopes = {"policies:read", "admin", "gateway:admin"}
    if not any(scope in allowed_scopes for scope in context.scopes):
        raise AuthenticationError(
            message="Caller lacks required policy read permissions ('policies:read' or 'admin').",
            code="insufficient_scope",
        )
    return context
