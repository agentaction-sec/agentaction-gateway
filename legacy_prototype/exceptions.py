"""Domain and security exceptions for AgentAction Gateway."""

from typing import Any, Optional


class GatewayException(Exception):
    """Base exception for all domain and security errors in AgentAction Gateway."""

    def __init__(
        self,
        message: str,
        code: str = "internal_error",
        status_code: int = 500,
        details: Optional[dict[str, Any]] = None,
    ) -> None:
        super().__init__(message)
        self.message = message
        self.code = code
        self.status_code = status_code
        self.details = details or {}


class AuthenticationError(GatewayException):
    """Raised when caller authentication fails (invalid, expired, or missing JWT)."""

    def __init__(
        self,
        message: str = "Authentication failed",
        code: str = "invalid_token",
        details: Optional[dict[str, Any]] = None,
    ) -> None:
        super().__init__(
            message=message,
            code=code,
            status_code=401,
            details=details,
        )


class TenantIsolationError(GatewayException):
    """Raised when a tenant isolation violation or unauthorized cross-tenant access occurs."""

    def __init__(
        self,
        message: str = "Tenant boundary violation",
        code: str = "tenant_isolation_violation",
        details: Optional[dict[str, Any]] = None,
    ) -> None:
        super().__init__(
            message=message,
            code=code,
            status_code=403,
            details=details,
        )


class PolicyDeniedError(GatewayException):
    """Raised when deterministic runtime policy evaluates to DENY."""

    def __init__(
        self,
        message: str,
        code: str,
        policy_rule_id: str,
        policy_version: str,
        action_type: str,
        agent_id: str,
        tenant_id: str,
        request_id: Optional[str] = None,
        details: Optional[dict[str, Any]] = None,
    ) -> None:
        super().__init__(
            message=message,
            code=code,
            status_code=403,
            details=details,
        )
        self.policy_rule_id = policy_rule_id
        self.policy_version = policy_version
        self.action_type = action_type
        self.agent_id = agent_id
        self.tenant_id = tenant_id
        self.request_id = request_id


class KeyProviderError(GatewayException):
    """Raised when cryptographic key loading, retrieval, or validation fails."""

    def __init__(
        self,
        message: str = "Cryptographic key error",
        code: str = "key_provider_error",
        status_code: int = 500,
        details: Optional[dict[str, Any]] = None,
    ) -> None:
        super().__init__(
            message=message,
            code=code,
            status_code=status_code,
            details=details,
        )


class AuditSinkError(GatewayException):
    """Raised when writing to the immutable audit trail fails."""

    def __init__(
        self,
        message: str = "Audit trail persistence failed",
        code: str = "audit_sink_error",
        status_code: int = 500,
        details: Optional[dict[str, Any]] = None,
    ) -> None:
        super().__init__(
            message=message,
            code=code,
            status_code=status_code,
            details=details,
        )


class RateLimitError(GatewayException):
    """Raised when the caller exceeds allowable request rate or burst thresholds."""

    def __init__(
        self,
        message: str = "Rate limit exceeded. Please retry later.",
        code: str = "rate_limit_exceeded",
        details: Optional[dict[str, Any]] = None,
    ) -> None:
        super().__init__(
            message=message,
            code=code,
            status_code=429,
            details=details,
        )


class ReplayDetectedError(GatewayException):
    """Raised when an action idempotency key or approval token JTI is replayed."""

    def __init__(
        self,
        message: str = "Replay detected for idempotency key or token JTI.",
        code: str = "replay_detected",
        details: Optional[dict[str, Any]] = None,
    ) -> None:
        super().__init__(
            message=message,
            code=code,
            status_code=403,
            details=details,
        )


class PayloadTooLargeError(GatewayException):
    """Raised when the incoming request body exceeds the configured maximum size."""

    def __init__(
        self,
        message: str = "Request payload exceeds maximum allowed size.",
        code: str = "payload_too_large",
        details: Optional[dict[str, Any]] = None,
    ) -> None:
        super().__init__(
            message=message,
            code=code,
            status_code=413,
            details=details,
        )
