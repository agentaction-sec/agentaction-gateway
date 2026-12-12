"""Rigid Pydantic v2 schemas and validation models for AgentAction Gateway."""

import math
import re
from datetime import datetime, timezone
from decimal import Decimal, InvalidOperation
from enum import Enum
from typing import Any, Dict, List, Literal, Optional
from uuid import UUID

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    field_validator,
    model_validator,
)


class ActionType(str, Enum):
    """Permitted action types for agent actions."""

    WALLET_SPEND = "wallet_spend"
    CLOUD_MUTATION = "cloud_mutation"
    API_CALL = "api_call"
    DATA_EXPORT = "data_export"
    RESOURCE_DELETE = "resource_delete"


class BaseStrictModel(BaseModel):
    """Base model enforcing zero unknown fields and strict validation."""

    model_config = ConfigDict(
        extra="forbid",
        validate_assignment=True,
        populate_by_name=True,
    )


# Detail Models for specific action types
class WalletSpendDetails(BaseStrictModel):
    """Parameters specific to financial wallet transactions."""

    amount: Decimal = Field(description="Monetary amount (non-negative, max 2 decimals)")
    currency: str = Field(min_length=3, max_length=3, description="ISO 4217 currency code")

    @field_validator("currency")
    @classmethod
    def validate_currency_code(cls, v: str) -> str:
        if not re.match(r"^[A-Z]{3}$", v):
            raise ValueError("Currency must be a 3-letter uppercase ISO 4217 code")
        return v

    @field_validator("amount", mode="before")
    @classmethod
    def validate_amount_value(cls, v: Any) -> Decimal:
        if isinstance(v, str) and ("e" in v.lower()):
            raise ValueError("Scientific notation is forbidden for amount")
        try:
            d = Decimal(str(v))
        except (InvalidOperation, TypeError, ValueError) as exc:
            raise ValueError("Amount must be a valid decimal number") from exc
        if d.is_nan() or d.is_infinite():
            raise ValueError("Amount cannot be NaN or Infinite")
        if d < Decimal("0.00"):
            raise ValueError("Amount cannot be negative")
        if d.as_tuple().exponent < -2:
            raise ValueError("Amount cannot have more than 2 decimal places")
        return d


class CloudMutationDetails(BaseStrictModel):
    """Parameters specific to cloud infrastructure mutations."""

    resource_id: str = Field(min_length=1, max_length=256)
    mutation_type: str = Field(min_length=1, max_length=64)
    provider: str = Field(min_length=1, max_length=64)


class ApiCallDetails(BaseStrictModel):
    """Parameters specific to downstream HTTP API calls."""

    http_method: Literal["GET", "POST", "PUT", "PATCH", "DELETE"]
    endpoint_path: str = Field(min_length=1, max_length=1024)


class DataExportDetails(BaseStrictModel):
    """Parameters specific to data export and retrieval."""

    export_format: Literal["json", "csv", "parquet"]
    record_count_estimate: Optional[int] = Field(None, ge=1, le=10_000_000)
    destination_uri: str = Field(min_length=1, max_length=1024)


class ResourceDeleteDetails(BaseStrictModel):
    """Parameters specific to destructive resource deletion."""

    resource_id: str = Field(min_length=1, max_length=256)
    resource_type: str = Field(min_length=1, max_length=64)
    force: bool = Field(default=False)


def validate_metadata_depth(obj: Any, current_depth: int = 1, max_depth: int = 3) -> None:
    """Enforce strict nesting depth and string-key rules on metadata."""
    if current_depth > max_depth:
        raise ValueError(f"Metadata nesting exceeds maximum permitted depth of {max_depth}")
    if isinstance(obj, dict):
        if len(obj) > 50:
            raise ValueError("Metadata dictionary cannot contain more than 50 keys")
        for k, v in obj.items():
            if not isinstance(k, str):
                raise ValueError("All metadata dictionary keys must be strings")
            if len(k) > 128:
                raise ValueError("Metadata key length cannot exceed 128 characters")
            validate_metadata_depth(v, current_depth + 1, max_depth)
    elif isinstance(obj, list):
        if len(obj) > 100:
            raise ValueError("Metadata list cannot contain more than 100 items")
        for item in obj:
            validate_metadata_depth(item, current_depth + 1, max_depth)


class AgentActionRequest(BaseStrictModel):
    """Inbound action request payload submitted by an autonomous agent."""

    agent_id: str = Field(
        min_length=1,
        max_length=128,
        pattern=r"^[a-zA-Z0-9_\-\.:]{1,128}$",
        description="Caller Non-Human Identity identifier",
    )
    action_type: ActionType = Field(
        description="Target action categorization",
    )
    amount: Optional[Decimal] = Field(
        None,
        description="Required strictly for wallet_spend; forbidden for other action types",
    )
    currency: Optional[str] = Field(
        None,
        min_length=3,
        max_length=3,
        description="Required strictly for wallet_spend (3-letter uppercase ISO 4217)",
    )
    destination_api: str = Field(
        min_length=1,
        max_length=255,
        description="Target destination system identifier or URL",
    )
    idempotency_key: str = Field(
        min_length=1,
        max_length=255,
        pattern=r"^[a-zA-Z0-9_\-\.:]{1,255}$",
        description="Unique request token ensuring idempotency and replay resistance",
    )
    requested_at: datetime = Field(
        description="Timezone-aware UTC timestamp when action was dispatched",
    )
    metadata: Optional[Dict[str, Any]] = Field(
        default=None,
        description="Optional structured metadata constrained by depth and size limits",
    )

    @field_validator("destination_api")
    @classmethod
    def validate_destination_api(cls, v: str) -> str:
        v = v.strip()
        if not v:
            raise ValueError("destination_api cannot be empty or whitespace")
        # Ensure URI or registered identifier format
        if not re.match(r"^[a-zA-Z0-9\+\.\-]+://[^\s]+$|^[a-zA-Z0-9_\-\.]{1,255}$", v):
            raise ValueError("destination_api must be a valid URI or registered destination identifier")
        return v

    @field_validator("idempotency_key")
    @classmethod
    def validate_idempotency_key(cls, v: str) -> str:
        v = v.strip()
        if not v:
            raise ValueError("idempotency_key cannot be empty or whitespace")
        return v

    @field_validator("requested_at")
    @classmethod
    def validate_timezone_aware(cls, v: datetime) -> datetime:
        if v.tzinfo is None or v.tzinfo.utcoffset(v) is None:
            raise ValueError("requested_at must be an aware datetime with timezone offset")
        return v

    @field_validator("amount", mode="before")
    @classmethod
    def validate_amount(cls, v: Any) -> Optional[Decimal]:
        if v is None:
            return None
        if isinstance(v, str) and ("e" in v.lower()):
            raise ValueError("Scientific notation is forbidden for amount")
        try:
            d = Decimal(str(v))
        except (InvalidOperation, TypeError, ValueError) as exc:
            raise ValueError("Amount must be a valid decimal number") from exc
        if d.is_nan() or d.is_infinite():
            raise ValueError("Amount cannot be NaN or Infinite")
        if d < Decimal("0.00"):
            raise ValueError("Amount cannot be negative")
        if d.as_tuple().exponent < -2:
            raise ValueError("Amount cannot have more than 2 decimal places")
        return d

    @field_validator("currency")
    @classmethod
    def validate_currency(cls, v: Optional[str]) -> Optional[str]:
        if v is None:
            return None
        # Deliberately do NOT normalize to uppercase — callers must supply uppercase per ISO 4217.
        # Silently accepting lowercase would mask incorrect agent behavior.
        v = v.strip()
        if not re.match(r"^[A-Z]{3}$", v):
            raise ValueError("Currency must be a 3-letter uppercase ISO 4217 code")
        return v

    @field_validator("metadata")
    @classmethod
    def validate_metadata_constraints(cls, v: Optional[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
        if v is not None:
            validate_metadata_depth(v)
        return v

    @model_validator(mode="after")
    def validate_action_type_rules(self) -> "AgentActionRequest":
        if self.action_type == ActionType.WALLET_SPEND:
            if self.amount is None:
                raise ValueError("amount is required for action_type 'wallet_spend'")
            if self.currency is None:
                raise ValueError("currency is required for action_type 'wallet_spend'")
        else:
            if self.amount is not None:
                raise ValueError(f"amount is forbidden for action_type '{self.action_type.value}'")
            if self.currency is not None:
                raise ValueError(f"currency is forbidden for action_type '{self.action_type.value}'")
        return self


class PolicyDecision(BaseStrictModel):
    """Result of deterministic policy engine evaluation."""

    decision: Literal["approved", "denied"]
    policy_rule_id: Optional[str] = None
    policy_version: str
    reason: Optional[str] = None
    rules_evaluated: List[str] = Field(default_factory=list)


class ApprovedActionResponse(BaseStrictModel):
    """Payload returned when an action is successfully authorized and cryptographically signed."""

    decision: Literal["approved"] = "approved"
    request_id: str
    action_fingerprint: str
    approval_token: str
    approval_token_expires_at: datetime
    policy_version: str
    policy_rule_ids_evaluated: List[str]
    audit_id: UUID
    audit_record_hash: str


class DeniedActionDetail(BaseStrictModel):
    """Structured error object for denied actions."""

    code: str
    message: str
    policy_rule_id: str
    policy_version: str
    action_type: str
    agent_id: str
    tenant_id: str
    request_id: str


class DeniedActionResponse(BaseStrictModel):
    """Standard HTTP 403 response returned on policy denial."""

    error: DeniedActionDetail


class VerifyActionTokenRequest(BaseStrictModel):
    """Request payload sent by downstream execution adapters to verify a signed action token."""

    approval_token: str = Field(min_length=1, description="Signed RS256 JWT approval token")
    expected_action_fingerprint: Optional[str] = Field(
        None,
        min_length=64,
        max_length=64,
        description="Optional expected action fingerprint for constant-time integrity verification",
    )


class VerifyActionTokenResponse(BaseStrictModel):
    """Response returned to downstream adapter upon successful token verification."""

    valid: bool
    tenant_id: str
    agent_id: str
    action_type: str
    destination_api: str
    action_fingerprint: str
    policy_decision: str
    policy_version: str
    jti: str
    expires_at: datetime
    amount: Optional[float] = None  # float serializes as JSON number, not string like Decimal
    currency: Optional[str] = None


class PolicyMetadataResponse(BaseStrictModel):
    """Safe, non-secret policy metadata returned to authorized administrators."""

    policy_version: str
    action_types: List[str]
    active_rule_ids: List[str]
    rule_descriptions: Dict[str, str]
    destination_allowlist_count: int
    scope_requirements: Dict[str, List[str]]


class AuditEvent(BaseStrictModel):
    """Immutable audit event linking caller, payload, policy decision, and cryptographic proof."""

    audit_id: UUID
    request_id: str
    occurred_at: datetime
    tenant_id: str
    agent_id: str
    subject: str
    action_type: str
    destination_api: str
    idempotency_key_hash: str
    action_fingerprint: str
    policy_version: str
    policy_rule_ids_evaluated: List[str]
    policy_decision: Literal["approved", "denied"]
    denial_reason: Optional[str] = None
    denial_code: Optional[str] = None
    authenticated: bool
    token_id: str
    approval_token_id: Optional[str] = None
    signature_algorithm: Literal["RS256"] = "RS256"
    key_id: str
    payload_size_bytes: int
    client_ip_hash: str
    user_agent_hash: str
    schema_version: str = "1.0.0"
    audit_record_hash: Optional[str] = None
    audit_signature: Optional[str] = None


class ErrorDetail(BaseStrictModel):
    """Structured machine-readable error details."""

    code: str
    message: str
    request_id: str
    timestamp: datetime


class ErrorResponse(BaseStrictModel):
    """Top-level standard error envelope."""

    error: ErrorDetail


class HealthResponse(BaseStrictModel):
    """Standard health check status response."""

    service: str
    version: str
    status: str
    uptime_seconds: float
    policy_version: str
