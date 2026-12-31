"""Data transfer objects, request/response models, and validation schemas."""

from enum import Enum
import json
import re
from typing import Any, Dict, Optional
import unicodedata
from pydantic import BaseModel, ConfigDict, Field, field_validator

from agentaction_gateway.money import (
    MoneyValidationError,
    format_canonical_money,
    parse_money,
    validate_currency,
)

_IDENTIFIER_PATTERN = re.compile(r"^[A-Za-z0-9._:/-]+$")


class Decision(str, Enum):
    """Deterministic policy authorization decision."""
    APPROVED = "APPROVED"
    BLOCKED = "BLOCKED"


class AuthorizeRequest(BaseModel):
    """
    Inbound authorization request sent by an autonomous agent integration.
    Strictly forbids unexpected payload fields to prevent policy bypass or malformed parameters.
    """
    model_config = ConfigDict(extra="forbid")

    agent_id: str = Field(
        ...,
        min_length=1,
        max_length=128,
        description="Unique identifier for the calling agent (e.g. 'agent-finance-01').",
    )
    action: str = Field(
        ...,
        min_length=1,
        max_length=256,
        description="Name of the operation or tool-call requested (e.g. 'stripe.charge').",
    )
    amount: Optional[str] = Field(
        default=None,
        max_length=32,
        description="Optional monetary amount formatted as a decimal string (e.g. '120.50').",
    )
    currency: Optional[str] = Field(
        default=None,
        max_length=8,
        description="Optional 3-letter ISO-4217 currency code (e.g. 'USD'). Defaults to policy currency.",
    )
    metadata: Optional[Dict[str, Any]] = Field(
        default=None,
        description="Optional key-value metadata associated with the action for audit inspection.",
    )

    @field_validator("metadata")
    @classmethod
    def validate_metadata_bounds(cls, v: Optional[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
        if v is None:
            return None
        if len(v) > 32:
            raise ValueError("Metadata exceeds maximum of 32 top-level keys.")

        key_count = 0

        def _check_depth(obj: Any, depth: int) -> None:
            nonlocal key_count
            if depth > 4:
                raise ValueError("Metadata nesting depth exceeds maximum of 4.")
            if isinstance(obj, dict):
                key_count += len(obj)
                if key_count > 32:
                    raise ValueError("Metadata exceeds maximum of 32 total keys.")
                for val in obj.values():
                    if isinstance(val, (dict, list)):
                        _check_depth(val, depth + 1)
            elif isinstance(obj, list):
                for item in obj:
                    if isinstance(item, (dict, list)):
                        _check_depth(item, depth + 1)

        _check_depth(v, 1)
        try:
            serialized_len = len(json.dumps(v).encode("utf-8"))
        except (TypeError, ValueError) as exc:
            raise ValueError("Metadata must be JSON-serializable.") from exc
        if serialized_len > 8192:
            raise ValueError("Metadata serialized JSON size exceeds maximum of 8192 bytes.")
        return v

    @field_validator("agent_id", "action")
    @classmethod
    def check_non_empty_strings(cls, v: str) -> str:
        if any(unicodedata.category(ch) in ("Cc", "Cf") for ch in v):
            raise ValueError("Field cannot contain control or invisible Unicode characters.")
        trimmed = unicodedata.normalize("NFKC", v).strip()
        if not trimmed:
            raise ValueError("Field cannot be empty or whitespace.")
        if not _IDENTIFIER_PATTERN.fullmatch(trimmed):
            raise ValueError(
                "Field contains invalid characters. Only ASCII identifier characters [A-Za-z0-9._:/-] are permitted."
            )
        return trimmed

    @field_validator("amount")
    @classmethod
    def validate_amount_format(cls, v: Optional[str]) -> Optional[str]:
        if v is None:
            return None
        # Strict Decimal validation; ensure canonical formatting string
        try:
            parsed = parse_money(v, allow_zero=True, field_name="amount")
            return format_canonical_money(parsed)
        except MoneyValidationError as exc:
            raise ValueError(str(exc)) from exc

    @field_validator("currency")
    @classmethod
    def validate_currency_code(cls, v: Optional[str]) -> Optional[str]:
        if v is None:
            return None
        try:
            return validate_currency(v)
        except MoneyValidationError as exc:
            raise ValueError(str(exc)) from exc


class AuthorizeResponse(BaseModel):
    """Structured response returned for every authorization request."""
    decision: Decision
    reason: str
    agent_id: str
    action: str
    amount: str
    currency: str
    timestamp: str


class AuditRecord(BaseModel):
    """Persistent audit entry recorded in the local SQLite audit store."""
    id: Optional[int] = None
    timestamp: str
    agent_id: str
    action: str
    amount: str
    currency: str
    decision: Decision
    reason: str
    metadata: Optional[str] = None


class HealthResponse(BaseModel):
    """Status endpoint response."""
    status: str
    version: str
    database_ok: bool
