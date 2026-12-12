"""Configuration management using Pydantic v2 BaseSettings."""

import json
import re
from decimal import Decimal, InvalidOperation
from pathlib import Path
from typing import Any, List, Union

from pydantic import AliasChoices, Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Immutable, strongly-typed gateway settings loaded from environment."""

    model_config = SettingsConfigDict(
        env_prefix="AGENT_ACTION_GATEWAY_",
        case_sensitive=False,
        extra="ignore",
        frozen=True,
    )

    # Runtime Environment
    environment: str = Field(
        default="development",
        validation_alias=AliasChoices("ENVIRONMENT", "environment", "AGENT_ACTION_GATEWAY_ENVIRONMENT"),
        description="Deployment environment (e.g. production, staging, development, test)",
    )
    log_level: str = Field(
        default="INFO",
        validation_alias=AliasChoices("LOG_LEVEL", "log_level", "AGENT_ACTION_GATEWAY_LOG_LEVEL"),
        description="Minimum logging level (DEBUG, INFO, WARNING, ERROR, CRITICAL)",
    )

    # Security & Gateway Controls
    allowed_origins: Union[List[str], str] = Field(
        default_factory=list,
        validation_alias=AliasChoices("ALLOWED_ORIGINS", "allowed_origins", "AGENT_ACTION_GATEWAY_ALLOWED_ORIGINS"),
        description="List of allowed CORS origins or JSON array string",
    )
    max_body_bytes: int = Field(
        default=1_048_576,
        validation_alias=AliasChoices("MAX_BODY_BYTES", "max_body_bytes", "AGENT_ACTION_GATEWAY_MAX_BODY_BYTES"),
        description="Maximum request payload size in bytes (default 1MB)",
    )
    request_timeout_seconds: float = Field(
        default=30.0,
        validation_alias=AliasChoices(
            "REQUEST_TIMEOUT_SECONDS", "request_timeout_seconds", "AGENT_ACTION_GATEWAY_REQUEST_TIMEOUT_SECONDS"
        ),
        description="Global HTTP request processing timeout",
    )
    approval_token_ttl_seconds: int = Field(
        default=300,
        validation_alias=AliasChoices(
            "APPROVAL_TOKEN_TTL_SECONDS", "approval_token_ttl_seconds", "AGENT_ACTION_GATEWAY_APPROVAL_TOKEN_TTL_SECONDS"
        ),
        description="Expiration lifetime in seconds for signed action approval tokens",
    )

    # Policy Configuration
    policy_version: str = Field(
        default="2026.1",
        validation_alias=AliasChoices("POLICY_VERSION", "policy_version", "AGENT_ACTION_GATEWAY_POLICY_VERSION"),
        description="Deterministic policy ruleset version identifier",
    )
    ACTION_SPEND_LIMIT: Decimal = Field(
        default=Decimal("100.00"),
        validation_alias=AliasChoices(
            "ACTION_SPEND_LIMIT",
            "action_spend_limit",
            "AGENT_ACTION_GATEWAY_ACTION_SPEND_LIMIT",
            "agent_action_gateway_action_spend_limit",
            "AGENT_ACTION_GATEWAY_MAX_WALLET_SPEND",
            "max_wallet_spend",
        ),
        description="Dynamic runtime wallet spend ceiling per action (Decimal)",
    )

    # Audit Trail Configuration
    audit_dir: Path = Field(
        default=Path("logs/audit"),
        validation_alias=AliasChoices("AUDIT_DIR", "audit_dir", "AGENT_ACTION_GATEWAY_AUDIT_DIR"),
        description="Absolute path to append-only audit trail directory",
    )
    audit_signing_key_id: str = Field(
        default="audit-key-v1",
        validation_alias=AliasChoices(
            "AUDIT_SIGNING_KEY_ID", "audit_signing_key_id", "AGENT_ACTION_GATEWAY_AUDIT_SIGNING_KEY_ID"
        ),
        description="Identifier of the key used to sign audit records",
    )

    # JWT Authentication Parameters
    jwt_issuer: str = Field(
        default="agent-identity-provider",
        validation_alias=AliasChoices("JWT_ISSUER", "jwt_issuer", "AGENT_ACTION_GATEWAY_JWT_ISSUER"),
        description="Expected JWT issuer identifier (iss claim)",
    )
    jwt_audience: str = Field(
        default="agent-action-gateway",
        validation_alias=AliasChoices("JWT_AUDIENCE", "jwt_audience", "AGENT_ACTION_GATEWAY_JWT_AUDIENCE"),
        description="Expected JWT audience identifier (aud claim)",
    )
    jwt_clock_skew_seconds: int = Field(
        default=30,
        validation_alias=AliasChoices(
            "JWT_CLOCK_SKEW_SECONDS", "jwt_clock_skew_seconds", "AGENT_ACTION_GATEWAY_JWT_CLOCK_SKEW_SECONDS"
        ),
        description="Allowed clock skew in seconds during JWT expiration checks",
    )

    # Cryptographic Key Store
    key_dir: Path = Field(
        default=Path("keys"),
        validation_alias=AliasChoices("KEY_DIR", "key_dir", "AGENT_ACTION_GATEWAY_KEY_DIR"),
        description="Directory containing tenant-scoped RSA keypairs and audit keys",
    )

    # Replay Protection & Rate Limiting
    replay_window_seconds: int = Field(
        default=3600,
        validation_alias=AliasChoices(
            "REPLAY_WINDOW_SECONDS", "replay_window_seconds", "AGENT_ACTION_GATEWAY_REPLAY_WINDOW_SECONDS"
        ),
        description="Sliding window in seconds for idempotency key deduplication",
    )
    rate_limit_rps: int = Field(
        default=100,
        validation_alias=AliasChoices("RATE_LIMIT_RPS", "rate_limit_rps", "AGENT_ACTION_GATEWAY_RATE_LIMIT_RPS"),
        description="Allowed sustained requests per second per actor",
    )
    rate_limit_burst: int = Field(
        default=200,
        validation_alias=AliasChoices("RATE_LIMIT_BURST", "rate_limit_burst", "AGENT_ACTION_GATEWAY_RATE_LIMIT_BURST"),
        description="Maximum burst token capacity for rate limiter",
    )

    @property
    def max_wallet_spend(self) -> Decimal:
        """Backward-compatible property returning ACTION_SPEND_LIMIT."""
        return self.ACTION_SPEND_LIMIT

    @field_validator("allowed_origins", mode="before")
    @classmethod
    def parse_allowed_origins(cls, v: Any) -> List[str]:
        if isinstance(v, str):
            v = v.strip()
            if not v:
                return []
            if v.startswith("[") and v.endswith("]"):
                try:
                    parsed = json.loads(v)
                    if isinstance(parsed, list):
                        return [str(item) for item in parsed]
                except Exception:
                    pass
            return [origin.strip() for origin in v.split(",") if origin.strip()]
        if isinstance(v, list):
            return [str(item) for item in v]
        return []

    @field_validator("approval_token_ttl_seconds")
    @classmethod
    def validate_approval_token_ttl(cls, v: int) -> int:
        if v <= 0:
            raise ValueError("approval_token_ttl_seconds must be strictly positive")
        return v

    @field_validator("policy_version")
    @classmethod
    def validate_policy_version(cls, v: str) -> str:
        v = v.strip()
        if not v:
            raise ValueError("policy_version cannot be empty")
        return v

    @field_validator("ACTION_SPEND_LIMIT", mode="before")
    @classmethod
    def validate_action_spend_limit(cls, v: Any) -> Decimal:
        """
        Validate and coerce ACTION_SPEND_LIMIT into a Decimal with exactly two decimal places.
        Enforces decimal financial precision, rejecting floats, NaN, Infinity, negative values,
        scientific notation, locale commas, whitespace, and excessive precision.
        Zero (Decimal('0.00')) is explicitly permitted and disables all wallet spending.
        """
        if v is None:
            raise ValueError("ACTION_SPEND_LIMIT cannot be None")

        if isinstance(v, str):
            if v != v.strip():
                raise ValueError("ACTION_SPEND_LIMIT contains prohibited leading or trailing whitespace")
            if not v:
                raise ValueError("ACTION_SPEND_LIMIT cannot be empty")
            if "e" in v.lower():
                raise ValueError("Scientific notation is forbidden for ACTION_SPEND_LIMIT")
            if "," in v:
                raise ValueError("Locale-formatted numbers with commas are prohibited for ACTION_SPEND_LIMIT")
            if not re.match(r"^\d+(\.\d+)?$", v):
                if v.startswith("-"):
                    raise ValueError("ACTION_SPEND_LIMIT cannot be negative")
                raise ValueError(f"Invalid numeric format for ACTION_SPEND_LIMIT: '{v}'")

        if isinstance(v, float):
            raise ValueError("Floating-point values are prohibited for ACTION_SPEND_LIMIT; use Decimal or string")

        try:
            d = Decimal(str(v))
        except (InvalidOperation, TypeError, ValueError) as exc:
            raise ValueError(f"Invalid ACTION_SPEND_LIMIT decimal: {v}") from exc

        if d.is_nan():
            raise ValueError("ACTION_SPEND_LIMIT cannot be NaN")
        if d.is_infinite():
            raise ValueError("ACTION_SPEND_LIMIT cannot be Infinite")
        if d < Decimal("0.00"):
            raise ValueError("ACTION_SPEND_LIMIT cannot be negative")
        if d.as_tuple().exponent < -2:
            raise ValueError("ACTION_SPEND_LIMIT cannot have more than two decimal places")

        max_limit = Decimal("1000000.00")
        if d > max_limit:
            raise ValueError(
                f"ACTION_SPEND_LIMIT of {d} exceeds the maximum permitted safety ceiling of {max_limit}"
            )

        return d.quantize(Decimal("0.01"))

    @field_validator("max_body_bytes")
    @classmethod
    def validate_max_body_bytes(cls, v: int) -> int:
        if v <= 0:
            raise ValueError("max_body_bytes must be strictly positive")
        return v

    def validate_runtime_paths(self) -> None:
        """Verify that audit and key directories are accessible and writable."""
        try:
            self.audit_dir.mkdir(parents=True, exist_ok=True)
            test_file = self.audit_dir / ".write_test"
            test_file.write_text("test", encoding="utf-8")
            test_file.unlink(missing_ok=True)
        except Exception as exc:
            raise ValueError(f"Audit directory '{self.audit_dir}' is not writable: {exc}") from exc

        try:
            self.key_dir.mkdir(parents=True, exist_ok=True)
        except Exception as exc:
            raise ValueError(f"Key directory '{self.key_dir}' could not be accessed or created: {exc}") from exc
