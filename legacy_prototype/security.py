"""Cryptographic authentication, verification, and token signing module."""

import asyncio
import hmac
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from decimal import Decimal
from typing import Any, Dict, List, Optional
from uuid import uuid4

import jwt
from cryptography.hazmat.primitives.asymmetric import rsa

from config import Settings
from exceptions import AuthenticationError, TenantIsolationError
from keys import KeyProvider
from logging_setup import get_logger

logger = get_logger(__name__)


@dataclass(frozen=True)
class TenantContext:
    """Security context extracted from verified caller JWT."""

    tenant_id: str
    agent_id: str
    subject: str
    issuer: str
    audience: str
    token_id: str
    issued_at: datetime
    expires_at: datetime
    scopes: List[str]


class SecurityManager:
    """Handles RS256 token verification, tenant extraction, and action signing."""

    def __init__(self, settings: Settings, key_provider: KeyProvider) -> None:
        self.settings = settings
        self.key_provider = key_provider

    async def verify_agent_token(self, token: str) -> TenantContext:
        """
        Authenticate inbound caller JWT against tenant-isolated RSA public key.
        Strictly pin algorithm to RS256; reject alg=none, HS256, and all others.
        """
        if not token or not isinstance(token, str):
            raise AuthenticationError("Authorization token must be a non-empty string", code="missing_token")

        token = token.strip()
        if token.lower().startswith("bearer "):
            token = token[7:].strip()

        # Step 1: Inspect unverified header to enforce RS256 algorithm pinning
        try:
            unverified_header = jwt.get_unverified_header(token)
        except Exception as exc:
            raise AuthenticationError(f"Malformed JWT header: {exc}", code="malformed_jwt_header") from exc

        alg = unverified_header.get("alg")
        if alg != "RS256":
            raise AuthenticationError(
                f"Algorithm '{alg}' is forbidden. Strictly RS256 is permitted.",
                code="invalid_algorithm",
            )

        # Step 2: Extract unverified claims solely to locate tenant key boundary
        try:
            unverified_payload = jwt.decode(
                token,
                options={"verify_signature": False, "verify_exp": False},
            )
        except Exception as exc:
            raise AuthenticationError(f"Malformed JWT payload: {exc}", code="malformed_jwt_payload") from exc

        tenant_id = unverified_payload.get("tenant_id")
        if not tenant_id or not isinstance(tenant_id, str) or not tenant_id.strip():
            raise AuthenticationError("Token missing mandatory 'tenant_id' claim", code="missing_tenant_id")
        tenant_id = tenant_id.strip()

        # Step 3: Retrieve tenant-isolated public key
        try:
            pub_key: rsa.RSAPublicKey = await self.key_provider.get_agent_public_key(tenant_id)
        except TenantIsolationError:
            raise
        except Exception as exc:
            raise AuthenticationError(f"Key resolution error for tenant '{tenant_id}': {exc}", code="key_resolution_error") from exc

        # Step 4: Fully verify signature and all required claims using PyJWT
        def _verify() -> Dict[str, Any]:
            return jwt.decode(
                token,
                key=pub_key,
                algorithms=["RS256"],
                issuer=self.settings.jwt_issuer,
                audience=self.settings.jwt_audience,
                leeway=self.settings.jwt_clock_skew_seconds,
                options={
                    "require": ["exp", "iat", "iss", "aud", "sub", "jti", "tenant_id", "agent_id"],
                    "verify_signature": True,
                    "verify_exp": True,
                    "verify_iat": True,
                    "verify_iss": True,
                    "verify_aud": True,
                },
            )

        try:
            payload = await asyncio.to_thread(_verify)
        except jwt.ExpiredSignatureError as exc:
            raise AuthenticationError("Agent token has expired", code="token_expired") from exc
        except jwt.InvalidIssuerError as exc:
            raise AuthenticationError("Agent token issuer is invalid", code="invalid_issuer") from exc
        except jwt.InvalidAudienceError as exc:
            raise AuthenticationError("Agent token audience is invalid", code="invalid_audience") from exc
        except jwt.InvalidSignatureError as exc:
            raise AuthenticationError("Agent token signature verification failed", code="invalid_signature") from exc
        except jwt.InvalidTokenError as exc:
            raise AuthenticationError(f"Invalid token claims: {exc}", code="invalid_token") from exc

        agent_id = payload.get("agent_id")
        sub = payload.get("sub")
        if not agent_id or not isinstance(agent_id, str):
            raise AuthenticationError("Invalid or missing 'agent_id' claim", code="invalid_agent_id")
        if sub != agent_id:
            raise AuthenticationError("Mismatch between token subject and agent_id claims", code="subject_mismatch")

        # Parse scopes
        raw_scopes = payload.get("scopes", [])
        if isinstance(raw_scopes, str):
            scopes = [s.strip() for s in raw_scopes.split(" ") if s.strip()]
        elif isinstance(raw_scopes, list):
            scopes = [str(s).strip() for s in raw_scopes if str(s).strip()]
        else:
            scopes = []

        iat = datetime.fromtimestamp(payload["iat"], tz=timezone.utc)
        exp = datetime.fromtimestamp(payload["exp"], tz=timezone.utc)

        return TenantContext(
            tenant_id=tenant_id,
            agent_id=agent_id,
            subject=sub,
            issuer=payload["iss"],
            audience=payload["aud"],
            token_id=payload["jti"],
            issued_at=iat,
            expires_at=exp,
            scopes=scopes,
        )

    async def issue_approval_token(
        self,
        tenant_context: TenantContext,
        action_type: str,
        destination_api: str,
        action_fingerprint: str,
        request_id: str,
        policy_version: str,
        amount: Optional[Decimal] = None,
        currency: Optional[str] = None,
    ) -> tuple[str, str, datetime]:
        """
        Sign a tamper-evident action approval token using tenant gateway private key.
        Returns: (signed_jwt, jti, expiration_datetime)
        """
        now_ts = int(time.time())
        exp_ts = now_ts + self.settings.approval_token_ttl_seconds
        jti = uuid4().hex

        claims: Dict[str, Any] = {
            "iss": "agent-action-gateway",
            "aud": "downstream-execution-adapters",
            "sub": tenant_context.agent_id,
            "tenant_id": tenant_context.tenant_id,
            "agent_id": tenant_context.agent_id,
            "action_type": action_type,
            "destination_api": destination_api,
            "action_fingerprint": action_fingerprint,
            "request_id": request_id,
            "policy_version": policy_version,
            "policy_decision": "approved",
            "iat": now_ts,
            "exp": exp_ts,
            "jti": jti,
        }

        if amount is not None and currency is not None:
            claims["amount"] = float(amount)
            claims["currency"] = currency.upper()

        priv_key = await self.key_provider.get_gateway_private_key(tenant_context.tenant_id)
        key_id = await self.key_provider.get_key_id(tenant_context.tenant_id)

        def _sign() -> str:
            return jwt.encode(
                claims,
                key=priv_key,
                algorithm="RS256",
                headers={"kid": key_id, "typ": "JWT", "alg": "RS256"},
            )

        token = await asyncio.to_thread(_sign)
        exp_dt = datetime.fromtimestamp(exp_ts, tz=timezone.utc)
        return token, jti, exp_dt

    async def verify_approval_token(
        self,
        token: str,
        expected_fingerprint: Optional[str] = None,
    ) -> Dict[str, Any]:
        """
        Verify an action approval token submitted by a downstream execution adapter.
        """
        if not token:
            raise AuthenticationError("Approval token cannot be empty", code="missing_approval_token")

        try:
            unverified_header = jwt.get_unverified_header(token)
        except Exception as exc:
            raise AuthenticationError(f"Malformed approval token header: {exc}", code="malformed_token") from exc

        if unverified_header.get("alg") != "RS256":
            raise AuthenticationError("Approval token must be signed with RS256", code="invalid_algorithm")

        try:
            unverified_payload = jwt.decode(
                token,
                options={"verify_signature": False, "verify_exp": False},
            )
        except Exception as exc:
            raise AuthenticationError(f"Malformed approval token payload: {exc}", code="malformed_token") from exc

        tenant_id = unverified_payload.get("tenant_id")
        if not tenant_id:
            raise AuthenticationError("Approval token missing tenant_id claim", code="missing_tenant_id")

        gw_pub_key = await self.key_provider.get_gateway_public_key(tenant_id)

        def _verify() -> Dict[str, Any]:
            return jwt.decode(
                token,
                key=gw_pub_key,
                algorithms=["RS256"],
                issuer="agent-action-gateway",
                audience="downstream-execution-adapters",
                options={
                    "require": [
                        "exp", "iat", "iss", "aud", "sub", "jti", "tenant_id",
                        "agent_id", "action_type", "destination_api",
                        "action_fingerprint", "policy_decision", "policy_version"
                    ],
                    "verify_signature": True,
                    "verify_exp": True,
                },
            )

        try:
            payload = await asyncio.to_thread(_verify)
        except jwt.ExpiredSignatureError as exc:
            raise AuthenticationError("Approval token has expired", code="approval_token_expired") from exc
        except jwt.InvalidTokenError as exc:
            raise AuthenticationError(f"Invalid approval token: {exc}", code="invalid_approval_token") from exc

        if payload.get("policy_decision") != "approved":
            raise AuthenticationError("Token policy decision is not 'approved'", code="invalid_policy_decision")

        # Constant-time comparison of action fingerprint if expected value provided
        if expected_fingerprint is not None:
            actual_fingerprint = str(payload.get("action_fingerprint", ""))
            if not hmac.compare_digest(actual_fingerprint, expected_fingerprint.strip()):
                raise AuthenticationError(
                    "Action fingerprint does not match approved token signature.",
                    code="action_fingerprint_mismatch",
                )

        return payload
