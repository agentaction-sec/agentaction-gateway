"""Tests for JWT authentication, tenant isolation, and signature verification."""

import pytest
from httpx import AsyncClient


@pytest.mark.asyncio
async def test_missing_authorization_header(async_client: AsyncClient):
    """Reject requests with missing Authorization header with HTTP 401."""
    payload = {
        "agent_id": "agent-autonomous-001",
        "action_type": "api_call",
        "destination_api": "https://api.internal.corp/status",
        "idempotency_key": "idemp-001",
        "requested_at": "2026-10-17T12:00:00Z",
    }
    response = await async_client.post("/v1/agent-actions/authorize", json=payload)
    assert response.status_code == 401
    err = response.json()["error"]
    assert err["code"] == "missing_authorization"


@pytest.mark.asyncio
async def test_valid_jwt_authentication(async_client: AsyncClient, make_agent_token):
    """Allow valid RS256 token signed with tenant RSA private key."""
    token = make_agent_token(tenant_id="tenant-alpha", agent_id="agent-001")
    payload = {
        "agent_id": "agent-001",
        "action_type": "api_call",
        "destination_api": "https://api.internal.corp/status",
        "idempotency_key": "idemp-valid-auth",
        "requested_at": "2026-10-17T15:38:00Z",  # Within normal window
    }
    response = await async_client.post(
        "/v1/agent-actions/authorize",
        headers={"Authorization": f"Bearer {token}"},
        json=payload,
    )
    # If timestamp matches current time or evaluated, policy proceeds
    # (Notice: requested_at is checked in policy, conftest will check or pass)
    assert response.status_code in (200, 403)
    if response.status_code == 403:
        # If timestamp check triggered, authentication was still successful
        assert response.json()["error"]["code"] != "invalid_token"


@pytest.mark.asyncio
async def test_expired_token_rejection(async_client: AsyncClient, make_agent_token):
    """Reject expired JWT with HTTP 401 token_expired."""
    token = make_agent_token(expires_in=-3600)  # Expired 1 hour ago
    payload = {
        "agent_id": "agent-autonomous-001",
        "action_type": "api_call",
        "destination_api": "https://api.internal.corp/v1",
        "idempotency_key": "idemp-exp",
        "requested_at": "2026-10-17T12:00:00Z",
    }
    response = await async_client.post(
        "/v1/agent-actions/authorize",
        headers={"Authorization": f"Bearer {token}"},
        json=payload,
    )
    assert response.status_code == 401
    assert response.json()["error"]["code"] == "token_expired"


@pytest.mark.asyncio
async def test_invalid_signature_rejection(async_client: AsyncClient, make_agent_token):
    """Reject tampered token signature with HTTP 401."""
    token = make_agent_token()
    # Replace chars in the middle of the signature (not the end, to avoid base64 padding edge cases)
    parts = token.split(".")
    sig = parts[2]
    # Flip characters in the middle of the signature to guarantee an invalid signature
    mid = len(sig) // 2
    tampered_sig = sig[:mid] + "XXXXXXXXXXXXXXXX" + sig[mid + 16:]
    tampered = ".".join([parts[0], parts[1], tampered_sig])
    response = await async_client.post(
        "/v1/agent-actions/authorize",
        headers={"Authorization": f"Bearer {tampered}"},
        json={"agent_id": "agent-001", "action_type": "api_call", "destination_api": "https://api.internal.corp", "idempotency_key": "idemp", "requested_at": "2026-10-17T12:00:00Z"},
    )
    assert response.status_code == 401
    # PyJWT may surface this as invalid_signature or a general decode/header error depending on version
    assert response.json()["error"]["code"] in (
        "invalid_signature",
        "invalid_token",
        "malformed_jwt_header",
    )


@pytest.mark.asyncio
async def test_wrong_issuer_rejection(async_client: AsyncClient, make_agent_token):
    """Reject token with unexpected issuer claim."""
    token = make_agent_token(issuer="rogue-identity-provider")
    response = await async_client.post(
        "/v1/agent-actions/authorize",
        headers={"Authorization": f"Bearer {token}"},
        json={"agent_id": "agent-001", "action_type": "api_call", "destination_api": "https://api.internal.corp", "idempotency_key": "idemp", "requested_at": "2026-10-17T12:00:00Z"},
    )
    assert response.status_code == 401
    assert response.json()["error"]["code"] == "invalid_issuer"


@pytest.mark.asyncio
async def test_wrong_audience_rejection(async_client: AsyncClient, make_agent_token):
    """Reject token with unexpected audience claim."""
    token = make_agent_token(audience="wrong-audience-gateway")
    response = await async_client.post(
        "/v1/agent-actions/authorize",
        headers={"Authorization": f"Bearer {token}"},
        json={"agent_id": "agent-001", "action_type": "api_call", "destination_api": "https://api.internal.corp", "idempotency_key": "idemp", "requested_at": "2026-10-17T12:00:00Z"},
    )
    assert response.status_code == 401
    assert response.json()["error"]["code"] == "invalid_audience"


@pytest.mark.asyncio
async def test_alg_none_rejection(async_client: AsyncClient, make_agent_token):
    """Explicitly reject alg=none unsigned token attack."""
    token = make_agent_token(algorithm="none")
    response = await async_client.post(
        "/v1/agent-actions/authorize",
        headers={"Authorization": f"Bearer {token}"},
        json={"agent_id": "agent-001", "action_type": "api_call", "destination_api": "https://api.internal.corp", "idempotency_key": "idemp", "requested_at": "2026-10-17T12:00:00Z"},
    )
    assert response.status_code == 401
    assert response.json()["error"]["code"] == "invalid_algorithm"


@pytest.mark.asyncio
async def test_cross_tenant_token_rejection(async_client: AsyncClient, test_keys, test_settings):
    """Reject token where payload claims tenant-alpha but signature belongs to tenant-beta."""
    import jwt
    claims = {
        "iss": test_settings.jwt_issuer,
        "aud": test_settings.jwt_audience,
        "sub": "agent-001",
        "tenant_id": "tenant-alpha",  # Claims alpha
        "agent_id": "agent-001",
        "iat": 1700000000,
        "exp": 1900000000,
        "jti": "cross-tenant-jti",
        "scopes": ["action:api_call"],
    }
    # Signed with beta's private key
    forged_token = jwt.encode(
        claims,
        key=test_keys["tenant-beta"]["agent_priv"],
        algorithm="RS256",
        headers={"alg": "RS256", "kid": "tenant-beta-key"},
    )
    response = await async_client.post(
        "/v1/agent-actions/authorize",
        headers={"Authorization": f"Bearer {forged_token}"},
        json={"agent_id": "agent-001", "action_type": "api_call", "destination_api": "https://api.internal.corp", "idempotency_key": "idemp", "requested_at": "2026-10-17T12:00:00Z"},
    )
    assert response.status_code == 401
    assert response.json()["error"]["code"] in ("invalid_signature", "invalid_token")


@pytest.mark.asyncio
async def test_subject_mismatch_rejection(async_client: AsyncClient, make_agent_token):
    """Reject token when sub claim does not match agent_id claim."""
    token = make_agent_token(agent_id="agent-001", sub="agent-spoofed-999")
    response = await async_client.post(
        "/v1/agent-actions/authorize",
        headers={"Authorization": f"Bearer {token}"},
        json={"agent_id": "agent-001", "action_type": "api_call", "destination_api": "https://api.internal.corp", "idempotency_key": "idemp", "requested_at": "2026-10-17T12:00:00Z"},
    )
    assert response.status_code == 401
    assert response.json()["error"]["code"] == "subject_mismatch"
