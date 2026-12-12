"""Tests for cryptographic action approval token issuance, verification, and replay resistance."""

from datetime import datetime, timezone
import pytest
from httpx import AsyncClient


@pytest.mark.asyncio
async def test_approval_token_issuance_and_claim_structure(async_client: AsyncClient, make_agent_token):
    """Verify approval token is issued and contains mandatory RFC 7519 and gateway claims."""
    token = make_agent_token(tenant_id="tenant-alpha", agent_id="agent-001")
    now_iso = datetime.now(timezone.utc).isoformat()
    payload = {
        "agent_id": "agent-001",
        "action_type": "wallet_spend",
        "amount": "50.00",
        "currency": "USD",
        "destination_api": "https://payments.internal.corp/settlement",
        "idempotency_key": "idemp-token-structure-test",
        "requested_at": now_iso,
    }
    response = await async_client.post(
        "/v1/agent-actions/authorize",
        headers={"Authorization": f"Bearer {token}", "X-Request-ID": "req-issuance-001"},
        json=payload,
    )
    assert response.status_code == 200
    res_data = response.json()
    assert res_data["decision"] == "approved"
    approval_jwt = res_data["approval_token"]
    fingerprint = res_data["action_fingerprint"]

    # Now verify the approval token via /v1/agent-actions/verify
    verify_resp = await async_client.post(
        "/v1/agent-actions/verify",
        headers={"Authorization": f"Bearer {token}"},
        json={
            "approval_token": approval_jwt,
            "expected_action_fingerprint": fingerprint,
        },
    )
    assert verify_resp.status_code == 200
    v_data = verify_resp.json()
    assert v_data["valid"] is True
    assert v_data["tenant_id"] == "tenant-alpha"
    assert v_data["agent_id"] == "agent-001"
    assert v_data["action_type"] == "wallet_spend"
    assert v_data["destination_api"] == "https://payments.internal.corp/settlement"
    assert v_data["action_fingerprint"] == fingerprint
    assert v_data["policy_decision"] == "approved"
    assert v_data["policy_version"] == "2026.1"
    assert v_data["amount"] == 50.0
    assert v_data["currency"] == "USD"
    assert "jti" in v_data


@pytest.mark.asyncio
async def test_approval_token_tampering_rejection(async_client: AsyncClient, make_agent_token):
    """Reject modified or forged approval tokens."""
    token = make_agent_token(tenant_id="tenant-alpha", agent_id="agent-001")
    now_iso = datetime.now(timezone.utc).isoformat()
    payload = {
        "agent_id": "agent-001",
        "action_type": "api_call",
        "destination_api": "https://api.internal.corp/status",
        "idempotency_key": "idemp-tamper-test",
        "requested_at": now_iso,
    }
    auth_resp = await async_client.post(
        "/v1/agent-actions/authorize",
        headers={"Authorization": f"Bearer {token}"},
        json=payload,
    )
    assert auth_resp.status_code == 200
    raw_jwt = auth_resp.json()["approval_token"]

    # Tamper with the token string
    tampered_jwt = raw_jwt[:-12] + "xxxxxxxxxxxx"
    verify_resp = await async_client.post(
        "/v1/agent-actions/verify",
        headers={"Authorization": f"Bearer {token}"},
        json={"approval_token": tampered_jwt},
    )
    assert verify_resp.status_code == 401


@pytest.mark.asyncio
async def test_approval_token_jti_reuse_rejection(async_client: AsyncClient, make_agent_token):
    """Reject replay of an already verified approval token JTI."""
    token = make_agent_token(tenant_id="tenant-alpha", agent_id="agent-001")
    now_iso = datetime.now(timezone.utc).isoformat()
    payload = {
        "agent_id": "agent-001",
        "action_type": "api_call",
        "destination_api": "https://api.internal.corp/status",
        "idempotency_key": "idemp-jti-replay-test",
        "requested_at": now_iso,
    }
    auth_resp = await async_client.post(
        "/v1/agent-actions/authorize",
        headers={"Authorization": f"Bearer {token}"},
        json=payload,
    )
    raw_jwt = auth_resp.json()["approval_token"]

    # First verification must succeed
    v1 = await async_client.post(
        "/v1/agent-actions/verify",
        headers={"Authorization": f"Bearer {token}"},
        json={"approval_token": raw_jwt},
    )
    assert v1.status_code == 200

    # Second verification with identical token must fail due to JTI replay protection
    v2 = await async_client.post(
        "/v1/agent-actions/verify",
        headers={"Authorization": f"Bearer {token}"},
        json={"approval_token": raw_jwt},
    )
    assert v2.status_code == 403
    assert v2.json()["error"]["code"] == "approval_token_replayed"


@pytest.mark.asyncio
async def test_idempotency_key_replay_rejection(async_client: AsyncClient, make_agent_token):
    """Reject duplicate idempotency_key submission on /authorize within sliding window."""
    token = make_agent_token(tenant_id="tenant-alpha", agent_id="agent-001")
    now_iso = datetime.now(timezone.utc).isoformat()
    payload = {
        "agent_id": "agent-001",
        "action_type": "api_call",
        "destination_api": "https://api.internal.corp/status",
        "idempotency_key": "idemp-duplicate-test-key",
        "requested_at": now_iso,
    }

    # Initial request succeeds
    r1 = await async_client.post(
        "/v1/agent-actions/authorize",
        headers={"Authorization": f"Bearer {token}"},
        json=payload,
    )
    assert r1.status_code == 200

    # Duplicate request with same idempotency key fails with HTTP 403 ReplayDetected
    r2 = await async_client.post(
        "/v1/agent-actions/authorize",
        headers={"Authorization": f"Bearer {token}"},
        json=payload,
    )
    assert r2.status_code == 403
    assert r2.json()["error"]["code"] == "replay_detected"
