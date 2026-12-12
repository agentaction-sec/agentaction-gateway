"""Tests for the deterministic policy enforcement rules engine."""

from datetime import datetime, timedelta, timezone
import pytest
from httpx import AsyncClient


@pytest.mark.asyncio
async def test_agent_identity_mismatch_denial(async_client: AsyncClient, make_agent_token):
    """Deny request when payload agent_id differs from verified token agent_id."""
    token = make_agent_token(agent_id="agent-legitimate-001")
    now_iso = datetime.now(timezone.utc).isoformat()
    payload = {
        "agent_id": "agent-spoofed-002",
        "action_type": "api_call",
        "destination_api": "https://api.internal.corp/status",
        "idempotency_key": "idemp-identity-mismatch",
        "requested_at": now_iso,
    }
    response = await async_client.post(
        "/v1/agent-actions/authorize",
        headers={"Authorization": f"Bearer {token}"},
        json=payload,
    )
    assert response.status_code == 403
    err = response.json()["error"]
    assert err["code"] == "agent_identity_mismatch"
    assert err["policy_rule_id"] == "AGENT_ACTION_AGENT_IDENTITY_MATCH"


@pytest.mark.asyncio
async def test_missing_scope_denial(async_client: AsyncClient, make_agent_token):
    """Deny action when token lacks required scope for action type."""
    # Only grant wallet_spend, but attempt resource_delete
    token = make_agent_token(agent_id="agent-001", scopes=["action:wallet_spend"])
    now_iso = datetime.now(timezone.utc).isoformat()
    payload = {
        "agent_id": "agent-001",
        "action_type": "resource_delete",
        "destination_api": "https://cloud.internal.corp/instances/i-123",
        "idempotency_key": "idemp-missing-scope",
        "requested_at": now_iso,
    }
    response = await async_client.post(
        "/v1/agent-actions/authorize",
        headers={"Authorization": f"Bearer {token}"},
        json=payload,
    )
    assert response.status_code == 403
    err = response.json()["error"]
    assert err["code"] == "insufficient_scope"
    assert err["policy_rule_id"] == "AGENT_ACTION_SCOPE_REQUIREMENT"


@pytest.mark.asyncio
async def test_destination_not_allowed_denial(async_client: AsyncClient, make_agent_token):
    """Deny action targeting an unapproved destination host."""
    token = make_agent_token(agent_id="agent-001")
    now_iso = datetime.now(timezone.utc).isoformat()
    payload = {
        "agent_id": "agent-001",
        "action_type": "api_call",
        "destination_api": "https://unauthorized-external-server.evil.com/exfiltrate",
        "idempotency_key": "idemp-bad-dest",
        "requested_at": now_iso,
    }
    response = await async_client.post(
        "/v1/agent-actions/authorize",
        headers={"Authorization": f"Bearer {token}"},
        json=payload,
    )
    assert response.status_code == 403
    err = response.json()["error"]
    assert err["code"] == "destination_not_allowed"
    assert err["policy_rule_id"] == "AGENT_ACTION_DESTINATION_ALLOWLIST"


@pytest.mark.asyncio
async def test_cross_tenant_destination_denial(async_client: AsyncClient, make_agent_token):
    """Deny action targeting an explicit cross-tenant URL endpoint."""
    # Caller is tenant-alpha, targeting tenant-beta
    token = make_agent_token(tenant_id="tenant-alpha", agent_id="agent-001")
    now_iso = datetime.now(timezone.utc).isoformat()
    payload = {
        "agent_id": "agent-001",
        "action_type": "api_call",
        "destination_api": "https://tenant-beta.api.internal.corp/data",
        "idempotency_key": "idemp-cross-dest",
        "requested_at": now_iso,
    }
    response = await async_client.post(
        "/v1/agent-actions/authorize",
        headers={"Authorization": f"Bearer {token}"},
        json=payload,
    )
    assert response.status_code == 403
    err = response.json()["error"]
    assert err["code"] == "cross_tenant_destination_denied"
    assert err["policy_rule_id"] == "AGENT_ACTION_DESTINATION_TENANT_ISOLATION"


@pytest.mark.asyncio
async def test_timestamp_drift_denial(async_client: AsyncClient, make_agent_token):
    """Deny action with requested_at too far in the past or future."""
    token = make_agent_token(agent_id="agent-001")
    past_iso = (datetime.now(timezone.utc) - timedelta(seconds=400)).isoformat()
    payload = {
        "agent_id": "agent-001",
        "action_type": "api_call",
        "destination_api": "https://api.internal.corp/status",
        "idempotency_key": "idemp-old-timestamp",
        "requested_at": past_iso,
    }
    response = await async_client.post(
        "/v1/agent-actions/authorize",
        headers={"Authorization": f"Bearer {token}"},
        json=payload,
    )
    assert response.status_code == 403
    err = response.json()["error"]
    assert err["code"] == "timestamp_out_of_bounds"
    assert err["policy_rule_id"] == "AGENT_ACTION_TIMESTAMP_WINDOW"


@pytest.mark.asyncio
async def test_get_policies_metadata(async_client: AsyncClient, make_agent_token):
    """Verify /v1/agent-actions/policies returns non-secret rule configuration."""
    admin_token = make_agent_token(scopes=["policies:read"])
    response = await async_client.get(
        "/v1/agent-actions/policies",
        headers={"Authorization": f"Bearer {admin_token}"},
    )
    assert response.status_code == 200
    meta = response.json()
    assert meta["policy_version"] == "2026.1"
    assert "AGENT_ACTION_MAX_WALLET_SPEND_100" in meta["active_rule_ids"]
    assert "wallet_spend" in meta["action_types"]
    assert "ACTION_SPEND_LIMIT" in meta["rule_descriptions"]["AGENT_ACTION_MAX_WALLET_SPEND_100"]

    # Verify unauthorized caller cannot read policies
    unauthorized_token = make_agent_token(scopes=["action:api_call"])
    unauth_resp = await async_client.get(
        "/v1/agent-actions/policies",
        headers={"Authorization": f"Bearer {unauthorized_token}"},
    )
    assert unauth_resp.status_code == 401
