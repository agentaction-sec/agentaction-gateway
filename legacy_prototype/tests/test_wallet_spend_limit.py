"""Tests for the dynamic ACTION_SPEND_LIMIT budget-enforcement logic and AGENT_ACTION_MAX_WALLET_SPEND_100 rule."""

from datetime import datetime, timezone
from decimal import Decimal
import pytest
from httpx import AsyncClient
from pydantic import ValidationError

from config import Settings
from dependencies import get_policy_engine, get_settings
from main import app
from policy import PolicyEngine


@pytest.mark.asyncio
async def test_wallet_spend_at_exact_limit_approved(
    async_client: AsyncClient, make_agent_token, test_settings
):
    """
    Verify that wallet_spend at exact configured limit is approved.
    Validates Pydantic V2 Settings layer validation, default limit, custom limit (250.00),
    and confirms non-wallet_spend actions are unaffected by ACTION_SPEND_LIMIT.
    """
    # 1. Verify Pydantic V2 Settings layer validation for ACTION_SPEND_LIMIT
    default_cfg = Settings()
    assert default_cfg.ACTION_SPEND_LIMIT == Decimal("100.00")

    cfg_100 = Settings(ACTION_SPEND_LIMIT="100.00")
    assert cfg_100.ACTION_SPEND_LIMIT == Decimal("100.00")

    cfg_250 = Settings(ACTION_SPEND_LIMIT="250.00")
    assert cfg_250.ACTION_SPEND_LIMIT == Decimal("250.00")

    # Reject invalid, malformed, negative, NaN, Infinity, locale-formatted, excessive precision, or out-of-range
    for invalid_val in [
        "",
        "   ",
        "abc",
        "-1.00",
        "NaN",
        "Infinity",
        "100.001",
        "1,000.00",
        "1000000.01",
    ]:
        with pytest.raises(ValidationError):
            Settings(ACTION_SPEND_LIMIT=invalid_val)

    # 2. Verify approval at exact limit using active test settings (dynamically derived)
    limit: Decimal = test_settings.ACTION_SPEND_LIMIT
    token = make_agent_token(tenant_id="tenant-alpha", agent_id="agent-trader-01")
    now_iso = datetime.now(timezone.utc).isoformat()
    exact_amount_str = f"{limit:.2f}"

    payload = {
        "agent_id": "agent-trader-01",
        "action_type": "wallet_spend",
        "amount": exact_amount_str,
        "currency": "USD",
        "destination_api": "https://payments.internal.corp/settlement",
        "idempotency_key": f"idemp-spend-exact-{exact_amount_str.replace('.', '-')}",
        "requested_at": now_iso,
    }
    response = await async_client.post(
        "/v1/agent-actions/authorize",
        headers={"Authorization": f"Bearer {token}"},
        json=payload,
    )
    assert response.status_code == 200
    data = response.json()
    assert data["decision"] == "approved"
    assert "approval_token" in data
    assert "AGENT_ACTION_MAX_WALLET_SPEND_100" in data["policy_rule_ids_evaluated"]

    # 3. Verify operator-configured alternative limit (e.g. Decimal("250.00"))
    custom_limit = Decimal("250.00")
    custom_settings = Settings(
        environment="test",
        key_dir=test_settings.key_dir,
        audit_dir=test_settings.audit_dir,
        jwt_issuer=test_settings.jwt_issuer,
        jwt_audience=test_settings.jwt_audience,
        policy_version=test_settings.policy_version,
        ACTION_SPEND_LIMIT=custom_limit,
    )
    custom_policy_engine = PolicyEngine(custom_settings)

    # Override dependencies for scoped alternative limit test
    app.dependency_overrides[get_settings] = lambda: custom_settings
    app.dependency_overrides[get_policy_engine] = lambda: custom_policy_engine
    try:
        custom_payload = {
            "agent_id": "agent-trader-01",
            "action_type": "wallet_spend",
            "amount": f"{custom_limit:.2f}",
            "currency": "USD",
            "destination_api": "https://payments.internal.corp/settlement",
            "idempotency_key": "idemp-spend-exact-250-00",
            "requested_at": datetime.now(timezone.utc).isoformat(),
        }
        custom_resp = await async_client.post(
            "/v1/agent-actions/authorize",
            headers={"Authorization": f"Bearer {token}"},
            json=custom_payload,
        )
        assert custom_resp.status_code == 200
        assert custom_resp.json()["decision"] == "approved"
    finally:
        app.dependency_overrides[get_settings] = lambda: test_settings
        app.dependency_overrides[get_policy_engine] = lambda: PolicyEngine(test_settings)

    # 4. Verify non-wallet_spend action is completely unaffected by ACTION_SPEND_LIMIT
    non_spend_payload = {
        "agent_id": "agent-trader-01",
        "action_type": "api_call",
        "destination_api": "https://api.internal.corp/status",
        "idempotency_key": "idemp-non-spend-check",
        "requested_at": datetime.now(timezone.utc).isoformat(),
    }
    non_spend_resp = await async_client.post(
        "/v1/agent-actions/authorize",
        headers={"Authorization": f"Bearer {token}"},
        json=non_spend_payload,
    )
    assert non_spend_resp.status_code == 200
    assert non_spend_resp.json()["decision"] == "approved"


@pytest.mark.asyncio
async def test_wallet_spend_exceeding_limit_denied_with_exact_payload(
    async_client: AsyncClient, make_agent_token, test_settings
):
    """
    Verify that wallet_spend exceeding the configured limit is denied with HTTP 403 Forbidden.
    Verifies exact structured error payload, non-disclosure of configured limit,
    denial before approval-token issuance, and immunity to client override attempts via body,
    headers, query parameters, or JWT claims.
    """
    limit: Decimal = test_settings.ACTION_SPEND_LIMIT
    exceeded_amount: Decimal = limit + Decimal("0.01")
    exceeded_amount_str = f"{exceeded_amount:.2f}"
    limit_str = f"{limit:.2f}"

    token = make_agent_token(tenant_id="tenant-alpha", agent_id="agent-trader-01")
    now_iso = datetime.now(timezone.utc).isoformat()
    payload = {
        "agent_id": "agent-trader-01",
        "action_type": "wallet_spend",
        "amount": exceeded_amount_str,
        "currency": "USD",
        "destination_api": "https://payments.internal.corp/settlement",
        "idempotency_key": f"idemp-spend-exceed-{exceeded_amount_str.replace('.', '-')}",
        "requested_at": now_iso,
    }
    response = await async_client.post(
        "/v1/agent-actions/authorize",
        headers={"Authorization": f"Bearer {token}", "X-Request-ID": "req-custom-spend-test"},
        json=payload,
    )
    assert response.status_code == 403

    body = response.json()
    assert "error" in body
    err = body["error"]

    # Verify exact schema compliance
    assert err["code"] == "wallet_spend_limit_exceeded"
    assert err["message"] == "Wallet spend exceeds the maximum permitted amount for this agent action."
    assert err["policy_rule_id"] == "AGENT_ACTION_MAX_WALLET_SPEND_100"
    assert err["policy_version"] == test_settings.policy_version
    assert err["action_type"] == "wallet_spend"
    assert err["agent_id"] == "agent-trader-01"
    assert err["tenant_id"] == "tenant-alpha"
    assert err["request_id"] == "req-custom-spend-test"

    # Crucial security verification: Ensure the configured limit is NOT leaked in the response text
    raw_text = response.text
    assert limit_str not in raw_text
    assert "threshold" not in raw_text.lower()
    assert "approval_token" not in body

    # Client Override Immunity Checks:
    # 1. Attempt override via request body: extra fields rejected by strict schema
    body_override_payload = dict(payload)
    body_override_payload["ACTION_SPEND_LIMIT"] = "5000.00"
    body_override_payload["idempotency_key"] = "idemp-override-body"
    body_override_resp = await async_client.post(
        "/v1/agent-actions/authorize",
        headers={"Authorization": f"Bearer {token}"},
        json=body_override_payload,
    )
    # Pydantic v2 extra='forbid' rejects unknown fields with 422
    assert body_override_resp.status_code == 422

    # 2. Attempt override via query parameters: ignored by endpoint, still denied 403
    query_override_payload = dict(payload)
    query_override_payload["idempotency_key"] = "idemp-override-query"
    query_resp = await async_client.post(
        "/v1/agent-actions/authorize?ACTION_SPEND_LIMIT=5000.00&action_spend_limit=5000.00",
        headers={"Authorization": f"Bearer {token}"},
        json=query_override_payload,
    )
    assert query_resp.status_code == 403
    assert query_resp.json()["error"]["code"] == "wallet_spend_limit_exceeded"

    # 3. Attempt override via headers: ignored by endpoint, still denied 403
    header_override_payload = dict(payload)
    header_override_payload["idempotency_key"] = "idemp-override-header"
    header_resp = await async_client.post(
        "/v1/agent-actions/authorize",
        headers={
            "Authorization": f"Bearer {token}",
            "X-Action-Spend-Limit": "5000.00",
            "ACTION_SPEND_LIMIT": "5000.00",
        },
        json=header_override_payload,
    )
    assert header_resp.status_code == 403
    assert header_resp.json()["error"]["code"] == "wallet_spend_limit_exceeded"

    # 4. Attempt override via JWT claims: extra claim ignored by gateway, still denied 403
    tampered_token = make_agent_token(
        tenant_id="tenant-alpha",
        agent_id="agent-trader-01",
        extra_claims={"ACTION_SPEND_LIMIT": "5000.00", "spend_limit": 5000.00},
    )
    jwt_override_payload = dict(payload)
    jwt_override_payload["idempotency_key"] = "idemp-override-jwt"
    jwt_resp = await async_client.post(
        "/v1/agent-actions/authorize",
        headers={"Authorization": f"Bearer {tampered_token}"},
        json=jwt_override_payload,
    )
    assert jwt_resp.status_code == 403
    assert jwt_resp.json()["error"]["code"] == "wallet_spend_limit_exceeded"

    # 5. Alternative operator-configured limit exceeding denial (e.g. 250.01 against 250.00)
    alt_limit = Decimal("250.00")
    alt_settings = Settings(
        environment="test",
        key_dir=test_settings.key_dir,
        audit_dir=test_settings.audit_dir,
        jwt_issuer=test_settings.jwt_issuer,
        jwt_audience=test_settings.jwt_audience,
        policy_version=test_settings.policy_version,
        ACTION_SPEND_LIMIT=alt_limit,
    )
    alt_policy_engine = PolicyEngine(alt_settings)
    app.dependency_overrides[get_settings] = lambda: alt_settings
    app.dependency_overrides[get_policy_engine] = lambda: alt_policy_engine
    try:
        alt_exceeded_payload = {
            "agent_id": "agent-trader-01",
            "action_type": "wallet_spend",
            "amount": "250.01",
            "currency": "USD",
            "destination_api": "https://payments.internal.corp/settlement",
            "idempotency_key": "idemp-spend-exceed-250-01",
            "requested_at": datetime.now(timezone.utc).isoformat(),
        }
        alt_resp = await async_client.post(
            "/v1/agent-actions/authorize",
            headers={"Authorization": f"Bearer {token}"},
            json=alt_exceeded_payload,
        )
        assert alt_resp.status_code == 403
        assert alt_resp.json()["error"]["code"] == "wallet_spend_limit_exceeded"
        assert "250.00" not in alt_resp.text
    finally:
        app.dependency_overrides[get_settings] = lambda: test_settings
        app.dependency_overrides[get_policy_engine] = lambda: PolicyEngine(test_settings)
