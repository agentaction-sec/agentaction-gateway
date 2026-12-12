"""Tests for Pydantic v2 strict schema validation and payload constraints."""

from datetime import datetime, timezone
import pytest
from httpx import AsyncClient


@pytest.mark.asyncio
async def test_extra_fields_forbidden(async_client: AsyncClient, make_agent_token):
    """Reject payloads containing unexpected or undocumented extra fields."""
    token = make_agent_token(agent_id="agent-001")
    now_iso = datetime.now(timezone.utc).isoformat()
    payload = {
        "agent_id": "agent-001",
        "action_type": "api_call",
        "destination_api": "https://api.internal.corp/status",
        "idempotency_key": "idemp-extra-test",
        "requested_at": now_iso,
        "unauthorized_field": "exploit_attempt",
    }
    response = await async_client.post(
        "/v1/agent-actions/authorize",
        headers={"Authorization": f"Bearer {token}"},
        json=payload,
    )
    assert response.status_code == 422
    assert response.json()["error"]["code"] == "validation_error"


@pytest.mark.asyncio
async def test_wallet_spend_missing_amount_and_currency(async_client: AsyncClient, make_agent_token):
    """Reject wallet_spend action if amount or currency is missing."""
    token = make_agent_token(agent_id="agent-001")
    now_iso = datetime.now(timezone.utc).isoformat()
    payload = {
        "agent_id": "agent-001",
        "action_type": "wallet_spend",
        "destination_api": "https://payments.internal.corp/transfers",
        "idempotency_key": "idemp-ws-missing",
        "requested_at": now_iso,
    }
    response = await async_client.post(
        "/v1/agent-actions/authorize",
        headers={"Authorization": f"Bearer {token}"},
        json=payload,
    )
    assert response.status_code == 422
    assert response.json()["error"]["code"] == "validation_error"


@pytest.mark.asyncio
async def test_non_financial_action_forbids_amount(async_client: AsyncClient, make_agent_token):
    """Reject non-financial action if amount or currency is provided."""
    token = make_agent_token(agent_id="agent-001")
    now_iso = datetime.now(timezone.utc).isoformat()
    payload = {
        "agent_id": "agent-001",
        "action_type": "api_call",
        "destination_api": "https://api.internal.corp/status",
        "idempotency_key": "idemp-amount-forbidden",
        "requested_at": now_iso,
        "amount": "50.00",
        "currency": "USD",
    }
    response = await async_client.post(
        "/v1/agent-actions/authorize",
        headers={"Authorization": f"Bearer {token}"},
        json=payload,
    )
    assert response.status_code == 422
    assert response.json()["error"]["code"] == "validation_error"


@pytest.mark.asyncio
async def test_invalid_currency_code(async_client: AsyncClient, make_agent_token):
    """Reject invalid ISO 4217 currency formats (lowercase, wrong length, symbols)."""
    token = make_agent_token(agent_id="agent-001")
    now_iso = datetime.now(timezone.utc).isoformat()

    for bad_curr in ["usd", "US", "USDD", "U$D", "123"]:
        payload = {
            "agent_id": "agent-001",
            "action_type": "wallet_spend",
            "destination_api": "https://payments.internal.corp/pay",
            "idempotency_key": f"idemp-curr-{bad_curr}",
            "requested_at": now_iso,
            "amount": "10.00",
            "currency": bad_curr,
        }
        response = await async_client.post(
            "/v1/agent-actions/authorize",
            headers={"Authorization": f"Bearer {token}"},
            json=payload,
        )
        assert response.status_code == 422, f"Currency {bad_curr} should have failed validation"


@pytest.mark.asyncio
async def test_invalid_amounts(async_client: AsyncClient, make_agent_token):
    """Reject negative amounts, scientific notation, and excessive decimals."""
    token = make_agent_token(agent_id="agent-001")
    now_iso = datetime.now(timezone.utc).isoformat()

    bad_amounts = ["-10.00", "1e5", "1E2", "50.005", "NaN", "Infinity", "-Infinity", "abc"]
    for bad_amt in bad_amounts:
        payload = {
            "agent_id": "agent-001",
            "action_type": "wallet_spend",
            "destination_api": "https://payments.internal.corp/pay",
            "idempotency_key": f"idemp-amt-{bad_amt}",
            "requested_at": now_iso,
            "amount": bad_amt,
            "currency": "USD",
        }
        response = await async_client.post(
            "/v1/agent-actions/authorize",
            headers={"Authorization": f"Bearer {token}"},
            json=payload,
        )
        assert response.status_code == 422, f"Amount {bad_amt} should have failed validation"


@pytest.mark.asyncio
async def test_naive_datetime_rejection(async_client: AsyncClient, make_agent_token):
    """Reject naive datetimes lacking explicit timezone offsets."""
    token = make_agent_token(agent_id="agent-001")
    payload = {
        "agent_id": "agent-001",
        "action_type": "api_call",
        "destination_api": "https://api.internal.corp/status",
        "idempotency_key": "idemp-naive-dt",
        "requested_at": "2026-10-17T12:00:00",  # No timezone Z or offset
    }
    response = await async_client.post(
        "/v1/agent-actions/authorize",
        headers={"Authorization": f"Bearer {token}"},
        json=payload,
    )
    assert response.status_code == 422


@pytest.mark.asyncio
async def test_deeply_nested_metadata_rejection(async_client: AsyncClient, make_agent_token):
    """Reject metadata structures exceeding nesting depth limit of 3."""
    token = make_agent_token(agent_id="agent-001")
    now_iso = datetime.now(timezone.utc).isoformat()
    deep_metadata = {"l1": {"l2": {"l3": {"l4": "too_deep"}}}}

    payload = {
        "agent_id": "agent-001",
        "action_type": "api_call",
        "destination_api": "https://api.internal.corp/status",
        "idempotency_key": "idemp-metadata-depth",
        "requested_at": now_iso,
        "metadata": deep_metadata,
    }
    response = await async_client.post(
        "/v1/agent-actions/authorize",
        headers={"Authorization": f"Bearer {token}"},
        json=payload,
    )
    assert response.status_code == 422
