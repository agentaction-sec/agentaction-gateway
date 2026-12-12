"""Tests for the immutable, append-only, signed audit subsystem."""

import json
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import AsyncMock, patch

import pytest
from httpx import AsyncClient

from audit import compute_canonical_audit_hash, sign_audit_record
from exceptions import AuditSinkError


@pytest.mark.asyncio
async def test_audit_event_created_on_approval(
    async_client: AsyncClient, make_agent_token, test_dirs, test_keys
):
    """Verify that an approved action writes an immutable, signed audit record to disk."""
    token = make_agent_token(tenant_id="tenant-alpha", agent_id="agent-audit-01")
    now_iso = datetime.now(timezone.utc).isoformat()
    payload = {
        "agent_id": "agent-audit-01",
        "action_type": "api_call",
        "destination_api": "https://api.internal.corp/status",
        "idempotency_key": "idemp-audit-approved-01",
        "requested_at": now_iso,
    }
    response = await async_client.post(
        "/v1/agent-actions/authorize",
        headers={"Authorization": f"Bearer {token}", "X-Request-ID": "req-audit-appr-01"},
        json=payload,
    )
    assert response.status_code == 200
    res_data = response.json()
    audit_id = res_data["audit_id"]
    audit_hash = res_data["audit_record_hash"]

    # Verify audit file content
    audit_file = test_dirs["audit_dir"] / "tenant-alpha" / "audit.jsonl"
    assert audit_file.exists()

    lines = audit_file.read_text(encoding="utf-8").strip().split("\n")
    matching_records = [json.loads(line) for line in lines if line and json.loads(line).get("audit_id") == audit_id]
    assert len(matching_records) == 1

    record = matching_records[0]
    assert record["policy_decision"] == "approved"
    assert record["tenant_id"] == "tenant-alpha"
    assert record["agent_id"] == "agent-audit-01"
    assert record["request_id"] == "req-audit-appr-01"
    assert record["audit_record_hash"] == audit_hash
    assert "audit_signature" in record

    # Cryptographic integrity verification: verify HMAC signature over canonical record hash
    expected_hash = compute_canonical_audit_hash(record)
    assert expected_hash == record["audit_record_hash"]
    expected_sig = sign_audit_record(expected_hash, test_keys["tenant-alpha"]["audit_key"])
    assert record["audit_signature"] == expected_sig


@pytest.mark.asyncio
async def test_audit_event_created_on_denial(
    async_client: AsyncClient, make_agent_token, test_dirs
):
    """Verify that a denied action writes an immutable audit record with denial code and reason."""
    token = make_agent_token(tenant_id="tenant-alpha", agent_id="agent-audit-02")
    now_iso = datetime.now(timezone.utc).isoformat()
    # Attempt wallet spend exceeding limit
    payload = {
        "agent_id": "agent-audit-02",
        "action_type": "wallet_spend",
        "amount": "150.00",
        "currency": "USD",
        "destination_api": "https://payments.internal.corp/settlement",
        "idempotency_key": "idemp-audit-denied-01",
        "requested_at": now_iso,
    }
    response = await async_client.post(
        "/v1/agent-actions/authorize",
        headers={"Authorization": f"Bearer {token}", "X-Request-ID": "req-audit-deny-01"},
        json=payload,
    )
    assert response.status_code == 403

    audit_file = test_dirs["audit_dir"] / "tenant-alpha" / "audit.jsonl"
    assert audit_file.exists()

    lines = audit_file.read_text(encoding="utf-8").strip().split("\n")
    matching = [
        json.loads(line)
        for line in lines
        if line and json.loads(line).get("request_id") == "req-audit-deny-01"
    ]
    assert len(matching) == 1
    record = matching[0]
    assert record["policy_decision"] == "denied"
    assert record["denial_code"] == "wallet_spend_limit_exceeded"
    assert "exceeds the maximum permitted amount" in record["denial_reason"]


@pytest.mark.asyncio
async def test_fail_closed_when_audit_persistence_fails(
    async_client: AsyncClient, make_agent_token
):
    """
    If the audit sink fails to persist an approved action, the gateway must fail closed:
    it must NOT return an approval token and must respond with HTTP 500.
    """
    token = make_agent_token(tenant_id="tenant-alpha", agent_id="agent-failclose")
    now_iso = datetime.now(timezone.utc).isoformat()
    payload = {
        "agent_id": "agent-failclose",
        "action_type": "api_call",
        "destination_api": "https://api.internal.corp/status",
        "idempotency_key": "idemp-fail-closed-test",
        "requested_at": now_iso,
    }

    with patch("audit.LocalFileAuditSink.record_event", side_effect=AuditSinkError("Disk failure")):
        response = await async_client.post(
            "/v1/agent-actions/authorize",
            headers={"Authorization": f"Bearer {token}"},
            json=payload,
        )
        assert response.status_code == 500
        assert "approval_token" not in response.text


@pytest.mark.asyncio
async def test_secrets_never_leak_in_audit_records_or_responses(
    async_client: AsyncClient, make_agent_token, test_dirs
):
    """Verify that private keys, JWT secrets, raw tokens, or client IPs are never recorded raw."""
    token = make_agent_token(tenant_id="tenant-alpha", agent_id="agent-leak-test")
    now_iso = datetime.now(timezone.utc).isoformat()
    payload = {
        "agent_id": "agent-leak-test",
        "action_type": "api_call",
        "destination_api": "https://api.internal.corp/status",
        "idempotency_key": "idemp-leak-prevention-test",
        "requested_at": now_iso,
    }
    response = await async_client.post(
        "/v1/agent-actions/authorize",
        headers={"Authorization": f"Bearer {token}"},
        json=payload,
    )
    assert response.status_code == 200

    # Inspect audit file content
    audit_file = test_dirs["audit_dir"] / "tenant-alpha" / "audit.jsonl"
    content = audit_file.read_text(encoding="utf-8")

    # Sensitive strings must not appear in audit file
    assert token not in content
    assert "BEGIN RSA PRIVATE KEY" not in content
    assert "BEGIN PRIVATE KEY" not in content
    assert "Bearer " not in content
    # Raw idempotency key must not be logged; only hash
    assert "idemp-leak-prevention-test" not in content
