"""Integration tests for FastAPI gateway endpoints, CORS, validation, and audit persistence."""

from decimal import Decimal
from pathlib import Path
from fastapi.testclient import TestClient
import pytest

from agentaction_gateway.api import create_app
from agentaction_gateway.audit import AuditStore
from agentaction_gateway.config import (
    GatewayConfig,
    GatewayServerConfig,
    PolicyConfig,
    StorageConfig,
)
from agentaction_gateway.schemas import Decision
from tests.conftest import make_test_license_key


@pytest.fixture
def test_client(temp_dir: Path):
    db_path = temp_dir / "api_test_audit.db"
    store = AuditStore(db_path)
    config = GatewayConfig(
        gateway=GatewayServerConfig(
            host="127.0.0.1",
            port=8000,
            cors_origins=["http://allowed.local"],
        ),
        storage=StorageConfig(database_path=str(db_path)),
        policy=PolicyConfig(
            currency="USD",
            max_single_action_amount=Decimal("500.00"),
            daily_budget_per_agent=Decimal("1500.00"),
            blocked_actions=["delete_production_database"],
        ),
    )
    app = create_app(config=config, audit_store=store)
    client = TestClient(app)
    return client, store


def test_health_endpoint(test_client):
    client, _ = test_client
    response = client.get("/health")
    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "ok"
    assert data["database_ok"] is True
    assert "version" in data


def test_authorize_approved_action_persists_to_audit(test_client):
    client, store = test_client
    payload = {
        "agent_id": "agent-finance-01",
        "action": "stripe.create_charge",
        "amount": "150.00",
        "currency": "USD",
        "metadata": {"invoice_id": "inv_999"},
    }
    response = client.post("/v1/authorize", json=payload)
    assert response.status_code == 200
    data = response.json()
    assert data["decision"] == Decision.APPROVED.value
    assert data["agent_id"] == "agent-finance-01"
    assert data["action"] == "stripe.create_charge"
    assert data["amount"] == "150.00"
    assert data["currency"] == "USD"
    assert "timestamp" in data

    # Verify audit store record
    assert store.count() == 1
    recent = store.get_recent(limit=1)
    assert recent[0].decision == Decision.APPROVED
    assert recent[0].amount == "150.00"
    assert "inv_999" in recent[0].metadata


def test_authorize_blocked_action_persists_to_audit(test_client):
    client, store = test_client
    payload = {
        "agent_id": "agent-rogue",
        "action": "delete_production_database",
        "amount": "0.00",
    }
    response = client.post("/v1/authorize", json=payload)
    assert response.status_code == 200
    data = response.json()
    assert data["decision"] == Decision.BLOCKED.value
    assert "explicitly prohibited" in data["reason"]

    # Verify audit store record was created even for blocked attempt
    assert store.count() == 1
    recent = store.get_recent(limit=1)
    assert recent[0].decision == Decision.BLOCKED
    assert recent[0].action == "delete_production_database"


def test_extra_fields_forbidden_in_request(test_client):
    client, _ = test_client
    payload = {
        "agent_id": "agent-01",
        "action": "test_action",
        "amount": "10.00",
        "unauthorized_field": "hacker_payload",
    }
    response = client.post("/v1/authorize", json=payload)
    assert response.status_code == 422
    err_body = response.json()
    assert "details" in err_body
    assert any("Extra inputs are not permitted" in d for d in err_body["details"])


def test_cors_restrictions(test_client):
    client, _ = test_client
    # Allowed origin
    res_allowed = client.options(
        "/v1/authorize",
        headers={
            "Origin": "http://allowed.local",
            "Access-Control-Request-Method": "POST",
        },
    )
    assert res_allowed.headers.get("access-control-allow-origin") == "http://allowed.local"

    # Disallowed origin
    res_disallowed = client.options(
        "/v1/authorize",
        headers={
            "Origin": "http://malicious.origin.com",
            "Access-Control-Request-Method": "POST",
        },
    )
    assert "access-control-allow-origin" not in res_disallowed.headers


def test_api_license_tier_enforcement_fifteen_agents_and_sixteenth_blocked(temp_dir: Path):
    """End-to-end HTTP verification of the 15-agent Business tier limit."""
    db_path = temp_dir / "business_audit.db"
    store = AuditStore(db_path)
    from agentaction_gateway.config import LicenseConfig
    config = GatewayConfig(
        storage=StorageConfig(database_path=str(db_path)),
        license=LicenseConfig(
            license_key=make_test_license_key("business"),
            tier="business",
            max_agents=15,
            max_monthly_actions=1_000_000,
        ),
    )
    app = create_app(config=config, audit_store=store)
    client = TestClient(app)

    # 1. Authorize actions for 15 distinct agents -> all approved
    for i in range(1, 16):
        res = client.post(
            "/v1/authorize",
            json={
                "agent_id": f"agent-business-{i}",
                "action": "stripe.refund_issue",
                "amount": "25.00",
                "currency": "USD",
            },
        )
        assert res.status_code == 200
        assert res.json()["decision"] == "APPROVED"

    # Distinct registered agents in DB must be exactly 15
    assert len(store.get_registered_agents()) == 15

    # 2. 16th distinct agent sends a request -> MUST be BLOCKED with exact reason
    res_16th = client.post(
        "/v1/authorize",
        json={
            "agent_id": "agent-business-16",
            "action": "stripe.refund_issue",
            "amount": "25.00",
            "currency": "USD",
        },
    )
    assert res_16th.status_code == 200
    data_16th = res_16th.json()
    assert data_16th["decision"] == "BLOCKED"
    assert "LICENSE_AGENT_LIMIT_EXCEEDED" in data_16th["reason"]
    assert "Business plan allows up to 15 agents" in data_16th["reason"]

    # Blocked 16th agent MUST NOT be counted towards registered agents
    assert len(store.get_registered_agents()) == 15

    # 3. Existing registered agent (e.g. agent-business-1) can still execute actions
    res_existing = client.post(
        "/v1/authorize",
        json={
            "agent_id": "agent-business-1",
            "action": "stripe.refund_issue",
            "amount": "15.00",
            "currency": "USD",
        },
    )
    assert res_existing.status_code == 200
    assert res_existing.json()["decision"] == "APPROVED"


def test_api_community_default_allows_one_agent_blocks_second(temp_dir: Path):
    """Default Community tier allows 1 active agent and blocks 2nd distinct agent."""
    db_path = temp_dir / "community_audit.db"
    store = AuditStore(db_path)
    config = GatewayConfig(storage=StorageConfig(database_path=str(db_path)))
    app = create_app(config=config, audit_store=store)
    client = TestClient(app)

    res1 = client.post(
        "/v1/authorize",
        json={
            "agent_id": "agent-eval-1",
            "action": "stripe.refund_issue",
            "amount": "25.00",
            "currency": "USD",
        },
    )
    assert res1.status_code == 200
    assert res1.json()["decision"] == "APPROVED"

    res2 = client.post(
        "/v1/authorize",
        json={
            "agent_id": "agent-eval-2",
            "action": "stripe.refund_issue",
            "amount": "25.00",
            "currency": "USD",
        },
    )
    assert res2.status_code == 200
    assert res2.json()["decision"] == "BLOCKED"
    assert "Community plan allows up to 1 agent" in res2.json()["reason"]


def test_api_inactive_license_fails_closed(temp_dir: Path):
    """End-to-end HTTP verification that missing/inactive license blocks fail-closed."""
    db_path = temp_dir / "inactive_lic_audit.db"
    store = AuditStore(db_path)
    from agentaction_gateway.config import LicenseConfig
    config = GatewayConfig(
        storage=StorageConfig(database_path=str(db_path)),
        license=LicenseConfig(license_key=None, tier="business"),
    )
    app = create_app(config=config, audit_store=store)
    client = TestClient(app)

    res = client.post(
        "/v1/authorize",
        json={
            "agent_id": "agent-test",
            "action": "stripe.refund_issue",
            "amount": "10.00",
            "currency": "USD",
        },
    )
    assert res.status_code == 200
    data = res.json()
    assert data["decision"] == "BLOCKED"
    assert data["reason"] == "BLOCKED: No active license"
