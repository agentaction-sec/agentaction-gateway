"""Security hardening tests for input validation, SQLite atomicity, append-only triggers, permissions, and fail-closed errors."""

from concurrent.futures import ThreadPoolExecutor
from decimal import Decimal
import os
from pathlib import Path
import sqlite3
import threading

from fastapi.testclient import TestClient
from pydantic import ValidationError
import pytest
from typer.testing import CliRunner

from agentaction_gateway.api import create_app
from agentaction_gateway.audit import AuditStore
from agentaction_gateway.cli import app as cli_app
from agentaction_gateway.config import (
    GatewayConfig,
    LicenseConfig,
    PolicyConfig,
    StorageConfig,
    check_sensitive_file_permissions,
)
from agentaction_gateway.money import MoneyValidationError, parse_money
from agentaction_gateway.policy import PolicyEngine
from agentaction_gateway.schemas import AuditRecord, AuthorizeRequest, Decision
from tests.conftest import make_test_license_key


class _ZeroSpendProvider:
    def get_daily_approved_spend(self, agent_id: str, currency: str, for_utc_date=None) -> Decimal:
        return Decimal("0.00")


class _ExplodingSpendProvider:
    def get_daily_approved_spend(self, agent_id: str, currency: str, for_utc_date=None) -> Decimal:
        raise RuntimeError("simulated database outage")


def test_parse_money_rejects_bool():
    with pytest.raises(MoneyValidationError, match="Boolean values"):
        parse_money(True)
    with pytest.raises(MoneyValidationError, match="Boolean values"):
        parse_money(False)


@pytest.mark.parametrize(
    "bad_action",
    [
        "blocked_tool\u200b",
        "delete_production_database\u200b",
        "delete_production\u200cdatabase",
        "delete_production_database\r\n",
        "stripe.refund\tissue",
        "ｄｅｌｅｔｅ_production_database",
        "аdmin.delete",  # Cyrillic homoglyph 'а'
    ],
)
def test_unicode_and_control_char_tool_names_blocked(bad_action: str):
    cfg = PolicyConfig(
        currency="USD",
        max_single_action_amount=Decimal("500.00"),
        daily_budget_per_agent=Decimal("2000.00"),
        blocked_actions=["delete_production_database", "blocked_tool"],
    )
    engine = PolicyEngine(config=cfg, spend_provider=_ZeroSpendProvider())

    res = engine.evaluate(agent_id="agent-01", action=bad_action, raw_amount="10.00")
    assert res.decision == Decision.BLOCKED

    # AuthorizeRequest schema also rejects non-ASCII/control characters (unless NFKC collapses cleanly to a valid identifier)
    if bad_action != "ｄｅｌｅｔｅ_production_database":
        with pytest.raises(ValidationError):
            AuthorizeRequest(agent_id="agent-01", action=bad_action, amount="10.00")


def test_concurrent_spend_requests_atomic_daily_cap(temp_dir: Path):
    """Two concurrent $1000 requests against a $1000 daily cap -> strictly 1 APPROVED, 1 BLOCKED."""
    db_path = temp_dir / "race_audit.db"
    store = AuditStore(db_path)
    cfg = GatewayConfig(
        storage=StorageConfig(database_path=str(db_path)),
        policy=PolicyConfig(
            currency="USD",
            max_single_action_amount=Decimal("1000.00"),
            daily_budget_per_agent=Decimal("1000.00"),
            blocked_actions=[],
        ),
        license=LicenseConfig(license_key=make_test_license_key("business"), tier="business", max_agents=15),
    )
    app = create_app(config=cfg, audit_store=store)
    client = TestClient(app)

    barrier = threading.Barrier(2)

    def _send_request() -> str:
        barrier.wait(timeout=5)
        resp = client.post(
            "/v1/authorize",
            json={
                "agent_id": "agent-race-01",
                "action": "stripe.refund_issue",
                "amount": "1000.00",
                "currency": "USD",
            },
        )
        assert resp.status_code == 200
        return resp.json()["decision"]

    with ThreadPoolExecutor(max_workers=2) as pool:
        decisions = list(pool.map(lambda _: _send_request(), range(2)))

    assert sorted(decisions) == ["APPROVED", "BLOCKED"]
    assert store.get_daily_approved_spend("agent-race-01", "USD") == Decimal("1000.00")


def test_audit_log_triggers_block_update_and_delete(temp_db: AuditStore):
    """SQLite engine-level triggers must abort UPDATE and DELETE on audit_log."""
    temp_db.append(
        AuditRecord(
            timestamp="2026-12-31T00:00:00Z",
            agent_id="agent-audit",
            action="stripe.refund_issue",
            amount="10.00",
            currency="USD",
            decision=Decision.APPROVED,
            reason="ok",
        )
    )
    conn = sqlite3.connect(str(temp_db.db_path))
    try:
        with pytest.raises((sqlite3.IntegrityError, sqlite3.OperationalError), match="append-only"):
            conn.execute("UPDATE audit_log SET decision = 'BLOCKED' WHERE id = 1;")
        with pytest.raises((sqlite3.IntegrityError, sqlite3.OperationalError), match="append-only"):
            conn.execute("DELETE FROM audit_log WHERE id = 1;")
    finally:
        conn.close()


def test_unexpected_exception_in_evaluation_fails_closed():
    cfg = PolicyConfig(
        currency="USD",
        max_single_action_amount=Decimal("500.00"),
        daily_budget_per_agent=Decimal("2000.00"),
    )
    engine = PolicyEngine(config=cfg, spend_provider=_ExplodingSpendProvider())
    result = engine.evaluate(agent_id="agent-01", action="stripe.refund_issue", raw_amount="10.00")
    assert result.decision == Decision.BLOCKED
    assert result.reason == "BLOCKED: Policy evaluation error"


def test_file_permission_warnings(temp_dir: Path):
    cfg_file = temp_dir / "agentaction.yaml"
    cfg_file.write_text("gateway: {}\n", encoding="utf-8")
    os.chmod(cfg_file, 0o666)
    cfg_warnings = check_sensitive_file_permissions(cfg_file)
    assert any("world-writable" in w for w in cfg_warnings)

    key_file = temp_dir / "ed25519.key"
    key_file.write_text("dummy", encoding="utf-8")
    os.chmod(key_file, 0o644)
    key_warnings = check_sensitive_file_permissions(key_file, is_private_key=True)
    assert any("group/world-readable" in w for w in key_warnings)


def test_simulate_exits_nonzero_on_malformed_existing_config(temp_dir: Path):
    bad_cfg = temp_dir / "bad.yaml"
    bad_cfg.write_text("gateway: [unclosed\n", encoding="utf-8")
    runner = CliRunner()
    res = runner.invoke(cli_app, ["simulate", "--config", str(bad_cfg)])
    assert res.exit_code == 1
    assert "Configuration error" in res.output
