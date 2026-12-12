"""Unit tests for deterministic policy evaluation and exact boundary semantics."""

from decimal import Decimal
import pytest

from agentaction_gateway.config import LicenseConfig, PolicyConfig
from agentaction_gateway.policy import PolicyEngine
from agentaction_gateway.schemas import Decision
from tests.conftest import make_test_license_key


class MockSpendProvider:
    """Mock spend provider for testing policy logic in isolation."""
    def __init__(self, spend_map: dict = None):
        self.spend_map = spend_map or {}

    def get_daily_approved_spend(self, agent_id: str, currency: str, for_utc_date=None) -> Decimal:
        return self.spend_map.get((agent_id, currency), Decimal("0.00"))


@pytest.fixture
def policy_config():
    return PolicyConfig(
        currency="USD",
        max_single_action_amount=Decimal("500.00"),
        daily_budget_per_agent=Decimal("2000.00"),
        blocked_actions=["delete_production_database", "export_private_keys"],
    )


def test_blocked_action_rejected(policy_config):
    engine = PolicyEngine(config=policy_config, spend_provider=MockSpendProvider())
    result = engine.evaluate(
        agent_id="agent-01",
        action="delete_production_database",
        raw_amount="0.00",
    )
    assert result.decision == Decision.BLOCKED
    assert "explicitly prohibited" in result.reason


def test_currency_mismatch_rejected(policy_config):
    engine = PolicyEngine(config=policy_config, spend_provider=MockSpendProvider())
    result = engine.evaluate(
        agent_id="agent-01",
        action="wire.transfer",
        raw_amount="100.00",
        raw_currency="EUR",
    )
    assert result.decision == Decision.BLOCKED
    assert "Currency mismatch" in result.reason


def test_single_action_limit_exact_boundary(policy_config):
    """
    Boundary rule:
    - Exactly equal to limit (500.00) is APPROVED.
    - 500.01 is BLOCKED.
    """
    engine = PolicyEngine(config=policy_config, spend_provider=MockSpendProvider())
    
    # Exactly equal
    result_equal = engine.evaluate(
        agent_id="agent-01",
        action="cloud.launch",
        raw_amount="500.00",
    )
    assert result_equal.decision == Decision.APPROVED

    # One cent over
    result_over = engine.evaluate(
        agent_id="agent-01",
        action="cloud.launch",
        raw_amount="500.01",
    )
    assert result_over.decision == Decision.BLOCKED
    assert "exceeds single-action limit" in result_over.reason


def test_daily_budget_exact_boundary(policy_config):
    """
    Daily budget boundary rule:
    - Daily budget is 2000.00.
    - Current spend is 1600.00.
    - Request 400.00 -> total 2000.00 -> APPROVED.
    - Request 400.01 -> total 2000.01 -> BLOCKED.
    """
    spend_mock = MockSpendProvider({("agent-01", "USD"): Decimal("1600.00")})
    engine = PolicyEngine(config=policy_config, spend_provider=spend_mock)

    # Exactly fills daily budget
    res_fits = engine.evaluate(
        agent_id="agent-01",
        action="compute.provision",
        raw_amount="400.00",
    )
    assert res_fits.decision == Decision.APPROVED

    # Exceeds daily budget by 1 cent
    res_exceeds = engine.evaluate(
        agent_id="agent-01",
        action="compute.provision",
        raw_amount="400.01",
    )
    assert res_exceeds.decision == Decision.BLOCKED
    assert "Daily budget exceeded" in res_exceeds.reason


def test_zero_amount_action_approved(policy_config):
    engine = PolicyEngine(config=policy_config, spend_provider=MockSpendProvider())
    result = engine.evaluate(
        agent_id="agent-01",
        action="read_status",
        raw_amount=None,
    )
    assert result.decision == Decision.APPROVED
    assert result.amount == Decimal("0.00")


def test_enterprise_financial_actions_evaluation():
    """Verify policy evaluation across the 8 realistic B2B financial actions."""
    cfg = PolicyConfig(
        currency="USD",
        max_single_action_amount=Decimal("500.00"),
        daily_budget_per_agent=Decimal("2000.00"),
        blocked_actions=[
            "crypto.treasury_swap",
            "payroll.bonus_disburse",
        ],
    )
    spend_mock = MockSpendProvider({("agent-ap", "USD"): Decimal("1800.00")})
    engine = PolicyEngine(config=cfg, spend_provider=spend_mock)

    # 1. stripe.refund_issue within limits -> APPROVED
    res = engine.evaluate("agent-cs", "stripe.refund_issue", raw_amount="85.00")
    assert res.decision == Decision.APPROVED

    # 2. cloud.gpu_cluster_scale exceeding single limit -> BLOCKED
    res = engine.evaluate("agent-mlops", "cloud.gpu_cluster_scale", raw_amount="1250.00")
    assert res.decision == Decision.BLOCKED
    assert "exceeds single-action limit" in res.reason

    # 3. crypto.treasury_swap -> BLOCKED (high-risk prohibited)
    res = engine.evaluate("agent-treasury", "crypto.treasury_swap", raw_amount="300.00")
    assert res.decision == Decision.BLOCKED
    assert "prohibited" in res.reason

    # 4. payroll.bonus_disburse -> BLOCKED (high-risk prohibited)
    res = engine.evaluate("agent-hr", "payroll.bonus_disburse", raw_amount="450.00")
    assert res.decision == Decision.BLOCKED
    assert "prohibited" in res.reason

    # 5. ads.campaign_budget_increase within limit -> APPROVED
    res = engine.evaluate("agent-mkt", "ads.campaign_budget_increase", raw_amount="250.00")
    assert res.decision == Decision.APPROVED

    # 6. saas.enterprise_seat_purchase within limit -> APPROVED
    res = engine.evaluate("agent-it", "saas.enterprise_seat_purchase", raw_amount="180.00")
    assert res.decision == Decision.APPROVED

    # 7. erp.invoice_auto_approve within limit -> APPROVED
    res = engine.evaluate("agent-ap", "erp.invoice_auto_approve", raw_amount="150.00")
    assert res.decision == Decision.APPROVED

    # 8. banking.ach_direct_debit exceeding daily budget (1800 + 350 = 2150 > 2000) -> BLOCKED
    res = engine.evaluate("agent-ap", "banking.ach_direct_debit", raw_amount="350.00")
    assert res.decision == Decision.BLOCKED
    assert "Daily budget exceeded" in res.reason


class MockAgentProvider:
    """Mock agent provider returning active registered agent IDs."""
    def __init__(self, registered_agents: list = None):
        self.registered_agents = registered_agents or []

    def get_registered_agents(self) -> list:
        return list(self.registered_agents)


def test_inactive_or_missing_license_fails_closed(policy_config):
    """When no valid license is configured, all requests must be blocked fail-closed."""
    inactive_cfg = LicenseConfig(license_key=None, tier="starter")
    engine = PolicyEngine(
        config=policy_config,
        spend_provider=MockSpendProvider(),
        license_config=inactive_cfg,
    )
    result = engine.evaluate("agent-01", "stripe.refund_issue", raw_amount="10.00")
    assert result.decision == Decision.BLOCKED
    assert result.reason == "BLOCKED: No active license"

    invalid_key_cfg = LicenseConfig(license_key="invalid_format_key", tier="starter")
    engine2 = PolicyEngine(
        config=policy_config,
        spend_provider=MockSpendProvider(),
        license_config=invalid_key_cfg,
    )
    result2 = engine2.evaluate("agent-01", "stripe.refund_issue", raw_amount="10.00")
    assert result2.decision == Decision.BLOCKED
    assert result2.reason == "BLOCKED: No active license"

    # Unsigned enterprise prefix key must also be rejected fail-closed
    forged_cfg = LicenseConfig(license_key="aa_lic_enterprise_forged_without_signature", tier="enterprise", max_agents=None)
    engine3 = PolicyEngine(
        config=policy_config,
        spend_provider=MockSpendProvider(),
        license_config=forged_cfg,
    )
    result3 = engine3.evaluate("agent-01", "stripe.refund_issue", raw_amount="10.00")
    assert result3.decision == Decision.BLOCKED
    assert result3.reason == "BLOCKED: No active license"


def test_starter_license_tier_enforces_five_agent_limit(policy_config):
    """Starter tier ($499/mo) allows up to 5 distinct agents; 6th distinct agent is blocked."""
    starter_key = make_test_license_key("starter", max_agents=5)
    # Even if YAML/config tries to lie about tier="enterprise", signed claims enforce max_agents=5.
    starter_cfg = LicenseConfig(license_key=starter_key, tier="enterprise", max_agents=None)
    registered = ["agent-1", "agent-2", "agent-3", "agent-4", "agent-5"]
    agent_mock = MockAgentProvider(registered_agents=registered)

    engine = PolicyEngine(
        config=policy_config,
        spend_provider=MockSpendProvider(),
        agent_provider=agent_mock,
        license_config=starter_cfg,
    )

    # 1. Any of the existing 5 agents should be approved
    for existing_agent in registered:
        res = engine.evaluate(existing_agent, "stripe.refund_issue", raw_amount="10.00")
        assert res.decision == Decision.APPROVED

    # 2. 6th distinct agent must be strictly blocked with exact required reason
    res_6th = engine.evaluate("agent-6-new", "stripe.refund_issue", raw_amount="10.00")
    assert res_6th.decision == Decision.BLOCKED
    assert res_6th.reason == (
        "LICENSE_AGENT_LIMIT_EXCEEDED: Starter plan allows up to 5 agents. "
        "Upgrade to Enterprise ($9,999/mo) for unlimited agents."
    )


def test_enterprise_license_tier_allows_unlimited_agents(policy_config):
    """Enterprise tier ($9,999/mo) allows unlimited distinct agents."""
    enterprise_key = make_test_license_key("enterprise")
    enterprise_cfg = LicenseConfig(license_key=enterprise_key, tier="enterprise", max_agents=None)
    many_agents = [f"agent-{i}" for i in range(1, 25)]
    agent_mock = MockAgentProvider(registered_agents=many_agents)

    engine = PolicyEngine(
        config=policy_config,
        spend_provider=MockSpendProvider(),
        agent_provider=agent_mock,
        license_config=enterprise_cfg,
    )

    # 26th new agent is permitted without quota blockage
    res = engine.evaluate("agent-26-new", "stripe.refund_issue", raw_amount="50.00")
    assert res.decision == Decision.APPROVED


def test_community_license_tier_enforces_single_agent_limit(policy_config):
    """Community / Evaluation tier ($0/mo) allows 1 agent; 2nd agent is blocked."""
    community_cfg = LicenseConfig(license_key=None, tier="community", max_agents=1)
    agent_mock = MockAgentProvider(registered_agents=["agent-1"])

    engine = PolicyEngine(
        config=policy_config,
        spend_provider=MockSpendProvider(),
        agent_provider=agent_mock,
        license_config=community_cfg,
    )

    # 1. Existing registered agent is permitted
    res_1 = engine.evaluate("agent-1", "stripe.refund_issue", raw_amount="10.00")
    assert res_1.decision == Decision.APPROVED

    # 2. 2nd distinct agent is blocked
    res_2 = engine.evaluate("agent-2", "stripe.refund_issue", raw_amount="10.00")
    assert res_2.decision == Decision.BLOCKED
    assert "Community / Evaluation tier allows 1 agent" in res_2.reason


