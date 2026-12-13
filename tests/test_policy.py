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


class MockMonthlyActionProvider:
    """Mock monthly action counter for testing max_monthly_actions enforcement."""
    def __init__(self, count: int = 0):
        self.count = count

    def get_monthly_action_count(self, for_utc_month=None) -> int:
        return self.count


def test_inactive_or_missing_license_fails_closed(policy_config):
    """When no valid license is configured, all requests must be blocked fail-closed."""
    inactive_cfg = LicenseConfig(license_key=None, tier="business")
    engine = PolicyEngine(
        config=policy_config,
        spend_provider=MockSpendProvider(),
        license_config=inactive_cfg,
    )
    result = engine.evaluate("agent-01", "stripe.refund_issue", raw_amount="10.00")
    assert result.decision == Decision.BLOCKED
    assert result.reason == "BLOCKED: No active license"

    invalid_key_cfg = LicenseConfig(license_key="invalid_format_key", tier="business")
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


@pytest.mark.parametrize(
    "tier,max_agents,max_monthly_actions",
    [
        ("community", 1, 5_000),
        ("pro", 3, 100_000),
        ("business", 15, 1_000_000),
    ],
)
def test_capped_tiers_allow_at_limit_and_deny_above_limit(
    policy_config, tier, max_agents, max_monthly_actions
):
    """
    Verify exact boundary enforcement for Community (1/5000), Pro (3/100000), and Business (15/1000000):
    - Allow at exactly max_agents and max_monthly_actions.
    - Deny at limit + 1 for both max_agents and max_monthly_actions.
    """
    key = None if tier == "community" else make_test_license_key(tier)
    # Even if YAML claims enterprise, signed key claims enforce the tier's real limits.
    lic_cfg = LicenseConfig(
        license_key=key,
        tier="community" if tier == "community" else "enterprise",
        max_agents=1 if tier == "community" else None,
        max_monthly_actions=5_000 if tier == "community" else None,
    )

    registered = [f"agent-{i}" for i in range(1, max_agents + 1)]
    agent_mock = MockAgentProvider(registered_agents=registered)

    # 1. Exactly at max_agents and exactly at max_monthly_actions (prior = limit - 1 -> this is limit-th action)
    engine_at_limit = PolicyEngine(
        config=policy_config,
        spend_provider=MockSpendProvider(),
        agent_provider=agent_mock,
        license_config=lic_cfg,
        monthly_action_provider=MockMonthlyActionProvider(count=max_monthly_actions - 1),
    )
    for existing_agent in registered:
        res_ok = engine_at_limit.evaluate(existing_agent, "stripe.refund_issue", raw_amount="10.00")
        assert res_ok.decision == Decision.APPROVED

    # 2. Exceeding max_agents (agent limit + 1) -> BLOCKED
    res_over_agents = engine_at_limit.evaluate(
        f"agent-{max_agents + 1}-new", "stripe.refund_issue", raw_amount="10.00"
    )
    assert res_over_agents.decision == Decision.BLOCKED
    assert "LICENSE_AGENT_LIMIT_EXCEEDED" in res_over_agents.reason

    # 3. Exceeding max_monthly_actions (prior = limit -> (limit + 1)-th action) -> BLOCKED
    engine_over_actions = PolicyEngine(
        config=policy_config,
        spend_provider=MockSpendProvider(),
        agent_provider=agent_mock,
        license_config=lic_cfg,
        monthly_action_provider=MockMonthlyActionProvider(count=max_monthly_actions),
    )
    res_over_actions = engine_over_actions.evaluate(
        registered[0], "stripe.refund_issue", raw_amount="10.00"
    )
    assert res_over_actions.decision == Decision.BLOCKED
    assert "LICENSE_MONTHLY_ACTION_LIMIT_EXCEEDED" in res_over_actions.reason


def test_enterprise_license_tier_allows_unlimited_agents_and_actions(policy_config):
    """Enterprise tier ($9,999/mo) allows unlimited distinct agents and monthly actions."""
    enterprise_key = make_test_license_key("enterprise")
    enterprise_cfg = LicenseConfig(
        license_key=enterprise_key,
        tier="enterprise",
        max_agents=None,
        max_monthly_actions=None,
    )
    many_agents = [f"agent-{i}" for i in range(1, 101)]
    agent_mock = MockAgentProvider(registered_agents=many_agents)

    engine = PolicyEngine(
        config=policy_config,
        spend_provider=MockSpendProvider(),
        agent_provider=agent_mock,
        license_config=enterprise_cfg,
        monthly_action_provider=MockMonthlyActionProvider(count=50_000_000),
    )

    # 101st new agent and 50,000,001st monthly action remain permitted
    res = engine.evaluate("agent-101-new", "stripe.refund_issue", raw_amount="50.00")
    assert res.decision == Decision.APPROVED


