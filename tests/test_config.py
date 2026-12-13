"""Unit tests for configuration loading, validation, and schema generation."""

from decimal import Decimal
from pathlib import Path
import pytest

from agentaction_gateway.config import (
    ConfigError,
    GatewayConfig,
    generate_default_config_yaml,
    load_config,
)
from tests.conftest import make_test_license_key


def test_generate_default_config_yaml():
    yaml_text = generate_default_config_yaml()
    assert "gateway:" in yaml_text
    assert "127.0.0.1" in yaml_text
    assert "max_single_action_amount: \"500.00\"" in yaml_text
    assert "delete_production_database" in yaml_text
    assert "crypto.treasury_swap" in yaml_text
    assert "payroll.bonus_disburse" in yaml_text
    assert "stripe.refund_issue" in yaml_text
    assert "cloud.gpu_cluster_scale" in yaml_text
    assert 'tier: "community"' in yaml_text
    assert "max_agents: 1" in yaml_text
    assert "max_monthly_actions: 5000" in yaml_text


def test_load_valid_config(temp_dir: Path):
    cfg_file = temp_dir / "agentaction.yaml"
    cfg_file.write_text(generate_default_config_yaml(), encoding="utf-8")

    cfg = load_config(cfg_file)
    assert cfg.gateway.host == "127.0.0.1"
    assert cfg.gateway.port == 8000
    assert cfg.policy.currency == "USD"
    assert cfg.policy.max_single_action_amount == Decimal("500.00")
    assert cfg.policy.daily_budget_per_agent == Decimal("2000.00")
    assert cfg.license.is_community is True
    assert cfg.license.is_active is True
    assert cfg.license.effective_max_agents == 1
    assert cfg.license.effective_max_monthly_actions == 5000
    assert "delete_production_database" in cfg.policy.blocked_actions
    assert "crypto.treasury_swap" in cfg.policy.blocked_actions
    assert "payroll.bonus_disburse" in cfg.policy.blocked_actions
    assert "stripe.refund_issue" in cfg.policy.operational_actions
    assert "banking.ach_direct_debit" in cfg.policy.operational_actions


@pytest.mark.parametrize(
    "tier,expected_agents,expected_actions",
    [
        ("community", 1, 5_000),
        ("pro", 3, 100_000),
        ("business", 15, 1_000_000),
        ("enterprise", None, None),
    ],
)
def test_config_limit_lookup_all_tiers(temp_dir: Path, tier, expected_agents, expected_actions):
    signed_key = make_test_license_key(tier)
    cfg_file = temp_dir / f"agentaction_{tier}.yaml"
    cfg_file.write_text(generate_default_config_yaml(license_key=signed_key), encoding="utf-8")

    cfg = load_config(cfg_file)
    assert cfg.license.is_active is True
    assert cfg.license.effective_tier == tier
    assert cfg.license.effective_max_agents == expected_agents
    assert cfg.license.effective_max_monthly_actions == expected_actions


def test_config_rejects_unsigned_or_tampered_yaml_tier(temp_dir: Path):
    business_key = make_test_license_key("business")
    tampered_yaml = f"""
license:
  license_key: "{business_key}"
  tier: "enterprise"
  max_agents: null
gateway:
  host: "127.0.0.1"
  port: 8000
storage:
  database_path: "./db.sqlite"
policy:
  currency: "USD"
  max_single_action_amount: "100.00"
  daily_budget_per_agent: "500.00"
  blocked_actions: []
"""
    cfg_file = temp_dir / "tampered_tier.yaml"
    cfg_file.write_text(tampered_yaml, encoding="utf-8")
    cfg = load_config(cfg_file)
    assert cfg.license.is_active is True
    assert cfg.license.is_enterprise is False
    assert cfg.license.tier == "business"
    assert cfg.license.effective_max_agents == 15
    assert cfg.license.effective_max_monthly_actions == 1_000_000

    forged_yaml = """
license:
  license_key: "aa_lic_enterprise_forged_12345"
  tier: "enterprise"
  max_agents: null
"""
    forged_file = temp_dir / "forged.yaml"
    forged_file.write_text(forged_yaml, encoding="utf-8")
    forged_cfg = load_config(forged_file)
    assert forged_cfg.license.is_active is False


def test_missing_config_raises_informative_error(temp_dir: Path):
    missing_path = temp_dir / "nonexistent.yaml"
    with pytest.raises(ConfigError, match="Configuration file not found"):
        load_config(missing_path)


def test_cors_wildcard_prohibited(temp_dir: Path):
    bad_yaml = """
gateway:
  host: "127.0.0.1"
  port: 8000
  cors_origins: ["*"]
storage:
  database_path: "./db.sqlite"
policy:
  currency: "USD"
  max_single_action_amount: "100.00"
  daily_budget_per_agent: "500.00"
  blocked_actions: []
"""
    cfg_file = temp_dir / "bad_cors.yaml"
    cfg_file.write_text(bad_yaml, encoding="utf-8")
    with pytest.raises(ConfigError, match="Wildcard '\\*' in gateway.cors_origins is forbidden"):
        load_config(cfg_file)


def test_single_limit_exceeding_daily_budget_prohibited(temp_dir: Path):
    bad_yaml = """
gateway:
  host: "127.0.0.1"
  port: 8000
storage:
  database_path: "./db.sqlite"
policy:
  currency: "USD"
  max_single_action_amount: "5000.00"
  daily_budget_per_agent: "1000.00"
  blocked_actions: []
"""
    cfg_file = temp_dir / "invalid_limits.yaml"
    cfg_file.write_text(bad_yaml, encoding="utf-8")
    with pytest.raises(ConfigError, match="cannot exceed policy.daily_budget_per_agent"):
        load_config(cfg_file)


def test_invalid_currency_in_config(temp_dir: Path):
    bad_yaml = """
gateway:
  host: "127.0.0.1"
  port: 8000
storage:
  database_path: "./db.sqlite"
policy:
  currency: "bitcoin"
  max_single_action_amount: "10.00"
  daily_budget_per_agent: "100.00"
  blocked_actions: []
"""
    cfg_file = temp_dir / "bad_curr.yaml"
    cfg_file.write_text(bad_yaml, encoding="utf-8")
    with pytest.raises(ConfigError, match="policy.currency is invalid"):
        load_config(cfg_file)
