"""Tests for Typer CLI commands: init, status, and simulate."""

from pathlib import Path
from typer.testing import CliRunner
import pytest

from agentaction_gateway.cli import app
from tests.conftest import make_test_license_key

runner = CliRunner()


def test_cli_help():
    result = runner.invoke(app, ["--help"])
    assert result.exit_code == 0
    assert "B2B CLI-first policy enforcement gateway" in result.output
    assert "init" in result.output
    assert "start" in result.output
    assert "status" in result.output
    assert "simulate" in result.output


def test_cli_version():
    result = runner.invoke(app, ["--version"])
    assert result.exit_code == 0
    assert "0.1.0" in result.output


def test_cli_init_creates_file_and_protects_existing(temp_dir: Path):
    target_config = temp_dir / "agentaction.yaml"
    
    # 1. First run creates the file
    res1 = runner.invoke(app, ["init", "--config", str(target_config)])
    assert res1.exit_code == 0
    assert "Successfully initialized configuration file" in res1.output
    assert target_config.exists()

    # 2. Second run without --force refuses to overwrite
    res2 = runner.invoke(app, ["init", "--config", str(target_config)])
    assert res2.exit_code == 0
    assert "Configuration file already exists" in res2.output

    # 3. Third run with --force overwrites
    res3 = runner.invoke(app, ["init", "--config", str(target_config), "--force"])
    assert res3.exit_code == 0
    assert "Successfully initialized configuration file" in res3.output


def test_cli_status_empty_db(temp_dir: Path):
    empty_db = temp_dir / "empty_audit.db"
    res = runner.invoke(app, ["status", "--db-path", str(empty_db)])
    assert res.exit_code == 0
    assert "Audit log at" in res.output or "No audit database found" in res.output


def test_cli_simulate_isolated(temp_dir: Path):
    config_file = temp_dir / "agentaction.yaml"
    runner.invoke(app, ["init", "--config", str(config_file)])
    
    # Run simulation with isolated flag
    res = runner.invoke(app, ["simulate", "--config", str(config_file), "--isolated"])
    assert res.exit_code == 0
    assert "Starting AgentAction Gateway End-to-End Simulation" in res.output
    assert "Scenario 1: Legitimate Operational Spend" in res.output
    assert "APPROVED" in res.output
    assert "BLOCKED" in res.output
    assert "Simulation Completed Successfully" in res.output


def test_cli_license_status_and_subcommand(temp_dir: Path):
    cfg_file = temp_dir / "agentaction.yaml"
    db_file = temp_dir / "license_test.db"
    runner.invoke(app, ["init", "--config", str(cfg_file)])

    # 1. `agentaction license status`
    res_status = runner.invoke(
        app,
        ["license", "status", "--config", str(cfg_file), "--db-path", str(db_file)],
    )
    assert res_status.exit_code == 0
    assert "Commercial License Status & Agent Quota" in res_status.output
    assert "Community (Free) ($0/mo)" in res_status.output
    assert "1 Agent" in res_status.output

    # 2. `agentaction license` without subcommand
    res_root = runner.invoke(
        app,
        ["license", "--config", str(cfg_file), "--db-path", str(db_file)],
    )
    assert res_root.exit_code == 0
    assert "Commercial License Status & Agent Quota" in res_root.output


def test_cli_license_activate_pro_business_and_enterprise(temp_dir: Path):
    cfg_file = temp_dir / "agentaction.yaml"
    db_file = temp_dir / "lic_activate.db"
    runner.invoke(app, ["init", "--config", str(cfg_file)])

    pro_key = make_test_license_key("pro")
    business_key = make_test_license_key("business")
    enterprise_key = make_test_license_key("enterprise")

    # 1. Activate Pro Key
    res_pro = runner.invoke(
        app,
        ["license", "activate", pro_key, "--config", str(cfg_file), "--db-path", str(db_file)],
    )
    assert res_pro.exit_code == 0
    assert "License Activated Successfully" in res_pro.output
    assert "Pro" in res_pro.output
    assert "3 Agents" in res_pro.output

    # 2. Activate Business Key
    res_business = runner.invoke(
        app,
        ["license", "activate", business_key, "--config", str(cfg_file), "--db-path", str(db_file)],
    )
    assert res_business.exit_code == 0
    assert "License Activated Successfully" in res_business.output
    assert "Business" in res_business.output
    assert "15 Agents" in res_business.output

    # 3. Activate Enterprise Key
    res_enterprise = runner.invoke(
        app,
        ["license", "activate", enterprise_key, "--config", str(cfg_file), "--db-path", str(db_file)],
    )
    assert res_enterprise.exit_code == 0
    assert "License Activated Successfully" in res_enterprise.output
    assert "Enterprise" in res_enterprise.output
    assert "Unlimited Agents" in res_enterprise.output

    # 3. Invalid key format and forged unsigned key rejection
    for bad_key in ("invalid_key_prefix", "aa_lic_enterprise_forged_12345"):
        res_bad = runner.invoke(
            app,
            ["license", "activate", bad_key, "--config", str(cfg_file), "--db-path", str(db_file)],
        )
        assert res_bad.exit_code == 1
        assert "Invalid license key" in res_bad.output
