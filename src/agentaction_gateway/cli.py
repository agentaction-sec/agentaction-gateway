import warnings
warnings.filterwarnings("ignore")

from datetime import datetime, timezone
from decimal import Decimal
import os
from pathlib import Path
import signal
import sys
import time
from typing import Optional

from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text
import typer
import uvicorn

from agentaction_gateway.api import GATEWAY_VERSION, create_app
from agentaction_gateway.audit import AuditStore, AuditStoreError
from agentaction_gateway.config import (
    ConfigError,
    DEFAULT_CONFIG_PATH,
    ENV_CONFIG_PATH,
    GatewayConfig,
    check_sensitive_file_permissions,
    generate_default_config_yaml,
    load_config,
)
from agentaction_gateway.events import register_decision_listener
from agentaction_gateway.licensing import verify_signed_license_key
from agentaction_gateway.money import format_canonical_money
from agentaction_gateway.schemas import AuditRecord, AuthorizeRequest, Decision

app = typer.Typer(
    name="agentaction",
    help="B2B CLI-first policy enforcement gateway and audit store for autonomous AI agents.",
    add_completion=False,
    no_args_is_help=True,
)
console = Console()


def version_callback(value: bool) -> None:
    if value:
        console.print(f"[bold cyan]AgentAction Gateway[/bold cyan] version [bold green]{GATEWAY_VERSION}[/bold green]")
        raise typer.Exit()


@app.callback()
def main_callback(
    version: Optional[bool] = typer.Option(
        None,
        "--version",
        "-v",
        help="Show AgentAction Gateway version and exit.",
        callback=version_callback,
        is_eager=True,
    ),
) -> None:
    pass


@app.command(name="init")
def init_command(
    config_path: Path = typer.Option(
        Path("agentaction.yaml"),
        "--config",
        "-c",
        help="Path where the configuration file should be created.",
    ),
    force: bool = typer.Option(
        False,
        "--force",
        "-f",
        help="Overwrite existing configuration file if present.",
    ),
    license_key: Optional[str] = typer.Option(
        None,
        "--license-key",
        "-k",
        help="Commercial license key (e.g. aa_lic_...).",
    ),
) -> None:
    """
    Initialize a new agentaction.yaml configuration file with production defaults.
    """
    if config_path.exists() and not force:
        console.print(
            f"[bold yellow]Notice:[/bold yellow] Configuration file already exists at [bold]{config_path.resolve()}[/bold]"
        )
        console.print("To edit your policy, open [cyan]agentaction.yaml[/cyan] in any editor.")
        console.print("To overwrite with defaults, pass [cyan]--force[/cyan] (e.g. [bold]agentaction init --force[/bold]).")
        raise typer.Exit(code=0)

    try:
        content = generate_default_config_yaml(license_key=license_key)
        config_path.write_text(content, encoding="utf-8")
        console.print(
            Panel(
                f"[bold green]Successfully initialized configuration file![/bold green]\n\n"
                f"File created: [bold cyan]{config_path.resolve()}[/bold cyan]\n\n"
                "You can now customize policy rules, spending thresholds, and blocked actions in this file.\n"
                "Next steps:\n"
                "  1. Review policy in [cyan]agentaction.yaml[/cyan]\n"
                "  2. Run [bold green]agentaction simulate[/bold green] to verify policy rules\n"
                "  3. Run [bold green]agentaction start[/bold green] to launch the authorization gateway",
                title="AgentAction Gateway Init",
                border_style="green",
            )
        )
    except Exception as exc:
        console.print(f"[bold red]Error writing configuration:[/bold red] {exc}", style="red")
        raise typer.Exit(code=1)


@app.command(name="start")
def start_command(
    config_path: Optional[Path] = typer.Option(
        None,
        "--config",
        "-c",
        help="Path to agentaction.yaml configuration file.",
    ),
    host: Optional[str] = typer.Option(
        None,
        "--host",
        "-h",
        help="Override gateway listening host (default 127.0.0.1).",
    ),
    port: Optional[int] = typer.Option(
        None,
        "--port",
        "-p",
        help="Override gateway listening port (default 8000).",
    ),
) -> None:
    """
    Start the local HTTP authorization gateway and monitor agent decisions in real time.
    """
    try:
        cfg = load_config(config_path)
    except ConfigError as exc:
        console.print(f"[bold red]Configuration error:[/bold red] {exc}")
        raise typer.Exit(code=1)

    resolved_cfg_path = (
        Path(config_path)
        if config_path
        else (Path(os.environ[ENV_CONFIG_PATH]) if os.getenv(ENV_CONFIG_PATH) else DEFAULT_CONFIG_PATH)
    )
    for warn in check_sensitive_file_permissions(resolved_cfg_path):
        console.print(f"[bold yellow]⚠ {warn}[/bold yellow]")
    for env_key in ("LICENSE_SIGNING_PRIVATE_KEY_FILE", "ED25519_PRIVATE_KEY_FILE"):
        key_file_val = os.getenv(env_key)
        if key_file_val:
            for warn in check_sensitive_file_permissions(Path(key_file_val), is_private_key=True):
                console.print(f"[bold yellow]⚠ {warn}[/bold yellow]")

    if not (cfg.gateway.api_token or os.getenv("AGENTACTION_API_TOKEN")):
        console.print(
            "[bold yellow]⚠ Security warning:[/bold yellow] No API token configured for POST /v1/authorize. "
            "Set [cyan]AGENTACTION_API_TOKEN[/cyan] (or [cyan]gateway.api_token[/cyan] in agentaction.yaml) in production."
        )

    listen_host = host or cfg.gateway.host
    listen_port = port or cfg.gateway.port

    audit_store = AuditStore(cfg.storage.resolved_path)
    fastapi_app = create_app(config=cfg, audit_store=audit_store)

    # Real-time terminal output handler
    def on_decision(record: AuditRecord) -> None:
        if record.decision == Decision.APPROVED:
            tag = "[bold green]APPROVED[/bold green]"
            border = "green"
        else:
            tag = "[bold red]BLOCKED[/bold red]"
            border = "red"

        details = (
            f"{tag} [cyan]{record.timestamp}[/cyan] | "
            f"Agent: [bold]{record.agent_id}[/bold] | "
            f"Action: [bold yellow]{record.action}[/bold yellow] | "
            f"Amount: [bold]{record.amount} {record.currency}[/bold]\n"
            f"Reason: {record.reason}"
        )
        console.print(Panel(details, border_style=border, expand=False))

    register_decision_listener(on_decision)

    # Startup banner
    console.print(
        Panel(
            f"[bold cyan]AgentAction Gateway v{GATEWAY_VERSION}[/bold cyan] is active\n\n"
            f"Listening Address:    [bold green]http://{listen_host}:{listen_port}[/bold green]\n"
            f"Authorization Route:  [bold]POST http://{listen_host}:{listen_port}/v1/authorize[/bold]\n"
            f"Health Route:         [bold]GET  http://{listen_host}:{listen_port}/health[/bold]\n"
            f"Audit Database:       [bold]{cfg.storage.resolved_path}[/bold]\n"
            f"Currency Policy:      [bold]{cfg.policy.currency}[/bold]\n"
            f"Single-Action Limit:  [bold]{format_canonical_money(cfg.policy.max_single_action_amount)} {cfg.policy.currency}[/bold]\n"
            f"Daily Budget / Agent: [bold]{format_canonical_money(cfg.policy.daily_budget_per_agent)} {cfg.policy.currency}[/bold]\n"
            f"Blocked Actions:      [yellow]{len(cfg.policy.blocked_actions)} actions configured[/yellow]\n\n"
            "[dim]Press Ctrl+C to stop the gateway cleanly.[/dim]",
            title="[bold green]Gateway Active - Real-Time Interception[/bold green]",
            border_style="cyan",
        )
    )

    # Run Uvicorn with clean signal handling
    uvicorn_config = uvicorn.Config(
        app=fastapi_app,
        host=listen_host,
        port=listen_port,
        log_level="warning",  # Suppress generic access logs so decision panels stand out clearly
        access_log=False,
    )
    server = uvicorn.Server(uvicorn_config)

    def handle_signal(sig, frame):
        console.print("\n[yellow]Shutdown signal received. Stopping AgentAction Gateway gracefully...[/yellow]")
        server.should_exit = True

    signal.signal(signal.SIGINT, handle_signal)
    signal.signal(signal.SIGTERM, handle_signal)

    try:
        server.run()
    except KeyboardInterrupt:
        pass
    finally:
        console.print("[bold green]AgentAction Gateway stopped cleanly.[/bold green]")


@app.command(name="status")
def status_command(
    config_path: Optional[Path] = typer.Option(
        None,
        "--config",
        "-c",
        help="Path to agentaction.yaml configuration file.",
    ),
    limit: int = typer.Option(
        20,
        "--limit",
        "-n",
        help="Maximum number of recent audit records to display.",
    ),
    db_path: Optional[Path] = typer.Option(
        None,
        "--db-path",
        help="Direct path to SQLite audit database (overrides config).",
    ),
) -> None:
    """
    Read the local SQLite audit log and display recent agent action decisions in a table.
    """
    resolved_db: Path
    if db_path:
        resolved_db = db_path.resolve()
    else:
        try:
            cfg = load_config(config_path)
            resolved_db = cfg.storage.resolved_path
        except ConfigError as exc:
            console.print(f"[bold red]Configuration error:[/bold red] {exc}")
            raise typer.Exit(code=1)

    if not resolved_db.exists():
        console.print(
            Panel(
                f"No audit database found at [bold]{resolved_db}[/bold].\n"
                "Run [bold green]agentaction simulate[/bold green] or start the gateway to record decisions.",
                title="Audit Status",
                border_style="yellow",
            )
        )
        raise typer.Exit(code=0)

    try:
        store = AuditStore(resolved_db)
        records = store.get_recent(limit=limit)
        total_count = store.count()
    except AuditStoreError as exc:
        console.print(f"[bold red]Failed to read audit log:[/bold red] {exc}")
        raise typer.Exit(code=1)

    if not records:
        console.print(
            Panel(
                f"Audit log at [bold]{resolved_db}[/bold] is currently empty.\n"
                "No agent authorization decisions have been evaluated yet.\n\n"
                "Tip: Run [bold green]agentaction simulate[/bold green] to test policies and log demo events.",
                title="Audit Status: Empty Log",
                border_style="blue",
            )
        )
        return

    # Display license quota summary in status
    try:
        registered = store.get_registered_agents()
        cfg_for_status = load_config(config_path) if not db_path else None
        if cfg_for_status:
            max_ag = cfg_for_status.license.max_agents
            console.print(
                f"[dim]License Tier: [bold cyan]{cfg_for_status.license.tier}[/bold cyan] | "
                f"Agent Quota: [bold green]{len(registered)}/{max_ag} Active Agents[/bold green][/dim]\n"
            )
    except Exception:
        pass

    table = Table(
        title=f"Recent Agent Action Decisions (Showing {len(records)} of {total_count} total)",
        border_style="cyan",
        header_style="bold magenta",
    )
    table.add_column("ID", justify="right", style="dim", no_wrap=True)
    table.add_column("Timestamp (UTC)", style="cyan", no_wrap=True)
    table.add_column("Agent ID", style="bold white")
    table.add_column("Action", style="yellow")
    table.add_column("Amount", justify="right")
    table.add_column("Decision", justify="center")
    table.add_column("Reason", style="white")

    for rec in records:
        if rec.decision == Decision.APPROVED:
            decision_cell = "[bold green]APPROVED[/bold green]"
            amt_style = "green"
        else:
            decision_cell = "[bold red]BLOCKED[/bold red]"
            amt_style = "red"

        amt_display = f"[{amt_style}]{rec.amount} {rec.currency}[/{amt_style}]"
        table.add_row(
            str(rec.id or "-"),
            rec.timestamp,
            rec.agent_id,
            rec.action,
            amt_display,
            decision_cell,
            rec.reason,
        )

    console.print(table)


def _mask_key(key: Optional[str]) -> str:
    if not key:
        return "None"
    k = str(key).strip()
    if len(k) <= 10:
        return k[:4] + "****"
    return f"{k[:7]}{'*' * 8}{k[-4:]}"


def _resolve_license_state(
    config_path: Optional[Path] = None, db_path: Optional[Path] = None
) -> tuple[str, Optional[str], Optional[int], list[str], Path, bool]:
    resolved_db: Path
    cfg = None
    try:
        cfg = load_config(config_path)
        resolved_db = db_path.resolve() if db_path else cfg.storage.resolved_path
    except Exception:
        resolved_db = db_path.resolve() if db_path else Path("./agentaction_audit.db").resolve()

    registered_agents: list[str] = []
    local_lic: Optional[dict] = None
    if resolved_db.exists():
        try:
            store = AuditStore(resolved_db)
            registered_agents = store.get_registered_agents()
            local_lic = store.get_license_state()
        except Exception:
            pass

    verified_local = (
        verify_signed_license_key(local_lic.get("license_key"))
        if (local_lic and local_lic.get("license_key") and local_lic.get("status", "ACTIVE") == "ACTIVE")
        else None
    )

    if verified_local is not None:
        raw_key = local_lic["license_key"]
        tier_name = verified_local.tier.title()
        max_agents = verified_local.max_agents
        is_active = True
    elif cfg and cfg.license and cfg.license.verified_payload is not None:
        verified_cfg = cfg.license.verified_payload
        raw_key = cfg.license.license_key
        tier_name = verified_cfg.tier.title()
        max_agents = verified_cfg.max_agents
        is_active = True
    elif cfg and cfg.license and cfg.license.is_community:
        raw_key = None
        tier_name = "Community"
        max_agents = 1
        is_active = True
    else:
        raw_key = None
        tier_name = "UNLICENSED"
        max_agents = 0
        is_active = False

    return tier_name, raw_key, max_agents, registered_agents, resolved_db, is_active


def _display_license_status(config_path: Optional[Path] = None, db_path: Optional[Path] = None) -> None:
    tier_name, raw_key, max_agents, registered_agents, target_db, is_active = _resolve_license_state(
        config_path, db_path
    )

    if not is_active:
        console.print(
            Panel(
                "[bold red]Status: INACTIVE (No active license configured)[/bold red]\n\n"
                "All agent action evaluations will fail-closed (BLOCKED: No active license).\n\n"
                "To activate a commercial license:\n"
                "  [cyan]agentaction license activate <aa_lic_key>[/cyan]",
                title="[bold yellow]AgentAction Gateway License Status[/bold yellow]",
                border_style="yellow",
            )
        )
        return

    active_count = len(registered_agents)
    masked_key = "None (Free Local Evaluation)" if tier_name == "Community" and not raw_key else _mask_key(raw_key)

    if tier_name == "Enterprise":
        quota_display = f"{active_count} Active Agents (Unlimited Quota)"
        remaining_slots = "Unlimited"
        limit_str = "Unlimited"
        tier_label = "Enterprise ($9,999/mo)"
    elif tier_name == "Community":
        limit_str = "1 Agent"
        tier_label = "Community (Free) ($0/mo)"
        remaining = max(0, 1 - active_count)
        quota_display = f"{active_count} / 1 Agent"
        remaining_slots = f"{remaining} slot remaining"
    elif tier_name == "Pro":
        limit = max_agents or 3
        limit_str = f"{limit} Agents"
        tier_label = "Pro ($79/mo)"
        remaining = max(0, limit - active_count)
        quota_display = f"{active_count} / {limit} Agents"
        remaining_slots = f"{remaining} slots remaining"
    else:
        limit = max_agents or 15
        limit_str = f"{limit} Agents"
        tier_label = "Business ($499/mo)"
        remaining = max(0, limit - active_count)
        quota_display = f"{active_count} / {limit} Agents"
        remaining_slots = f"{remaining} slots remaining"

    table = Table(
        title="Commercial License Status & Agent Quota",
        border_style="cyan",
        header_style="bold magenta",
        expand=False,
    )
    table.add_column("Property", style="bold cyan")
    table.add_column("Value", style="white")

    table.add_row("License Tier", f"[bold green]{tier_label}[/bold green]")
    table.add_row("Status", "[bold green]ACTIVE[/bold green]")
    table.add_row("License Key", f"[yellow]{masked_key}[/yellow]")
    table.add_row("Agent Limit", limit_str)
    table.add_row("Agent Quota", f"[bold cyan]{quota_display}[/bold cyan]")
    table.add_row("Remaining Slots", f"[bold white]{remaining_slots}[/bold white]")
    table.add_row("Audit Database", str(target_db))

    console.print(table)

    if registered_agents:
        agent_table = Table(
            title=f"Active Registered Agent Identities ({active_count})",
            border_style="green",
            header_style="bold yellow",
        )
        agent_table.add_column("#", justify="right", style="dim")
        agent_table.add_column("Agent ID", style="bold white")
        agent_table.add_column("Status", justify="center")

        for idx, agent in enumerate(registered_agents, 1):
            if max_agents is None or idx <= max_agents:
                status_cell = "[bold green]AUTHORIZED[/bold green]"
            else:
                status_cell = "[bold red]BLOCKED (OVER QUOTA)[/bold red]"
            agent_table.add_row(str(idx), agent, status_cell)

        console.print(agent_table)
    else:
        console.print("[dim]No agents have initiated authorized actions yet.[/dim]\n")


def _activate_license(
    license_key: str, config_path: Optional[Path] = None, db_path: Optional[Path] = None
) -> None:
    clean_key = str(license_key).strip()
    verified = verify_signed_license_key(clean_key)
    if verified is None:
        console.print(
            f"[bold red]Error:[/bold red] Invalid license key '{_mask_key(clean_key)}'. "
            "Key must be a cryptographically signed 'aa_lic_...' license."
        )
        raise typer.Exit(code=1)

    tier_str = verified.tier
    max_agents = verified.max_agents
    tier_name = tier_str.title()

    # Persist in SQLite audit store
    resolved_db: Path
    try:
        cfg = load_config(config_path)
        resolved_db = db_path.resolve() if db_path else cfg.storage.resolved_path
    except Exception:
        resolved_db = db_path.resolve() if db_path else Path("./agentaction_audit.db").resolve()

    store = AuditStore(resolved_db)
    store.set_license_state(license_key=clean_key, tier=tier_str, max_agents=max_agents)
    registered = store.get_registered_agents()
    active_count = len(registered)

    if tier_name == "Enterprise":
        quota_display = "Unlimited Agents"
    else:
        limit = max_agents or 15
        quota_display = f"{active_count} / {limit} Agents"

    # Also persist to agentaction.yaml if exists
    target_yaml = config_path or Path("agentaction.yaml")
    if target_yaml.exists():
        try:
            import yaml

            content = yaml.safe_load(target_yaml.read_text(encoding="utf-8")) or {}
            if isinstance(content, dict):
                content["license"] = {
                    "license_key": clean_key,
                    "tier": tier_str,
                    "max_agents": max_agents,
                }
                target_yaml.write_text(yaml.dump(content, sort_keys=False), encoding="utf-8")
        except Exception:
            pass

    console.print(
        Panel(
            f"[bold green]License Activated Successfully![/bold green]\n\n"
            f"Tier:        [bold cyan]{tier_name}[/bold cyan]\n"
            f"Status:      [bold green]ACTIVE[/bold green]\n"
            f"Agent Quota: [bold yellow]{quota_display}[/bold yellow]\n"
            f"License Key: [dim]{_mask_key(clean_key)}[/dim]",
            title="[bold green]Commercial License Activation[/bold green]",
            border_style="green",
        )
    )


license_app = typer.Typer(
    name="license",
    help="Manage and inspect commercial license tier, key, and agent quotas.",
    no_args_is_help=False,
    invoke_without_command=True,
)


@license_app.callback(invoke_without_command=True)
def license_callback(
    ctx: typer.Context,
    config_path: Optional[Path] = typer.Option(None, "--config", "-c", help="Path to agentaction.yaml."),
    db_path: Optional[Path] = typer.Option(None, "--db-path", help="Direct path to SQLite audit database."),
) -> None:
    if ctx.invoked_subcommand is None:
        _display_license_status(config_path=config_path, db_path=db_path)


@license_app.command(name="status")
def license_status_cmd(
    config_path: Optional[Path] = typer.Option(None, "--config", "-c", help="Path to agentaction.yaml."),
    db_path: Optional[Path] = typer.Option(None, "--db-path", help="Direct path to SQLite audit database."),
) -> None:
    """Print the current license tier, masked key, registered agents, and remaining slots."""
    _display_license_status(config_path=config_path, db_path=db_path)


@license_app.command(name="activate")
def license_activate_cmd(
    license_key: str = typer.Argument(..., help="Commercial license key (e.g. aa_lic_...)"),
    config_path: Optional[Path] = typer.Option(None, "--config", "-c", help="Path to agentaction.yaml."),
    db_path: Optional[Path] = typer.Option(None, "--db-path", help="Direct path to SQLite audit database."),
) -> None:
    """Activate and store a commercial license key locally."""
    _activate_license(license_key=license_key, config_path=config_path, db_path=db_path)


app.add_typer(license_app, name="license")


@app.command(name="simulate")
def simulate_command(
    config_path: Optional[Path] = typer.Option(
        None,
        "--config",
        "-c",
        help="Path to agentaction.yaml configuration file.",
    ),
    isolated: bool = typer.Option(
        False,
        "--isolated",
        help="Run simulation against an isolated temporary SQLite database.",
    ),
) -> None:
    """
    Run an end-to-end policy enforcement demonstration in ~10 seconds.
    
    Exercises the exact same policy and persistence pipeline as the HTTP gateway:
    1. Valid single action within budget -> APPROVED
    2. Prohibited critical action -> BLOCKED
    3. Action exceeding single-action threshold -> BLOCKED
    4. Action exceeding accumulated daily budget -> BLOCKED
    """
    from agentaction_gateway.config import LicenseConfig

    # Load configuration — fail closed if a config file exists on disk and is malformed/unreadable
    resolved_cfg_path = (
        Path(config_path)
        if config_path
        else (Path(os.environ[ENV_CONFIG_PATH]) if os.getenv(ENV_CONFIG_PATH) else DEFAULT_CONFIG_PATH)
    )
    try:
        cfg = load_config(config_path)
        for warn in check_sensitive_file_permissions(resolved_cfg_path):
            console.print(f"[bold yellow]⚠ {warn}[/bold yellow]")
    except ConfigError as exc:
        if resolved_cfg_path.exists():
            console.print(f"[bold red]Configuration error (fail-closed):[/bold red] {exc}")
            raise typer.Exit(code=1)
        # Fall back to sensible in-memory configuration only when no config file exists yet
        cfg = GatewayConfig()
        console.print("[dim]Using default in-memory configuration for simulation.[/dim]")

    target_db_path: Path
    if isolated:
        import tempfile
        tmp_dir = tempfile.mkdtemp(prefix="agentaction_sim_")
        target_db_path = Path(tmp_dir) / "sim_audit.db"
        console.print(f"[dim]Running simulation with isolated database: {target_db_path}[/dim]")
    else:
        target_db_path = cfg.storage.resolved_path

    audit_store = AuditStore(target_db_path)

    # Determine effective license for this simulation run
    if isolated:
        console.print("[dim]Simulation mode: isolated multi-agent policy sandbox (--isolated).[/dim]")
        app_instance = create_app(config=cfg, audit_store=audit_store, allow_isolated_simulation=True)
    else:
        # In non-isolated mode, check whether a verified commercial license or Community tier is active.
        demo_license = cfg.license
        if demo_license.verified_payload is None:
            local_lic = audit_store.get_license_state()
            if local_lic and local_lic.get("license_key"):
                candidate = LicenseConfig(
                    license_key=local_lic["license_key"],
                    tier=local_lic.get("tier", "business"),
                    max_agents=local_lic.get("max_agents", 15),
                )
                if candidate.verified_payload is not None:
                    demo_license = candidate
                    from dataclasses import replace as dc_replace
                    cfg = dc_replace(cfg, license=demo_license)
            if not demo_license.is_active:
                console.print(
                    "[bold yellow]⚠ Warning:[/bold yellow] No active license key found.\n"
                    "All simulation scenarios will be BLOCKED (fail-closed). "
                    "Use [cyan]agentaction license activate <aa_lic_key>[/cyan] to activate, "
                    "or run [cyan]agentaction simulate --isolated[/cyan] to run a demo without a license."
                )

        # Instantiate the exact same FastAPI app and test client to exercise the full pipeline
        app_instance = create_app(config=cfg, audit_store=audit_store)

    from fastapi.testclient import TestClient

    client = TestClient(app_instance)

    console.print(
        Panel(
            "[bold cyan]Starting AgentAction Gateway End-to-End Simulation[/bold cyan]\n"
            "Demonstrating deterministic policy interception, budget enforcement, and audit persistence.",
            border_style="cyan",
        )
    )

    import warnings
    warnings.filterwarnings("ignore", category=DeprecationWarning)

    test_scenarios = [
        {
            "title": "Scenario 1: Legitimate Operational Spend (stripe.refund_issue)",
            "agent_id": "agent-customer-support",
            "action": "stripe.refund_issue",
            "amount": "85.00",
            "currency": cfg.policy.currency,
            "expected": Decision.APPROVED,
            "description": "Automated e-commerce customer refund within single-action limit.",
        },
        {
            "title": "Scenario 2: Single-Action Limit Exceeded (cloud.gpu_cluster_scale)",
            "agent_id": "agent-mlops-auto",
            "action": "cloud.gpu_cluster_scale",
            "amount": "1250.00",
            "currency": cfg.policy.currency,
            "expected": Decision.BLOCKED,
            "description": f"GPU cluster upscale exceeds single-action ceiling of {cfg.policy.max_single_action_amount}.",
        },
        {
            "title": "Scenario 3: Prohibited Treasury Operation (crypto.treasury_swap)",
            "agent_id": "agent-treasury-bot",
            "action": "crypto.treasury_swap",
            "amount": "300.00",
            "currency": cfg.policy.currency,
            "expected": Decision.BLOCKED,
            "description": "Autonomous crypto swap blocked by corporate high-risk policy.",
        },
        {
            "title": "Scenario 4: Prohibited Payroll Mutation (payroll.bonus_disburse)",
            "agent_id": "agent-hr-ops",
            "action": "payroll.bonus_disburse",
            "amount": "450.00",
            "currency": cfg.policy.currency,
            "expected": Decision.BLOCKED,
            "description": "Autonomous employee bonus blocked by high-risk policy.",
        },
        {
            "title": "Scenario 5: Marketing Budget Allocation (ads.campaign_budget_increase)",
            "agent_id": "agent-growth-marketer",
            "action": "ads.campaign_budget_increase",
            "amount": "250.00",
            "currency": cfg.policy.currency,
            "expected": Decision.APPROVED,
            "description": "Digital ad campaign budget expansion approved within limits.",
        },
        {
            "title": "Scenario 6: Software License Provisioning (saas.enterprise_seat_purchase)",
            "agent_id": "agent-it-procurement",
            "action": "saas.enterprise_seat_purchase",
            "amount": "180.00",
            "currency": cfg.policy.currency,
            "expected": Decision.APPROVED,
            "description": "Additional seat licenses approved under single-action limit.",
        },
        {
            "title": "Scenario 7: Automated Invoice Payment (erp.invoice_auto_approve)",
            "agent_id": "agent-ap-accounting",
            "action": "erp.invoice_auto_approve",
            "amount": "320.00",
            "currency": cfg.policy.currency,
            "expected": Decision.APPROVED,
            "description": "Pre-matched vendor invoice settlement authorized.",
        },
        {
            "title": "Scenario 8: Cumulative Daily Budget Depletion (banking.ach_direct_debit)",
            "agent_id": "agent-ap-accounting",
            "action": "banking.ach_direct_debit",
            "amount": "400.00",
            "currency": cfg.policy.currency,
            "expected": Decision.BLOCKED,
            "pre_spend": format_canonical_money(cfg.policy.daily_budget_per_agent - Decimal("200.00")),
            "description": f"ACH debit pushes total spend over daily budget of {cfg.policy.daily_budget_per_agent}.",
        },
    ]

    simulation_results = []

    for idx, scenario in enumerate(test_scenarios, 1):
        if "pre_spend" in scenario:
            audit_store.append(
                AuditRecord(
                    timestamp=datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
                    agent_id=scenario["agent_id"],
                    action="prior_authorized_spend",
                    amount=scenario["pre_spend"],
                    currency=scenario["currency"],
                    decision=Decision.APPROVED,
                    reason="Prior approved daily transaction for agent.",
                )
            )

        console.print(f"\n[bold white]Step {idx}/{len(test_scenarios)}: {scenario['title']}[/bold white]")
        console.print(f"  [dim]Agent: {scenario['agent_id']} | Action: {scenario['action']} | Amount: {scenario['amount']} {scenario['currency']}[/dim]")
        
        # Brief pacing so simulation can be visually observed
        time.sleep(0.35)

        response = client.post(
            "/v1/authorize",
            json={
                "agent_id": scenario["agent_id"],
                "action": scenario["action"],
                "amount": scenario["amount"],
                "currency": scenario["currency"],
                "metadata": {"simulation_step": idx, "description": scenario["description"]},
            },
        )

        if response.status_code != 200:
            console.print(f"  [bold red]HTTP Failure ({response.status_code}):[/bold red] {response.text}")
            raise typer.Exit(code=1)

        data = response.json()
        decision_str = data["decision"]
        reason = data["reason"]

        if decision_str == Decision.APPROVED.value:
            console.print(f"  Result: [bold green]✔ APPROVED[/bold green] - {reason}")
        else:
            console.print(f"  Result: [bold red]✖ BLOCKED[/bold red] - {reason}")

        simulation_results.append((scenario, data))

    console.print("\n[bold green]Simulation Completed Successfully![/bold green]\n")
    console.print(f"Audit decisions have been durably written to [bold cyan]{target_db_path}[/bold cyan].")
    console.print("Run [bold cyan]agentaction status[/bold cyan] to inspect the recorded audit trail.")
