"""Configuration schema, validation, and YAML loading for AgentAction Gateway."""

from dataclasses import dataclass, field
from decimal import Decimal
import os
from pathlib import Path
from typing import Any, Dict, List, Optional
import yaml

from agentaction_gateway.licensing import (
    TIER_LIMITS,
    VerifiedLicensePayload,
    verify_signed_license_key,
)
from agentaction_gateway.money import (
    MoneyValidationError,
    format_canonical_money,
    parse_money,
    validate_currency,
)

DEFAULT_CONFIG_PATH = Path("agentaction.yaml")
ENV_CONFIG_PATH = "AGENTACTION_CONFIG"


class ConfigError(Exception):
    """Raised when configuration file cannot be found, parsed, or validated."""
    pass


def check_sensitive_file_permissions(path: Path, *, is_private_key: bool = False) -> List[str]:
    """
    Inspect POSIX permissions on a config or private key file and return warning strings.
    - Warns if any file is world-writable (mode & 0o002).
    - Warns if a private key file is group- or world-readable (mode & 0o044).
    """
    warnings_out: List[str] = []
    if os.name == "nt":
        return warnings_out
    try:
        mode = path.stat().st_mode & 0o777
    except OSError:
        return warnings_out

    if mode & 0o002:
        warnings_out.append(
            f"Security warning: '{path}' is world-writable (mode {oct(mode)}). "
            f"Restrict permissions with: chmod 600 '{path}'"
        )
    if is_private_key and (mode & 0o044):
        warnings_out.append(
            f"Security warning: private key '{path}' is group/world-readable (mode {oct(mode)}). "
            f"Restrict permissions with: chmod 600 '{path}'"
        )
    return warnings_out


@dataclass(frozen=True)
class GatewayServerConfig:
    host: str = "127.0.0.1"
    port: int = 8000
    cors_origins: List[str] = field(default_factory=lambda: ["http://127.0.0.1", "http://localhost"])
    api_token: Optional[str] = None

    def validate(self) -> None:
        if not self.host or not isinstance(self.host, str):
            raise ConfigError("gateway.host must be a non-empty string.")
        if not (1 <= self.port <= 65535):
            raise ConfigError(f"gateway.port must be between 1 and 65535, got {self.port}.")
        if "*" in self.cors_origins:
            raise ConfigError(
                "Wildcard '*' in gateway.cors_origins is forbidden. Specify explicit origins for security."
            )


@dataclass(frozen=True)
class StorageConfig:
    database_path: str = "./agentaction_audit.db"

    def validate(self) -> None:
        if not self.database_path or not isinstance(self.database_path, str):
            raise ConfigError("storage.database_path must be a non-empty file path.")

    @property
    def resolved_path(self) -> Path:
        return Path(os.path.expanduser(self.database_path)).resolve()


@dataclass(frozen=True)
class PolicyConfig:
    currency: str = "USD"
    max_single_action_amount: Decimal = Decimal("500.00")
    daily_budget_per_agent: Decimal = Decimal("2000.00")
    blocked_actions: List[str] = field(
        default_factory=lambda: [
            "delete_production_database",
            "export_private_keys",
            "modify_iam_roles",
            "purge_s3_backups",
            "crypto.treasury_swap",
            "payroll.bonus_disburse",
        ]
    )
    operational_actions: List[str] = field(
        default_factory=lambda: [
            "stripe.refund_issue",
            "cloud.gpu_cluster_scale",
            "ads.campaign_budget_increase",
            "saas.enterprise_seat_purchase",
            "erp.invoice_auto_approve",
            "banking.ach_direct_debit",
        ]
    )

    def validate(self) -> None:
        try:
            validate_currency(self.currency)
        except MoneyValidationError as exc:
            raise ConfigError(f"policy.currency is invalid: {exc}") from exc

        if self.max_single_action_amount <= Decimal("0"):
            raise ConfigError("policy.max_single_action_amount must be greater than zero.")
        if self.daily_budget_per_agent <= Decimal("0"):
            raise ConfigError("policy.daily_budget_per_agent must be greater than zero.")
        if self.max_single_action_amount > self.daily_budget_per_agent:
            raise ConfigError(
                f"policy.max_single_action_amount ({self.max_single_action_amount}) "
                f"cannot exceed policy.daily_budget_per_agent ({self.daily_budget_per_agent})."
            )
        if not isinstance(self.blocked_actions, list) or not all(isinstance(a, str) for a in self.blocked_actions):
            raise ConfigError("policy.blocked_actions must be a list of action name strings.")
        if not isinstance(self.operational_actions, list) or not all(isinstance(a, str) for a in self.operational_actions):
            raise ConfigError("policy.operational_actions must be a list of action name strings.")


@dataclass(frozen=True)
class LicenseConfig:
    # Default is Community (Free) tier (1 agent, 5,000 cloud/tracked monthly actions).
    # Commercial multi-agent tiers require a cryptographically signed license key (`aa_lic_...`).
    license_key: Optional[str] = None
    tier: str = "community"
    max_agents: Optional[int] = 1
    max_monthly_actions: Optional[int] = 5000

    @property
    def verified_payload(self) -> Optional[VerifiedLicensePayload]:
        """Verify Ed25519 signature of license_key offline using embedded public key."""
        return verify_signed_license_key(self.license_key)

    @property
    def is_community(self) -> bool:
        payload = self.verified_payload
        if payload is not None:
            return payload.tier == "community"
        if self.license_key:
            return False
        tier_str = str(self.tier).lower()
        return tier_str in ("community", "evaluation")

    @property
    def is_active(self) -> bool:
        """True in Community tier (no key) or when license_key has a valid Ed25519 signature."""
        if self.is_community:
            return True
        return self.verified_payload is not None

    @property
    def is_enterprise(self) -> bool:
        payload = self.verified_payload
        return payload is not None and payload.tier == "enterprise"

    @property
    def effective_tier(self) -> str:
        payload = self.verified_payload
        if payload is not None:
            return payload.tier
        if self.is_community:
            return "community"
        return "unlicensed"

    @property
    def effective_max_agents(self) -> Optional[int]:
        payload = self.verified_payload
        if payload is not None:
            return payload.max_agents
        if self.is_community:
            return TIER_LIMITS["community"][0]
        return 0

    @property
    def effective_max_monthly_actions(self) -> Optional[int]:
        payload = self.verified_payload
        if payload is not None:
            return payload.max_monthly_actions
        if self.is_community:
            return TIER_LIMITS["community"][1]
        return 0

    def validate(self) -> None:
        if self.max_agents is not None and self.max_agents <= 0:
            raise ConfigError("license.max_agents must be greater than zero if specified.")
        if self.max_monthly_actions is not None and self.max_monthly_actions <= 0:
            raise ConfigError("license.max_monthly_actions must be greater than zero if specified.")


@dataclass(frozen=True)
class GatewayConfig:
    gateway: GatewayServerConfig = field(default_factory=GatewayServerConfig)
    storage: StorageConfig = field(default_factory=StorageConfig)
    policy: PolicyConfig = field(default_factory=PolicyConfig)
    license: LicenseConfig = field(default_factory=LicenseConfig)

    def validate(self) -> None:
        self.gateway.validate()
        self.storage.validate()
        self.policy.validate()
        self.license.validate()


def generate_default_config_yaml(
    license_key: Optional[str] = None,
    tier: str = "community",
    max_agents: Optional[int] = 1,
    max_monthly_actions: Optional[int] = 5000,
) -> str:
    """Generate a fully-commented default configuration YAML file content."""
    if license_key and str(license_key).strip():
        clean_key = str(license_key).strip()
        verified = verify_signed_license_key(clean_key)
        if verified is None:
            raise ConfigError(
                "Invalid or forged commercial license key. "
                "Provide a valid signed key (`aa_lic_...`) or omit --license-key for Community (Free) tier."
            )
        max_agents_str = "null" if verified.max_agents is None else str(verified.max_agents)
        max_actions_str = (
            "null" if verified.max_monthly_actions is None else str(verified.max_monthly_actions)
        )
        license_block = f"""license:
  # Commercial license key activated via Stripe checkout (`aa_lic_...`)
  license_key: "{clean_key}"
  tier: "{verified.tier}"
  max_agents: {max_agents_str}
  max_monthly_actions: {max_actions_str}"""
    else:
        license_block = """license:
  # Community (Free) Tier ($0/month): 1 active autonomous agent, 5,000 monthly actions (cloud/tracked).
  # Upgrade to Pro ($79/mo: 3 agents, 100,000 actions), Business ($499/mo: 15 agents, 1,000,000 actions),
  # or Enterprise ($9,999/mo: unlimited) and run `agentaction license activate <aa_lic_key>`.
  license_key: null
  tier: "community"
  max_agents: 1
  max_monthly_actions: 5000"""

    return f"""# AgentAction Gateway Configuration
# Specification and policy enforcement rules for AI agent action authorization.

{license_block}

gateway:
  # Loopback binding (127.0.0.1) is enforced by default.
  # Explicitly configure a routable interface only if running behind a secure reverse proxy or VPC.
  host: "127.0.0.1"
  port: 8000

  # Restrictive CORS: Wildcard origins ('*') are prohibited by policy.
  cors_origins:
    - "http://127.0.0.1"
    - "http://localhost"

storage:
  # Path to append-only SQLite audit database.
  # The directory and table schema will be initialized automatically on startup.
  database_path: "./agentaction_audit.db"

policy:
  # Canonical currency for all monetary policies and requests.
  # Cross-currency transactions require an upstream conversion; FX is rejected by the gateway.
  currency: "USD"

  # Maximum monetary amount authorized for a single agent action.
  # Formatted as canonical decimal string. Binary float arithmetic is strictly forbidden.
  max_single_action_amount: "500.00"

  # Maximum aggregate monetary spend allowed per agent identity within a UTC calendar day.
  daily_budget_per_agent: "2000.00"

  # ==============================================================================
  # ACTION TAXONOMY & ENFORCEMENT RULES
  # ==============================================================================
  #
  # 1. HIGH-RISK PROHIBITED ACTIONS (BLOCKED DEFAULTS)
  #    Actions deterministically blocked regardless of agent identity or budget.
  #    Critical infrastructure destruction and unmonitored high-risk financial transfers.
  blocked_actions:
    # Infrastructure & security mutations
    - "delete_production_database"
    - "export_private_keys"
    - "modify_iam_roles"
    - "purge_s3_backups"
    # Irreversible treasury and sensitive payroll operations
    - "crypto.treasury_swap"
    - "payroll.bonus_disburse"

  # 2. OPERATIONAL B2B FINANCIAL ACTIONS (SUBJECT TO BUDGET LIMITS)
  #    Permitted actions evaluated against single-action and daily Decimal limits:
  #    - stripe.refund_issue           : Customer refund processing
  #    - cloud.gpu_cluster_scale       : High-cost AI/GPU compute node provisioning
  #    - ads.campaign_budget_increase  : Marketing campaign budget allocation
  #    - saas.enterprise_seat_purchase : Enterprise software seat provisioning
  #    - erp.invoice_auto_approve      : Automated vendor invoice settlement
  #    - banking.ach_direct_debit      : ACH bank transfer initiation
  operational_actions:
    - "stripe.refund_issue"
    - "cloud.gpu_cluster_scale"
    - "ads.campaign_budget_increase"
    - "saas.enterprise_seat_purchase"
    - "erp.invoice_auto_approve"
    - "banking.ach_direct_debit"
"""


def load_config(config_path: Optional[Path | str] = None) -> GatewayConfig:
    """
    Load and validate gateway configuration from a YAML file.
    
    Resolution order:
    1. Explicit `config_path` argument if provided.
    2. Path specified in environment variable `AGENTACTION_CONFIG`.
    3. Default `./agentaction.yaml` in current working directory.
    """
    path_to_load: Path
    if config_path:
        path_to_load = Path(config_path)
    elif os.getenv(ENV_CONFIG_PATH):
        path_to_load = Path(os.environ[ENV_CONFIG_PATH])
    else:
        path_to_load = DEFAULT_CONFIG_PATH

    if not path_to_load.exists():
        raise ConfigError(
            f"Configuration file not found: {path_to_load.resolve()}\\n"
            "Run 'agentaction init' to generate a default agentaction.yaml in the current directory."
        )

    try:
        content = path_to_load.read_text(encoding="utf-8")
        data = yaml.safe_load(content)
    except yaml.YAMLError as exc:
        raise ConfigError(f"YAML parsing error in {path_to_load}: {exc}") from exc
    except Exception as exc:
        raise ConfigError(f"Failed to read {path_to_load}: {exc}") from exc

    if not isinstance(data, dict):
        raise ConfigError(f"Configuration file {path_to_load} must contain a YAML mapping (dictionary).")

    # Parse gateway section
    gw_raw = data.get("gateway", {})
    if not isinstance(gw_raw, dict):
        raise ConfigError("The 'gateway' section must be a dictionary.")
    raw_api_token = gw_raw.get("api_token") or os.getenv("AGENTACTION_API_TOKEN") or None
    if raw_api_token is not None:
        raw_api_token = str(raw_api_token).strip() or None
    gw_config = GatewayServerConfig(
        host=str(gw_raw.get("host", "127.0.0.1")),
        port=int(gw_raw.get("port", 8000)),
        cors_origins=list(gw_raw.get("cors_origins", ["http://127.0.0.1", "http://localhost"])),
        api_token=raw_api_token,
    )

    # Parse storage section
    st_raw = data.get("storage", {})
    if not isinstance(st_raw, dict):
        raise ConfigError("The 'storage' section must be a dictionary.")
    st_config = StorageConfig(
        database_path=str(st_raw.get("database_path", "./agentaction_audit.db")),
    )

    # Parse policy section
    pol_raw = data.get("policy", {})
    if not isinstance(pol_raw, dict):
        raise ConfigError("The 'policy' section must be a dictionary.")

    currency = str(pol_raw.get("currency", "USD")).upper()

    try:
        single_limit = parse_money(
            pol_raw.get("max_single_action_amount", "500.00"),
            field_name="max_single_action_amount",
            allow_zero=False,
        )
        daily_budget = parse_money(
            pol_raw.get("daily_budget_per_agent", "2000.00"),
            field_name="daily_budget_per_agent",
            allow_zero=False,
        )
    except MoneyValidationError as exc:
        raise ConfigError(f"Policy configuration money error: {exc}") from exc

    blocked_raw = pol_raw.get("blocked_actions", [
        "delete_production_database",
        "export_private_keys",
        "modify_iam_roles",
        "purge_s3_backups",
        "crypto.treasury_swap",
        "payroll.bonus_disburse",
    ])
    if not isinstance(blocked_raw, list):
        raise ConfigError("policy.blocked_actions must be a list of strings.")

    oper_raw = pol_raw.get("operational_actions", [
        "stripe.refund_issue",
        "cloud.gpu_cluster_scale",
        "ads.campaign_budget_increase",
        "saas.enterprise_seat_purchase",
        "erp.invoice_auto_approve",
        "banking.ach_direct_debit",
    ])
    if not isinstance(oper_raw, list):
        raise ConfigError("policy.operational_actions must be a list of strings.")

    pol_config = PolicyConfig(
        currency=currency,
        max_single_action_amount=single_limit,
        daily_budget_per_agent=daily_budget,
        blocked_actions=[str(a).strip() for a in blocked_raw if str(a).strip()],
        operational_actions=[str(a).strip() for a in oper_raw if str(a).strip()],
    )

    # Parse license section
    lic_raw = data.get("license", {})
    if not isinstance(lic_raw, dict):
        lic_raw = {}
    lic_key = lic_raw.get("license_key") or None
    if lic_key:
        lic_key = str(lic_key).strip() or None

    verified = verify_signed_license_key(lic_key) if lic_key else None
    if verified is not None:
        lic_tier = verified.tier
        lic_max_agents = verified.max_agents
        lic_max_monthly_actions = verified.max_monthly_actions
    elif lic_key:
        # Unverified / forged key: keep license_key so LicenseConfig.is_active fails closed.
        lic_tier = str(lic_raw.get("tier", "business")).lower()
        lic_max_agents, lic_max_monthly_actions = TIER_LIMITS.get(lic_tier, TIER_LIMITS["business"])
    else:
        lic_tier = str(lic_raw.get("tier", "community")).lower()
        if lic_tier in ("community", "evaluation"):
            lic_max_agents, lic_max_monthly_actions = TIER_LIMITS["community"]
        else:
            lic_max_agents, lic_max_monthly_actions = TIER_LIMITS.get(lic_tier, TIER_LIMITS["business"])

    lic_config = LicenseConfig(
        license_key=lic_key,
        tier=lic_tier,
        max_agents=lic_max_agents,
        max_monthly_actions=lic_max_monthly_actions,
    )

    config = GatewayConfig(
        gateway=gw_config,
        storage=st_config,
        policy=pol_config,
        license=lic_config,
    )
    config.validate()
    return config
