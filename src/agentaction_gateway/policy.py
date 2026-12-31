"""Deterministic policy evaluation engine for AI agent actions.

Evaluates inbound action authorization requests against configured constraints:
1. Blocked action names (immediate block)
2. Currency validation (strict matching against policy currency)
3. Single-action spending limit (amount > max_single_action_amount)
4. Daily spending budget per agent (accumulated daily spend + amount > daily_budget_per_agent)
"""

from dataclasses import dataclass
from datetime import datetime, timezone
from decimal import Decimal
import re
from typing import Callable, List, Optional, Protocol
import unicodedata

from agentaction_gateway.config import LicenseConfig, PolicyConfig
from agentaction_gateway.money import (
    MoneyValidationError,
    format_canonical_money,
    parse_money,
)
from agentaction_gateway.schemas import Decision

_IDENTIFIER_PATTERN = re.compile(r"^[A-Za-z0-9._:/-]+$")


class SpendProvider(Protocol):
    """Protocol for querying accumulated approved spend."""
    def get_daily_approved_spend(
        self, agent_id: str, currency: str, for_utc_date: Optional[str] = None
    ) -> Decimal:
        ...


class AgentProvider(Protocol):
    """Protocol for querying distinct registered agents for license limits."""
    def get_registered_agents(self) -> List[str]:
        ...


class MonthlyActionProvider(Protocol):
    """Protocol for querying accumulated monthly actions for license limits."""
    def get_monthly_action_count(self, for_utc_month: Optional[str] = None) -> int:
        ...


@dataclass(frozen=True)
class PolicyEvaluationResult:
    """Outcome of policy evaluation."""
    decision: Decision
    reason: str
    amount: Decimal
    currency: str
    timestamp: str

    @property
    def is_approved(self) -> bool:
        return self.decision == Decision.APPROVED

    @property
    def is_blocked(self) -> bool:
        return self.decision == Decision.BLOCKED


class PolicyEngine:
    """
    Independent, deterministic policy evaluator.
    Independent of HTTP and CLI layers for comprehensive unit testing.
    """

    def __init__(
        self,
        config: PolicyConfig,
        spend_provider: SpendProvider,
        agent_provider: Optional[AgentProvider] = None,
        license_config: Optional[LicenseConfig] = None,
        simulation_mode: bool = False,
        monthly_action_provider: Optional[MonthlyActionProvider] = None,
    ) -> None:
        self.config = config
        self.spend_provider = spend_provider
        self.agent_provider = agent_provider
        self.license_config = license_config if license_config is not None else LicenseConfig()
        self.simulation_mode = simulation_mode
        self.monthly_action_provider = monthly_action_provider

    def evaluate(
        self,
        agent_id: str,
        action: str,
        raw_amount: Optional[str] = None,
        raw_currency: Optional[str] = None,
        timestamp: Optional[str] = None,
    ) -> PolicyEvaluationResult:
        """
        Evaluate an action request against security and financial policies.
        
        Boundary semantics:
        - Requests with amount exactly equal to max_single_action_amount are APPROVED.
        - Cumulative spend exactly equal to daily_budget_per_agent is APPROVED.
        - Only strict inequality (> limit) results in BLOCKED.
        """
        if not timestamp:
            timestamp = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")

        try:
            if any(unicodedata.category(ch) in ("Cc", "Cf") for ch in agent_id + action):
                return PolicyEvaluationResult(
                    decision=Decision.BLOCKED,
                    reason="Invalid identifier: control or invisible Unicode characters are forbidden.",
                    amount=Decimal("0.00"),
                    currency=self.config.currency,
                    timestamp=timestamp,
                )
            normalized_agent_id = unicodedata.normalize("NFKC", agent_id).strip()
            normalized_action = unicodedata.normalize("NFKC", action).strip()
            if not normalized_agent_id or not _IDENTIFIER_PATTERN.fullmatch(normalized_agent_id):
                return PolicyEvaluationResult(
                    decision=Decision.BLOCKED,
                    reason="Invalid agent_id: only ASCII identifier characters [A-Za-z0-9._:/-] are permitted.",
                    amount=Decimal("0.00"),
                    currency=self.config.currency,
                    timestamp=timestamp,
                )
            if not normalized_action or not _IDENTIFIER_PATTERN.fullmatch(normalized_action):
                return PolicyEvaluationResult(
                    decision=Decision.BLOCKED,
                    reason="Invalid action identifier: only ASCII identifier characters [A-Za-z0-9._:/-] are permitted.",
                    amount=Decimal("0.00"),
                    currency=self.config.currency,
                    timestamp=timestamp,
                )

            if not self.simulation_mode:
                # 0. Commercial License Active Check (Fail-Closed)
                if not self.license_config or not self.license_config.is_active:
                    return PolicyEvaluationResult(
                        decision=Decision.BLOCKED,
                        reason="BLOCKED: No active license",
                        amount=Decimal("0.00"),
                        currency=self.config.currency,
                        timestamp=timestamp,
                    )

                # Commercial License Tier Enforcement (Max Distinct Agents)
                tier_name = self.license_config.effective_tier
                if self.agent_provider is not None and not self.license_config.is_enterprise:
                    max_agents = self.license_config.effective_max_agents
                    if max_agents is not None:
                        agent_limit_reasons = {
                            "community": (
                                "LICENSE_AGENT_LIMIT_EXCEEDED: Community plan allows up to 1 agent. "
                                "Upgrade to Pro ($79/mo), Business ($499/mo), or Enterprise ($9,999/mo) for more agents."
                            ),
                            "pro": (
                                "LICENSE_AGENT_LIMIT_EXCEEDED: Pro plan allows up to 3 agents. "
                                "Upgrade to Business ($499/mo) or Enterprise ($9,999/mo) for more agents."
                            ),
                            "business": (
                                "LICENSE_AGENT_LIMIT_EXCEEDED: Business plan allows up to 15 agents. "
                                "Upgrade to Enterprise ($9,999/mo) for unlimited agents."
                            ),
                        }
                        limit_reason = agent_limit_reasons.get(
                            tier_name,
                            f"LICENSE_AGENT_LIMIT_EXCEEDED: {tier_name.title()} plan allows up to {max_agents} agents. "
                            "Upgrade to Enterprise ($9,999/mo) for unlimited agents.",
                        )
                        registered_agents = self.agent_provider.get_registered_agents()
                        if normalized_agent_id not in registered_agents and len(registered_agents) >= max_agents:
                            return PolicyEvaluationResult(
                                decision=Decision.BLOCKED,
                                reason=limit_reason,
                                amount=Decimal("0.00"),
                                currency=self.config.currency,
                                timestamp=timestamp,
                            )

                # Commercial License Tier Enforcement (Max Monthly Actions)
                if self.monthly_action_provider is not None and not self.license_config.is_enterprise:
                    max_monthly_actions = self.license_config.effective_max_monthly_actions
                    if max_monthly_actions is not None:
                        utc_month = timestamp[:7]
                        current_actions = self.monthly_action_provider.get_monthly_action_count(
                            for_utc_month=utc_month
                        )
                        if current_actions + 1 > max_monthly_actions:
                            return PolicyEvaluationResult(
                                decision=Decision.BLOCKED,
                                reason=(
                                    f"LICENSE_MONTHLY_ACTION_LIMIT_EXCEEDED: {tier_name.title()} plan allows up to "
                                    f"{max_monthly_actions:,} monthly actions. Upgrade to a higher tier for more actions."
                                ),
                                amount=Decimal("0.00"),
                                currency=self.config.currency,
                                timestamp=timestamp,
                            )

            # 1. Blocked Actions Check
            if normalized_action in self.config.blocked_actions:
                return PolicyEvaluationResult(
                    decision=Decision.BLOCKED,
                    reason=f"Action '{normalized_action}' is explicitly prohibited by policy.",
                    amount=Decimal("0.00"),
                    currency=self.config.currency,
                    timestamp=timestamp,
                )

            # 2. Currency Check
            effective_currency = self.config.currency
            if raw_currency:
                normalized_currency = raw_currency.strip().upper()
                if normalized_currency != self.config.currency:
                    return PolicyEvaluationResult(
                        decision=Decision.BLOCKED,
                        reason=(
                            f"Currency mismatch: requested currency '{normalized_currency}' "
                            f"does not match policy currency '{self.config.currency}'. "
                            "Cross-currency FX conversion is not supported."
                        ),
                        amount=Decimal("0.00"),
                        currency=normalized_currency,
                        timestamp=timestamp,
                    )
                effective_currency = normalized_currency

            # 3. Parse Amount
            amount = Decimal("0.00")
            if raw_amount is not None:
                try:
                    amount = parse_money(raw_amount, allow_zero=True, field_name="amount")
                except MoneyValidationError as exc:
                    return PolicyEvaluationResult(
                        decision=Decision.BLOCKED,
                        reason=f"Invalid monetary amount: {exc}",
                        amount=Decimal("0.00"),
                        currency=effective_currency,
                        timestamp=timestamp,
                    )

            # 4. Single-Action Spending Limit Check
            if amount > self.config.max_single_action_amount:
                return PolicyEvaluationResult(
                    decision=Decision.BLOCKED,
                    reason=(
                        f"Amount {format_canonical_money(amount)} {effective_currency} exceeds "
                        f"single-action limit of {format_canonical_money(self.config.max_single_action_amount)} "
                        f"{self.config.currency}."
                    ),
                    amount=amount,
                    currency=effective_currency,
                    timestamp=timestamp,
                )

            # 5. Daily Spending Budget Check
            # Extract UTC date YYYY-MM-DD from timestamp
            utc_date = timestamp[:10]
            current_spend = self.spend_provider.get_daily_approved_spend(
                agent_id=normalized_agent_id,
                currency=effective_currency,
                for_utc_date=utc_date,
            )

            projected_spend = current_spend + amount
            if projected_spend > self.config.daily_budget_per_agent:
                return PolicyEvaluationResult(
                    decision=Decision.BLOCKED,
                    reason=(
                        f"Daily budget exceeded for agent '{normalized_agent_id}': requesting "
                        f"{format_canonical_money(amount)} {effective_currency}, "
                        f"current approved spend today is {format_canonical_money(current_spend)} {effective_currency}, "
                        f"total {format_canonical_money(projected_spend)} would exceed daily budget of "
                        f"{format_canonical_money(self.config.daily_budget_per_agent)} {self.config.currency}."
                    ),
                    amount=amount,
                    currency=effective_currency,
                    timestamp=timestamp,
                )

            # 6. Approved
            return PolicyEvaluationResult(
                decision=Decision.APPROVED,
                reason="Action authorized under policy constraints.",
                amount=amount,
                currency=effective_currency,
                timestamp=timestamp,
            )
        except Exception:
            return PolicyEvaluationResult(
                decision=Decision.BLOCKED,
                reason="BLOCKED: Policy evaluation error",
                amount=Decimal("0.00"),
                currency=self.config.currency,
                timestamp=timestamp,
            )
