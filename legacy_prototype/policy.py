"""Deterministic runtime policy enforcement engine for AgentAction Gateway."""

from datetime import datetime, timezone
from decimal import Decimal
from typing import Dict, List, Optional, Set
from urllib.parse import urlparse

from config import Settings
from schemas import (
    ActionType,
    AgentActionRequest,
    PolicyDecision,
    PolicyMetadataResponse,
)
from security import TenantContext

# Fixed mapping of required OAuth2/JWT scopes per action type
ACTION_SCOPE_REQUIREMENTS: Dict[ActionType, List[str]] = {
    ActionType.WALLET_SPEND: ["action:wallet_spend"],
    ActionType.CLOUD_MUTATION: ["action:cloud_mutation"],
    ActionType.API_CALL: ["action:api_call"],
    ActionType.DATA_EXPORT: ["action:data_export"],
    ActionType.RESOURCE_DELETE: ["action:resource_delete"],
}

# Rule documentation descriptions (non-sensitive)
RULE_DESCRIPTIONS: Dict[str, str] = {
    "AGENT_ACTION_AGENT_IDENTITY_MATCH": "Validates that the payload agent_id strictly matches the authenticated token subject.",
    "AGENT_ACTION_TIMESTAMP_WINDOW": "Rejects action payloads with timestamps outside the allowable temporal drift window.",
    "AGENT_ACTION_SCOPE_REQUIREMENT": "Enforces that the calling Non-Human Identity possesses explicit action authorization scopes.",
    "AGENT_ACTION_DESTINATION_TENANT_ISOLATION": "Prevents unauthorized cross-tenant destination routing or credential leakage.",
    "AGENT_ACTION_DESTINATION_ALLOWLIST": "Restricts outbound action execution strictly to authorized destination API hosts.",
    "AGENT_ACTION_MAX_WALLET_SPEND_100": "Enforces deterministic monetary transaction caps on financial actions against the configured ACTION_SPEND_LIMIT.",
}


class PolicyEngine:
    """
    Deterministic, auditable, zero-trust policy engine.
    Contains no probabilistic scoring, LLM inference, or non-deterministic logic.
    """

    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        self.policy_version = settings.policy_version
        self.action_spend_limit: Decimal = settings.ACTION_SPEND_LIMIT

        # Default destination allowlists (can be configured per tenant)
        self._default_allowed_domains: Set[str] = {
            "api.internal.corp",
            "payments.internal.corp",
            "cloud.internal.corp",
            "storage.internal.corp",
            "export.internal.corp",
            "example.com",
            "api.example.com",
            "payments.internal.example",
        }

    @property
    def max_wallet_spend(self) -> Decimal:
        """Backward-compatible property returning the configured action spend limit."""
        return self.settings.ACTION_SPEND_LIMIT

    def _is_destination_allowed(self, destination: str, tenant_id: str) -> bool:
        """Verify that the destination URL host or identifier is registered and authorized."""
        # Direct identifier match
        if destination in self._default_allowed_domains:
            return True

        # Parse URI if structured
        parsed = urlparse(destination)
        if parsed.netloc:
            hostname = parsed.hostname or ""
            # Allow destination if matches or is subdomain of allowed host
            for allowed in self._default_allowed_domains:
                if hostname == allowed or hostname.endswith(f".{allowed}"):
                    return True
        return False

    def _detect_cross_tenant_target(self, destination: str, tenant_id: str) -> bool:
        """Detect if destination target explicitly specifies a tenant foreign to the caller."""
        dest_lower = destination.lower()
        parsed = urlparse(destination)
        netloc = (parsed.netloc or "").lower()
        path = (parsed.path or "").lower()

        # Check for cross-tenant markers (e.g. tenant-xxx in host or path while caller is tenant-yyy)
        if "tenant-" in netloc or "tenant-" in path:
            # If tenant- appears, it must be the caller's tenant
            allowed_marker = tenant_id.lower()
            if allowed_marker not in netloc and allowed_marker not in path:
                return True

        return False

    def evaluate(
        self,
        request: AgentActionRequest,
        tenant_context: TenantContext,
    ) -> PolicyDecision:
        """
        Evaluate deterministic rules in strict order against the inbound action request.
        """
        evaluated_rules: List[str] = []

        # -------------------------------------------------------------
        # RULE 1: AGENT_ACTION_AGENT_IDENTITY_MATCH
        # -------------------------------------------------------------
        rule_1 = "AGENT_ACTION_AGENT_IDENTITY_MATCH"
        evaluated_rules.append(rule_1)
        if request.agent_id != tenant_context.agent_id:
            return PolicyDecision(
                decision="denied",
                policy_rule_id=rule_1,
                policy_version=self.policy_version,
                reason="Action agent_id does not match caller authentication context.",
                rules_evaluated=evaluated_rules,
            )

        # -------------------------------------------------------------
        # RULE 2: AGENT_ACTION_TIMESTAMP_WINDOW
        # -------------------------------------------------------------
        rule_2 = "AGENT_ACTION_TIMESTAMP_WINDOW"
        evaluated_rules.append(rule_2)
        now = datetime.now(timezone.utc)
        diff_seconds = (now - request.requested_at).total_seconds()

        # Reject actions older than 300 seconds or more than 60 seconds in the future
        if diff_seconds > 300.0 or diff_seconds < -60.0:
            return PolicyDecision(
                decision="denied",
                policy_rule_id=rule_2,
                policy_version=self.policy_version,
                reason="Request timestamp is outside the permitted temporal window.",
                rules_evaluated=evaluated_rules,
            )

        # -------------------------------------------------------------
        # RULE 3: AGENT_ACTION_SCOPE_REQUIREMENT
        # -------------------------------------------------------------
        rule_3 = "AGENT_ACTION_SCOPE_REQUIREMENT"
        evaluated_rules.append(rule_3)
        required_scopes = ACTION_SCOPE_REQUIREMENTS.get(request.action_type, [])
        agent_scopes = set(tenant_context.scopes)

        for required in required_scopes:
            if required not in agent_scopes and "admin" not in agent_scopes:
                return PolicyDecision(
                    decision="denied",
                    policy_rule_id=rule_3,
                    policy_version=self.policy_version,
                    reason=f"Agent does not possess the required scope for this action type: '{required}'.",
                    rules_evaluated=evaluated_rules,
                )

        # -------------------------------------------------------------
        # RULE 4: AGENT_ACTION_DESTINATION_TENANT_ISOLATION
        # -------------------------------------------------------------
        rule_4 = "AGENT_ACTION_DESTINATION_TENANT_ISOLATION"
        evaluated_rules.append(rule_4)
        if self._detect_cross_tenant_target(request.destination_api, tenant_context.tenant_id):
            return PolicyDecision(
                decision="denied",
                policy_rule_id=rule_4,
                policy_version=self.policy_version,
                reason="Destination API references an unauthorized cross-tenant endpoint.",
                rules_evaluated=evaluated_rules,
            )

        # -------------------------------------------------------------
        # RULE 5: AGENT_ACTION_DESTINATION_ALLOWLIST
        # -------------------------------------------------------------
        rule_5 = "AGENT_ACTION_DESTINATION_ALLOWLIST"
        evaluated_rules.append(rule_5)
        if not self._is_destination_allowed(request.destination_api, tenant_context.tenant_id):
            return PolicyDecision(
                decision="denied",
                policy_rule_id=rule_5,
                policy_version=self.policy_version,
                reason="Destination API is not authorized by tenant routing policy.",
                rules_evaluated=evaluated_rules,
            )

        # -------------------------------------------------------------
        # RULE 6: AGENT_ACTION_MAX_WALLET_SPEND_100
        # -------------------------------------------------------------
        rule_6 = "AGENT_ACTION_MAX_WALLET_SPEND_100"
        evaluated_rules.append(rule_6)
        if request.action_type == ActionType.WALLET_SPEND:
            if request.amount is not None and request.amount > self.settings.ACTION_SPEND_LIMIT:
                return PolicyDecision(
                    decision="denied",
                    policy_rule_id=rule_6,
                    policy_version=self.policy_version,
                    reason="Wallet spend exceeds the maximum permitted amount for this agent action.",
                    rules_evaluated=evaluated_rules,
                )

        # -------------------------------------------------------------
        # All rules evaluated and satisfied
        # -------------------------------------------------------------
        return PolicyDecision(
            decision="approved",
            policy_rule_id=None,
            policy_version=self.policy_version,
            reason=None,
            rules_evaluated=evaluated_rules,
        )

    def get_metadata(self) -> PolicyMetadataResponse:
        """Return non-sensitive policy ruleset metadata."""
        return PolicyMetadataResponse(
            policy_version=self.policy_version,
            action_types=[a.value for a in ActionType],
            active_rule_ids=list(RULE_DESCRIPTIONS.keys()),
            rule_descriptions=RULE_DESCRIPTIONS,
            destination_allowlist_count=len(self._default_allowed_domains),
            scope_requirements={k.value: v for k, v in ACTION_SCOPE_REQUIREMENTS.items()},
        )
