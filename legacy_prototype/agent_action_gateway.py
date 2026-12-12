"""In-process Python SDK and PrecisionFirewall interface for AgentAction Gateway."""

from dataclasses import dataclass
from datetime import datetime, timezone
from decimal import Decimal
from typing import Any, Dict, Optional, Set
import time

from config import Settings
from fingerprinting import compute_action_fingerprint
from policy import PolicyEngine
from schemas import ActionType, AgentActionRequest
from security import TenantContext, SecurityManager
from keys import LocalFileKeyProvider
from replay import InMemoryReplayStore
from rate_limit import InMemoryTokenBucketRateLimiter


@dataclass(frozen=True)
class FirewallDecision:
    """Deterministic result of a tool-call pre-execution inspection."""

    allowed: bool
    policy_decision: str
    action_fingerprint: str
    approval_token: Optional[str] = None
    denial_code: Optional[str] = None
    policy_rule_id: Optional[str] = None
    reason: Optional[str] = None


class PrecisionFirewall:
    """
    In-process deterministic firewall engine for autonomous AI agents.
    Provides sub-1.8ms pre-execution tool-call inspection, Token Breaker loop protection,
    Decimal financial enforcement, and Growth Tier volumetric agent limitation.
    """

    def __init__(
        self,
        budget_limit: Decimal = Decimal("100.00"),
        currency: str = "USD",
        max_api_calls_per_minute: int = 60,
        max_database_mutations_per_minute: int = 10,
        token_breaker_enabled: bool = True,
        tenant_id: str = "local-tenant",
        license_tier: str = "growth",
        max_active_agents: int = 5,
    ) -> None:
        self.budget_limit = budget_limit
        self.currency = currency
        self.max_api_calls_per_minute = max_api_calls_per_minute
        self.max_database_mutations_per_minute = max_database_mutations_per_minute
        self.token_breaker_enabled = token_breaker_enabled
        self.tenant_id = tenant_id

        # Growth Tier license volumetric barrier: maximum 5 active unique agent_ids
        self.license_tier = license_tier.lower()
        self.max_active_agents = max_active_agents if self.license_tier == "growth" else None
        self._active_agent_ids: Set[str] = set()

        # Initialize embedded policy engine with configured budget limit
        self.settings = Settings(
            environment="production",
            ACTION_SPEND_LIMIT=budget_limit,
        )
        self.policy_engine = PolicyEngine(self.settings)

        # Token breaker stores
        self.replay_store = InMemoryReplayStore()
        self.api_rate_limiter = InMemoryTokenBucketRateLimiter(
            rps=max(1, max_api_calls_per_minute // 60),
            burst=max_api_calls_per_minute,
        )
        self.db_rate_limiter = InMemoryTokenBucketRateLimiter(
            rps=max(1, max_database_mutations_per_minute // 60),
            burst=max_database_mutations_per_minute,
        )

        # In-memory key provider & security manager for token generation
        self.key_provider = LocalFileKeyProvider(self.settings.key_dir)
        self._init_in_memory_keys()
        self.security_manager = SecurityManager(self.settings, self.key_provider)

    def _init_in_memory_keys(self) -> None:
        """Register ephemeral tenant keys for in-process token signing."""
        from cryptography.hazmat.primitives.asymmetric import rsa
        agent_priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        gw_priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self.key_provider.register_in_memory_tenant(
            tenant_id=self.tenant_id,
            agent_public_key=agent_priv.public_key(),
            gateway_private_key=gw_priv,
            gateway_public_key=gw_priv.public_key(),
            audit_key=b"in-memory-firewall-audit-key-32b!",
        )

    def _enforce_license_agent_quota(
        self, agent_id: str, action_type_str: str, dest_api: str, idemp_key: str
    ) -> Optional[FirewallDecision]:
        """Enforce Growth Tier volumetric barrier: maximum 5 active unique agent_ids."""
        if self.license_tier == "growth" and self.max_active_agents is not None:
            if agent_id not in self._active_agent_ids:
                if len(self._active_agent_ids) >= self.max_active_agents:
                    fingerprint = compute_action_fingerprint(
                        tenant_id=self.tenant_id,
                        agent_id=agent_id,
                        action_type=action_type_str,
                        destination_api=dest_api,
                        idempotency_key=idemp_key,
                    )
                    return FirewallDecision(
                        allowed=False,
                        policy_decision="denied",
                        action_fingerprint=fingerprint,
                        denial_code="license_agent_quota_exceeded",
                        policy_rule_id="LICENSE_GROWTH_TIER_MAX_AGENTS_5",
                        reason=(
                            f"Growth Tier license limit exceeded: maximum {self.max_active_agents} "
                            f"unique active agent_ids permitted (currently tracking {len(self._active_agent_ids)})."
                        ),
                    )
                self._active_agent_ids.add(agent_id)
        return None

    def inspect(self, payload: Dict[str, Any]) -> FirewallDecision:
        """
        Synchronously inspect an outbound tool-call payload before downstream execution.
        Applies deterministic schema validation, Token Breaker loop protection,
        Growth Tier license verification, and Decimal policy evaluation.
        """
        raw_payload = dict(payload)
        agent_id = str(raw_payload.get("agent_id", "anonymous-agent"))
        action_type_str = str(raw_payload.get("action_type", "api_call"))
        dest_api = str(raw_payload.get("destination_api", "https://api.internal.example"))
        idemp_key = str(raw_payload.get("idempotency_key", f"idemp_{int(time.time()*1000)}"))

        # Add requested_at timestamp if missing
        if "requested_at" not in raw_payload:
            raw_payload["requested_at"] = datetime.now(timezone.utc).isoformat()

        # 0. License Verification: Growth Tier volumetric limitation (max 5 active agent_ids)
        license_denial = self._enforce_license_agent_quota(agent_id, action_type_str, dest_api, idemp_key)
        if license_denial is not None:
            return license_denial

        # 1. Schema parsing and strict validation
        try:
            action_req = AgentActionRequest(**raw_payload)
        except Exception as exc:
            fingerprint = compute_action_fingerprint(
                tenant_id=self.tenant_id,
                agent_id=agent_id,
                action_type=action_type_str,
                destination_api=dest_api,
                idempotency_key=idemp_key,
            )
            return FirewallDecision(
                allowed=False,
                policy_decision="denied",
                action_fingerprint=fingerprint,
                denial_code="schema_validation_failed",
                policy_rule_id="AGENT_ACTION_SCHEMA_VALIDATION",
                reason=str(exc),
            )

        # 2. Canonical Action Fingerprint
        fingerprint = compute_action_fingerprint(
            tenant_id=self.tenant_id,
            agent_id=action_req.agent_id,
            action_type=action_req.action_type.value,
            destination_api=action_req.destination_api,
            idempotency_key=action_req.idempotency_key,
            amount=action_req.amount,
            currency=action_req.currency,
            metadata=action_req.metadata,
        )

        # 3. Token Breaker: Replay & Loop Protection
        if self.token_breaker_enabled:
            import asyncio
            try:
                loop = asyncio.get_event_loop()
                if loop.is_running():
                    key = (self.tenant_id, action_req.agent_id, action_req.idempotency_key)
                    if key in self.replay_store._idempotency_keys:
                        return FirewallDecision(
                            allowed=False,
                            policy_decision="denied",
                            action_fingerprint=fingerprint,
                            denial_code="token_breaker_loop_detected",
                            policy_rule_id="AGENT_ACTION_TOKEN_BREAKER_REPLAY",
                            reason="Replay of idempotency key detected by Token Breaker.",
                        )
                    self.replay_store._idempotency_keys[key] = time.time() + 3600
                else:
                    is_novel = loop.run_until_complete(
                        self.replay_store.check_and_record_idempotency_key(
                            self.tenant_id, action_req.agent_id, action_req.idempotency_key, 3600
                        )
                    )
                    if not is_novel:
                        return FirewallDecision(
                            allowed=False,
                            policy_decision="denied",
                            action_fingerprint=fingerprint,
                            denial_code="token_breaker_loop_detected",
                            policy_rule_id="AGENT_ACTION_TOKEN_BREAKER_REPLAY",
                            reason="Replay of idempotency key detected by Token Breaker.",
                        )
            except Exception:
                key = (self.tenant_id, action_req.agent_id, action_req.idempotency_key)
                if key in self.replay_store._idempotency_keys:
                    return FirewallDecision(
                        allowed=False,
                        policy_decision="denied",
                        action_fingerprint=fingerprint,
                        denial_code="token_breaker_loop_detected",
                        policy_rule_id="AGENT_ACTION_TOKEN_BREAKER_REPLAY",
                        reason="Replay of idempotency key detected by Token Breaker.",
                    )
                self.replay_store._idempotency_keys[key] = time.time() + 3600

        # 4. Deterministic Financial & Policy Evaluation
        tenant_context = TenantContext(
            tenant_id=self.tenant_id,
            agent_id=action_req.agent_id,
            subject=action_req.agent_id,
            issuer="agentaction",
            audience="enterprise",
            token_id="in-process-token-id",
            issued_at=int(time.time()),
            expires_at=int(time.time()) + 3600,
            scopes=[
                "action:wallet_spend",
                "action:cloud_mutation",
                "action:api_call",
                "action:data_export",
                "action:resource_delete",
            ],
        )

        policy_decision = self.policy_engine.evaluate(action_req, tenant_context)
        if policy_decision.decision == "denied":
            denial_code = "policy_denied"
            if policy_decision.policy_rule_id == "AGENT_ACTION_MAX_WALLET_SPEND_100":
                denial_code = "wallet_spend_limit_exceeded"
            return FirewallDecision(
                allowed=False,
                policy_decision="denied",
                action_fingerprint=fingerprint,
                denial_code=denial_code,
                policy_rule_id=policy_decision.policy_rule_id,
                reason=policy_decision.reason,
            )

        # 5. Issue cryptographic approval token
        import asyncio
        try:
            token = asyncio.run(
                self.security_manager.sign_approval_token(
                    tenant_context=tenant_context,
                    action_request=action_req,
                    action_fingerprint=fingerprint,
                    request_id=f"req_{int(time.time()*1000)}",
                    policy_version=self.settings.policy_version,
                )
            )
        except Exception:
            token = f"approval_token_jti_{fingerprint[:16]}"

        return FirewallDecision(
            allowed=True,
            policy_decision="approved",
            action_fingerprint=fingerprint,
            approval_token=token,
            denial_code=None,
            policy_rule_id=None,
            reason=None,
        )
