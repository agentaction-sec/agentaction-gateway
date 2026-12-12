"""Immutable, append-only, cryptographically signed audit subsystem."""

import asyncio
import fcntl
import hashlib
import hmac
import json
import os
from abc import ABC, abstractmethod
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Optional
from uuid import UUID

from exceptions import AuditSinkError
from logging_setup import get_logger
from schemas import AuditEvent

logger = get_logger(__name__)


def compute_sha256_hash(data: str, salt: str = "agent-action-gateway-audit-salt") -> str:
    """Compute salted SHA-256 hash for sensitive non-reversible audit attributes."""
    hasher = hashlib.sha256()
    hasher.update(salt.encode("utf-8"))
    hasher.update(data.encode("utf-8"))
    return hasher.hexdigest()


def compute_canonical_audit_hash(event_dict: Dict[str, Any]) -> str:
    """
    Produce a canonical SHA-256 digest of an audit event, excluding the signature and self-hash.
    """
    excluded = {"audit_record_hash", "audit_signature"}
    filtered = {k: v for k, v in event_dict.items() if k not in excluded}

    canonical_json = json.dumps(
        filtered,
        sort_keys=True,
        separators=(",", ":"),
        default=str,
        ensure_ascii=True,
    )
    return hashlib.sha256(canonical_json.encode("utf-8")).hexdigest()


def sign_audit_record(canonical_hash: str, signing_key: bytes) -> str:
    """Compute HMAC-SHA256 signature over the canonical audit hash using tenant audit key."""
    return hmac.new(
        signing_key,
        canonical_hash.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()


class AuditSink(ABC):
    """Abstract asynchronous interface for immutable audit event persistence."""

    @abstractmethod
    async def record_event(
        self,
        event: AuditEvent,
        signing_key: bytes,
    ) -> AuditEvent:
        """
        Durably persist an immutable audit event.
        Must fail closed on write failure for approved decisions.
        """

    @abstractmethod
    async def get_failure_count(self) -> int:
        """Return the count of audit persistence failures (for telemetry)."""


class LocalFileAuditSink(AuditSink):
    """
    Durable, local file-based append-only JSONL audit sink with file-locking semantics.
    Enforces tenant file segregation at: <audit_dir>/<tenant_id>/audit.jsonl
    """

    def __init__(self, audit_dir: Path) -> None:
        self.audit_dir = audit_dir
        self._failure_count: int = 0
        self._lock = asyncio.Lock()

    async def get_failure_count(self) -> int:
        async with self._lock:
            return self._failure_count

    async def record_event(
        self,
        event: AuditEvent,
        signing_key: bytes,
    ) -> AuditEvent:
        """
        Sign and append audit event to tenant-isolated JSONL log file.
        """
        # Convert event to dict and compute cryptographic proof
        event_dict = event.model_dump(mode="json")
        canonical_hash = compute_canonical_audit_hash(event_dict)
        signature = sign_audit_record(canonical_hash, signing_key)

        event.audit_record_hash = canonical_hash
        event.audit_signature = signature

        record_line = json.dumps(event.model_dump(mode="json"), default=str) + "\n"
        tenant_audit_dir = self.audit_dir / event.tenant_id
        audit_file_path = tenant_audit_dir / "audit.jsonl"

        def _append_to_file() -> None:
            tenant_audit_dir.mkdir(parents=True, exist_ok=True)
            # Open file in append mode with exclusive advisory lock
            with open(audit_file_path, "a", encoding="utf-8") as f:
                fcntl.flock(f.fileno(), fcntl.LOCK_EX)
                try:
                    f.write(record_line)
                    f.flush()
                    os.fsync(f.fileno())
                finally:
                    fcntl.flock(f.fileno(), fcntl.LOCK_UN)

        try:
            await asyncio.to_thread(_append_to_file)
            return event
        except Exception as exc:
            async with self._lock:
                self._failure_count += 1

            logger.critical(
                "CRITICAL: Failed to write audit event",
                extra_fields={
                    "audit_id": str(event.audit_id),
                    "tenant_id": event.tenant_id,
                    "agent_id": event.agent_id,
                    "policy_decision": event.policy_decision,
                    "error": str(exc),
                },
            )

            # Fail closed for approved decisions; deny must still return 403
            if event.policy_decision == "approved":
                raise AuditSinkError(
                    message="Audit trail persistence failed; action authorization revoked (fail-closed).",
                    code="audit_persistence_failure",
                    details={"audit_id": str(event.audit_id)},
                ) from exc

            return event
