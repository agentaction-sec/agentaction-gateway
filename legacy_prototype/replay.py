"""Replay protection and deduplication subsystem for idempotency keys and tokens."""

import asyncio
import time
from abc import ABC, abstractmethod
from typing import Dict, Tuple


class ReplayStore(ABC):
    """Abstract asynchronous interface for replay protection and idempotency tracking."""

    @abstractmethod
    async def check_and_record_idempotency_key(
        self,
        tenant_id: str,
        agent_id: str,
        idempotency_key: str,
        window_seconds: int,
    ) -> bool:
        """
        Check if an idempotency key has been used within the sliding window.
        Returns True if the key is novel and successfully recorded; False if replayed.
        """

    @abstractmethod
    async def check_and_record_token_jti(
        self,
        jti: str,
        ttl_seconds: int,
    ) -> bool:
        """
        Check if an action approval token JTI has already been verified.
        Returns True if novel and successfully recorded; False if replayed.
        """

    @abstractmethod
    async def clear(self) -> None:
        """Clear all stored keys (primarily for test resets)."""


class InMemoryReplayStore(ReplayStore):
    """
    Thread-safe and async-safe in-memory replay store with sliding window expiration.
    Production deployments can swap this with a Redis, DynamoDB, or PostgreSQL backend.
    """

    def __init__(self) -> None:
        self._lock = asyncio.Lock()
        # Map: (tenant_id, agent_id, idempotency_key) -> expiration_timestamp
        self._idempotency_keys: Dict[Tuple[str, str, str], float] = {}
        # Map: jti -> expiration_timestamp
        self._token_jtis: Dict[str, float] = {}

    def _purge_expired(self, now: float) -> None:
        """Internal helper to remove expired entries."""
        expired_idempotency = [
            k for k, exp in self._idempotency_keys.items() if exp <= now
        ]
        for k in expired_idempotency:
            del self._idempotency_keys[k]

        expired_jtis = [
            jti for jti, exp in self._token_jtis.items() if exp <= now
        ]
        for jti in expired_jtis:
            del self._token_jtis[jti]

    async def check_and_record_idempotency_key(
        self,
        tenant_id: str,
        agent_id: str,
        idempotency_key: str,
        window_seconds: int,
    ) -> bool:
        async with self._lock:
            now = time.time()
            self._purge_expired(now)

            lookup_key = (tenant_id.strip(), agent_id.strip(), idempotency_key.strip())
            if lookup_key in self._idempotency_keys:
                return False

            self._idempotency_keys[lookup_key] = now + float(window_seconds)
            return True

    async def check_and_record_token_jti(
        self,
        jti: str,
        ttl_seconds: int,
    ) -> bool:
        async with self._lock:
            now = time.time()
            self._purge_expired(now)

            clean_jti = jti.strip()
            if clean_jti in self._token_jtis:
                return False

            self._token_jtis[clean_jti] = now + float(ttl_seconds)
            return True

    async def clear(self) -> None:
        async with self._lock:
            self._idempotency_keys.clear()
            self._token_jtis.clear()
