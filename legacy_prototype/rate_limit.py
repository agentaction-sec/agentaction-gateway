"""Token bucket rate limiting interface and in-memory implementation."""

import asyncio
import time
from abc import ABC, abstractmethod
from typing import Dict, Tuple

from exceptions import RateLimitError


class RateLimiter(ABC):
    """Abstract asynchronous interface for rate limiting."""

    @abstractmethod
    async def acquire(self, key: str, tokens: int = 1) -> bool:
        """
        Attempt to acquire tokens for the specified key.
        Returns True if allowed; raises RateLimitError if exceeded.
        """

    @abstractmethod
    async def clear(self) -> None:
        """Reset rate limiter state."""


class InMemoryTokenBucketRateLimiter(RateLimiter):
    """
    In-memory async-safe token bucket rate limiter.
    Can be replaced in distributed environments with a Redis-backed leaky bucket / sliding log.
    """

    def __init__(self, rps: int = 100, burst: int = 200) -> None:
        self.rps = float(rps)
        self.burst = float(burst)
        self._lock = asyncio.Lock()
        # Key -> (current_tokens, last_refill_timestamp)
        self._buckets: Dict[str, Tuple[float, float]] = {}

    async def acquire(self, key: str, tokens: int = 1) -> bool:
        async with self._lock:
            now = time.monotonic()
            current_tokens, last_refill = self._buckets.get(key, (self.burst, now))

            # Calculate token replenishment since last check
            elapsed = now - last_refill
            replenished = elapsed * self.rps
            current_tokens = min(self.burst, current_tokens + replenished)

            if current_tokens >= tokens:
                current_tokens -= tokens
                self._buckets[key] = (current_tokens, now)
                return True
            else:
                self._buckets[key] = (current_tokens, now)
                raise RateLimitError(
                    message=f"Rate limit exceeded for actor. Burst limit is {int(self.burst)} tokens.",
                    code="rate_limit_exceeded",
                    details={"key": key, "burst": self.burst, "rps": self.rps},
                )

    async def clear(self) -> None:
        async with self._lock:
            self._buckets.clear()
