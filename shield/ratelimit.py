"""Token-bucket rate limiter, keyed by client_key (IPv4 address or IPv6 /64)."""

from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Callable

from .trust import client_key


@dataclass
class _Bucket:
    tokens: float
    updated: float


class RateLimiter:
    """Allows `rate` requests per second on average, with bursts up to `burst`."""

    def __init__(self, rate: float, burst: float, clock: Callable[[], float] = time.time, max_keys: int = 1_000_000):
        if rate <= 0 or burst <= 0:
            raise ValueError("rate and burst must be > 0")
        self.rate = rate
        self.burst = burst
        self.clock = clock
        self.max_keys = max_keys
        self._buckets: dict[str, _Bucket] = {}

    def allow(self, addr: str, cost: float = 1.0) -> bool:
        key = client_key(addr)
        now = self.clock()
        b = self._buckets.get(key)
        if b is None:
            if len(self._buckets) >= self.max_keys:
                self._evict(now)
            b = _Bucket(self.burst, now)
            self._buckets[key] = b
        b.tokens = min(self.burst, b.tokens + (now - b.updated) * self.rate)
        b.updated = now
        if b.tokens >= cost:
            b.tokens -= cost
            return True
        return False

    def _evict(self, now: float) -> None:
        """Under a flood of new keys, drop buckets that have fully refilled (they carry no state)."""
        full_after = self.burst / self.rate
        for k in [k for k, b in self._buckets.items() if now - b.updated >= full_after]:
            del self._buckets[k]
        if len(self._buckets) >= self.max_keys:  # still full: drop the oldest half
            for k in sorted(self._buckets, key=lambda k: self._buckets[k].updated)[: self.max_keys // 2]:
                del self._buckets[k]
