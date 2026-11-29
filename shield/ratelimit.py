"""Token-bucket rate limiter, keyed by client_key (IPv4 address or IPv6 /64).

Bounded memory: buckets live in an LRU (OrderedDict). When full, the least recently used bucket is
dropped in O(1), so a flood of new sources never triggers a big scan or sort.
"""

from __future__ import annotations

import math
import time
from collections import OrderedDict
from typing import Callable

from .trust import client_key


class RateLimiter:
    """Allows `rate` requests per second on average, with bursts up to `burst`."""

    def __init__(self, rate: float, burst: float, clock: Callable[[], float] = time.monotonic, max_keys: int = 1_000_000):
        if not (math.isfinite(rate) and math.isfinite(burst)) or rate <= 0 or burst <= 0:
            raise ValueError("rate and burst must be finite and > 0")
        self.rate = rate
        self.burst = burst
        self.clock = clock
        self.max_keys = max_keys
        self._buckets: "OrderedDict[str, list[float]]" = OrderedDict()  # key -> [tokens, updated]

    def allow_key(self, key: str, cost: float = 1.0) -> bool:
        now = self.clock()
        b = self._buckets.get(key)
        if b is None:
            b = [self.burst, now]
            self._buckets[key] = b
            if len(self._buckets) > self.max_keys:
                self._buckets.popitem(last=False)
        else:
            self._buckets.move_to_end(key)
            b[0] = min(self.burst, b[0] + max(0.0, now - b[1]) * self.rate)
            b[1] = now
        if b[0] >= cost:
            b[0] -= cost
            return True
        return False

    def allow(self, addr: str, cost: float = 1.0) -> bool:
        return self.allow_key(client_key(addr), cost)
