"""The shield decision pipeline, cheapest checks first (early exit).

    banned?            -> DROP
    trusted (7 days)?  -> DIRECT to the main server
    over rate limit?   -> DROP + strike (instant trust revocation, evidence recorded)
    browser w/o pass?  -> CHALLENGE (light proof-of-work)
    otherwise          -> SCRUB (through the scrubbing node, which sorts it)

The shield only ever passes, drops, challenges or slows down. It never sends traffic back at a
source address.
"""

from __future__ import annotations

import time
from dataclasses import dataclass
from enum import Enum
from typing import Callable, Optional

from .challenge import Challenger
from .evidence import EvidenceLog
from .ratelimit import RateLimiter
from .trust import Route, TrustStore


class Action(Enum):
    DIRECT = "direct"
    SCRUB = "scrub"
    CHALLENGE = "challenge"
    DROP = "drop"


@dataclass
class Decision:
    action: Action
    reason: str
    challenge_token: Optional[str] = None


@dataclass
class ShieldConfig:
    rate: float = 10.0          # requests/second per client key
    burst: float = 40.0
    strikes_before_ban: int = 3 # rate-limit hits before trust is revoked
    challenge_browsers: bool = True
    difficulty: int = 16


class Shield:
    def __init__(self, config: ShieldConfig = ShieldConfig(), clock: Callable[[], float] = time.time):
        self.config = config
        self.clock = clock
        self.trust = TrustStore(clock=clock)
        self.limiter = RateLimiter(config.rate, config.burst, clock=clock)
        self.challenger = Challenger(difficulty=config.difficulty, clock=clock)
        self.evidence = EvidenceLog(clock=clock)
        self._hits: dict[str, int] = {}
        self._passed: set[str] = set()

    def decide(self, addr: str, method: str = "GET", path: str = "/", is_browser: bool = True,
               challenge_token: str = "", nonce: str = "") -> Decision:
        route = self.trust.route(addr)
        if route is Route.DROP:
            self.evidence.record(addr, "banned", method, path)
            return Decision(Action.DROP, "banned")
        if route is Route.DIRECT:
            if self.limiter.allow(addr):
                return Decision(Action.DIRECT, "trusted")
            return self._limit_hit(addr, method, path)

        if not self.limiter.allow(addr):
            return self._limit_hit(addr, method, path)

        if self.config.challenge_browsers and is_browser:
            from .trust import client_key
            key = client_key(addr)
            if key not in self._passed:
                if challenge_token and self.challenger.verify(addr, challenge_token, nonce):
                    self._passed.add(key)
                else:
                    return Decision(Action.CHALLENGE, "first contact", self.challenger.issue(addr))
        return Decision(Action.SCRUB, "new or unverified")

    def _limit_hit(self, addr: str, method: str, path: str) -> Decision:
        from .trust import client_key
        key = client_key(addr)
        self._hits[key] = self._hits.get(key, 0) + 1
        self.evidence.record(addr, "rate_limit", method, path)
        if self._hits[key] >= self.config.strikes_before_ban:
            self._hits[key] = 0
            self._passed.discard(key)
            self.trust.report_abuse(addr)
            return Decision(Action.DROP, "rate limit exceeded repeatedly: banned")
        return Decision(Action.DROP, "rate limited")
