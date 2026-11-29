"""The shield decision pipeline, cheapest checks first (early exit).

    banned?            -> BLOCK
    trusted (7 days)?  -> DIRECT to the main server
    over rate limit?   -> BLOCK, strike (repeated strikes = instant trust revocation + ban)
    browser w/o pass?  -> CHALLENGE (light proof-of-work), then a per-browser pass cookie
    otherwise          -> SCRUB (through the scrubbing node, which sorts it)

BLOCK is either a silent drop or a tiny "503 + Retry-After" page (config `block_mode`). The tiny
page costs a few bytes and tells search engines the site is temporarily busy, not gone, so an
attack doesn't hurt SEO. (An empty "200 OK" page would risk Google indexing blank pages.)

The shield only ever passes, blocks, challenges or slows down. It never sends traffic back at a
source address: those are usually innocent, infected or spoofed machines.

The client address is parsed once per request; every stage works on that key.
"""

from __future__ import annotations

import time
from collections import OrderedDict
from dataclasses import dataclass, field
from enum import Enum
from typing import Callable, Optional

from .challenge import Challenger
from .evidence import EvidenceLog
from .ratelimit import RateLimiter
from .trust import Route, TrustStore, client_key

_TINY_BODY = b"<!doctype html><title>Busy</title>Busy, please retry shortly."
TINY_503 = (
    b"HTTP/1.1 503 Service Unavailable\r\nRetry-After: 30\r\nContent-Type: text/html\r\n"
    b"Content-Length: " + str(len(_TINY_BODY)).encode() + b"\r\nConnection: close\r\n\r\n" + _TINY_BODY
)


class Action(Enum):
    DIRECT = "direct"
    SCRUB = "scrub"
    CHALLENGE = "challenge"
    TINY = "tiny"    # serve TINY_503 (cheap, SEO-safe)
    DROP = "drop"    # close silently


@dataclass
class Decision:
    action: Action
    reason: str
    challenge_token: Optional[str] = None
    pass_token: Optional[str] = None   # set as a cookie when the browser just solved a challenge


@dataclass
class ShieldConfig:
    rate: float = 10.0            # requests/second per client key
    burst: float = 40.0
    strikes_before_ban: int = 3   # strikes within strike_window before a ban
    strike_window: float = 600.0  # strikes older than this are forgotten
    strike_cooldown: float = 10.0 # at most one strike per this many seconds: a burst (one heavy
                                  # page load with many assets) counts once, not 60 times
    challenge_browsers: bool = True
    difficulty: int = 16
    pass_ttl: float = 24 * 3600
    block_mode: str = "tiny"      # "tiny" (503 page) or "drop"
    max_tracked: int = 500_000    # cap for every per-client table


class Shield:
    def __init__(self, config: Optional[ShieldConfig] = None, clock: Callable[[], float] = time.time):
        self.config = config = config or ShieldConfig()
        if config.block_mode not in ("tiny", "drop"):
            raise ValueError("block_mode must be 'tiny' or 'drop'")
        self.clock = clock
        self.trust = TrustStore(clock=clock, max_records=config.max_tracked)
        self.limiter = RateLimiter(config.rate, config.burst, clock=clock, max_keys=config.max_tracked)
        self.challenger = Challenger(difficulty=config.difficulty, clock=clock)
        self.evidence = EvidenceLog(clock=clock, max_incidents=config.max_tracked // 5)
        self._strikes: "OrderedDict[str, list[float]]" = OrderedDict()
        self._block = Action.TINY if config.block_mode == "tiny" else Action.DROP

    def decide(self, addr: str, method: str = "GET", path: str = "/", is_browser: bool = True,
               challenge_token: str = "", nonce: str = "", pass_cookie: str = "") -> Decision:
        try:
            key = client_key(addr)  # parsed once
        except ValueError:
            return Decision(self._block, "invalid client address")

        route = self.trust.route_key(key)
        if route is Route.DROP:
            self.evidence.record_key(key, "banned", method, path)
            return Decision(self._block, "banned")

        if not self.limiter.allow_key(key):
            return self._strike(key, method, path)

        if route is Route.DIRECT:
            return Decision(Action.DIRECT, "trusted")

        if self.config.challenge_browsers and is_browser:
            if pass_cookie and self.challenger.verify_pass(key, pass_cookie):
                self.trust.mark_good_key(key)  # proven browser: start or keep the trust clock
                return Decision(Action.SCRUB, "valid pass")
            if challenge_token and self.challenger.verify_key(key, challenge_token, nonce):
                self.trust.mark_good_key(key)
                return Decision(Action.SCRUB, "challenge solved",
                                pass_token=self.challenger.issue_pass(key, self.config.pass_ttl))
            return Decision(Action.CHALLENGE, "first contact", self.challenger.issue_key(key))

        # Non-browser clients (APIs, bots, crawlers) can't solve the puzzle. `is_browser` comes from
        # the request and can be faked, so these clients never earn trust here: they always go
        # through scrubbing and the rate limit. Verified crawlers (reverse DNS / published ranges)
        # are a planned separate check.
        return Decision(Action.SCRUB, "unverified client")

    def _strike(self, key: str, method: str, path: str) -> Decision:
        now = self.clock()
        self.evidence.record_key(key, "rate_limit", method, path)
        s = self._strikes.get(key)  # [count, window_start, last_strike]
        if s is None or now - s[1] > self.config.strike_window:
            s = [0, now, -1e18]
            self._strikes[key] = s
            if len(self._strikes) > self.config.max_tracked:
                self._strikes.popitem(last=False)
        else:
            self._strikes.move_to_end(key)
        if now - s[2] < self.config.strike_cooldown:
            return Decision(self._block, "rate limited")  # same burst: no extra strike
        s[2] = now
        s[0] += 1
        if s[0] >= self.config.strikes_before_ban:
            del self._strikes[key]
            self.trust.report_abuse_key(key)
            return Decision(self._block, "rate limit exceeded repeatedly: banned")
        return Decision(self._block, "rate limited")
