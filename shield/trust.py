"""Shield trust store.

Rules from the Clodfa design:
- Clients are grouped by IPv4 address, or by IPv6 /64 prefix (an attacker can rotate addresses
  inside a /64 on every packet).
- Trust is earned slowly: a client becomes trusted after TRUST_AFTER of good behaviour.
- Trust is revoked instantly on the first abuse, and the clock restarts.
- Trusted clients go straight to the main server; new or suspect ones go through the scrubbing node.

The shield only passes, drops, refuses or slows down. It never sends traffic back at a source
address: those are often spoofed.
"""

from __future__ import annotations

import ipaddress
import time
from dataclasses import dataclass
from enum import Enum
from typing import Callable, Optional

TRUST_AFTER = 7 * 24 * 3600  # 7 days


def client_key(addr: str) -> str:
    """Return the grouping key: the IPv4 address, or the IPv6 /64 network."""
    ip = ipaddress.ip_address(addr)
    if isinstance(ip, ipaddress.IPv6Address):
        if ip.ipv4_mapped:
            return str(ip.ipv4_mapped)
        return str(ipaddress.IPv6Network(f"{ip}/64", strict=False))
    return str(ip)


class Route(Enum):
    DIRECT = "direct"  # trusted: straight to the main server
    SCRUB = "scrub"    # new or suspect: through the scrubbing node
    DROP = "drop"      # currently banned


@dataclass
class Record:
    first_good: float
    banned_until: float = 0.0
    strikes: int = 0


class TrustStore:
    def __init__(
        self,
        trust_after: float = TRUST_AFTER,
        ban_seconds: float = 3600,
        clock: Callable[[], float] = time.time,
    ):
        self.trust_after = trust_after
        self.ban_seconds = ban_seconds
        self.clock = clock
        self._records: dict[str, Record] = {}

    def _get(self, addr: str) -> Record:
        key = client_key(addr)
        rec = self._records.get(key)
        if rec is None:
            rec = Record(first_good=self.clock())
            self._records[key] = rec
        return rec

    def route(self, addr: str) -> Route:
        rec = self._get(addr)
        now = self.clock()
        if rec.banned_until > now:
            return Route.DROP
        if now - rec.first_good >= self.trust_after:
            return Route.DIRECT
        return Route.SCRUB

    def is_trusted(self, addr: str) -> bool:
        return self.route(addr) is Route.DIRECT

    def report_abuse(self, addr: str, ban_seconds: Optional[float] = None) -> None:
        """Revoke trust instantly. Repeat offenders get longer bans (doubling)."""
        rec = self._get(addr)
        now = self.clock()
        rec.strikes += 1
        base = self.ban_seconds if ban_seconds is None else ban_seconds
        rec.banned_until = now + base * (2 ** (rec.strikes - 1))
        rec.first_good = rec.banned_until  # the 7-day clock restarts after the ban

    def forget_older_than(self, seconds: float) -> int:
        """Drop untrusted, unbanned records idle for long, to keep memory small under a flood."""
        now = self.clock()
        stale = [
            k for k, r in self._records.items()
            if r.banned_until <= now and now - r.first_good < self.trust_after and now - r.first_good > seconds
        ]
        for k in stale:
            del self._records[k]
        return len(stale)
