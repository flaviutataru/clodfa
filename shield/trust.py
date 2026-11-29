"""Shield trust store.

Rules from the Clodfa design:
- Clients are grouped by IPv4 address, or by IPv6 /64 prefix (an attacker can rotate addresses
  inside a /64 on every packet).
- Trust is earned slowly: a client becomes trusted after TRUST_AFTER (7 days) since its first passed
  check AND good activity on at least `min_active_days` distinct days.
- Trust is revoked instantly on the first abuse, and the clock restarts.
- Trusted clients go straight to the main server; new or suspect ones go through the scrubbing node.

Memory safety: an unknown client costs nothing. A record is only created once a client has passed a
check (`mark_good`) or been caught abusing (`report_abuse`), and the store is capped (LRU), so a
flood of new sources cannot exhaust memory.

The shield only passes, drops, refuses or slows down. It never sends traffic back at a source
address: those are often innocent or spoofed machines.
"""

from __future__ import annotations

import ipaddress
import time
from collections import OrderedDict
from dataclasses import dataclass
from enum import Enum
from functools import lru_cache
from typing import Callable, Optional

TRUST_AFTER = 7 * 24 * 3600  # 7 days


@lru_cache(maxsize=65536)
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
    active_days: int = 1      # distinct days with good activity
    last_day: int = -1


class TrustStore:
    def __init__(
        self,
        trust_after: float = TRUST_AFTER,
        ban_seconds: float = 3600,
        min_active_days: int = 3,
        max_ban: float = 7 * 24 * 3600,
        clock: Callable[[], float] = time.time,
        max_records: int = 500_000,
    ):
        self.trust_after = trust_after
        self.ban_seconds = ban_seconds
        self.min_active_days = min_active_days
        self.max_ban = max_ban
        self.clock = clock
        self.max_records = max_records
        self._records: "OrderedDict[str, Record]" = OrderedDict()

    def __len__(self) -> int:
        return len(self._records)

    def _insert(self, key: str, rec: Record) -> None:
        self._records[key] = rec
        self._records.move_to_end(key)
        while len(self._records) > self.max_records:
            self._records.popitem(last=False)  # least recently seen

    # ----- key-based API (hot path: key computed once by the caller) -----

    def route_key(self, key: str) -> Route:
        rec = self._records.get(key)
        if rec is None:
            return Route.SCRUB  # unknown clients cost nothing
        now = self.clock()
        self._records.move_to_end(key)  # also refreshes bans, so a flood can't evict them early
        if rec.banned_until > now:
            return Route.DROP
        if now - rec.first_good >= self.trust_after and rec.active_days >= self.min_active_days:
            return Route.DIRECT
        return Route.SCRUB

    def mark_good_key(self, key: str) -> None:
        """Start (or keep) the trust clock for a client that passed a check."""
        now = self.clock()
        day = int(now // 86400)
        rec = self._records.get(key)
        if rec is None:
            self._insert(key, Record(first_good=now, last_day=day))
            return
        self._records.move_to_end(key)
        if rec.banned_until <= now and day != rec.last_day:
            rec.active_days += 1
            rec.last_day = day

    def report_abuse_key(self, key: str, ban_seconds: Optional[float] = None) -> None:
        """Revoke trust instantly. Repeat offenders get longer bans (doubling)."""
        now = self.clock()
        rec = self._records.get(key)
        if rec is None:
            rec = Record(first_good=now)
            self._insert(key, rec)
        rec.strikes += 1
        base = self.ban_seconds if ban_seconds is None else ban_seconds
        rec.banned_until = now + min(self.max_ban, base * (2 ** min(rec.strikes - 1, 30)))
        rec.first_good = rec.banned_until  # the 7-day clock restarts after the ban
        rec.active_days = 0
        self._records.move_to_end(key)

    # ----- address-based convenience API -----

    def route(self, addr: str) -> Route:
        return self.route_key(client_key(addr))

    def mark_good(self, addr: str) -> None:
        self.mark_good_key(client_key(addr))

    def is_trusted(self, addr: str) -> bool:
        return self.route(addr) is Route.DIRECT

    def report_abuse(self, addr: str, ban_seconds: Optional[float] = None) -> None:
        self.report_abuse_key(client_key(addr), ban_seconds)
