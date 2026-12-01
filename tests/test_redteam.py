"""Red-team simulations against the Python reference shield (offline, fake clock, no network).

Tests decorated with `weakness(...)` assert the property the shield SHOULD have and fail today;
they are skipped so the suite stays green. Set REDTEAM=1 to run them and see the numbers:

    REDTEAM=1 python -m unittest tests.test_redteam -v

The Rust equivalents (and more scenarios) live in rust/clodfa-shield/tests/redteam_*.rs.
"""

import os
import random
import unittest

from shield.challenge import solve
from shield.shield import Action, Shield, ShieldConfig

DAY = 86400.0


def weakness(reason):
    return unittest.skipUnless(os.environ.get("REDTEAM"), "REDTEAM " + reason)


class Clock:
    def __init__(self, t=1000 * DAY):
        self.t = t

    def __call__(self):
        return self.t


def make(**kw):
    clock = Clock()
    kw.setdefault("difficulty", 4)
    return Shield(ShieldConfig(**kw), clock=clock), clock


def get_pass(s, addr):
    d = s.decide(addr)
    assert d.action is Action.CHALLENGE, d.reason
    d = s.decide(addr, challenge_token=d.challenge_token, nonce=solve(d.challenge_token))
    return d.pass_token


def ban(s, clock, addr):
    for _ in range(3):
        for _ in range(60):
            s.decide(addr, is_browser=False)
        clock.t += 11
    assert s.decide(addr, is_browser=False).reason == "banned"


class Holds(unittest.TestCase):
    def test_unsolved_flood_costs_no_trust_memory_and_keeps_bans(self):
        s, clock = make(max_tracked=1000)
        ban(s, clock, "10.7.0.1")
        before = len(s.trust)
        for i in range(5000):
            s.decide(f"10.100.{i >> 8}.{i & 255}")
            s.decide(f"10.100.{i >> 8}.{i & 255}", is_browser=False)
        self.assertEqual(len(s.trust), before)
        self.assertEqual(s.decide("10.7.0.1").reason, "banned")

    def test_trust_needs_seven_days_and_three_active_days(self):
        s, clock = make()
        for day in range(7):
            s.decide("10.2.0.1", pass_cookie=get_pass(s, "10.2.0.1"))
            self.assertIsNot(s.decide("10.2.0.1", is_browser=False).action, Action.DIRECT)
            clock.t += DAY
        self.assertIs(s.decide("10.2.0.1", is_browser=False).action, Action.DIRECT)


class Weaknesses(unittest.TestCase):
    @weakness("critical: the reference has no aggregate check on trusted traffic at all")
    def test_farmed_keys_do_not_all_get_the_fast_lane_at_once(self):
        s, clock = make()
        keys = [f"10.1.0.{i}" for i in range(50)]
        for day in (0, 3, 7):  # 3 visits per key in a week is enough
            clock.t = 1000 * DAY + day * DAY
            for k in keys:
                get_pass(s, k)
        direct = 0
        for tick in range(600):  # 60 s, every key at its full rate
            clock.t += 0.1
            direct += sum(s.decide(k, is_browser=False).action is Action.DIRECT for k in keys)
        print(f"\n50 farmed keys, 60 s: {direct} of {600 * 50} requests went DIRECT")
        self.assertLess(direct, 30000 / 2)

    @weakness("high: is_browser=False skips the puzzle at the same rate limit")
    def test_skipping_the_puzzle_costs_something(self):
        s, clock = make()
        cookie = get_pass(s, "10.10.0.1")
        a = b = 0
        for _ in range(600):
            clock.t += 0.1
            a += s.decide("10.10.0.1", pass_cookie=cookie).action is Action.SCRUB
            b += s.decide("10.10.0.2", is_browser=False).action is Action.SCRUB
        print(f"\nsolved puzzle: {a} passed; skipped it: {b} passed")
        self.assertLess(b, a)

    @weakness("high: puzzle solves from many /64s evict earned trust and live bans")
    def test_solving_flood_cannot_evict_trust_or_bans(self):
        s, clock = make(max_tracked=1000)
        for day in (0, 3, 7):
            clock.t = 1000 * DAY + day * DAY
            get_pass(s, "10.11.0.1")
        self.assertIs(s.decide("10.11.0.1").action, Action.DIRECT)
        ban(s, clock, "10.11.0.2")
        for i in range(1001):
            get_pass(s, f"2001:db8:bbbb:{i:x}::1")
        self.assertIs(s.decide("10.11.0.1", is_browser=False).action, Action.DIRECT)
        self.assertEqual(s.decide("10.11.0.2", is_browser=False).reason, "banned")

    @weakness("critical: 10 real users behind one shared address get the address banned")
    def test_users_behind_one_shared_address_are_not_banned(self):
        s, clock = make()
        cookie = get_pass(s, "100.64.0.1")
        rng = random.Random(10)
        t0, sent, blocked = clock.t, 0, 0
        loads = []  # each user loads a 25-request page (one second long) every 30-60 s
        for _user in range(10):
            t = rng.uniform(0, 45)
            while t < 3600:
                loads += [t + r * 0.04 for r in range(25)]
                t += rng.uniform(30, 60)
        for t in sorted(loads):
            clock.t = t0 + t
            sent += 1
            d = s.decide("100.64.0.1", pass_cookie=cookie)
            blocked += d.action in (Action.TINY, Action.DROP)
        print(f"\n10 users behind one address, 1 h: {blocked} of {sent} requests blocked")
        self.assertLess(blocked / sent, 0.05)

    def test_zone_id_is_accepted_and_ignored_like_in_rust(self):
        # Fixed on the Rust side (the Python reference was right): a zone id names the
        # interface, not the client, so it is stripped and the client keeps one identity.
        s, _ = make()
        self.assertNotEqual(s.decide("fe80::1%eth0").reason, "invalid client address")


if __name__ == "__main__":
    unittest.main()
