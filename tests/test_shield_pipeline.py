import unittest

from shield import Action, Challenger, EvidenceLog, RateLimiter, Shield, ShieldConfig, solve

DAY = 24 * 3600


class FakeClock:
    def __init__(self):
        self.t = 1_000_000.0

    def __call__(self):
        return self.t


class RateLimiterTests(unittest.TestCase):
    def test_clock_going_backwards_does_not_block(self):
        c = FakeClock()
        rl = RateLimiter(rate=1, burst=2, clock=c)
        rl.allow("192.0.2.1")
        c.t -= 50
        self.assertTrue(rl.allow("192.0.2.1"))

    def test_non_finite_settings_rejected(self):
        for bad in (float("nan"), float("inf")):
            with self.assertRaises(ValueError):
                RateLimiter(rate=bad, burst=1)

    def test_burst_then_refill(self):
        c = FakeClock()
        rl = RateLimiter(rate=1, burst=3, clock=c)
        self.assertEqual([rl.allow("192.0.2.1") for _ in range(4)], [True, True, True, False])
        c.t += 1
        self.assertTrue(rl.allow("192.0.2.1"))

    def test_v6_64_shares_bucket(self):
        rl = RateLimiter(rate=1, burst=1, clock=FakeClock())
        self.assertTrue(rl.allow("2001:db8::1"))
        self.assertFalse(rl.allow("2001:db8::2"))


class ChallengeTests(unittest.TestCase):
    def test_solve_and_verify(self):
        ch = Challenger(difficulty=8, clock=FakeClock())
        tok = ch.issue("192.0.2.1")
        self.assertTrue(ch.verify("192.0.2.1", tok, solve(tok)))

    def test_bound_to_client(self):
        ch = Challenger(difficulty=8, clock=FakeClock())
        tok = ch.issue("192.0.2.1")
        self.assertFalse(ch.verify("192.0.2.2", tok, solve(tok)))

    def test_non_canonical_token_variant_rejected(self):
        ch = Challenger(difficulty=8, clock=FakeClock())
        tok = ch.issue("192.0.2.1")
        n = solve(tok)
        self.assertTrue(ch.verify("192.0.2.1", tok, n))
        variant = "0" + tok                     # same signed values, different string
        self.assertFalse(ch.verify("192.0.2.1", variant, solve(variant)))

    def test_replay_table_is_bounded(self):
        ch = Challenger(difficulty=1, clock=FakeClock(), max_used=50)
        for _ in range(200):
            tok = ch.issue("192.0.2.1")
            ch.verify("192.0.2.1", tok, solve(tok))
        self.assertLessEqual(len(ch._used), 50)

    def test_no_replay_and_expiry(self):
        c = FakeClock()
        ch = Challenger(difficulty=8, ttl=10, clock=c)
        tok = ch.issue("192.0.2.1")
        n = solve(tok)
        self.assertTrue(ch.verify("192.0.2.1", tok, n))
        self.assertFalse(ch.verify("192.0.2.1", tok, n))
        tok2 = ch.issue("192.0.2.1")
        c.t += 11
        self.assertFalse(ch.verify("192.0.2.1", tok2, solve(tok2)))

    def test_wrong_nonce(self):
        ch = Challenger(difficulty=12, clock=FakeClock())
        tok = ch.issue("192.0.2.1")
        import hashlib
        from shield.challenge import _leading_zero_bits
        bad = next(str(n) for n in range(1000)
                   if _leading_zero_bits(hashlib.sha256(f"{tok}:{n}".encode()).digest()) < 12)
        self.assertFalse(ch.verify("192.0.2.1", tok, bad))


class ShieldTests(unittest.TestCase):
    def become_trusted(self, addr):
        """Visit on 4 distinct days over 9 days, solving the puzzle whenever the daily pass expired."""
        for _ in range(4):
            d = self.s.decide(addr)
            if d.action is Action.CHALLENGE:
                self.s.decide(addr, challenge_token=d.challenge_token, nonce=solve(d.challenge_token))
            self.c.t += 3 * DAY

    def flood(self, addr, bursts=3, **kw):
        """Several bursts, more than strike_cooldown apart."""
        for _ in range(bursts):
            for _ in range(10):
                self.s.decide(addr, **kw)
            self.c.t += 11

    def setUp(self):
        self.c = FakeClock()
        self.s = Shield(ShieldConfig(rate=1, burst=2, strikes_before_ban=2, difficulty=8), clock=self.c)

    def test_first_contact_challenged_then_scrubbed(self):
        d = self.s.decide("192.0.2.1")
        self.assertIs(d.action, Action.CHALLENGE)
        d2 = self.s.decide("192.0.2.1", challenge_token=d.challenge_token, nonce=solve(d.challenge_token))
        self.assertIs(d2.action, Action.SCRUB)
        self.assertTrue(d2.pass_token)
        self.c.t += 2  # let the bucket refill
        self.assertIs(self.s.decide("192.0.2.1", pass_cookie=d2.pass_token).action, Action.SCRUB)

    def test_pass_is_per_browser_not_per_ip(self):
        d = self.s.decide("192.0.2.1")
        d2 = self.s.decide("192.0.2.1", challenge_token=d.challenge_token, nonce=solve(d.challenge_token))
        self.c.t += 2
        # another browser behind the same office IP, without the cookie, is still challenged
        self.assertIs(self.s.decide("192.0.2.1").action, Action.CHALLENGE)
        # the pass does not work for a different client
        self.assertIs(self.s.decide("192.0.2.2", pass_cookie=d2.pass_token).action, Action.CHALLENGE)

    def test_pass_expires(self):
        d = self.s.decide("192.0.2.1")
        d2 = self.s.decide("192.0.2.1", challenge_token=d.challenge_token, nonce=solve(d.challenge_token))
        self.c.t += 2 * DAY
        self.assertIs(self.s.decide("192.0.2.1", pass_cookie=d2.pass_token).action, Action.CHALLENGE)

    def test_strikes_decay(self):
        s = Shield(ShieldConfig(rate=1, burst=1, strikes_before_ban=2, strike_window=60), clock=self.c)
        s.decide("192.0.2.3", is_browser=False)
        self.assertEqual(s.decide("192.0.2.3", is_browser=False).reason, "rate limited")  # strike 1
        self.c.t += 3600  # an hour later: old strike forgotten
        s.decide("192.0.2.3", is_browser=False)
        self.assertEqual(s.decide("192.0.2.3", is_browser=False).reason, "rate limited")  # strike 1 again, no ban

    def test_flood_memory_is_bounded(self):
        s = Shield(ShieldConfig(max_tracked=1000), clock=self.c)
        for i in range(20000):
            s.decide(f"10.{i >> 16 & 255}.{i >> 8 & 255}.{i & 255}")
        self.assertEqual(len(s.trust), 0)  # unknown browsers only got a challenge: no state
        self.assertLessEqual(len(s.limiter._buckets), 1000)

    def test_tiny_block_page(self):
        from shield import TINY_503
        head, body = TINY_503.split(b"\r\n\r\n", 1)
        self.assertIn(b"503", head)
        self.assertIn(b"Retry-After", head)
        self.assertIn(f"Content-Length: {len(body)}".encode(), head)

    def test_drop_mode(self):
        s = Shield(ShieldConfig(rate=1, burst=1, block_mode="drop"), clock=self.c)
        s.decide("192.0.2.4", is_browser=False)
        self.assertIs(s.decide("192.0.2.4", is_browser=False).action, Action.DROP)

    def test_non_browser_goes_to_scrub(self):
        self.assertIs(self.s.decide("192.0.2.5", is_browser=False).action, Action.SCRUB)

    def test_trusted_goes_direct(self):
        self.become_trusted("192.0.2.1")
        self.assertIs(self.s.decide("192.0.2.1").action, Action.DIRECT)

    def test_non_browser_never_becomes_trusted(self):
        for _ in range(5):
            self.s.decide("192.0.2.8", is_browser=False)
            self.c.t += 3 * DAY
        self.assertIs(self.s.decide("192.0.2.8", is_browser=False).action, Action.SCRUB)
        self.assertEqual(len(self.s.trust), 0)

    def test_one_heavy_page_load_is_one_strike(self):
        for _ in range(60):                    # 60 assets at once
            self.s.decide("192.0.2.12", is_browser=False)
        self.c.t += 1
        self.assertNotEqual(self.s.decide("192.0.2.12", is_browser=False).reason, "banned")

    def test_invalid_address_does_not_crash(self):
        for bad in ("", "1.2.3.4:80", "[::1]", "not-an-ip", " 1.2.3.4"):
            self.assertIs(self.s.decide(bad).action, Action.TINY)

    def test_garbage_tokens_do_not_crash(self):
        for tok in ("99999.ab.é", "é", "1.2.3.é", "a" * 10000, "1.2", "....", "\n"):
            d = self.s.decide("192.0.2.1", challenge_token=tok, nonce="1", pass_cookie=tok)
            self.assertIs(d.action, Action.CHALLENGE)
            self.c.t += 2

    def test_flood_gets_banned_and_evidence_kept(self):
        self.flood("198.51.100.7", is_browser=False)
        self.assertEqual(self.s.decide("198.51.100.7", is_browser=False).reason, "banned")
        report = self.s.evidence.draft_report("198.51.100.7", "example.com")
        self.assertIn("DRAFT", report)
        self.assertIn("may be spoofed", report)

    def test_trusted_client_loses_trust_on_abuse(self):
        self.become_trusted("192.0.2.9")
        self.flood("192.0.2.9")
        d = self.s.decide("192.0.2.9")
        self.assertIs(d.action, Action.TINY)
        self.assertEqual(d.reason, "banned")


class EvidenceTests(unittest.TestCase):
    def test_top_and_unknown(self):
        ev = EvidenceLog(clock=FakeClock())
        ev.record("192.0.2.1", "rate_limit", "GET", "/")
        ev.record("192.0.2.1", "rate_limit", "GET", "/login")
        self.assertEqual(ev.top(1), [("192.0.2.1", 2)])
        with self.assertRaises(KeyError):
            ev.draft_report("203.0.113.1", "example.com")

    def test_report_cannot_be_injected(self):
        ev = EvidenceLog(clock=FakeClock())
        ev.record("192.0.2.1", "rate_limit", "G" * 100000, "/x\nSubject: fake\r\n")
        report = ev.draft_report("192.0.2.1", "example.com")
        self.assertNotIn("\nSubject: fake", report)
        self.assertLess(len(report), 2000)


if __name__ == "__main__":
    unittest.main()
