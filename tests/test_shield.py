import unittest

from shield import Route, TrustStore, client_key


class FakeClock:
    def __init__(self):
        self.t = 1_000_000.0

    def __call__(self):
        return self.t


DAY = 24 * 3600


class ShieldTests(unittest.TestCase):
    def test_ipv6_grouped_by_64(self):
        a = client_key("2001:db8:1:2:aaaa::1")
        b = client_key("2001:db8:1:2:ffff::9")
        c = client_key("2001:db8:1:3::1")
        self.assertEqual(a, b)
        self.assertNotEqual(a, c)

    def test_ipv4_mapped(self):
        self.assertEqual(client_key("::ffff:192.0.2.7"), "192.0.2.7")

    def test_trust_earned_after_7_days(self):
        clock = FakeClock()
        ts = TrustStore(clock=clock)
        self.assertIs(ts.route("192.0.2.1"), Route.SCRUB)
        ts.mark_good("192.0.2.1")
        clock.t += 6 * DAY
        self.assertIs(ts.route("192.0.2.1"), Route.SCRUB)
        clock.t += DAY
        self.assertIs(ts.route("192.0.2.1"), Route.DIRECT)

    def test_trust_revoked_instantly_and_clock_restarts(self):
        clock = FakeClock()
        ts = TrustStore(clock=clock, ban_seconds=3600)
        ts.mark_good("192.0.2.1")  # first contact passed a check
        clock.t += 8 * DAY
        self.assertTrue(ts.is_trusted("192.0.2.1"))
        ts.report_abuse("192.0.2.1")
        self.assertIs(ts.route("192.0.2.1"), Route.DROP)
        clock.t += 3601
        self.assertIs(ts.route("192.0.2.1"), Route.SCRUB)
        clock.t += 7 * DAY
        self.assertIs(ts.route("192.0.2.1"), Route.DIRECT)

    def test_repeat_offender_bans_double(self):
        clock = FakeClock()
        ts = TrustStore(clock=clock, ban_seconds=100)
        ts.report_abuse("192.0.2.9")
        clock.t += 101
        ts.report_abuse("192.0.2.9")
        clock.t += 150
        self.assertIs(ts.route("192.0.2.9"), Route.DROP)
        clock.t += 60
        self.assertIs(ts.route("192.0.2.9"), Route.SCRUB)

    def test_abuse_on_one_v6_address_bans_whole_64(self):
        ts = TrustStore(clock=FakeClock())
        ts.report_abuse("2001:db8::1")
        self.assertIs(ts.route("2001:db8::dead:beef"), Route.DROP)

    def test_unknown_clients_cost_nothing(self):
        ts = TrustStore(clock=FakeClock())
        for i in range(1000):
            ts.route(f"10.0.{i // 250}.{i % 250}")
        self.assertEqual(len(ts), 0)

    def test_store_is_capped(self):
        ts = TrustStore(clock=FakeClock(), max_records=100)
        for i in range(1000):
            ts.mark_good(f"10.0.{i // 250}.{i % 250}")
        self.assertEqual(len(ts), 100)


if __name__ == "__main__":
    unittest.main()
