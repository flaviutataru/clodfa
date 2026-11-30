//! Hierarchical limits (IPv6 /56 and /48, IPv4 /24) and the new-client budget.

use clodfa_shield::challenge::solve;
use clodfa_shield::clock::{FakeClock, DAY};
use clodfa_shield::{
    Action, ClientKey, HierarchyConfig, LevelLimit, NewClientBudget, Request, Shield, ShieldConfig,
};

fn shield_with(h: HierarchyConfig) -> Shield<FakeClock> {
    let cfg = ShieldConfig {
        rate_per_s: 10.0,
        burst: 40.0,
        difficulty: 8,
        hierarchy: h,
        ..Default::default()
    };
    let clock = FakeClock::default();
    clock.t.set(1_000_000_000);
    Shield::new(cfg, clock)
}

fn no_budget() -> HierarchyConfig {
    HierarchyConfig {
        new_clients: None,
        ..Default::default()
    }
}

fn browser(addr: &str) -> Request<'_> {
    Request {
        addr,
        is_browser: true,
        ..Default::default()
    }
}

fn v6(a: u32, b: u32, c: u32, d: u32) -> String {
    format!("2001:db8:{a:x}:{b:x}:{c:x}::{d:x}")
}

fn make_high(s: &mut Shield<FakeClock>, addr: &str) {
    let key = ClientKey::parse(addr).unwrap();
    for _ in 0..8 {
        let now = s.clock().now_ms_for_test();
        for _ in 0..10 {
            s.trust.reward(key, now);
        }
        s.clock().advance_s(DAY / 1000);
    }
}

trait NowForTest {
    fn now_ms_for_test(&self) -> u64;
}
impl NowForTest for FakeClock {
    fn now_ms_for_test(&self) -> u64 {
        self.t.get()
    }
}

#[test]
fn flood_of_65536_slash64s_from_one_slash48_is_throttled_at_the_48() {
    let mut s = shield_with(no_budget());
    let mut passed = 0;
    let mut group_blocked = 0;
    for n in 0..65_536u32 {
        // 2001:db8:abcd:<n>::1 : every /64 of the /48 2001:db8:abcd::/48, one request each.
        let addr = format!("2001:db8:abcd:{n:x}::1");
        let d = s.decide(&browser(&addr));
        match d.action {
            Action::Challenge => passed += 1,
            Action::Tiny503 => {
                assert_eq!(d.reason, "group rate limited", "n={n}");
                group_blocked += 1;
            }
            other => panic!("unexpected {other:?}"),
        }
    }
    // The /48 budget is its burst (1600): what the other /56 levels allow (each /56 only sees
    // 256 requests, under its own burst of 400) does not matter.
    assert_eq!(passed, 1600);
    assert_eq!(group_blocked, 65_536 - 1600);
    assert_eq!(s.stats.group_limited as usize, group_blocked);
    // Another /48 is untouched.
    assert_eq!(
        s.decide(&browser("2001:db8:beef::1")).action,
        Action::Challenge
    );
    // Memory: every level stays under its cap, and new groups are only created by passing /64s.
    assert!(s.group_table_sizes().iter().all(|n| *n <= 200_000));
}

#[test]
fn slash56_level_throttles_a_whole_56_before_the_48_does() {
    let mut s = shield_with(no_budget());
    let mut passed = 0;
    // 256 /64s of one /56, 3 requests each (each /64 is far under its own 40 burst).
    for n in 0..256u32 {
        for _ in 0..3 {
            let addr = format!("2001:db8:abcd:{:x}::1", 0x100 + n); // 2001:db8:abcd:1xx::/56
            if s.decide(&browser(&addr)).action == Action::Challenge {
                passed += 1;
            }
        }
    }
    assert_eq!(passed, 400, "the /56 burst");
}

#[test]
fn levels_refill_over_time() {
    let mut s = shield_with(no_budget());
    for n in 0..2000u32 {
        s.decide(&browser(&format!("2001:db8:abcd:{n:x}::1")));
    }
    assert_eq!(
        s.decide(&browser("2001:db8:abcd:ffff::1")).reason,
        "group rate limited"
    );
    s.clock().advance_s(10); // /48 refills 400/s
    assert_eq!(
        s.decide(&browser("2001:db8:abcd:fffe::1")).action,
        Action::Challenge
    );
}

#[test]
fn abusive_slash64_is_cut_by_its_own_limit_and_does_not_drain_the_group() {
    let mut s = shield_with(no_budget());
    for _ in 0..500 {
        s.decide(&browser("2001:db8:abcd:1::1"));
    }
    // Only its 40 burst could reach the /56 and /48 buckets.
    for n in 2..42u32 {
        let d = s.decide(&browser(&format!("2001:db8:abcd:{n:x}::1")));
        assert_eq!(d.action, Action::Challenge, "neighbour {n}");
    }
}

#[test]
fn group_throttle_never_strikes_or_bans_innocent_neighbours() {
    let mut s = shield_with(no_budget());
    for n in 0..5000u32 {
        s.decide(&browser(&format!("2001:db8:abcd:{n:x}::1")));
    }
    let victim = ClientKey::parse("2001:db8:abcd:ffff::1").unwrap();
    for _ in 0..10 {
        s.decide(&browser("2001:db8:abcd:ffff::1")); // refused at the /48, repeatedly
    }
    assert!(!s.trust.contains(victim), "no strike, no ban, no record");
    s.clock().advance_s(30);
    assert_eq!(
        s.decide(&browser("2001:db8:abcd:ffff::1")).action,
        Action::Challenge
    );
}

#[test]
fn ipv4_slash24_level_is_configurable() {
    let h = HierarchyConfig {
        v4: vec![LevelLimit {
            prefix: 24,
            rate_per_s: 100.0,
            burst: 100.0,
        }],
        new_clients: None,
        ..Default::default()
    };
    let mut s = shield_with(h);
    let mut passed = 0;
    for host in 0..=255u32 {
        for _ in 0..2 {
            if s.decide(&browser(&format!("198.51.100.{host}"))).action == Action::Challenge {
                passed += 1;
            }
        }
    }
    assert_eq!(passed, 100);
    // Next /24 untouched; and by default (no v4 level) the same flood passes at /32 level.
    assert_eq!(s.decide(&browser("198.51.101.1")).action, Action::Challenge);
    let mut d = shield_with(no_budget());
    let n = (0..=255u32)
        .filter(|h| d.decide(&browser(&format!("198.51.100.{h}"))).action == Action::Challenge)
        .count();
    assert_eq!(n, 256);
}

#[test]
fn high_trust_keeps_the_fast_lane_when_the_group_is_flooded() {
    let mut s = shield_with(no_budget());
    make_high(&mut s, "2001:db8:abcd:7::1");
    for n in 100..3000u32 {
        s.decide(&browser(&format!("2001:db8:abcd:{n:x}::1")));
    }
    assert_eq!(
        s.decide(&browser("2001:db8:abcd:ffff::1")).reason,
        "group rate limited"
    );
    let d = s.decide(&browser("2001:db8:abcd:7::1"));
    assert_eq!(d.action, Action::Direct, "{}", d.reason);
}

#[test]
fn new_client_budget_sheds_fresh_clients_but_not_known_ones() {
    let h = HierarchyConfig {
        v6: vec![],
        new_clients: Some(NewClientBudget {
            rate_per_s: 10.0,
            burst: 50.0,
        }),
        ..Default::default()
    };
    let mut s = shield_with(h);
    make_high(&mut s, "203.0.113.1");
    // A known (low-trust) client and a client who already holds a challenge token.
    let known = ClientKey::parse("203.0.113.2").unwrap();
    let now = s.clock().now_ms_for_test();
    s.trust.reward(known, now);
    let early = s.decide(&browser("203.0.113.3"));
    assert_eq!(early.action, Action::Challenge);
    let token = early.challenge_token.unwrap();
    let nonce = solve(&token).unwrap();

    // A flood of fresh sources, spread over many /24s (no group level can help here).
    let mut challenged = 0;
    let mut shed = 0;
    for i in 0..5000u32 {
        let addr = format!("{}.{}.{}.9", 10 + i / 65536, (i / 256) % 256, i % 256);
        let d = s.decide(&browser(&addr));
        match d.action {
            Action::Challenge => challenged += 1,
            Action::Tiny503 => {
                assert_eq!(d.reason, "too many new clients");
                shed += 1;
            }
            o => panic!("{o:?}"),
        }
    }
    assert_eq!(challenged, 49, "burst of 50, one already used by `early`");
    assert_eq!(shed, 5000 - 49);
    assert_eq!(s.stats.new_client_shed as usize, shed);

    // Trusted: unaffected.
    assert_eq!(s.decide(&browser("203.0.113.1")).action, Action::Direct);
    // Known client: not "new", still gets its challenge.
    assert_eq!(s.decide(&browser("203.0.113.2")).action, Action::Challenge);
    // Someone who solved the work before the flood is verified, not starved.
    let d = s.decide(&Request {
        addr: "203.0.113.3",
        is_browser: true,
        challenge_token: &token,
        nonce: &nonce,
        ..Default::default()
    });
    assert_eq!(d.action, Action::Scrub);
    assert!(d.pass_token.is_some());
    // And it is now known.
    assert!(s.trust.contains(ClientKey::parse("203.0.113.3").unwrap()));
    // Unknown non-browser clients are shed too (they would otherwise reach the origin).
    let d = s.decide(&Request {
        addr: "192.0.2.77",
        is_browser: false,
        ..Default::default()
    });
    assert_eq!(d.action, Action::Tiny503);
    // The budget refills.
    s.clock().advance_s(10);
    assert_eq!(s.decide(&browser("192.0.2.78")).action, Action::Challenge);
}

#[test]
fn many_unknown_slash64s_from_many_48s_hit_the_global_budget() {
    // Group limits can't see this (1 request per /48); the global budget does.
    let mut s = shield_with(HierarchyConfig {
        new_clients: Some(NewClientBudget {
            rate_per_s: 10.0,
            burst: 100.0,
        }),
        ..Default::default()
    });
    let mut passed = 0;
    for i in 0..10_000u32 {
        let addr = v6(i & 0xffff, 1, 1, 1);
        let addr2 = format!("2a0{}:{:x}::1", i % 10, i);
        let _ = addr;
        if s.decide(&browser(&addr2)).action == Action::Challenge {
            passed += 1;
        }
    }
    assert_eq!(passed, 100);
}

#[test]
fn block_drop_mode_applies_to_new_client_shedding() {
    let cfg = ShieldConfig {
        block_with_tiny_503: false,
        hierarchy: HierarchyConfig {
            new_clients: Some(NewClientBudget {
                rate_per_s: 1.0,
                burst: 1.0,
            }),
            ..Default::default()
        },
        ..Default::default()
    };
    let mut s = Shield::new(cfg, FakeClock::default());
    assert_eq!(s.decide(&browser("192.0.2.1")).action, Action::Challenge);
    assert_eq!(s.decide(&browser("192.0.2.2")).action, Action::Drop);
}

#[test]
fn bad_hierarchy_configs_are_refused_with_a_message() {
    let lvl = |prefix| LevelLimit {
        prefix,
        rate_per_s: 1.0,
        burst: 1.0,
    };
    let bad = |h: HierarchyConfig| {
        let cfg = ShieldConfig {
            hierarchy: h,
            ..Default::default()
        };
        Shield::try_new(cfg, FakeClock::default()).err()
    };
    let base = HierarchyConfig::default;
    assert!(bad(HierarchyConfig {
        v6: vec![lvl(64)],
        ..base()
    })
    .unwrap()
    .contains("IPv6"));
    assert!(bad(HierarchyConfig {
        v6: vec![lvl(0)],
        ..base()
    })
    .is_some());
    assert!(bad(HierarchyConfig {
        v4: vec![lvl(32)],
        ..base()
    })
    .is_some());
    assert!(bad(HierarchyConfig {
        v6: vec![lvl(48), lvl(56)],
        ..base()
    })
    .unwrap()
    .contains("finest to coarsest"));
    assert!(bad(HierarchyConfig {
        v6: vec![LevelLimit {
            prefix: 56,
            rate_per_s: f64::NAN,
            burst: 1.0
        }],
        ..base()
    })
    .is_some());
    assert!(bad(HierarchyConfig {
        new_clients: Some(NewClientBudget {
            rate_per_s: 0.0,
            burst: 1.0
        }),
        ..base()
    })
    .is_some());
    assert!(bad(base()).is_none());
}

#[test]
fn group_tables_are_capped() {
    let mut s = shield_with(HierarchyConfig {
        max_groups: 50,
        new_clients: None,
        v4: vec![LevelLimit {
            prefix: 24,
            rate_per_s: 1000.0,
            burst: 1000.0,
        }],
        ..Default::default()
    });
    for i in 0..5000u32 {
        s.decide(&browser(&format!("2a00:{i:x}::1")));
        s.decide(&browser(&format!("10.{}.{}.1", i / 256, i % 256)));
    }
    assert!(
        s.group_table_sizes().iter().all(|n| *n <= 50),
        "{:?}",
        s.group_table_sizes()
    );
}
