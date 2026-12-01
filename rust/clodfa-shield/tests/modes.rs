//! Flood modes (Shed / Tiered), log-only budgets, and the review fixes in the decision path
//! (trust against group limits, shared addresses, rate classes, zone ids).

use clodfa_shield::challenge::solve;
use clodfa_shield::clock::{FakeClock, DAY};
use clodfa_shield::{
    Action, ClientKey, FloodMode, HierarchyConfig, NewClientBudget, Request, Shield, ShieldConfig,
};

fn shield(cfg: ShieldConfig) -> Shield<FakeClock> {
    let clock = FakeClock::default();
    clock.t.set(1_000 * DAY);
    Shield::new(cfg, clock)
}

fn cfg(mode: FloodMode, main: (f64, f64), reserved: (f64, f64)) -> ShieldConfig {
    ShieldConfig {
        difficulty: 4,
        flood_mode: mode,
        reserved_challenge: NewClientBudget {
            rate_per_s: reserved.0,
            burst: reserved.1,
        },
        hierarchy: HierarchyConfig {
            v6: vec![],
            new_clients: Some(NewClientBudget {
                rate_per_s: main.0,
                burst: main.1,
            }),
            ..Default::default()
        },
        ..Default::default()
    }
}

fn req(addr: &str, is_browser: bool) -> Request<'_> {
    Request {
        addr,
        is_browser,
        ..Default::default()
    }
}

fn addr(i: u32) -> String {
    format!("10.{}.{}.{}", (i >> 16) & 255, (i >> 8) & 255, i & 255)
}

#[test]
fn default_mode_is_shed() {
    assert_eq!(ShieldConfig::default().flood_mode, FloodMode::Shed);
    assert_eq!(FloodMode::default(), FloodMode::Shed);
}

#[test]
fn shed_gives_every_new_client_the_503_when_the_budget_is_empty() {
    let mut s = shield(cfg(FloodMode::Shed, (1.0, 10.0), (5.0, 20.0)));
    let (mut ch, mut shed_b, mut shed_n) = (0, 0, 0);
    for i in 0..100 {
        let a = addr(i);
        match s.decide(&req(&a, true)).action {
            Action::Challenge => ch += 1,
            Action::Tiny503 => shed_b += 1,
            o => panic!("{o:?}"),
        }
    }
    for i in 0..100 {
        if s.decide(&req(&addr(1000 + i), false)).action == Action::Tiny503 {
            shed_n += 1;
        }
    }
    assert_eq!(ch, 10, "only the main burst");
    assert_eq!(shed_b, 90);
    assert_eq!(shed_n, 100);
    assert_eq!(s.stats.reserved_challenge_issued, 0);
}

#[test]
fn tiered_browsers_get_challenges_from_the_reserved_budget_bots_get_503() {
    let mut s = shield(cfg(FloodMode::Tiered, (1.0, 10.0), (5.0, 20.0)));
    let mut ch = 0;
    let mut shed = 0;
    for i in 0..100 {
        let a = addr(i);
        match s.decide(&req(&a, true)).action {
            Action::Challenge => ch += 1,
            Action::Tiny503 => shed += 1,
            o => panic!("{o:?}"),
        }
    }
    assert_eq!(ch, 10 + 20, "main burst + reserved burst");
    assert_eq!(shed, 70);
    assert_eq!(s.stats.reserved_challenge_issued, 20);
    assert_eq!(s.stats.reserved_challenge_shed, 70);
    // Non-browser new clients: always the 503 once the main budget is empty.
    let d = s.decide(&req(&addr(5000), false));
    assert_eq!(
        (d.action, d.reason),
        (Action::Tiny503, "too many new clients")
    );
    // The reserved budget refills over time.
    s.clock().advance_s(2);
    assert_eq!(s.decide(&req(&addr(6000), true)).action, Action::Challenge);
}

#[test]
fn tiered_verifies_solved_challenges_and_passes_before_any_budget() {
    let mut s = shield(cfg(FloodMode::Tiered, (1.0, 1.0), (1.0, 1.0)));
    let first = s.decide(&req("203.0.113.5", true));
    let token = first.challenge_token.unwrap();
    let nonce = solve(&token).unwrap();
    for i in 0..50 {
        s.decide(&req(&addr(i), true)); // exhaust both budgets
    }
    let d = s.decide(&Request {
        addr: "203.0.113.5",
        is_browser: true,
        challenge_token: &token,
        nonce: &nonce,
        ..Default::default()
    });
    assert_eq!(d.action, Action::Scrub);
    let pass = d.pass_token.unwrap();
    let d = s.decide(&Request {
        addr: "203.0.113.5",
        is_browser: true,
        pass_cookie: &pass,
        ..Default::default()
    });
    assert_eq!(d.reason, "valid pass");
}

#[test]
fn known_clients_are_never_shed_in_either_mode() {
    for mode in [FloodMode::Shed, FloodMode::Tiered] {
        let mut s = shield(cfg(mode, (1.0, 1.0), (1.0, 1.0)));
        let known = ClientKey::parse("203.0.113.9").unwrap();
        s.trust.reward(known, 1_000 * DAY);
        for i in 0..100 {
            s.decide(&req(&addr(i), true));
        }
        assert_eq!(
            s.decide(&req("203.0.113.9", true)).action,
            Action::Challenge,
            "{mode:?}: a known client is not 'new'"
        );
    }
}

#[test]
fn log_only_counts_but_does_not_enforce() {
    for mode in [FloodMode::Shed, FloodMode::Tiered] {
        let mut c = cfg(mode, (1.0, 5.0), (1.0, 5.0));
        c.log_only = true;
        let mut s = shield(c);
        for i in 0..100 {
            assert_eq!(
                s.decide(&req(&addr(i), true)).action,
                Action::Challenge,
                "{mode:?}"
            );
            assert_eq!(s.decide(&req(&addr(500 + i), false)).action, Action::Scrub);
        }
        assert_eq!(s.stats.new_client_shed, 0);
        if mode == FloodMode::Shed {
            assert!(s.stats.new_client_would_shed >= 190, "{:?}", s.stats);
        } else {
            // 100 browsers + 100 bots; main burst 5, reserved burst 5 for browsers.
            assert!(s.stats.reserved_would_shed >= 85, "{:?}", s.stats);
            assert!(s.stats.new_client_would_shed >= 185, "{:?}", s.stats);
        }
    }
}

#[test]
fn log_only_also_covers_group_limits() {
    let mut c = ShieldConfig {
        log_only: true,
        ..Default::default()
    };
    c.hierarchy.new_clients = None;
    let mut s = shield(c);
    for n in 0..3000u32 {
        let a = format!("2001:db8:abcd:{n:x}::1");
        assert_eq!(s.decide(&req(&a, true)).action, Action::Challenge);
    }
    assert_eq!(s.stats.group_limited, 0);
    assert!(s.stats.group_would_limit > 1000);
}

#[test]
fn invalid_reserved_budget_is_refused() {
    let c = ShieldConfig {
        reserved_challenge: NewClientBudget {
            rate_per_s: 0.0,
            burst: 1.0,
        },
        ..Default::default()
    };
    assert!(Shield::try_new(c, FakeClock::default()).is_err());
}

// ------------------------------------------------------------ review fixes

#[test]
fn high_trust_counts_against_its_own_larger_group_buckets() {
    let mut c = ShieldConfig::default();
    c.hierarchy.new_clients = None;
    let mut s = shield(c);
    // 8000 High clients of one /48, each one request: /48 trusted bucket = 4 x 1600.
    let keys: Vec<String> = (0..8000u32)
        .map(|n| format!("2001:db8:abcd:{n:x}::1"))
        .collect();
    for a in &keys {
        let key = ClientKey::parse(a).unwrap();
        for d in 0..8 {
            for _ in 0..10 {
                s.trust.reward(key, 1_000 * DAY + d * DAY);
            }
        }
    }
    s.clock().advance_s(8 * DAY / 1000);
    let direct = keys
        .iter()
        .filter(|a| s.decide(&req(a, false)).action == Action::Direct)
        .count();
    assert_eq!(
        direct, 6400,
        "bounded at the trusted /48 burst, not unlimited"
    );
    assert_eq!(s.stats.group_limited, 1600);
}

#[test]
fn shared_address_flood_goes_pass_only_and_pass_holders_keep_working() {
    let mut s = shield(ShieldConfig {
        difficulty: 4,
        ..Default::default()
    });
    let a = "100.64.0.1";
    let mut passes = vec![];
    for _ in 0..4 {
        s.clock().advance_s(1);
        let d = s.decide(&req(a, true));
        let t = d.challenge_token.unwrap();
        let n = solve(&t).unwrap();
        let d = s.decide(&Request {
            addr: a,
            is_browser: true,
            challenge_token: &t,
            nonce: &n,
            ..Default::default()
        });
        passes.push(d.pass_token.unwrap());
    }
    // Each user shows their pass (so the address is known to be shared).
    for p in &passes {
        let d = s.decide(&Request {
            addr: a,
            is_browser: true,
            pass_cookie: p,
            ..Default::default()
        });
        assert_eq!(d.reason, "valid pass");
    }
    // A pass-less flood from the same address: the address is not banned (that would take
    // the pass holders down with it), but its pass-less traffic is blocked: pass-only mode.
    for round in 0..6 {
        for _ in 0..100 {
            s.decide(&req(a, false));
        }
        s.clock().advance_s(11 + round);
    }
    assert!(s.stats.pass_only_entered > 0);
    assert_eq!(
        s.trust.ban_count(ClientKey::parse(a).unwrap()),
        0,
        "no address ban"
    );
    let d = s.decide(&req(a, false));
    assert_eq!(d.action, Action::Tiny503, "pass-less traffic gets nothing");
    assert!(d.reason.starts_with("banned: pass-less"), "{}", d.reason);
    // Pass holders keep working through the flood.
    let d = s.decide(&Request {
        addr: a,
        is_browser: true,
        pass_cookie: &passes[0],
        ..Default::default()
    });
    assert_eq!(d.reason, "valid pass");
}

#[test]
fn an_address_with_one_pass_is_still_banned_for_a_flood() {
    let mut s = shield(ShieldConfig {
        difficulty: 4,
        ..Default::default()
    });
    let a = "198.51.100.7";
    let d = s.decide(&req(a, true));
    let t = d.challenge_token.unwrap();
    let n = solve(&t).unwrap();
    s.decide(&Request {
        addr: a,
        is_browser: true,
        challenge_token: &t,
        nonce: &n,
        ..Default::default()
    });
    for round in 0..4 {
        for _ in 0..100 {
            s.decide(&req(a, false));
        }
        s.clock().advance_s(11 + round);
    }
    assert_eq!(s.decide(&req(a, false)).reason, "banned");
}

#[test]
fn a_pass_over_its_own_bucket_is_struck_and_revoked_not_the_address() {
    let mut s = shield(ShieldConfig {
        difficulty: 4,
        ..Default::default()
    });
    let a = "198.51.100.8";
    let d = s.decide(&req(a, true));
    let t = d.challenge_token.unwrap();
    let n = solve(&t).unwrap();
    let pass = s
        .decide(&Request {
            addr: a,
            is_browser: true,
            challenge_token: &t,
            nonce: &n,
            ..Default::default()
        })
        .pass_token
        .unwrap();
    let mut ok = 0;
    let mut clear_seen = false;
    for round in 0..3 {
        for _ in 0..200 {
            let d = s.decide(&Request {
                addr: a,
                is_browser: true,
                pass_cookie: &pass,
                ..Default::default()
            });
            ok += (d.action == Action::Scrub) as u32;
            clear_seen |= d.clear_pass;
        }
        s.clock().advance_s(11 + round);
    }
    assert!((40..3 * 200).contains(&ok), "{ok}");
    assert_eq!(
        s.stats.passes_revoked, 1,
        "the pass, struck three times, is revoked"
    );
    assert!(clear_seen, "the proxy is told to clear the cookie");
    assert_eq!(
        s.trust.ban_count(ClientKey::parse(a).unwrap()),
        0,
        "the address is not banned for it"
    );
    // The dead cookie now behaves like no cookie: a challenge, with clear_pass set.
    s.clock().advance_s(30);
    let d = s.decide(&Request {
        addr: a,
        is_browser: true,
        pass_cookie: &pass,
        ..Default::default()
    });
    assert_eq!(d.action, Action::Challenge);
    assert!(d.clear_pass);
    assert!(s.stats.pass_limited > 0);
}

#[test]
fn unverified_non_browsers_get_a_lower_rate_class() {
    let mut s = shield(ShieldConfig::default());
    let (mut b, mut n) = (0, 0);
    for _ in 0..100 {
        b += (s.decide(&req("192.0.2.1", true)).action != Action::Tiny503) as u32;
        n += (s.decide(&req("192.0.2.2", false)).action != Action::Tiny503) as u32;
    }
    assert_eq!(b, 40, "browser burst");
    assert_eq!(n, 20, "non-browser burst is half");
}

#[test]
fn zone_ids_make_no_difference_to_the_decision() {
    let mut s = shield(ShieldConfig::default());
    assert_eq!(
        s.decide(&req("fe80::1%eth0", true)).action,
        Action::Challenge
    );
    assert_eq!(
        s.decide(&req("fe80::1%eth0%x", true)).reason,
        "invalid client address"
    );
    // Same client with and without the zone: one budget.
    let mut n = 0;
    for i in 0..100 {
        let a = if i % 2 == 0 {
            "2001:db8::1%en0"
        } else {
            "2001:db8::1"
        };
        n += (s.decide(&req(a, true)).action != Action::Tiny503) as u32;
    }
    assert_eq!(n, 40);
}
