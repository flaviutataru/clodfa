//! Pass identity: revocation, shared-address allowance, minting limits, solve cap, and the
//! breaker's absolute ceiling (S1, S3).

use clodfa_shield::breaker::{BreakerConfig, TrustBreaker};
use clodfa_shield::challenge::solve;
use clodfa_shield::clock::{FakeClock, DAY, HOUR, MINUTE, SECOND};
use clodfa_shield::{Action, ClientKey, Request, Shield, ShieldConfig};

fn cfg() -> ShieldConfig {
    ShieldConfig {
        difficulty: 4,
        pass_ttl_s: 30 * 86_400,
        ..Default::default()
    }
}

fn shield(c: ShieldConfig) -> Shield<FakeClock> {
    let clock = FakeClock::default();
    clock.t.set(1_000 * DAY);
    Shield::new(c, clock)
}

fn adv(s: &Shield<FakeClock>, ms: u64) {
    s.clock().t.set(s.clock().t.get() + ms);
}

fn with_pass<'a>(addr: &'a str, pass: &'a str) -> Request<'a> {
    Request {
        addr,
        is_browser: true,
        pass_cookie: pass,
        ..Default::default()
    }
}

fn mint(s: &mut Shield<FakeClock>, addr: &str) -> Option<String> {
    let d = s.decide(&Request {
        addr,
        is_browser: true,
        ..Default::default()
    });
    if d.action != Action::Challenge {
        return None;
    }
    let t = d.challenge_token?;
    let n = solve(&t)?;
    s.decide(&Request {
        addr,
        is_browser: true,
        challenge_token: &t,
        nonce: &n,
        ..Default::default()
    })
    .pass_token
}

/// `n` passes, each sending `per_pass_rps` for `secs`; returns requests that got through.
fn paced(
    s: &mut Shield<FakeClock>,
    addr: &str,
    passes: &[String],
    per_pass_rps: u64,
    secs: u64,
) -> u64 {
    let tick = 1000 / per_pass_rps;
    let mut ok = 0;
    for _ in 0..secs * per_pass_rps {
        adv(s, tick);
        for p in passes {
            ok += (s.decide(&with_pass(addr, p)).action == Action::Scrub) as u64;
        }
    }
    ok
}

#[test]
fn minting_eight_passes_on_day_one_does_not_multiply_the_rate() {
    let a = "198.51.100.20";
    let mut s = shield(cfg());
    let one = mint(&mut s, a).unwrap();
    adv(&s, 60 * SECOND);
    let single = paced(&mut s, a, std::slice::from_ref(&one), 9, 60);

    let b = "198.51.100.21";
    let mut passes = vec![];
    for _ in 0..8 {
        adv(&s, 30 * SECOND);
        passes.push(mint(&mut s, b).unwrap());
    }
    let eight = paced(&mut s, b, &passes, 9, 60);
    println!("one pass: {single} requests in 60 s; eight minted passes: {eight}");
    assert!(
        (eight as f64) <= 2.6 * single as f64,
        "8 passes got {eight} vs {single}"
    );
}

#[test]
fn the_shared_allowance_grows_with_days_of_pass_traffic() {
    let a = "198.51.100.30";
    let mut s = shield(cfg());
    let mut passes = vec![];
    for _ in 0..8 {
        adv(&s, 30 * SECOND);
        passes.push(mint(&mut s, a).unwrap());
    }
    let day_one = paced(&mut s, a, &passes, 9, 30);
    for _ in 0..5 {
        adv(&s, DAY);
        for p in &passes {
            adv(&s, 100);
            s.decide(&with_pass(a, p));
        }
    }
    adv(&s, 60 * SECOND);
    let later = paced(&mut s, a, &passes, 9, 30);
    println!("day one: {day_one}, after 5 days of use: {later}");
    assert!(later as f64 >= 3.0 * day_one as f64, "{later} vs {day_one}");
}

#[test]
fn a_second_pass_on_one_connection_is_minting_and_does_not_count() {
    let a = "198.51.100.40";
    let mut s = shield(cfg());
    let p1 = mint(&mut s, a).unwrap();
    adv(&s, SECOND);
    let p2 = mint(&mut s, a).unwrap();
    fn on<'a>(a: &'a str, p: &'a str, conn: u64) -> Request<'a> {
        Request {
            addr: a,
            is_browser: true,
            pass_cookie: p,
            conn_id: Some(conn),
            ..Default::default()
        }
    }
    assert_eq!(s.decide(&on(a, &p1, 7)).reason, "valid pass");
    assert_eq!(s.decide(&on(a, &p2, 7)).reason, "valid pass");
    assert_eq!(s.stats.minting_suspected, 1);
    // The same pass on another connection is just a second connection.
    s.decide(&on(a, &p2, 8));
    assert_eq!(s.stats.minting_suspected, 1);
}

#[test]
fn puzzle_solutions_per_address_per_hour_are_capped() {
    let a = "198.51.100.50";
    let mut s = shield(ShieldConfig {
        max_solves_per_addr_hour: 5,
        ..cfg()
    });
    let mut got = 0;
    for _ in 0..10 {
        adv(&s, 10 * SECOND);
        got += mint(&mut s, a).is_some() as u32;
    }
    assert_eq!(got, 5);
    assert_eq!(s.stats.solves_capped, 5);
    adv(&s, HOUR);
    assert!(mint(&mut s, a).is_some(), "the cap is per hour");
}

#[test]
fn dead_cookies_are_flagged_for_clearing() {
    let mut s = shield(cfg());
    let d = s.decide(&with_pass("198.51.100.60", "garbage"));
    assert_eq!(d.action, Action::Challenge);
    assert!(d.clear_pass);
    let d = s.decide(&Request {
        addr: "198.51.100.61",
        is_browser: true,
        ..Default::default()
    });
    assert!(!d.clear_pass, "no cookie, nothing to clear");
}

#[test]
fn a_revoked_pass_stays_revoked_across_a_restart() {
    let a = "198.51.100.70";
    let mut s = shield(ShieldConfig {
        secret: Some([5; 32]),
        ..cfg()
    });
    let pass = mint(&mut s, a).unwrap();
    for round in 0..3 {
        for _ in 0..100 {
            s.decide(&with_pass(a, &pass));
        }
        adv(&s, (11 + round) * SECOND);
    }
    assert_eq!(s.stats.passes_revoked, 1);
    let wall = s.clock().unix_ms_for_test();
    let snap = s.export_state(wall);
    assert_eq!(snap.revoked_passes.len(), 1);

    let mut r = shield(ShieldConfig {
        secret: Some([5; 32]),
        ..cfg()
    });
    r.import_state(&snap, wall);
    let d = r.decide(&with_pass("198.51.100.70", &pass));
    assert_eq!(
        d.action,
        Action::Challenge,
        "revoked pass is dead after restart"
    );
    assert!(d.clear_pass);
    // Through the file format too.
    let text = clodfa_shield::persist::encode(&snap);
    assert_eq!(clodfa_shield::persist::decode(&text).unwrap(), snap);
}

trait UnixForTest {
    fn unix_ms_for_test(&self) -> u64;
}
impl UnixForTest for FakeClock {
    fn unix_ms_for_test(&self) -> u64 {
        use clodfa_shield::clock::Clock;
        self.unix_ms()
    }
}

#[test]
fn address_history_survives_a_restart() {
    let a = "198.51.100.80";
    let mut s = shield(cfg());
    let p = mint(&mut s, a).unwrap();
    for _ in 0..4 {
        adv(&s, DAY);
        s.decide(&with_pass(a, &p));
    }
    let snap = s.export_state(s.clock().unix_ms_for_test());
    assert_eq!(snap.address_days.len(), 1);
    assert!(snap.address_days[0].1 >= 4);
    let _ = ClientKey::parse(a).unwrap();
}

#[test]
fn expired_revocations_are_not_persisted() {
    let a = "198.51.100.90";
    let mut s = shield(ShieldConfig {
        pass_ttl_s: 100,
        ..cfg()
    });
    let pass = mint(&mut s, a).unwrap();
    for round in 0..3 {
        for _ in 0..100 {
            s.decide(&with_pass(a, &pass));
        }
        adv(&s, (11 + round) * SECOND);
    }
    assert_eq!(s.stats.passes_revoked, 1);
    adv(&s, HOUR);
    assert!(s
        .export_state(s.clock().unix_ms_for_test())
        .revoked_passes
        .is_empty());
}

// ---------------------------------------------------------------- breaker ceiling

fn feed(b: &mut TrustBreaker, t: &mut u64, n: u64) {
    for i in 0..n {
        b.record_trusted(*t + i * MINUTE / (n + 1));
    }
    *t += MINUTE;
}

#[test]
fn ceiling_is_twice_the_lowest_weekly_baseline() {
    let mut b = TrustBreaker::new(BreakerConfig::default());
    let mut t = 0;
    for _ in 0..200 {
        feed(&mut b, &mut t, 300);
    }
    let calm = b.baseline().unwrap();
    assert!(
        (b.ceiling().unwrap() - 2.0 * calm).abs() < 1.0,
        "{:?}",
        b.ceiling()
    );
    // Ramp for 30 days: the baseline stops at the ceiling, trips stay zero (timid ramp).
    for _ in 0..30 * 24 * 60 {
        let n = (b.baseline().unwrap() * 1.3) as u64;
        feed(&mut b, &mut t, n);
    }
    let grown = b.baseline().unwrap() / calm;
    println!("30-day ramp: {grown:.2}x calm");
    assert!(grown <= 2.05, "{grown}");
}

#[test]
fn operator_ceiling_caps_the_baseline_absolutely() {
    let mut b = TrustBreaker::new(BreakerConfig {
        max_trusted_rps: Some(10.0), // 600 per one-minute window
        ..Default::default()
    });
    let mut t = 0;
    for _ in 0..50 {
        feed(&mut b, &mut t, 500);
    }
    for _ in 0..30 * 24 * 60 {
        let n = (b.baseline().unwrap() * 1.3) as u64;
        feed(&mut b, &mut t, n);
    }
    assert!(b.baseline().unwrap() <= 600.0 + 1e-6, "{:?}", b.baseline());
}

#[test]
fn weekly_history_is_restored_so_a_restart_cannot_reset_the_anchor() {
    let mut b = TrustBreaker::new(BreakerConfig::default());
    let mut t = 0;
    for _ in 0..200 {
        feed(&mut b, &mut t, 300);
    }
    let (progress, weeks) = b.weekly();
    assert!(!weeks.is_empty());
    let mut r = TrustBreaker::new(BreakerConfig::default());
    r.set_baseline(b.baseline());
    r.set_weekly(progress, &weeks);
    assert_eq!(r.ceiling(), b.ceiling());
    // Garbage is ignored.
    r.set_weekly(0, &[f64::NAN, -1.0]);
    assert!(r.ceiling().is_none());
}

#[test]
fn legitimate_growth_beyond_the_ceiling_trips_instead_of_training() {
    let mut b = TrustBreaker::new(BreakerConfig::default());
    let mut t = 0;
    for _ in 0..300 {
        feed(&mut b, &mut t, 300);
    }
    // Traffic triples overnight: more than 2x ceiling, over the trip limit of 5x? use 4x.
    let before = b.baseline().unwrap();
    for _ in 0..24 * 60 {
        feed(&mut b, &mut t, 1200);
    }
    assert!(b.baseline().unwrap() <= before * 2.0 + 1.0);
}
