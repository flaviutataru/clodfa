//! Red team: trust farming, the trust circuit breaker, and what trust buys an attacker.

mod redteam_common;
use redteam_common::*;

use clodfa_shield::breaker::{BreakerConfig, TrustBreaker};
use clodfa_shield::clock::{DAY, HOUR, MINUTE, SECOND};
use clodfa_shield::{Action, ShieldConfig};

/// Send `n` trusted requests evenly inside one breaker window.
fn window(b: &mut TrustBreaker, start: u64, n: u64) {
    for i in 0..n {
        b.record_trusted(start + i * MINUTE / (n + 1));
    }
}

// ---------------------------------------------------------------- what holds today

/// A farmed botnet that strikes all at once (no slow ramp) does lose the fast lane quickly.
#[test]
fn holds_sudden_strike_by_farmed_keys_trips_breaker() {
    let mut s = shield(sim_cfg());
    let keys: Vec<String> = (0..30).map(|i| format!("10.1.0.{i}")).collect();
    farm_high(&mut s, &keys);
    // Calm: 30 keys x 3 requests per minute for an hour.
    for _ in 0..60 {
        for (i, k) in keys.iter().enumerate() {
            for j in 0..3u64 {
                set(&s, now(&s) / MINUTE * MINUTE + j * 20 * SECOND + i as u64);
                assert_eq!(bot(&mut s, k).action, Action::Direct);
            }
        }
        set(&s, (now(&s) / MINUTE + 1) * MINUTE);
    }
    // Strike: every key at its full trusted rate (40/s) for one minute.
    let start = now(&s);
    let mut direct = 0u64;
    for tick in 0..2400u64 {
        set(&s, start + tick * 25);
        for k in &keys {
            if bot(&mut s, k).action == Action::Direct {
                direct += 1;
            }
        }
    }
    println!(
        "sudden strike: {direct} of {} requests got the fast lane",
        2400 * 30
    );
    assert!(
        direct <= 500,
        "breaker should cap the fast lane, got {direct}"
    );
}

// ---------------------------------------------------------------- current weaknesses

#[test]
fn trust_takes_about_a_week_to_earn() {
    let mut s = shield(sim_cfg());
    let a = "10.2.0.1";
    let mut requests = 0;
    // Day 0, ten seconds before midnight; then just after midnight of days 1, 2, 3, 4.
    set(&s, T0 + DAY - 10 * SECOND);
    let started = now(&s);
    for day in 0..5u64 {
        if day > 0 {
            set(&s, T0 + day * DAY);
        }
        let pass = get_pass(&mut s, a);
        for _ in 0..3 {
            browser(&mut s, a, &pass);
        }
        requests += 5;
    }
    let d = bot(&mut s, a); // not even a browser any more
    let elapsed_h = (now(&s) - started) as f64 / HOUR as f64;
    println!(
        "fast lane ({:?}) after {:.2} h = {:.2} days, {requests} requests, 5 puzzles",
        d.action,
        elapsed_h,
        elapsed_h / 24.0
    );
    assert!(
        d.action != Action::Direct || elapsed_h >= 6.5 * 24.0,
        "fast lane reached after {elapsed_h:.1} h (python reference: 7 days)"
    );
}

#[test]
fn breaker_baseline_cannot_be_ramped_by_trusted_traffic() {
    // 1) Breaker alone: how long to make 1000x the calm traffic look normal?
    for (label, factor) in [
        ("aggressive 4.9x", 4.9),
        ("careful 2x", 2.0),
        ("timid 1.3x", 1.3),
    ] {
        let mut b = TrustBreaker::new(BreakerConfig::default());
        let mut t = 0;
        for _ in 0..200 {
            window(&mut b, t, 300);
            t += MINUTE;
        }
        let calm = b.baseline().unwrap();
        // Thirty days of a patient ramp. Before the growth caps, 4.9x ramped the baseline
        // 1000x in about 6 hours; with only the +20% a day cap it compounds to ~285x in 30
        // days. The absolute ceiling (2x the lowest weekly baseline) holds it at 2x.
        let minutes = 30 * 24 * 60;
        for _ in 0..minutes {
            let n = (b.baseline().unwrap() * factor) as u64;
            window(&mut b, t, n);
            t += MINUTE;
        }
        let grown = b.baseline().unwrap() / calm;
        println!(
            "breaker alone, {label}: baseline {grown:.2}x calm after 30 days, trips = {}",
            b.trips
        );
        assert!(
            grown <= 2.0 * 1.01,
            "{label}: baseline grew {grown:.2}x in 30 days"
        );
    }

    // 2) End to end through Shield::decide with 50 farmed keys.
    let mut s = shield(sim_cfg());
    let keys: Vec<String> = (0..50).map(|i| format!("10.3.0.{i}")).collect();
    farm_high(&mut s, &keys);
    let cfg = BreakerConfig::default();
    let mut minute_start = now(&s);
    let run = |s: &mut _, n: u64, minute_start: u64| -> u64 {
        let mut direct = 0;
        for i in 0..n {
            set(s, minute_start + i * MINUTE / (n + 1));
            if bot(s, &keys[(i % 50) as usize]).action == Action::Direct {
                direct += 1;
            }
        }
        direct
    };
    // The attacker mirrors the open source defaults to predict the baseline.
    let mut est: Option<f64> = None;
    let learn = |est: &mut Option<f64>, n: u64| {
        *est = Some(match *est {
            None => n as f64,
            Some(b) => b * (1.0 - cfg.alpha) + n as f64 * cfg.alpha,
        });
    };
    // The first decide() closes the breaker's initial empty window.
    learn(&mut est, 0);
    // Calm hour: 100 trusted requests per minute.
    for _ in 0..60 {
        assert_eq!(run(&mut s, 100, minute_start), 100);
        learn(&mut est, 100);
        minute_start += MINUTE;
    }
    let calm = 100u64;
    let (mut peak, mut minutes, mut total, mut lost) = (0u64, 0u64, 0u64, 0u64);
    while peak < 1000 * calm && minutes < 120 {
        let limit = (est.unwrap() * cfg.trip_factor).max(cfg.min_requests as f64);
        let n = ((limit * 0.98) as u64).min(50 * 2400); // each key stays under its 40/s limit
        let direct = run(&mut s, n, minute_start);
        learn(&mut est, n);
        lost += n - direct;
        total += n;
        peak = peak.max(direct);
        minute_start += MINUTE;
        minutes += 1;
    }
    println!(
        "end to end: fast lane ramped from {calm}/min to {peak}/min ({}x) in {minutes} min; \
         {total} requests sent, {lost} lost the fast lane",
        peak / calm
    );
    assert!(
        peak <= 10 * calm,
        "fast-lane traffic reached {}x the calm level without the breaker reacting",
        peak / calm
    );
}

#[test]
fn open_breaker_puts_everyone_back_to_normal_limits() {
    let mut s = shield(sim_cfg());
    let a = "10.4.0.1".to_string();
    farm_high(&mut s, std::slice::from_ref(&a));
    // Trip the breaker with this single key: 300 requests in 10 s (inside its 4x allowance).
    let t = now(&s);
    let mut direct = 0;
    for i in 0..300u64 {
        set(&s, t + i * 33);
        if bot(&mut s, &a).action == Action::Direct {
            direct += 1;
        }
    }
    assert!(direct < 300, "breaker did not open");
    // Breaker is open. Attack for 60 s at 40 requests/s, no cookie, not even a browser.
    let t = now(&s) + 4 * SECOND;
    let mut through = 0u64;
    for i in 0..2400u64 {
        set(&s, t + i * 25);
        if passed(&bot(&mut s, &a)) {
            through += 1;
        }
    }
    let normal = 40 + 10 * 60; // burst + rate x 60 s for an ordinary client
    println!(
        "breaker open ({direct} fast-lane requests tripped it): {through} of 2400 requests \
         passed in 60 s; an ordinary client is allowed {normal}"
    );
    assert!(
        through <= normal,
        "{through} passed with the breaker open; ordinary limit is {normal}"
    );
}

#[test]
fn breaker_recovers_after_cold_start_on_busy_site() {
    // What a restart looks like once trust is persisted (task T2) but the baseline is not:
    // steady, perfectly normal trusted traffic of 1000 requests/minute from the first minute.
    let mut b = TrustBreaker::new(BreakerConfig::default());
    let mut t = 500 * DAY;
    let mut open_minutes = 0;
    for _ in 0..(24 * 60) {
        window(&mut b, t, 1000);
        if !b.is_closed(t) {
            open_minutes += 1;
        }
        t += MINUTE;
    }
    println!(
        "steady 1000 trusted req/min for 24 h: breaker open {open_minutes} of 1440 minutes, \
         trips = {}, baseline = {:?}",
        b.trips,
        b.baseline()
    );
    assert!(
        b.is_closed(t),
        "breaker still open after 24 h of steady traffic"
    );
}

#[test]
fn ban_invalidates_passes_issued_before_it() {
    let mut s = shield(sim_cfg());
    let a = "10.5.0.1";
    let pass = get_pass(&mut s, a);
    // Three pass-less bursts over the limit, 11 s apart: banned. (Traffic carrying a valid
    // pass is throttled but never earns strikes, see `shared_address_*` tests.)
    for _ in 0..3 {
        for _ in 0..60 {
            bot(&mut s, a);
        }
        advance_ms(&s, 11 * SECOND);
    }
    assert_eq!(browser(&mut s, a, &pass).reason, "banned");
    advance_ms(&s, HOUR + SECOND);
    let d = browser(&mut s, a, &pass);
    println!(
        "first request after the 1 h ban, old cookie: {:?} ({})",
        d.action, d.reason
    );
    assert_eq!(
        d.action,
        Action::Challenge,
        "old pass still accepted after a ban"
    );
}

#[test]
fn pass_expiry_is_wall_clock_not_uptime() {
    // Two machine clocks per worker: `t` (uptime, restarts at 0) and the wall clock.
    const WALL: u64 = 1_800_000_000_000; // some Unix time in ms
    let secret = Some([7u8; 32]);
    let cfg = || ShieldConfig {
        secret,
        ..sim_cfg()
    };
    // Worker A has been up 30 days and issues a 24 h pass.
    let mut a = shield(cfg());
    set(&a, 30 * DAY);
    a.clock().set_wall_ms(WALL);
    let pass = get_pass(&mut a, "10.6.0.1");
    // The server restarts (uptime clock back to zero); it is now 10 days of wall time later.
    let mut b = shield(cfg());
    set(&b, 5 * SECOND);
    b.clock().set_wall_ms(WALL + 10 * DAY);
    let after_restart = browser(&mut b, "10.6.0.1", &pass);
    // The other way round: a young worker's pass is accepted by a 30-day-old worker at once.
    let mut young = shield(cfg());
    set(&young, HOUR);
    young.clock().set_wall_ms(WALL);
    let p2 = get_pass(&mut young, "10.6.0.2");
    let old_worker = browser(&mut a, "10.6.0.2", &p2);
    // And a restart one hour later still honours the pass.
    let mut c = shield(cfg());
    set(&c, SECOND);
    c.clock().set_wall_ms(WALL + HOUR);
    let soon = browser(&mut c, "10.6.0.1", &pass);
    println!(
        "24 h pass, 10 days after a restart: {} | young worker's pass on a 30-day-old worker: {} | restart after 1 h: {}",
        after_restart.reason, old_worker.reason, soon.reason
    );
    assert_ne!(after_restart.reason, "valid pass", "pass outlived its 24 h");
    assert_eq!(
        old_worker.reason, "valid pass",
        "workers reject each other's passes"
    );
    assert_eq!(soon.reason, "valid pass", "a restart killed a live pass");
}
