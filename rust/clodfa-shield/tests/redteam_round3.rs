//! Red team, round 3: attacks on the review fixes (per-pass buckets, shared-address rule,
//! breaker growth cap, lowered group defaults). Offline simulations, fake clock.
//!
//! Same convention as the other redteam files: an `#[ignore = "REDTEAM ..."]` test asserts the
//! property the shield SHOULD have and fails today.
//!     cargo test --release --test redteam_round3 -- --include-ignored --nocapture

mod redteam_common;
use redteam_common::*;

use clodfa_shield::breaker::{BreakerConfig, TrustBreaker};
use clodfa_shield::clock::{DAY, MINUTE, SECOND};
use clodfa_shield::{Action, ShieldConfig};

fn try_get_pass(
    s: &mut clodfa_shield::Shield<clodfa_shield::clock::FakeClock>,
    addr: &str,
) -> Option<String> {
    let d = browser(s, addr, "");
    if d.action != Action::Challenge {
        return None;
    }
    let tok = d.challenge_token?;
    let nonce = clodfa_shield::challenge::solve(&tok)?;
    s.decide(&clodfa_shield::Request {
        addr,
        is_browser: true,
        challenge_token: &tok,
        nonce: &nonce,
        ..Default::default()
    })
    .pass_token
}

/// One address mints `n` passes (one puzzle each, about 6 ms of CPU), then floods with them.
/// Returns (sent, reached origin, any "banned" answer, the first pass still reaches the origin
/// after a 30 s pause).
fn pass_farm(n: usize, secs: u64) -> (u64, u64, bool, bool) {
    let mut s = shield(sim_cfg());
    let a = "10.20.0.1";
    // The attacker mints as many passes as the shield lets one address mint (it caps puzzle
    // solutions per address per hour); the test then floods with all it got.
    let mut passes: Vec<String> = Vec::new();
    for _ in 0..n {
        advance_ms(&s, 200);
        if let Some(p) = try_get_pass(&mut s, a) {
            passes.push(p);
        }
    }
    let n = passes.len().max(1);
    if passes.is_empty() {
        passes.push(String::new());
    }
    advance_ms(&s, 60 * SECOND);
    let t = now(&s);
    let (mut sent, mut ok, mut banned) = (0u64, 0u64, false);
    for i in 0..secs * 1000 {
        set(&s, t + i); // 1000 req/s
        let d = browser(&mut s, a, &passes[(i as usize) % n]);
        sent += 1;
        ok += passed(&d) as u64;
        banned |= d.reason.contains("banned");
    }
    advance_ms(&s, 30 * SECOND);
    let still_works = passed(&browser(&mut s, a, &passes[0]));
    (sent, ok, banned, still_works)
}

#[test]
fn one_address_cannot_multiply_its_rate_by_minting_passes() {
    let base = 40 + 10 * 600; // one ordinary client in 10 minutes
    let mut worst = 0;
    for n in [1, 3, 8, 50] {
        let (sent, ok, banned, _) = pass_farm(n, 600);
        println!(
            "1 address, {n} passes, 1000 req/s for 10 min: {ok} of {sent} reached the origin ({:.1} req/s, {:.1}x one client), banned: {banned}",
            ok as f64 / 600.0,
            ok as f64 / base as f64
        );
        worst = worst.max(ok);
    }
    assert!(
        worst <= 2 * base,
        "minting passes multiplied the rate {:.1}x",
        worst as f64 / base as f64
    );
}

#[test]
fn flooding_with_a_valid_pass_is_eventually_banned() {
    let (sent, ok, banned, still_works) = pass_farm(1, 3600);
    println!("1 address, 1 pass, 1000 req/s for 1 h: {ok} reached the origin, {} tiny 503s served, banned: {banned}, same pass works 30 s later: {still_works}", sent - ok);
    // Rule S.5 gate 2: revoked or banned, either is fine; the pass must be dead.
    assert!(
        !still_works,
        "3.6 million requests over the limit and the pass still works"
    );
}

#[test]
fn three_passes_do_not_buy_ban_immunity() {
    let mut s = shield(sim_cfg());
    let a = "10.21.0.1";
    let passes: Vec<String> = (0..3)
        .map(|_| {
            advance_ms(&s, 200);
            get_pass(&mut s, a)
        })
        .collect();
    let t = now(&s);
    let (mut ok, mut banned) = (0u64, false);
    for i in 0..600_000u64 {
        set(&s, t + i);
        // keep the "shared address" label alive with one pass request a second
        let d = if i % 1000 == 0 {
            browser(&mut s, a, &passes[(i / 1000 % 3) as usize])
        } else {
            bot(&mut s, a)
        };
        ok += passed(&d) as u64;
        banned |= d.reason.contains("banned");
    }
    println!("3 passes shown, then a pass-less 1000 req/s flood for 10 min: {ok} reached the origin, banned: {banned}");
    assert!(banned);
}

#[test]
fn breaker_baseline_is_anchored_over_weeks() {
    let mut worst: f64 = 0.0;
    for days in [3u64, 14, 30, 60] {
        let mut b = TrustBreaker::new(BreakerConfig::default());
        let mut t = 0;
        for _ in 0..200 {
            for i in 0..300 {
                b.record_trusted(t + i * MINUTE / 301);
            }
            t += MINUTE;
        }
        let calm = b.baseline().unwrap();
        for _ in 0..days * 24 * 60 {
            let n = (b.baseline().unwrap() * 1.3) as u64; // timid: never near the trip factor
            for i in 0..n {
                b.record_trusted(t + i * MINUTE / (n + 1));
            }
            t += MINUTE;
            if n > 2_000_000 {
                break;
            }
        }
        let last = b.baseline().unwrap() / calm;
        if days >= 30 {
            worst = worst.max(last);
        }
        println!(
            "patient ramp for {days} days: baseline {last:.1}x calm, trips = {}",
            b.trips
        );
    }
    // Rule S.5 gate 4: at most 5x calm after 30 and after 60 days.
    assert!(worst <= 5.0, "baseline walked up {worst:.0}x");
}

/// A campus or company that has one /48: every user has their own /64 and their own pass.
#[test]
fn real_users_of_one_48_are_served() {
    let mut worst: f64 = 0.0;
    for users in [100usize, 300, 1000] {
        let mut s = shield(sim_cfg());
        let addrs: Vec<String> = (0..users)
            .map(|u| format!("2001:db8:eeee:{u:x}::1"))
            .collect();
        let passes: Vec<String> = addrs
            .iter()
            .map(|a| {
                advance_ms(&s, 300);
                get_pass(&mut s, a)
            })
            .collect();
        advance_ms(&s, 60 * SECOND);
        let mut rng = Lcg(users as u64);
        let t0 = now(&s);
        const TICK: u64 = 40;
        let mut next: Vec<u64> = (0..users).map(|_| rng.below(45_000)).collect();
        let mut rem = vec![0u32; users];
        let (mut sent, mut blocked) = (0u64, 0u64);
        for tick in 0..(600 * 1000 / TICK) {
            let ms = tick * TICK;
            set(&s, t0 + ms);
            for u in 0..users {
                if rem[u] == 0 && ms >= next[u] {
                    rem[u] = 25;
                    next[u] = ms + 30_000 + rng.below(30_000);
                }
                if rem[u] > 0 {
                    rem[u] -= 1;
                    sent += 1;
                    blocked += !passed(&browser(&mut s, &addrs[u], &passes[u])) as u64;
                }
            }
        }
        let pct = 100.0 * blocked as f64 / sent as f64;
        println!("{users} real users in one /48 (own /64, own pass), 10 min: {blocked} of {sent} blocked ({pct:.1}%)");
        if users <= 300 {
            worst = worst.max(pct);
        }
    }
    assert!(
        worst < 5.0,
        "{worst:.0}% of requests from 300 real users of one /48 were blocked"
    );
}

/// Round 2 re-check: many /64s of one /48 farmed to High, then a strike.
#[test]
fn farmed_48_stays_inside_its_group_budget() {
    let mut s = shield(sim_cfg());
    let keys: Vec<String> = (0..256)
        .map(|i| format!("2001:db8:cccc:{i:x}::1"))
        .collect();
    for _day in 0..8 {
        let t = now(&s);
        for (i, a) in keys.iter().enumerate() {
            set(&s, t + i as u64 * 2000); // slow: 0.5 keys/s, far below every budget
            if bot(&mut s, a).action == Action::Direct {
                continue;
            }
            let pass = get_pass(&mut s, a);
            for _ in 0..3 {
                browser(&mut s, a, &pass);
            }
        }
        set(&s, t + DAY);
    }
    let high = keys
        .iter()
        .filter(|a| bot(&mut s, a).action == Action::Direct)
        .count();
    advance_ms(&s, 10 * MINUTE);
    let t0 = now(&s);
    let (mut sent, mut ok) = (0u64, 0u64);
    for tick in 0..200u64 {
        set(&s, t0 + tick * 25);
        for a in &keys {
            sent += 1;
            ok += passed(&bot(&mut s, a)) as u64;
        }
    }
    let budget = ShieldConfig::default()
        .hierarchy
        .v6
        .last()
        .map(|l| l.burst + 4.0 * l.rate_per_s * 5.0)
        .unwrap();
    println!("{high} of 256 farmed /64s at High; strike for 5 s: {ok} of {sent} passed ({} req/s); /48 allowance with the trusted multiplier is {budget:.0}", ok / 5);
    assert!(high >= 150, "farming failed, the test proves nothing");
    assert!(ok as f64 <= budget * 1.05);
}

/// Finding 9 again, paced under the group limits and the new-client budget (the unpaced
/// version in redteam_botnet.rs is now stopped by the /56 limit before it measures anything).
#[test]
#[ignore = "REDTEAM high: a paced solving flood still evicts earned trust and live bans"]
fn paced_solving_flood_cannot_evict_trust_or_bans() {
    let cap = 1000;
    let mut s = shield(ShieldConfig {
        max_tracked: cap,
        ..sim_cfg()
    });
    let loyal = "10.11.0.1".to_string();
    farm_high(&mut s, std::slice::from_ref(&loyal));
    assert_eq!(bot(&mut s, &loyal).action, Action::Direct);
    let bad = "10.11.0.2";
    for _ in 0..3 {
        for _ in 0..60 {
            bot(&mut s, bad);
        }
        advance_ms(&s, 11 * SECOND);
    }
    assert_eq!(bot(&mut s, bad).reason, "banned");
    let t = now(&s);
    for i in 0..=cap {
        set(&s, t + i as u64 * 50); // 20 new /64s per second from one /48
        get_pass(&mut s, &format!("2001:db8:bbbb:{i:x}::1"));
    }
    let (l, b) = (bot(&mut s, &loyal), bot(&mut s, bad));
    println!(
        "paced solving flood, {} s, {} puzzles: loyal visitor -> {:?} ({}), banned source -> {:?} ({})",
        (now(&s) - t) / 1000, cap + 1, l.action, l.reason, b.action, b.reason
    );
    assert_eq!(l.action, Action::Direct, "earned trust was evicted");
    assert_eq!(b.reason, "banned", "a live ban was evicted");
}
