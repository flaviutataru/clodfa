//! Red team: many sources (IPv4 botnet, one IPv6 /48), shared addresses (CGNAT), table
//! eviction, and ban evasion.

mod redteam_common;
use redteam_common::*;

use clodfa_shield::clock::{DAY, HOUR, SECOND};
use clodfa_shield::{Action, ShieldConfig};

// ---------------------------------------------------------------- what holds today

/// Unknown sources that never pass a check leave no trace in the trust table, and cannot push
/// out a ban.
#[test]
fn holds_unsolved_flood_costs_no_trust_memory_and_keeps_bans() {
    let mut s = shield(ShieldConfig {
        max_tracked: 1000,
        ..sim_cfg()
    });
    let bad = "10.7.0.1";
    for _ in 0..3 {
        for _ in 0..60 {
            bot(&mut s, bad);
        }
        advance_ms(&s, 11 * SECOND);
    }
    assert_eq!(bot(&mut s, bad).reason, "banned");
    let before = s.trust.len();
    for i in 0..20_000u32 {
        let a = format!("10.{}.{}.{}", 100 + (i >> 16), (i >> 8) & 255, i & 255);
        // Since T3, the global new-client budget may shed fresh clients with the tiny 503
        // instead of a challenge; either way they are not admitted and cost no trust memory.
        let b = browser(&mut s, &a, "").action;
        assert!(matches!(b, Action::Challenge | Action::Tiny503), "{b:?}");
        let n = bot(&mut s, &a).action;
        assert!(matches!(n, Action::Scrub | Action::Tiny503), "{n:?}");
    }
    assert_eq!(s.trust.len(), before);
    assert_eq!(bot(&mut s, bad).reason, "banned");
}

/// One source that floods is held to burst + rate, then banned within ~20 s.
#[test]
fn holds_single_source_flood_is_capped_then_banned() {
    let mut s = shield(sim_cfg());
    let t = now(&s);
    let (mut through, mut banned_at) = (0, None);
    for i in 0..60_000u64 {
        set(&s, t + i); // 1000 requests/s for 60 s
        let d = bot(&mut s, "10.8.0.1");
        if passed(&d) {
            through += 1;
        }
        if d.reason == "banned" && banned_at.is_none() {
            banned_at = Some(i / 1000);
        }
    }
    println!("flood 1000 req/s: {through} of 60000 passed, banned after {banned_at:?} s");
    assert!(through <= 40 + 10 * 21);
    assert!(banned_at.unwrap() <= 21);
}

/// A pass is useless from another address, and tampering with it is detected.
#[test]
fn holds_pass_is_bound_to_its_address_group() {
    let mut s = shield(sim_cfg());
    let pass = get_pass(&mut s, "10.9.0.1");
    assert_eq!(browser(&mut s, "10.9.0.1", &pass).reason, "valid pass");
    assert_eq!(browser(&mut s, "10.9.0.2", &pass).action, Action::Challenge);
    let mut forged = pass.clone();
    forged.replace_range(0..1, "9"); // push the expiry far into the future
    assert_eq!(
        browser(&mut s, "10.9.0.1", &forged).action,
        Action::Challenge
    );
}

// ---------------------------------------------------------------- current weaknesses

#[test]
fn one_ipv6_48_is_bounded_in_aggregate() {
    let mut s = shield(sim_cfg());
    let n = 4096u64; // 1/16 of a /48, to keep the simulation short
    let addrs: Vec<String> = (0..n).map(|i| format!("2001:db8:aaaa:{i:x}::1")).collect();
    let t = now(&s);
    let (mut sent, mut through) = (0u64, 0u64);
    for tick in 0..50u64 {
        set(&s, t + tick * 100); // each /64 sends 10 req/s for 5 s, zero puzzles solved
        for a in &addrs {
            sent += 1;
            if passed(&bot(&mut s, a)) {
                through += 1;
            }
        }
    }
    let one = 40 + 10 * 5; // what a single client may send in 5 s
                           // The bound is the CONFIGURED budget of the /48 (burst + rate x 5 s), not a hard-coded
                           // multiple of one client: any request above it is a leak in the limiter. The budget
                           // itself is checked against real users in redteam_round3 (real_users_of_one_48...), and
                           // against absurd values here (a /48 may not be configured above 50x one client).
    let l = ShieldConfig::default()
        .hierarchy
        .v6
        .last()
        .cloned()
        .unwrap();
    let budget = l.burst + l.rate_per_s * 5.0;
    println!(
        "{n} /64s of one /48, 5 s: {through} of {sent} passed = {} req/s ({}x one client); \
         configured /48 budget for 5 s: {budget:.0}; a full /48 would pass {} req/s",
        through / 5,
        through / one,
        65_536 * 10
    );
    assert!(
        through as f64 <= budget * 1.02,
        "one /48 got {through}, configured budget {budget:.0}"
    );
    assert!(
        budget <= 50.0 * one as f64,
        "the default /48 budget is above 50x a single client"
    );
}

#[test]
fn skipping_the_puzzle_costs_something() {
    let mut s = shield(sim_cfg());
    let (honest, liar) = ("10.10.0.1", "10.10.0.2");
    let pass = get_pass(&mut s, honest);
    let t = now(&s);
    let (mut a, mut b) = (0, 0);
    for i in 0..600u64 {
        set(&s, t + i * 100);
        if passed(&browser(&mut s, honest, &pass)) {
            a += 1;
        }
        if passed(&bot(&mut s, liar)) {
            b += 1;
        }
    }
    println!(
        "60 s at 10 req/s: solved puzzle -> {a} passed; no puzzle, is_browser=false -> {b} passed"
    );
    assert!(
        b < a,
        "the client that skipped the puzzle got the same service ({b} vs {a})"
    );
}

/// Real users behind one carrier-grade NAT address. Every user solved the puzzle in their own
/// browser (so each holds their own valid pass) and loads one page (25 requests in a second)
/// every ~45 s. (The first version of this test gave all users one single shared pass, which
/// models one cookie copied around, not distinct people.)
///
/// `established_days`: how many days the address has already shown pass traffic. The shared
/// allowance of an address grows with its history (it must not grow on day one, or minting
/// passes would multiply the rate), so a freshly seen CGNAT address is throttled harder on its
/// first day (never banned) and gets the full allowance once it has a few days behind it.
fn cgnat(users: usize, seconds: u64, established_days: u64) -> (u64, u64, Option<u64>) {
    let mut s = shield(ShieldConfig {
        pass_ttl_s: 30 * 86_400, // one pass per user is enough for the whole simulation
        ..sim_cfg()
    });
    let addr = "100.64.0.1";
    let passes: Vec<String> = (0..users)
        .map(|_| {
            advance_ms(&s, 60 * SECOND); // users solve at different times (hourly solve cap)
            get_pass(&mut s, addr)
        })
        .collect();
    for _day in 0..established_days {
        advance_ms(&s, DAY);
        for (u, p) in passes.iter().enumerate() {
            advance_ms(&s, 50 + u as u64 % 7); // one quiet request per user per day
            browser(&mut s, addr, p);
        }
    }
    advance_ms(&s, 60 * SECOND);
    let mut rng = Lcg(users as u64);
    let t0 = now(&s);
    const TICK: u64 = 40;
    let mut next_load: Vec<u64> = (0..users).map(|_| rng.below(45_000)).collect();
    let mut remaining = vec![0u32; users];
    let (mut sent, mut blocked, mut first_ban) = (0u64, 0u64, None);
    for tick in 0..(seconds * 1000 / TICK) {
        let ms = tick * TICK;
        set(&s, t0 + ms);
        for u in 0..users {
            if remaining[u] == 0 && ms >= next_load[u] {
                remaining[u] = 25;
                next_load[u] = ms + 30_000 + rng.below(30_000);
            }
            if remaining[u] > 0 {
                remaining[u] -= 1;
                sent += 1;
                let d = browser(&mut s, addr, &passes[u]);
                if !passed(&d) {
                    blocked += 1;
                    if d.reason.contains("banned") && first_ban.is_none() {
                        first_ban = Some(ms / 1000);
                    }
                }
            }
        }
    }
    (sent, blocked, first_ban)
}

#[test]
fn users_behind_one_shared_address_are_not_banned() {
    let mut worst = 0.0f64;
    let mut any_ban = false;
    for (users, seconds) in [
        (3, 3600),
        (5, 3600),
        (10, 3600),
        (20, 3600),
        (30, 3600),
        (100, 3600),
        (1000, 600),
    ] {
        // Day one: never banned, whatever the throttling.
        let (_, _, ban1) = cgnat(users.min(100), 600, 0);
        assert!(
            ban1.is_none(),
            "{users} users on day one: banned at {ban1:?}"
        );
        let (sent, blocked, ban) = cgnat(users, seconds, 5);
        let pct = 100.0 * blocked as f64 / sent as f64;
        println!(
            "{users:>5} users behind one IPv4, {seconds} s: {blocked} of {sent} requests blocked \
             ({pct:.1}%), first ban after {ban:?} s"
        );
        if users <= 100 {
            worst = worst.max(pct);
            any_ban |= ban.is_some();
        }
    }
    assert!(
        !any_ban && worst < 5.0,
        "valid-pass users behind a shared address: up to {worst:.0}% blocked, banned = {any_ban}"
    );
}

#[test]
#[ignore = "REDTEAM high: cheap puzzle solves from many /64s evict earned trust and live bans"]
fn solving_flood_cannot_evict_trust_or_bans() {
    let cap = 1000;
    let mut s = shield(ShieldConfig {
        max_tracked: cap,
        ..sim_cfg()
    });
    let loyal = "10.11.0.1".to_string();
    farm_high(&mut s, std::slice::from_ref(&loyal)); // stands in for a real loyal visitor
    assert_eq!(bot(&mut s, &loyal).action, Action::Direct);
    let bad = "10.11.0.2";
    for _ in 0..3 {
        for _ in 0..60 {
            bot(&mut s, bad);
        }
        advance_ms(&s, 11 * SECOND);
    }
    assert_eq!(bot(&mut s, bad).reason, "banned");

    // The attacker walks through cap+1 /64s of its own /48: 2 requests and 1 puzzle each.
    for i in 0..=cap {
        get_pass(&mut s, &format!("2001:db8:bbbb:{i:x}::1"));
    }
    let loyal_after = bot(&mut s, &loyal);
    let bad_after = bot(&mut s, bad);
    println!(
        "after {} puzzle solves from distinct /64s (table cap {cap}): loyal visitor -> {:?} ({}), \
         banned attacker -> {:?} ({}); at the default cap of 500000 that is 500001 solves, \
         about 3.3e10 hashes at difficulty 16",
        cap + 1,
        loyal_after.action,
        loyal_after.reason,
        bad_after.action,
        bad_after.reason
    );
    assert_eq!(
        loyal_after.action,
        Action::Direct,
        "earned trust was evicted"
    );
    assert_eq!(bad_after.reason, "banned", "a live ban was evicted");
}

#[test]
#[ignore = "REDTEAM medium: 2 strikes per 10 min window never ban; flood 20 s of every 10 min"]
fn repeated_bursts_eventually_ban() {
    let mut s = shield(sim_cfg());
    let a = "10.12.0.1";
    let t0 = now(&s);
    let (mut sent, mut through, mut banned) = (0u64, 0u64, false);
    // 24 hours: every 601 s, flood 1000 req/s for 19.9 s (two strike cool-downs), then go quiet.
    for cycle in 0..(24 * HOUR / (601 * SECOND)) {
        for i in 0..19_900u64 {
            set(&s, t0 + cycle * 601 * SECOND + i);
            let d = bot(&mut s, a);
            sent += 1;
            through += passed(&d) as u64;
            banned |= d.reason.contains("banned");
        }
    }
    println!(
        "pulsed flood for 24 h: {sent} requests sent, {through} passed, {} answered with a 503, \
         banned: {banned}",
        sent - through
    );
    assert!(
        banned,
        "a source that floods 143 times in a day was never banned"
    );
}
