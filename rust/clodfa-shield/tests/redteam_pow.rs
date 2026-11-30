//! Red team: what the proof-of-work puzzle really costs an attacker, and what an unknown-client
//! flood costs the shield.

mod redteam_common;
use redteam_common::*;

use clodfa_shield::challenge::{solve, Challenger};
use clodfa_shield::{Action, ClientKey, ShieldConfig};
use std::time::Instant;

#[test]
#[ignore = "REDTEAM high: difficulty 16 with a 24 h pass costs an attacker ~0.08 hash per request"]
fn puzzle_is_a_real_cost_for_a_botnet() {
    let c = Challenger::new(Some([7; 32]), 16, 120, 1000);
    let key = ClientKey::parse("192.0.2.1").unwrap();
    let (mut hashes, n) = (0u64, 40u64);
    let start = Instant::now();
    for i in 0..n {
        let tok = c.issue(key, i);
        hashes += solve(&tok).unwrap().parse::<u64>().unwrap() + 1;
    }
    let secs = start.elapsed().as_secs_f64();
    let rate = hashes as f64 / secs; // this naive single-thread solver, on this machine
    let per_solve = hashes as f64 / n as f64;
    let d = ShieldConfig::default();
    let allowed = d.rate_per_s * d.pass_ttl_s as f64; // requests one pass allows
    let arm_48 = 65_536.0 * 65_536.0 / rate;
    println!(
        "naive solver: {:.2} M hashes/s, {per_solve:.0} hashes per puzzle = {:.1} ms",
        rate / 1e6,
        1000.0 * per_solve / rate
    );
    println!(
        "one pass allows {allowed:.0} requests in 24 h -> {:.3} hash per request",
        65_536.0 / allowed
    );
    println!(
        "arming every /64 of a /48 (65536 puzzles): {:.0} s on ONE core of this machine",
        arm_48
    );
    println!(
        "arming a 100000-address botnet for a day: {:.0} core-seconds in total",
        100_000.0 * 65_536.0 / rate
    );
    assert!(
        arm_48 >= 3600.0 * 24.0,
        "a single core arms a whole /48 for 24 h in {arm_48:.0} s"
    );
}

#[test]
#[ignore = "measurement only: cost of decide() per path (run with --release --nocapture)"]
fn measure_decide_cost_per_path() {
    let mut s = shield(ShieldConfig::default());
    let n = 300_000u32;
    let addrs: Vec<String> = (0..n)
        .map(|i| format!("10.{}.{}.{}", i >> 16, (i >> 8) & 255, i & 255))
        .collect();
    let t = Instant::now();
    for a in &addrs {
        assert_eq!(browser(&mut s, a, "").action, Action::Challenge);
    }
    let challenge_ns = t.elapsed().as_nanos() as f64 / n as f64;
    let t = Instant::now();
    for a in &addrs {
        bot(&mut s, a);
    }
    let scrub_ns = t.elapsed().as_nanos() as f64 / n as f64;
    // One banned source knocking.
    for _ in 0..3 {
        for _ in 0..60 {
            bot(&mut s, "10.200.0.1");
        }
        advance_ms(&s, 11_000);
    }
    let t = Instant::now();
    for _ in 0..n {
        bot(&mut s, "10.200.0.1");
    }
    let banned_ns = t.elapsed().as_nanos() as f64 / n as f64;
    println!(
        "decide(): first-contact challenge {challenge_ns:.0} ns, non-browser scrub {scrub_ns:.0} ns, \
         banned {banned_ns:.0} ns per request (single thread)"
    );
}
