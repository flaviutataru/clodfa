//! Red team, round 4: attacks on the S1-S3 fixes (solve cap, pass-only mode, the pass allowance
//! that grows with an address's history, the breaker ceiling). Offline, fake clock.
//!
//! Same convention: an `#[ignore = "REDTEAM ..."]` test asserts the property the shield SHOULD
//! have and fails today.
//!     cargo test --release --test redteam_round4 -- --include-ignored --nocapture

mod redteam_common;
use redteam_common::*;

use clodfa_shield::breaker::{BreakerConfig, TrustBreaker};
use clodfa_shield::challenge::solve;
use clodfa_shield::clock::{FakeClock, DAY, MINUTE, SECOND};
use clodfa_shield::{Action, Request, Shield};

/// Like `get_pass`, but reports a refusal instead of panicking: (pass, reason of the last answer).
fn try_pass(s: &mut Shield<FakeClock>, addr: &str) -> (Option<String>, &'static str) {
    let d = browser(s, addr, "");
    if d.action != Action::Challenge {
        return (None, d.reason);
    }
    let tok = d.challenge_token.unwrap();
    let nonce = solve(&tok).unwrap();
    let d = s.decide(&Request {
        addr,
        is_browser: true,
        challenge_token: &tok,
        nonce: &nonce,
        ..Default::default()
    });
    (d.pass_token, d.reason)
}

#[test]
#[ignore = "REDTEAM high: the solve cap (60 per address per hour) locks real users of a big shared address out"]
fn many_real_users_of_one_address_can_all_get_a_pass() {
    // 300 people behind one carrier NAT open the site within the same hour, 10 s apart.
    let mut s = shield(sim_cfg());
    let (mut got, mut refused) = (0, 0);
    for _ in 0..300 {
        advance_ms(&s, 10 * SECOND);
        match try_pass(&mut s, "100.64.9.1") {
            (Some(_), _) => got += 1,
            _ => refused += 1,
        }
    }
    println!(
        "300 real users behind one address, one every 10 s: {got} got a pass, {refused} refused; solves capped: {}",
        s.stats.solves_capped
    );
    assert!(
        refused <= 15,
        "{refused} of 300 real users could not get in"
    );
}

#[test]
#[ignore = "REDTEAM high: one machine behind a shared address uses up the solve cap; nobody else there can get a pass"]
fn one_user_cannot_lock_the_others_out_with_the_solve_cap() {
    let mut s = shield(sim_cfg());
    let a = "100.64.9.2";
    // The attacker (one device behind the NAT) solves 60 puzzles: about 1 s of CPU at difficulty 16.
    let mut minted = 0;
    for _ in 0..60 {
        advance_ms(&s, 500);
        minted += try_pass(&mut s, a).0.is_some() as u32;
    }
    // For the rest of the hour, real newcomers behind the same address try to get in.
    let (mut got, mut refused) = (0, 0);
    for _ in 0..50 {
        advance_ms(&s, 60 * SECOND);
        match try_pass(&mut s, a) {
            (Some(_), _) => got += 1,
            _ => refused += 1,
        }
    }
    println!("attacker minted {minted} passes in 30 s; real newcomers in the next 50 min: {got} got in, {refused} refused");
    assert!(
        refused <= 5,
        "{refused} of 50 real newcomers locked out by one neighbour"
    );
}

#[test]
#[ignore = "REDTEAM medium: a pass-less flood from one device puts a shared address in pass-only mode; newcomers there are locked out for an hour, renewable"]
fn pass_only_mode_still_lets_newcomers_solve() {
    let mut s = shield(sim_cfg());
    let a = "100.64.9.3";
    let passes: Vec<String> = (0..3)
        .map(|_| {
            advance_ms(&s, SECOND);
            get_pass(&mut s, a)
        })
        .collect();
    // One device floods without a pass while the others browse normally.
    let t = now(&s);
    for i in 0..60_000u64 {
        set(&s, t + i);
        if i % 1000 == 0 {
            browser(&mut s, a, &passes[(i / 1000 % 3) as usize]);
        } else {
            bot(&mut s, a);
        }
    }
    assert!(
        s.stats.pass_only_entered > 0,
        "pass-only mode did not start"
    );
    // The flood stops. A real newcomer behind the same address arrives every 5 minutes.
    let (mut got, mut refused) = (0, 0);
    for _ in 0..11 {
        advance_ms(&s, 5 * MINUTE);
        match try_pass(&mut s, a) {
            (Some(_), _) => got += 1,
            _ => refused += 1,
        }
    }
    let holder = browser(&mut s, a, &passes[0]);
    println!(
        "55 min after a 60 s pass-less flood: newcomers {got} in, {refused} refused; pass holder: {:?} ({})",
        holder.action, holder.reason
    );
    assert!(passed(&holder), "pass holders must keep working");
    assert!(
        got > 0,
        "no newcomer behind the shared address could get a challenge for an hour"
    );
}

#[test]
#[ignore = "REDTEAM high: after 4 quiet days an address with 8 passes gets 8x the rate again, with no strike"]
fn patient_pass_minting_does_not_multiply_the_rate() {
    let mut s = shield(sim_cfg());
    let a = "10.22.0.1";
    // Five days: mint 8 passes a day (8 puzzles), send one polite request with each.
    let mut passes = Vec::new();
    for _day in 0..5 {
        passes.clear();
        for _ in 0..8 {
            advance_ms(&s, 2 * SECOND);
            let p = get_pass(&mut s, a);
            browser(&mut s, a, &p);
            passes.push(p);
        }
        advance_ms(&s, DAY - 16 * SECOND);
    }
    passes.clear();
    for _ in 0..8 {
        advance_ms(&s, 2 * SECOND);
        passes.push(get_pass(&mut s, a));
    }
    advance_ms(&s, 60 * SECOND);
    // Strike: each pass stays just under its own bucket (9.5 req/s), so nothing is ever struck.
    let t = now(&s);
    let (mut sent, mut ok) = (0u64, 0u64);
    let revoked_before = s.stats.passes_revoked;
    for i in 0..(600 * 76u64) {
        set(&s, t + i * 1000 / 76);
        ok += passed(&browser(&mut s, a, &passes[(i % 8) as usize])) as u64;
        sent += 1;
    }
    let base = 40 + 10 * 600;
    println!(
        "5 days of polite minting (48 puzzles), then 76 req/s for 10 min over 8 passes: {ok} of {sent} reached the origin ({:.1} req/s, {:.1}x one client); passes revoked: {}",
        ok as f64 / 600.0,
        ok as f64 / base as f64,
        s.stats.passes_revoked - revoked_before
    );
    assert!(
        ok <= 2 * base,
        "patient minting multiplied the rate {:.1}x",
        ok as f64 / base as f64
    );
}

#[test]
#[ignore = "REDTEAM medium: the breaker ceiling (2x the lowest weekly baseline) moves with the ramp: it doubles about every 5 weeks"]
fn breaker_ceiling_does_not_ratchet() {
    let mut b = TrustBreaker::new(BreakerConfig::default());
    let mut t = 0;
    for _ in 0..200 {
        for i in 0..300 {
            b.record_trusted(t + i * MINUTE / 301);
        }
        t += MINUTE;
    }
    let calm = b.baseline().unwrap();
    let mut at = Vec::new();
    for day in 1..=180u64 {
        for _ in 0..24 * 60 {
            let n = (b.baseline().unwrap() * 1.3) as u64;
            for i in 0..n {
                b.record_trusted(t + i * MINUTE / (n + 1));
            }
            t += MINUTE;
        }
        if [30, 60, 90, 120, 180].contains(&day) {
            at.push((day, b.baseline().unwrap() / calm));
        }
    }
    println!(
        "patient 1.3x ramp, baseline vs calm (day, factor): {at:.1?}, trips = {}",
        b.trips
    );
    assert!(
        at.last().unwrap().1 <= 5.0,
        "baseline {:.0}x calm after 180 days",
        at.last().unwrap().1
    );
}
