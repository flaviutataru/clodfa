//! Shared helpers for the red-team simulations (tests/redteam_*.rs).
//!
//! Everything here is an offline simulation against `Shield::decide` with a fake clock: no
//! sockets, no real hosts. Addresses are documentation / private ranges.
//!
//! Convention: a test marked `#[ignore = "REDTEAM ..."]` asserts the property the shield
//! SHOULD have and fails today (it prints the measured numbers first). Run them with
//! `cargo test --release -- --ignored --nocapture`. When a weakness is fixed, remove the
//! `#[ignore]` so the test becomes a regression guard.
#![allow(dead_code)]

use clodfa_shield::challenge::solve;
use clodfa_shield::clock::{FakeClock, DAY};
use clodfa_shield::{Action, Decision, Request, Shield, ShieldConfig};

/// Start well away from zero and on a day boundary, so day arithmetic is easy to read.
pub const T0: u64 = 1000 * DAY;

pub fn shield(cfg: ShieldConfig) -> Shield<FakeClock> {
    let clock = FakeClock::default();
    clock.t.set(T0);
    Shield::new(cfg, clock)
}

/// Default limits, but an easy puzzle so simulations run fast (the puzzle cost is measured
/// separately in redteam_pow.rs).
pub fn sim_cfg() -> ShieldConfig {
    ShieldConfig {
        difficulty: 4,
        ..Default::default()
    }
}

pub fn now(s: &Shield<FakeClock>) -> u64 {
    s.clock().t.get()
}

pub fn set(s: &Shield<FakeClock>, ms: u64) {
    s.clock().t.set(ms)
}

pub fn advance_ms(s: &Shield<FakeClock>, ms: u64) {
    s.clock().t.set(s.clock().t.get() + ms)
}

pub fn browser<'a>(s: &mut Shield<FakeClock>, addr: &'a str, pass: &'a str) -> Decision {
    s.decide(&Request {
        addr,
        is_browser: true,
        pass_cookie: pass,
        ..Default::default()
    })
}

pub fn bot(s: &mut Shield<FakeClock>, addr: &str) -> Decision {
    s.decide(&Request {
        addr,
        is_browser: false,
        ..Default::default()
    })
}

pub fn passed(d: &Decision) -> bool {
    matches!(d.action, Action::Direct | Action::Scrub)
}

/// Fetch a challenge, solve it, return the pass cookie (2 requests, 1 puzzle).
pub fn get_pass(s: &mut Shield<FakeClock>, addr: &str) -> String {
    let d = browser(s, addr, "");
    assert_eq!(d.action, Action::Challenge, "{addr}: {}", d.reason);
    let tok = d.challenge_token.unwrap();
    let nonce = solve(&tok).unwrap();
    let d2 = s.decide(&Request {
        addr,
        is_browser: true,
        challenge_token: &tok,
        nonce: &nonce,
        ..Default::default()
    });
    assert_eq!(d2.action, Action::Scrub);
    d2.pass_token.unwrap()
}

/// The cheapest "polite" farming routine: 5 requests and 1 puzzle per key per day, 8 days
/// (High needs 7 days since the first check since the review fixes; it was 5 before).
/// Leaves every key at High trust and the clock 5 days later.
pub fn farm_high(s: &mut Shield<FakeClock>, addrs: &[String]) {
    for _day in 0..8 {
        for a in addrs {
            // Once a key is High it gets the fast lane without a puzzle: nothing to solve.
            if bot(s, a).action == Action::Direct {
                continue;
            }
            let pass = get_pass(s, a);
            for _ in 0..3 {
                browser(s, a, &pass);
            }
        }
        advance_ms(s, DAY);
    }
}

/// Tiny deterministic generator (no rand dependency).
pub struct Lcg(pub u64);
impl Lcg {
    pub fn next(&mut self) -> u64 {
        self.0 = self
            .0
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        self.0 >> 33
    }
    pub fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}
