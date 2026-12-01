//! Flood-mode benchmark: what should brand-new clients get when the new-client budget is empty?
//!
//! Offline and deterministic: fake clock, seeded traffic, `Shield::decide` only (no sockets).
//! Both modes get the same seed and the same arrival streams. The scoring rule was committed
//! before this harness produced any number: docs/reviews/2026-12-shield/FLOOD_BENCH_RULE.md.
//! The constants below (bot counts, rates, visitor patience) are part of that pre-registration.
//!
//! Full run (about a minute in release mode):
//!     cargo test --release --test flood_modes -- --ignored --nocapture

use clodfa_shield::challenge::solve;
use clodfa_shield::clock::{FakeClock, DAY};
use clodfa_shield::{tiny_503, Action, Request, Shield, ShieldConfig};
use std::cmp::Reverse;
use std::collections::BinaryHeap;
use std::time::Instant;

// ------------------------------------------------------------------ the one place modes are set

/// How big the reserved challenge budget of Tiered is.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Reserve {
    /// Whatever the build ships (50/s at round 3).
    Shipped,
    PerSecond(f64),
    Unbounded,
    /// Sized from the outgoing link, in Mbit/s (round S candidate "Tiered-sized").
    SizedForLink(f64),
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum Mode {
    Shed,
    Tiered(Reserve),
    /// Round S candidate: the under-attack switch in `auto`.
    Auto,
    /// Control, not a candidate: the new-client budget switched off. Shows what the budget buys.
    NoBudget,
}

/// Same formula as the proxy's `reserve_for_bandwidth`: challenges per second that `mbit` of
/// upload pays for; burst = one second's worth.
fn reserve_for_bandwidth(mbit: f64) -> clodfa_shield::shield::NewClientBudget {
    let rate = (mbit * 1_000_000.0 / 8.0 / AFTER.page as f64).max(1.0);
    clodfa_shield::shield::NewClientBudget {
        rate_per_s: rate,
        burst: rate,
    }
}

/// The proxy's automatic under-attack switch, copied from clodfa-proxy/src/attack.rs (pub at
/// ac23e23) with the shipped defaults: every 10 s, the share of requests that met an empty
/// new-client budget; on at >= 0.2 for 120 s (and >= 100 requests per window), off at <= 0.05
/// for 600 s. Engaged = Tiered with the bandwidth-sized reserve; released = base mode.
struct AutoSwitch {
    engaged: bool,
    high_since: Option<u64>,
    low_since: Option<u64>,
}
const AUTO_WINDOW_MS: u64 = 10_000;
impl AutoSwitch {
    fn observe(&mut self, pressure: u64, requests: u64, now_s: u64) -> Option<bool> {
        let ratio = if requests == 0 {
            0.0
        } else {
            pressure as f64 / requests as f64
        };
        let high = requests >= 100 && ratio >= 0.2;
        let low = ratio <= 0.05;
        if !self.engaged {
            self.low_since = None;
            if !high {
                self.high_since = None;
                return None;
            }
            let since = *self.high_since.get_or_insert(now_s);
            if now_s.saturating_sub(since) >= 120 {
                self.engaged = true;
                self.high_since = None;
                return Some(true);
            }
        } else {
            self.high_since = None;
            if !low {
                self.low_since = None;
                return None;
            }
            let since = *self.low_since.get_or_insert(now_s);
            if now_s.saturating_sub(since) >= 600 {
                self.engaged = false;
                self.low_since = None;
                return Some(false);
            }
        }
        None
    }
}

/// The ONLY function that knows how a mode maps to a `ShieldConfig`.
/// `None` = this build of the shield cannot do that mode yet (the run is skipped and reported).
fn configure(mode: Mode) -> Option<ShieldConfig> {
    use clodfa_shield::shield::NewClientBudget;
    let mut cfg = ShieldConfig {
        difficulty: 4, // fast puzzles; solve time is modelled as a delay (see the rule file)
        ..Default::default()
    };
    match mode {
        Mode::Shed => cfg.flood_mode = clodfa_shield::FloodMode::Shed,
        Mode::Tiered(reserve) => {
            cfg.flood_mode = clodfa_shield::FloodMode::Tiered;
            let fixed = |r: f64| NewClientBudget {
                rate_per_s: r,
                burst: 2.0 * r,
            };
            match reserve {
                Reserve::Shipped => {}
                Reserve::PerSecond(r) => cfg.reserved_challenge = fixed(r),
                Reserve::Unbounded => cfg.reserved_challenge = fixed(1e9),
                // The shipped knob `challenge_bandwidth_mbit` lives in the proxy config; this
                // is its formula (clodfa-proxy/src/config.rs, reserve_for_bandwidth) with the
                // measured challenge size. Rule S.1: knob = link size, nothing else tuned.
                Reserve::SizedForLink(mbit) => cfg.reserved_challenge = reserve_for_bandwidth(mbit),
            }
        }
        // Auto starts in the shipped base mode (Shed); `run` flips it with the proxy's rule.
        Mode::Auto => cfg.flood_mode = clodfa_shield::FloodMode::Shed,
        Mode::NoBudget => cfg.hierarchy.new_clients = None,
    }
    Some(cfg)
}

/// Sizes of the shield's own responses, full HTTP bytes (see rule S.2).
#[derive(Debug, Clone, Copy)]
struct Sizes {
    /// Challenge page, sent for every challenge.
    page: u64,
    /// Solver script, fetched once per JavaScript-running client; 0 = inlined in the page.
    script: u64,
}
/// Today's page: about 3.4 KB with the solver inlined, never cached.
const BEFORE: Sizes = Sizes {
    page: 3400,
    script: 0,
};
/// Measured by the proxy agent on the merged code (pub at ac23e23): challenge response 976 B
/// on the wire, solver.<hash>.js 2,400 B, cacheable for a year. (Placeholders were 1000/2400.)
const AFTER: Sizes = Sizes {
    page: 976,
    script: 2400,
};
const LINK_SMALL_MBIT: f64 = 100.0;
const LINK_BIG_MBIT: f64 = 1000.0;

// ------------------------------------------------------------------ pre-registered constants

const SEED: u64 = 0x00C1_0DFA_2026_1201;
const NEWCOMERS_PER_S: u64 = 5;
const RETURNING: usize = 300;
const RETURNING_PAGE_EVERY_MS: u64 = 30_000;
const ASSETS_PER_PAGE: usize = 5;
const API_CLIENTS: usize = 20;
const API_EVERY_MS: u64 = 1000;
const CRAWLER_EVERY_MS: u64 = 500;
/// A real visitor who gets the tiny 503 reloads after these delays, then gives up.
const PATIENCE_MS: [u64; 4] = [5_000, 15_000, 30_000, 60_000];
const BROWSER_SOLVE_MS: u64 = 1000;
const BOT_SOLVE_MS: u64 = 20;
const DUMB_EVERY_MS: u64 = 50; // 20 req/s per bot: over its own limit, like a real dumb bot
const POLITE_EVERY_MS: u64 = 125; // 8 req/s per bot: under its own limit, never banned
const SOLVING_EVERY_MS: u64 = 100; // 10 req/s per bot: exactly at its own limit
const LEAD_IN_S: u64 = 30;
/// Round S: real newcomers without JavaScript, one every 10 s on average (own seed, so the
/// original streams are unchanged).
const NOJS_EVERY_MS: u64 = 10_000;
const TAIL_S: u64 = 120; // no new arrivals; lets the last visitors finish retrying

#[derive(Debug, Clone)]
struct Scenario {
    id: &'static str,
    weight: f64,
    flood_s: u64,
    /// Calm seconds after the flood during which newcomers keep arriving (recovery).
    recovery_s: u64,
    dumb_v4: usize,
    /// IPv6 dumb bots = `dumb_48s` /48s x `per_48` /64s each.
    dumb_48s: usize,
    solving_v4: usize,
    solving_48s: usize,
    per_48: usize,
    all_claim_browser: bool,
    /// Interval between two requests of a non-solving bot.
    dumb_every_ms: u64,
    /// Added by the dated amendment in FLOOD_BENCH_RULE.md (not in the original six).
    #[allow(dead_code)] // kept: marks which scenarios came from which amendment
    amended: bool,
}

fn scenarios() -> Vec<Scenario> {
    let base = Scenario {
        id: "",
        weight: 0.0,
        flood_s: 600,
        recovery_s: 0,
        dumb_v4: 0,
        dumb_48s: 0,
        solving_v4: 0,
        solving_48s: 0,
        per_48: 125,
        all_claim_browser: false,
        dumb_every_ms: DUMB_EVERY_MS,
        amended: false,
    };
    vec![
        Scenario {
            id: "calm",
            weight: 10.0,
            flood_s: 300,
            ..base.clone()
        },
        Scenario {
            id: "dumb",
            weight: 15.0,
            dumb_v4: 1000,
            dumb_48s: 8,
            ..base.clone()
        },
        Scenario {
            id: "adaptive",
            weight: 20.0,
            dumb_v4: 1000,
            dumb_48s: 8,
            all_claim_browser: true,
            ..base.clone()
        },
        Scenario {
            id: "solving",
            weight: 15.0,
            solving_v4: 500,
            solving_48s: 4,
            ..base.clone()
        },
        Scenario {
            id: "mixed",
            weight: 25.0,
            dumb_v4: 500,
            dumb_48s: 4,
            solving_v4: 250,
            solving_48s: 2,
            ..base.clone()
        },
        Scenario {
            id: "long",
            weight: 15.0,
            flood_s: 3600,
            recovery_s: 300,
            dumb_v4: 125,
            dumb_48s: 1,
            solving_v4: 60,
            solving_48s: 1,
            per_48: 60,
            ..base.clone()
        },
        // --- amendment of 1 Dec 2026 (see the rule file): bots that never solve but stay
        // under their own rate limit, so they are never banned and keep draining the budget.
        Scenario {
            id: "polite",
            weight: 20.0,
            dumb_v4: 2000,
            dumb_48s: 8,
            dumb_every_ms: POLITE_EVERY_MS,
            amended: true,
            ..base.clone()
        },
        Scenario {
            id: "polite-adaptive",
            weight: 20.0,
            dumb_v4: 2000,
            dumb_48s: 8,
            all_claim_browser: true,
            dumb_every_ms: POLITE_EVERY_MS,
            amended: true,
            ..base.clone()
        },
        // --- round S amendment: ten times the bots, to make bandwidth matter.
        Scenario {
            id: "polite-adaptive-x10",
            weight: 20.0,
            flood_s: 300,
            dumb_v4: 30_000,
            all_claim_browser: true,
            dumb_every_ms: POLITE_EVERY_MS,
            amended: true,
            ..base
        },
    ]
}

// ------------------------------------------------------------------ traffic model

struct Lcg(u64);
impl Lcg {
    fn below(&mut self, n: u64) -> u64 {
        self.0 = self
            .0
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        (self.0 >> 33) % n
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Kind {
    Newcomer,
    /// A real newcomer whose browser cannot run JavaScript: a challenge is a dead end.
    NoJs,
    Returning,
    Api,
    Crawler,
    Dumb {
        browser: bool,
    },
    Solving,
}

struct Actor {
    kind: Kind,
    addr: String,
    pass: String,
    /// A challenge waiting to be answered: (token, nonce).
    pending: Option<(String, String)>,
    born_ms: u64,
    tries: usize,
    admitted_after_ms: Option<u64>,
    /// Already fetched the (cacheable) solver script.
    got_script: bool,
}

#[derive(Debug, Default, Clone, PartialEq)]
struct Metrics {
    // real newcomers, by arrival period
    new_flood: u64,
    new_flood_in: u64,
    new_flood_median_ms: Option<u64>,
    new_after: u64,
    new_after_in: u64,
    new_after_median_ms: Option<u64>,
    returning_sent: u64,
    returning_ok: u64,
    api_sent: u64,
    api_ok: u64,
    crawler_sent: u64,
    crawler_ok: u64,
    bot_sent: u64,
    bot_origin: u64,
    challenges_window: u64,
    challenges_to_bots: u64,
    decisions: u64,
    window_s: u64,
    trust_records: usize,
    group_entries: usize,
    shed: u64,
    group_limited: u64,
    // round S
    nojs: u64,
    nojs_ok: u64,
    /// Per second of the flood window: challenges sent, tiny 503s sent, first challenges to
    /// clients that run JavaScript (they fetch the solver script once).
    sec_ch: Vec<u32>,
    sec_tiny: Vec<u32>,
    sec_js: Vec<u32>,
    /// Seconds after the flood started at which the automatic switch engaged.
    auto_on_s: Vec<u64>,
}

fn median(v: &mut [u64]) -> Option<u64> {
    if v.is_empty() {
        return None;
    }
    v.sort_unstable();
    Some(v[v.len() / 2])
}

fn reached_origin(a: Action) -> bool {
    matches!(a, Action::Direct | Action::Scrub)
}

/// Run one scenario. `scale` shrinks bot counts and durations for the quick self-tests.
/// `auto_mbit`: `Some(link)` runs the proxy's automatic under-attack switch on top of `cfg`.
fn run_auto(
    sc: &Scenario,
    cfg: ShieldConfig,
    scale: u64,
    auto_mbit: Option<f64>,
) -> (Metrics, f64) {
    let t0 = 1000 * DAY;
    let clock = FakeClock::default();
    clock.t.set(t0);
    let mut s = Shield::new(cfg, clock);
    let mut rng = Lcg(SEED);
    let mut actors: Vec<Actor> = Vec::new();
    let mut heap: BinaryHeap<Reverse<(u64, u64, u64, usize)>> = BinaryHeap::new();
    // Requests landing in the same millisecond are served in a random (seeded) order. Without
    // this, real visitors were always first in their millisecond and won every token of a
    // budget that refills each millisecond (found in the first round S validation run).
    let mut tie = Lcg(SEED ^ 0x71E);
    let mut seq = 0u64;
    let mut m = Metrics::default();
    let actor = |kind, addr: String| Actor {
        kind,
        addr,
        pass: String::new(),
        pending: None,
        born_ms: 0,
        tries: 0,
        admitted_after_ms: None,
        got_script: false,
    };

    // Returning visitors get their pass the day before, spread out, then the clock moves on.
    for i in 0..RETURNING {
        let addr = if i % 2 == 0 {
            format!("100.64.{}.{}", i >> 8, i & 255)
        } else {
            format!("2a02:{:x}:{:x}::1", 1 + (i >> 8), i & 255)
        };
        s.clock().t.set(t0 + i as u64 * 50);
        let d = s.decide(&Request {
            addr: &addr,
            is_browser: true,
            ..Default::default()
        });
        let tok = d.challenge_token.expect("warm-up challenge");
        let nonce = solve(&tok).unwrap();
        let d = s.decide(&Request {
            addr: &addr,
            is_browser: true,
            challenge_token: &tok,
            nonce: &nonce,
            ..Default::default()
        });
        let mut a = actor(Kind::Returning, addr);
        a.pass = d.pass_token.expect("warm-up pass");
        actors.push(a);
    }
    let start = t0 + 3600 * 1000; // one hour later: every bucket is full again
    let flood_s = (sc.flood_s / scale).max(60);
    let recovery_s = sc.recovery_s / scale;
    let fs = start + LEAD_IN_S * 1000;
    let fe = fs + flood_s * 1000;
    let arrivals_end = fe + recovery_s * 1000;
    let end = arrivals_end + TAIL_S * 1000;
    let is_calm = sc.dumb_v4 + sc.dumb_48s + sc.solving_v4 + sc.solving_48s == 0;

    let mut push = |heap: &mut BinaryHeap<_>, t: u64, idx: usize| {
        seq += 1;
        heap.push(Reverse((t, tie.below(1 << 30), seq, idx)));
    };
    for i in 0..RETURNING {
        push(&mut heap, start + rng.below(RETURNING_PAGE_EVERY_MS), i);
    }
    for i in 0..API_CLIENTS {
        actors.push(actor(Kind::Api, format!("192.0.2.{}", i + 1)));
        push(&mut heap, start + rng.below(API_EVERY_MS), actors.len() - 1);
    }
    actors.push(actor(Kind::Crawler, "198.51.100.1".into()));
    push(&mut heap, start, actors.len() - 1);

    // Newcomers: one fresh address each, alternating IPv4 and IPv6 (each in its own /48).
    let mut t = start;
    let mut n = 0usize;
    loop {
        t += 1 + rng.below(2000 / NEWCOMERS_PER_S);
        if t >= arrivals_end {
            break;
        }
        let addr = if n.is_multiple_of(2) {
            format!("172.{}.{}.{}", 16 + (n >> 16), (n >> 8) & 255, n & 255)
        } else {
            format!("2a01:{:x}:{:x}::1", 1 + (n >> 16), n & 0xffff)
        };
        let mut a = actor(Kind::Newcomer, addr);
        a.born_ms = t;
        actors.push(a);
        push(&mut heap, t, actors.len() - 1);
        n += 1;
    }

    // Bots: active only during the flood.
    let sc_n = |x: usize| x / scale as usize;
    let mut bots: Vec<(Kind, String)> = Vec::new();
    let dumb_kind = |i: usize| Kind::Dumb {
        browser: sc.all_claim_browser || i.is_multiple_of(2),
    };
    for i in 0..sc_n(sc.dumb_v4) {
        bots.push((
            dumb_kind(i),
            format!("10.{}.{}.{}", 1 + (i >> 16), (i >> 8) & 255, i & 255),
        ));
    }
    for k in 0..sc.dumb_48s {
        for j in 0..sc_n(sc.per_48) {
            bots.push((
                dumb_kind(j),
                format!("2001:db8:{:x}:{:x}::1", 0xd000 + k, j),
            ));
        }
    }
    for i in 0..sc_n(sc.solving_v4) {
        bots.push((
            Kind::Solving,
            format!("10.{}.{}.{}", 200 + (i >> 16), (i >> 8) & 255, i & 255),
        ));
    }
    for k in 0..sc.solving_48s {
        for j in 0..sc_n(sc.per_48) {
            bots.push((
                Kind::Solving,
                format!("2001:db8:{:x}:{:x}::1", 0x5000 + k, j),
            ));
        }
    }
    for (kind, addr) in bots {
        actors.push(actor(kind, addr));
        push(&mut heap, fs + rng.below(1000), actors.len() - 1);
    }

    let (win_lo, win_hi) = if is_calm { (start, end) } else { (fs, fe) };
    m.window_s = (win_hi - win_lo) / 1000;
    let secs = m.window_s as usize + 1;
    (m.sec_ch, m.sec_tiny, m.sec_js) = (vec![0; secs], vec![0; secs], vec![0; secs]);

    // Round S: newcomers without JavaScript, from their own seed.
    let mut rng_nojs = Lcg(SEED ^ 0x5EED);
    let mut t = start;
    let mut n = 0usize;
    loop {
        t += 1 + rng_nojs.below(2 * NOJS_EVERY_MS);
        if t >= arrivals_end {
            break;
        }
        let mut a = actor(Kind::NoJs, format!("172.30.{}.{}", n >> 8, n & 255));
        a.born_ms = t;
        actors.push(a);
        push(&mut heap, t, actors.len() - 1);
        n += 1;
    }
    let wall = Instant::now();
    let base_mode = s.flood_mode();
    let base_reserve = ShieldConfig::default().reserved_challenge;
    let mut sw = AutoSwitch {
        engaged: false,
        high_since: None,
        low_since: None,
    };
    let (mut next_tick, mut last_p, mut last_n) = (start + AUTO_WINDOW_MS, 0u64, 0u64);
    while let Some(Reverse((now, _, _, idx))) = heap.pop() {
        if now >= end {
            break;
        }
        while let (Some(mbit), true) = (auto_mbit, now >= next_tick) {
            let st = &s.stats;
            let p = st.new_client_shed + st.new_client_would_shed + st.reserved_challenge_issued;
            let flip = sw.observe(p - last_p, m.decisions - last_n, (next_tick - start) / 1000);
            (last_p, last_n) = (p, m.decisions);
            match flip {
                Some(true) => {
                    m.auto_on_s.push((next_tick.saturating_sub(fs)) / 1000);
                    s.set_flood_mode(clodfa_shield::FloodMode::Tiered);
                    s.set_reserved_challenge(reserve_for_bandwidth(mbit))
                        .unwrap();
                }
                Some(false) => {
                    s.set_flood_mode(base_mode);
                    s.set_reserved_challenge(base_reserve.clone()).unwrap();
                }
                None => {}
            }
            next_tick += AUTO_WINDOW_MS;
        }
        s.clock().t.set(now);
        let in_window = now >= win_lo && now < win_hi;
        let sec = (now.saturating_sub(win_lo) / 1000) as usize;
        let a = &mut actors[idx];
        let mut ask = |s: &mut Shield<FakeClock>,
                       browser: bool,
                       pass: &str,
                       ans: Option<&(String, String)>| {
            m.decisions += 1;
            let (tok, nonce) = ans.map_or(("", ""), |(t, n)| (t.as_str(), n.as_str()));
            let d = s.decide(&Request {
                addr: &a.addr,
                is_browser: browser,
                challenge_token: tok,
                nonce,
                pass_cookie: pass,
                ..Default::default()
            });
            if in_window {
                match d.action {
                    Action::Challenge => m.sec_ch[sec] += 1,
                    Action::Tiny503 => m.sec_tiny[sec] += 1,
                    _ => {}
                }
            }
            d
        };
        match a.kind {
            Kind::Returning => {
                let d = ask(&mut s, true, &a.pass, None);
                m.returning_sent += 1;
                m.returning_ok += reached_origin(d.action) as u64;
                for _ in 0..ASSETS_PER_PAGE {
                    let d = ask(&mut s, false, "", None);
                    m.returning_sent += 1;
                    m.returning_ok += reached_origin(d.action) as u64;
                }
                push(&mut heap, now + RETURNING_PAGE_EVERY_MS, idx);
            }
            Kind::Api | Kind::Crawler => {
                let d = ask(&mut s, false, "", None);
                let ok = reached_origin(d.action) as u64;
                if a.kind == Kind::Api {
                    m.api_sent += 1;
                    m.api_ok += ok;
                    push(&mut heap, now + API_EVERY_MS, idx);
                } else {
                    m.crawler_sent += 1;
                    m.crawler_ok += ok;
                    push(&mut heap, now + CRAWLER_EVERY_MS, idx);
                }
            }
            Kind::Newcomer => {
                let pending = a.pending.take();
                let d = ask(&mut s, true, "", pending.as_ref());
                if reached_origin(d.action) {
                    // Round S: "admitted" = a request reached the origin (same event as
                    // receiving the pass for modes that always challenge).
                    if let Some(p) = d.pass_token {
                        a.pass = p;
                    }
                    a.admitted_after_ms = Some(now - a.born_ms);
                } else if d.action == Action::Challenge {
                    if in_window {
                        m.challenges_window += 1;
                        m.sec_js[sec] += !a.got_script as u32;
                    }
                    a.got_script = true;
                    let tok = d.challenge_token.unwrap();
                    let nonce = solve(&tok).unwrap();
                    a.pending = Some((tok, nonce));
                    push(&mut heap, now + BROWSER_SOLVE_MS, idx);
                } else if a.tries < PATIENCE_MS.len() {
                    push(&mut heap, now + PATIENCE_MS[a.tries], idx);
                    a.tries += 1;
                } // else: gave up
            }
            Kind::NoJs => {
                let d = ask(&mut s, true, "", None);
                if reached_origin(d.action) {
                    a.admitted_after_ms = Some(now - a.born_ms);
                } else if a.tries < PATIENCE_MS.len() {
                    push(&mut heap, now + PATIENCE_MS[a.tries], idx);
                    a.tries += 1;
                }
            }
            Kind::Dumb { browser } => {
                let d = ask(&mut s, browser, "", None);
                m.bot_sent += 1;
                m.bot_origin += reached_origin(d.action) as u64;
                if d.action == Action::Challenge {
                    m.challenges_window += in_window as u64;
                    m.challenges_to_bots += 1;
                }
                if now + sc.dumb_every_ms < fe {
                    push(&mut heap, now + sc.dumb_every_ms, idx);
                }
            }
            Kind::Solving => {
                let pending = a.pending.take();
                let pass = std::mem::take(&mut a.pass);
                let d = ask(&mut s, true, &pass, pending.as_ref());
                a.pass = pass;
                m.bot_sent += 1;
                m.bot_origin += reached_origin(d.action) as u64;
                let mut next = now + SOLVING_EVERY_MS;
                if let Some(p) = d.pass_token {
                    a.pass = p;
                } else if d.action == Action::Challenge {
                    m.challenges_window += in_window as u64;
                    m.challenges_to_bots += 1;
                    if in_window {
                        m.sec_js[sec] += !a.got_script as u32;
                    }
                    a.got_script = true;
                    let tok = d.challenge_token.unwrap();
                    let nonce = solve(&tok).unwrap();
                    a.pending = Some((tok, nonce));
                    a.pass.clear();
                    next = now + BOT_SOLVE_MS;
                }
                if next < fe {
                    push(&mut heap, next, idx);
                }
            }
        }
    }
    let wall_s = wall.elapsed().as_secs_f64();

    let (mut flood_t, mut after_t) = (Vec::new(), Vec::new());
    for a in actors.iter().filter(|a| a.kind == Kind::Newcomer) {
        let during = is_calm || (a.born_ms >= fs && a.born_ms < fe);
        let after = !is_calm && a.born_ms >= fe;
        if during {
            m.new_flood += 1;
            if let Some(t) = a.admitted_after_ms {
                m.new_flood_in += 1;
                flood_t.push(t);
            }
        } else if after {
            m.new_after += 1;
            if let Some(t) = a.admitted_after_ms {
                m.new_after_in += 1;
                after_t.push(t);
            }
        }
    }
    for a in actors.iter().filter(|a| a.kind == Kind::NoJs) {
        m.nojs += 1;
        m.nojs_ok += a.admitted_after_ms.is_some() as u64;
    }
    m.new_flood_median_ms = median(&mut flood_t);
    m.new_after_median_ms = median(&mut after_t);
    m.trust_records = s.trust.len();
    m.group_entries = s.group_table_sizes().iter().sum();
    m.shed = s.stats.new_client_shed;
    m.group_limited = s.stats.group_limited;
    (m, wall_s)
}

fn run(sc: &Scenario, cfg: ShieldConfig, scale: u64) -> (Metrics, f64) {
    run_auto(sc, cfg, scale, None)
}

// ------------------------------------------------------------------ pre-registered scoring

fn pct(ok: u64, of: u64) -> f64 {
    if of == 0 {
        100.0
    } else {
        100.0 * ok as f64 / of as f64
    }
}

fn time_score(median_ms: Option<u64>) -> f64 {
    match median_ms {
        None => 0.0,
        Some(ms) => (100.0 * (60_000.0 - ms as f64) / 57_000.0).clamp(0.0, 100.0),
    }
}

struct Scores {
    n: f64,
    t: f64,
    r: f64,
    a: f64,
    o: f64,
    #[allow(dead_code)] // round 3 cost metric, replaced by bytes in round S
    c: f64,
    total: f64,
}

fn score(sc: &Scenario, m: &Metrics) -> Scores {
    let (mut n, mut t) = (
        pct(m.new_flood_in, m.new_flood),
        time_score(m.new_flood_median_ms),
    );
    if sc.recovery_s > 0 && m.new_after > 0 {
        n = (n + pct(m.new_after_in, m.new_after)) / 2.0;
        t = (t + time_score(m.new_after_median_ms)) / 2.0;
    }
    let r = pct(m.returning_ok, m.returning_sent);
    let a = pct(m.api_ok + m.crawler_ok, m.api_sent + m.crawler_sent);
    let o = if m.bot_sent == 0 {
        100.0
    } else {
        100.0 - pct(m.bot_origin, m.bot_sent)
    };
    let per_s = m.challenges_window as f64 / m.window_s.max(1) as f64;
    let c = (100.0 * (1000.0 - per_s) / 950.0).clamp(0.0, 100.0);
    let total = (40.0 * n + 10.0 * t + 15.0 * r + 10.0 * a + 20.0 * o + 5.0 * c) / 100.0;
    Scores {
        n,
        t,
        r,
        a,
        o,
        c,
        total,
    }
}

fn bot_origin_per_s(m: &Metrics) -> f64 {
    m.bot_origin as f64 / m.window_s.max(1) as f64
}

// ------------------------------------------------------------------ tests

fn mini(id: &str) -> Scenario {
    scenarios().into_iter().find(|s| s.id == id).unwrap()
}

/// Harness self-check: no attack means everybody is served, in any mode this build supports.
#[test]
fn calm_serves_everyone() {
    for mode in [
        Mode::Shed,
        Mode::Tiered(Reserve::Shipped),
        Mode::Tiered(Reserve::SizedForLink(LINK_SMALL_MBIT)),
        Mode::Auto,
        Mode::NoBudget,
    ] {
        let Some(cfg) = configure(mode) else { continue };
        let (m, _) = run(&mini("calm"), cfg, 5);
        assert_eq!(m.new_flood_in, m.new_flood, "{mode:?}: newcomers");
        assert!(m.new_flood > 250);
        assert_eq!(m.new_flood_median_ms, Some(BROWSER_SOLVE_MS));
        assert_eq!(m.returning_ok, m.returning_sent, "{mode:?}: returning");
        assert_eq!(
            m.api_ok + m.crawler_ok,
            m.api_sent + m.crawler_sent,
            "{mode:?}: api"
        );
        assert!(score(&mini("calm"), &m).total > 99.0);
    }
}

/// Harness self-check: same seed, same numbers (tokens are random, outcomes must not be).
#[test]
fn runs_are_deterministic() {
    let sc = mini("mixed");
    let a = run(&sc, configure(Mode::Shed).unwrap(), 10).0;
    let b = run(&sc, configure(Mode::Shed).unwrap(), 10).0;
    assert_eq!(a, b);
    assert!(a.bot_sent > 100_000 && a.new_flood > 200);
}

/// Harness self-check: the benchmark can tell two behaviours apart (budget on vs off).
#[test]
fn harness_discriminates_budget_on_from_off() {
    let sc = mini("dumb");
    let shed = run(&sc, configure(Mode::Shed).unwrap(), 10).0;
    let none = run(&sc, configure(Mode::NoBudget).unwrap(), 10).0;
    assert!(
        none.bot_origin > shed.bot_origin,
        "budget must protect the origin"
    );
    assert!(none.new_flood_in >= shed.new_flood_in);
}

// ------------------------------------------------------------------ round S: bytes and scoring

/// (mean, peak second) of the shield's own bytes per second during the flood window.
fn bytes_out(m: &Metrics, sz: Sizes) -> (f64, f64) {
    let tiny = tiny_503().len() as u64;
    let per_sec = |i: usize| {
        m.sec_ch[i] as u64 * sz.page + m.sec_js[i] as u64 * sz.script + m.sec_tiny[i] as u64 * tiny
    };
    let n = m.window_s.max(1) as usize;
    let all: Vec<u64> = (0..m.sec_ch.len()).map(per_sec).collect();
    (
        all.iter().sum::<u64>() as f64 / n as f64,
        all.iter().copied().max().unwrap_or(0) as f64,
    )
}

/// Share of a link (in percent) used by `bytes_per_s`.
fn link_pct(bytes_per_s: f64, mbit: f64) -> f64 {
    100.0 * bytes_per_s / (mbit * 125_000.0)
}

/// Rule S.3. Returns (total, N, J, B).
fn score_s(sc: &Scenario, m: &Metrics) -> (f64, f64, f64, f64) {
    let old = score(sc, m);
    let j = pct(m.nojs_ok, m.nojs);
    let share = link_pct(bytes_out(m, AFTER).0, LINK_SMALL_MBIT);
    let b = (100.0 * (50.0 - share) / 45.0).clamp(0.0, 100.0);
    let total = (40.0 * old.n
        + 5.0 * old.t
        + 5.0 * j
        + 15.0 * old.r
        + 10.0 * old.a
        + 20.0 * old.o
        + 5.0 * b)
        / 100.0;
    (total, old.n, j, b)
}

/// Harness self-check: byte accounting adds up, and the x10 scenario runs.
#[test]
fn bytes_are_accounted() {
    let sc = mini("polite-adaptive-x10");
    let (m, _) = run(&sc, configure(Mode::Shed).unwrap(), 10);
    let (mean_before, peak_before) = bytes_out(&m, BEFORE);
    let (mean_after, _) = bytes_out(&m, AFTER);
    let ch: u64 = m.sec_ch.iter().map(|&x| x as u64).sum();
    let tiny: u64 = m.sec_tiny.iter().map(|&x| x as u64).sum();
    assert!(
        ch > 0 && tiny > 100_000,
        "{ch} challenges, {tiny} tiny pages"
    );
    let expect = (ch * BEFORE.page + tiny * tiny_503().len() as u64) as f64 / m.window_s as f64;
    assert!((mean_before - expect).abs() < 1.0);
    assert!(peak_before >= mean_before && mean_after < mean_before);
    assert!(m.nojs > 0);
}

struct Row {
    label: &'static str,
    mode: Mode,
    /// Link the H1 constraint is checked against for this row.
    link_mbit: f64,
    /// Candidates run every scenario; sweep rows only the polite ones.
    full: bool,
}

#[test]
#[ignore = "benchmark: cargo test --release --test flood_modes -- --ignored --nocapture"]
fn flood_mode_benchmark() {
    let rows = [
        Row {
            label: "Shed",
            mode: Mode::Shed,
            link_mbit: LINK_SMALL_MBIT,
            full: true,
        },
        Row {
            label: "Tiered-sized 100M",
            mode: Mode::Tiered(Reserve::SizedForLink(LINK_SMALL_MBIT)),
            link_mbit: LINK_SMALL_MBIT,
            full: true,
        },
        Row {
            label: "Auto",
            mode: Mode::Auto,
            link_mbit: LINK_SMALL_MBIT,
            full: true,
        },
        Row {
            label: "Tiered-sized 1G",
            mode: Mode::Tiered(Reserve::SizedForLink(LINK_BIG_MBIT)),
            link_mbit: LINK_BIG_MBIT,
            full: true,
        },
        Row {
            label: "sweep: Tiered 50 (shipped)",
            mode: Mode::Tiered(Reserve::Shipped),
            link_mbit: LINK_SMALL_MBIT,
            full: false,
        },
        Row {
            label: "sweep: Tiered, knob at half the link",
            mode: Mode::Tiered(Reserve::SizedForLink(LINK_SMALL_MBIT / 2.0)),
            link_mbit: LINK_SMALL_MBIT,
            full: false,
        },
        Row {
            label: "sweep: Tiered 2000",
            mode: Mode::Tiered(Reserve::PerSecond(2000.0)),
            link_mbit: LINK_SMALL_MBIT,
            full: false,
        },
        Row {
            label: "sweep: Tiered 20000",
            mode: Mode::Tiered(Reserve::PerSecond(20000.0)),
            link_mbit: LINK_SMALL_MBIT,
            full: false,
        },
        Row {
            label: "sweep: Tiered unbounded",
            mode: Mode::Tiered(Reserve::Unbounded),
            link_mbit: LINK_SMALL_MBIT,
            full: false,
        },
        Row {
            label: "control: no budget",
            mode: Mode::NoBudget,
            link_mbit: LINK_SMALL_MBIT,
            full: false,
        },
    ];
    let all = scenarios();
    let weight_sum: f64 = all.iter().map(|s| s.weight).sum();
    println!("\nSizes: before = page {} B inline; after = page {} B + script {} B cached (measured); tiny 503 = {} B", BEFORE.page, AFTER.page, AFTER.script, tiny_503().len());
    println!("\n| scenario | config | N js new in % | J no-JS % | R % | A % | bot origin req/s | challenges/s | out before: mean % of link | out after: mean / peak % of link | score S |");
    println!("|---|---|---|---|---|---|---|---|---|---|---|");
    // per row: overall, per-scenario origin req/s, calm score, H1 ok
    let mut overall = vec![None::<f64>; rows.len()];
    let mut origin = vec![vec![0.0f64; all.len()]; rows.len()];
    let mut calm = vec![0.0f64; rows.len()];
    let mut h1 = vec![true; rows.len()];
    // Shed's mean and peak link share per scenario (row 0), for the relative part of H1.
    let mut shed_share = vec![(0.0f64, 0.0f64); all.len()];
    for (ri, row) in rows.iter().enumerate() {
        if configure(row.mode).is_none() {
            println!(
                "| all | {} | not available in this build (see configure()) | | | | | | | | |",
                row.label
            );
            continue;
        }
        let mut sum = 0.0;
        for (si, sc) in all.iter().enumerate() {
            if !row.full && !sc.id.starts_with("polite") {
                continue;
            }
            let auto = (row.mode == Mode::Auto).then_some(row.link_mbit);
            let (m, _) = run_auto(sc, configure(row.mode).unwrap(), 1, auto);
            if !m.auto_on_s.is_empty() {
                println!(
                    "NOTE {}: auto engaged {:?} s after the flood started",
                    sc.id, m.auto_on_s
                );
            }
            let (total, n, j, _) = score_s(sc, &m);
            let (mb, _) = bytes_out(&m, BEFORE);
            let (ma, pa) = bytes_out(&m, AFTER);
            let (mean_pct, peak_pct) = (link_pct(ma, row.link_mbit), link_pct(pa, row.link_mbit));
            if ri == 0 {
                shed_share[si] = (mean_pct, peak_pct);
                if mean_pct > 100.0 {
                    println!("NOTE {}: Shed alone needs {:.0}% of the link; this flood needs block_mode: drop or filtering upstream", sc.id, mean_pct);
                }
            } else if row.full {
                // Rule S.7 item 3. For the 1 Gbit row, Shed's share is rescaled to that link.
                let k = LINK_SMALL_MBIT / row.link_mbit;
                let (sm, sp) = (shed_share[si].0 * k, shed_share[si].1 * k);
                if (mean_pct > 50.0 && mean_pct > sm + 10.0)
                    || (peak_pct > 80.0 && peak_pct > sp + 10.0)
                {
                    h1[ri] = false;
                }
            }
            origin[ri][si] = bot_origin_per_s(&m);
            if sc.id == "calm" {
                calm[ri] = total;
            }
            sum += sc.weight * total;
            println!(
                "| {} | {} | {:.1} | {:.1} | {:.1} | {:.1} | {:.0} | {:.0} | {:.1} | {:.1} / {:.1} | {:.1} |",
                sc.id, row.label, n, j, pct(m.returning_ok, m.returning_sent),
                pct(m.api_ok + m.crawler_ok, m.api_sent + m.crawler_sent), origin[ri][si],
                m.sec_ch.iter().map(|&x| x as u64).sum::<u64>() as f64 / m.window_s as f64,
                link_pct(mb, row.link_mbit), mean_pct, peak_pct, total
            );
        }
        if row.full {
            overall[ri] = Some(sum / weight_sum);
        }
    }

    // ---- rule S.4, applied mechanically (rows 0, 1, 2 are the candidates on the small link)
    println!();
    let shed = overall[0].expect("Shed always runs");
    let best_calm = (0..3)
        .filter(|&i| overall[i].is_some())
        .map(|i| calm[i])
        .fold(0.0, f64::max);
    let mut eligible = Vec::new();
    for i in 0..4 {
        let Some(o) = overall[i] else {
            println!("{}: not available", rows[i].label);
            continue;
        };
        let h2 = (0..all.len())
            .all(|s| origin[i][s] <= origin[0][s] * 1.10 || origin[i][s] <= origin[0][s] + 50.0);
        let h3 = i == 3 || calm[i] >= best_calm - 1.0;
        println!(
            "{}: overall {:.2} ({:+.2} vs Shed) | H1 bandwidth {} | H2 origin {} | H3 calm {}",
            rows[i].label,
            o,
            o - shed,
            if h1[i] { "ok" } else { "BROKEN" },
            if h2 { "ok" } else { "BROKEN" },
            if h3 { "ok" } else { "BROKEN" }
        );
        if i < 3 && h1[i] && h2 && h3 {
            eligible.push(i);
        }
    }
    let challengers: Vec<usize> = eligible
        .iter()
        .copied()
        .filter(|&i| i != 0 && overall[i].unwrap() >= shed + 3.0)
        .collect();
    let verdict = match challengers.as_slice() {
        [] => 0,
        [one] => *one,
        _ => {
            let (t, a) = (overall[1].unwrap(), overall[2].unwrap());
            if a > t + 1.0 {
                2
            } else {
                1
            }
        }
    };
    if !eligible.contains(&0) {
        println!("NOTE: Shed itself breaks a hard constraint; see the rows above.");
    }
    println!(
        "VERDICT (rule S.4, 100 Mbit): default = {}",
        rows[verdict].label
    );
}
