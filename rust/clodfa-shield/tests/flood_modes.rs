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
use clodfa_shield::{Action, Request, Shield, ShieldConfig};
use std::cmp::Reverse;
use std::collections::BinaryHeap;
use std::time::Instant;

// ------------------------------------------------------------------ the one place modes are set

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mode {
    Shed,
    Tiered,
    /// Control, not a candidate: the new-client budget switched off. Shows what the budget buys.
    NoBudget,
}

/// The ONLY function that knows how a mode maps to a `ShieldConfig`.
/// `None` = this build of the shield cannot do that mode yet (the run is skipped and reported).
fn configure(mode: Mode) -> Option<ShieldConfig> {
    let mut cfg = ShieldConfig {
        difficulty: 4, // fast puzzles; solve time is modelled as a delay (see the rule file)
        ..Default::default()
    };
    match mode {
        Mode::Shed => {} // today's behaviour: every new client gets the tiny 503
        // TODO(after merge of FloodMode): replace the next line with
        //     Mode::Shed => cfg.flood_mode = clodfa_shield::FloodMode::Shed,
        //     Mode::Tiered => cfg.flood_mode = clodfa_shield::FloodMode::Tiered,
        // and keep `reserved_challenge` at its shipped default (do not tune it here).
        Mode::Tiered => return None,
        Mode::NoBudget => cfg.hierarchy.new_clients = None,
    }
    Some(cfg)
}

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
    Returning,
    Api,
    Crawler,
    Dumb { browser: bool },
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
fn run(sc: &Scenario, cfg: ShieldConfig, scale: u64) -> (Metrics, f64) {
    let t0 = 1000 * DAY;
    let clock = FakeClock::default();
    clock.t.set(t0);
    let mut s = Shield::new(cfg, clock);
    let mut rng = Lcg(SEED);
    let mut actors: Vec<Actor> = Vec::new();
    let mut heap: BinaryHeap<Reverse<(u64, u64, usize)>> = BinaryHeap::new();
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
        heap.push(Reverse((t, seq, idx)));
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
    let wall = Instant::now();
    while let Some(Reverse((now, _, idx))) = heap.pop() {
        if now >= end {
            break;
        }
        s.clock().t.set(now);
        let in_window = now >= win_lo && now < win_hi;
        let a = &mut actors[idx];
        let mut ask = |s: &mut Shield<FakeClock>,
                       browser: bool,
                       pass: &str,
                       ans: Option<&(String, String)>| {
            m.decisions += 1;
            let (tok, nonce) = ans.map_or(("", ""), |(t, n)| (t.as_str(), n.as_str()));
            s.decide(&Request {
                addr: &a.addr,
                is_browser: browser,
                challenge_token: tok,
                nonce,
                pass_cookie: pass,
                ..Default::default()
            })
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
                if let Some(p) = d.pass_token {
                    a.pass = p;
                    a.admitted_after_ms = Some(now - a.born_ms);
                } else if d.action == Action::Challenge {
                    if in_window {
                        m.challenges_window += 1;
                    }
                    let tok = d.challenge_token.unwrap();
                    let nonce = solve(&tok).unwrap();
                    a.pending = Some((tok, nonce));
                    push(&mut heap, now + BROWSER_SOLVE_MS, idx);
                } else if a.tries < PATIENCE_MS.len() {
                    push(&mut heap, now + PATIENCE_MS[a.tries], idx);
                    a.tries += 1;
                } // else: gave up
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
    m.new_flood_median_ms = median(&mut flood_t);
    m.new_after_median_ms = median(&mut after_t);
    m.trust_records = s.trust.len();
    m.group_entries = s.group_table_sizes().iter().sum();
    m.shed = s.stats.new_client_shed;
    m.group_limited = s.stats.group_limited;
    (m, wall_s)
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
    for mode in [Mode::Shed, Mode::Tiered, Mode::NoBudget] {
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

#[test]
#[ignore = "benchmark: cargo test --release --test flood_modes -- --ignored --nocapture"]
fn flood_mode_benchmark() {
    let modes = [Mode::Shed, Mode::Tiered, Mode::NoBudget];
    let mut overall = [0.0f64; 3];
    let mut overall_orig = [0.0f64; 3];
    let mut weight_orig = 0.0;
    let mut ran = [true; 3];
    let mut weight_sum = 0.0;
    let mut rule2_ok = true;
    let mut detail = String::new();
    println!("\n| scenario | mode | N new in % | median s | after-flood in % | R ret % | A api % | crawler % | bot origin req/s | O % | challenges/s (to bots) | score |");
    println!("|---|---|---|---|---|---|---|---|---|---|---|---|");
    for sc in scenarios() {
        weight_sum += sc.weight;
        if !sc.amended {
            weight_orig += sc.weight;
        }
        let mut origin = [0.0f64; 3];
        for (i, mode) in modes.iter().enumerate() {
            let Some(cfg) = configure(*mode) else {
                ran[i] = false;
                continue;
            };
            let (m, wall) = run(&sc, cfg, 1);
            let s = score(&sc, &m);
            overall[i] += sc.weight * s.total;
            if !sc.amended {
                overall_orig[i] += sc.weight * s.total;
            }
            origin[i] = bot_origin_per_s(&m);
            let med = m
                .new_flood_median_ms
                .map_or("-".into(), |x| format!("{:.1}", x as f64 / 1000.0));
            let after = if m.new_after > 0 {
                format!("{:.1}", pct(m.new_after_in, m.new_after))
            } else {
                "-".into()
            };
            println!(
                "| {} | {:?} | {:.1} | {} | {} | {:.1} | {:.1} | {:.1} | {:.0} | {:.1} | {:.0} ({:.0}) | {:.1} |",
                sc.id, mode, pct(m.new_flood_in, m.new_flood), med, after, s.r,
                pct(m.api_ok, m.api_sent), pct(m.crawler_ok, m.crawler_sent), origin[i], s.o,
                m.challenges_window as f64 / m.window_s as f64,
                m.challenges_to_bots as f64 / m.window_s as f64, s.total
            );
            detail += &format!(
                "{} {:?}: N={:.1} T={:.1} R={:.1} A={:.1} O={:.1} C={:.1} | {} decisions, {:.2} M decisions/s wall, trust records {}, group entries {}, shed {}, group-limited {}\n",
                sc.id, mode, s.n, s.t, s.r, s.a, s.o, s.c, m.decisions,
                m.decisions as f64 / wall / 1e6, m.trust_records, m.group_entries, m.shed, m.group_limited
            );
        }
        if ran[0] && ran[1] && origin[1] > origin[0] * 1.10 && origin[1] > origin[0] + 50.0 {
            rule2_ok = false;
        }
    }
    println!("\n{detail}");
    for (i, mode) in modes.iter().enumerate() {
        if ran[i] {
            println!(
                "OVERALL {:?}: original six scenarios {:.2} | with the amendment {:.2}",
                mode,
                overall_orig[i] / weight_orig,
                overall[i] / weight_sum
            );
        } else {
            println!(
                "OVERALL {:?}: not available in this build (see configure())",
                mode
            );
        }
    }
    if ran[0] && ran[1] {
        let diff = (overall[1] - overall[0]) / weight_sum;
        let diff_orig = (overall_orig[1] - overall_orig[0]) / weight_orig;
        println!(
            "Tiered minus Shed = {diff_orig:+.2} points (original six), {diff:+.2} (amended); rule 2 (origin protection) {}. Rules 3 and 4: read the calm and adaptive rows.",
            if rule2_ok { "holds" } else { "FAILS" }
        );
    }
}
