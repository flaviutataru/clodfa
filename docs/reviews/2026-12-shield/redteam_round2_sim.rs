//! Round 2: attacks on the shield-state branch (hierarchy + new-client budget).
mod redteam_common;
use redteam_common::*;
use clodfa_shield::clock::SECOND;
use clodfa_shield::{Action, ShieldConfig};

/// 60 IPv4 bots at 10 req/s each (inside their own limit, no puzzle) drain the global budget.
#[test]
fn new_client_budget_starvation() {
    let mut s = shield(sim_cfg());
    let bots: Vec<String> = (0..60).map(|i| format!("10.50.0.{i}")).collect();
    let t0 = now(&s);
    let (mut bot_ok, mut bot_sent) = (0u64, 0u64);
    let (mut vis_ok, mut vis) = (0u64, 0u64);
    let (mut api_ok, mut api) = (0u64, 0u64);
    for tick in 0..600u64 {
        set(&s, t0 + tick * 100);
        for b in &bots {
            bot_sent += 1;
            bot_ok += passed(&bot(&mut s, b)) as u64;
        }
        // one brand-new real visitor and one honest API client per tick, arriving mid-tick
        set(&s, t0 + tick * 100 + 50);
        vis += 1;
        let a = format!("172.16.{}.{}", tick >> 8, tick & 255);
        vis_ok += (browser(&mut s, &a, "").action == Action::Challenge) as u64;
        api += 1;
        let a = format!("172.17.{}.{}", tick >> 8, tick & 255);
        api_ok += passed(&bot(&mut s, &a)) as u64;
    }
    println!("60 bots x 10 req/s, 60 s: bots passed {bot_ok}/{bot_sent}; new visitors offered a puzzle {vis_ok}/{vis}; new API clients served {api_ok}/{api}; shed={}", s.stats.new_client_shed);
}

/// Farm many /64s of ONE /48 to High, then strike: group limits are skipped for High.
#[test]
fn high_trust_skips_group_limits() {
    let mut s = shield(sim_cfg());
    let keys: Vec<String> = (0..1024).map(|i| format!("2001:db8:cccc:{i:x}::1")).collect();
    for _day in 0..5 {
        let t = now(&s);
        for (i, a) in keys.iter().enumerate() {
            set(&s, t + i as u64 * 20); // 50 keys/s: far below every budget
            let pass = get_pass(&mut s, a);
            for _ in 0..3 { browser(&mut s, a, &pass); }
        }
        set(&s, t + clodfa_shield::clock::DAY);
    }
    let t0 = now(&s);
    let (mut sent, mut ok, mut direct) = (0u64, 0u64, 0u64);
    for tick in 0..200u64 { // 5 s at 40 req/s per key
        set(&s, t0 + tick * 25);
        for a in &keys {
            sent += 1;
            let d = bot(&mut s, a);
            ok += passed(&d) as u64;
            direct += (d.action == Action::Direct) as u64;
        }
    }
    println!("1024 farmed /64s of one /48, 5 s: {ok}/{sent} passed ({} req/s, {direct} via fast lane); /48 budget is 400 req/s; group_limited={}", ok / 5, s.stats.group_limited);
}

/// Eviction of trust and bans by a solving flood, paced under every budget.
#[test]
fn eviction_paced() {
    let cap = 1000;
    let mut s = shield(ShieldConfig { max_tracked: cap, ..sim_cfg() });
    let loyal = "10.11.0.1".to_string();
    farm_high(&mut s, std::slice::from_ref(&loyal));
    let bad = "10.11.0.2";
    for _ in 0..3 { for _ in 0..60 { bot(&mut s, bad); } advance_ms(&s, 11 * SECOND); }
    assert_eq!(bot(&mut s, bad).reason, "banned");
    let t = now(&s);
    for i in 0..=cap {
        set(&s, t + i as u64 * 10); // 100 new /64s per second from one /48
        get_pass(&mut s, &format!("2001:db8:bbbb:{i:x}::1"));
    }
    let (l, b) = (bot(&mut s, &loyal), bot(&mut s, bad));
    println!("paced solving flood ({} s): loyal -> {:?} ({}), banned -> {:?} ({})", (now(&s) - t) / 1000, l.action, l.reason, b.action, b.reason);
}

/// Fair interleaving: `n` IPv4 bots at 10 req/s spread evenly in time, real newcomers at random times.
fn starve(n: u64, solved: bool) -> String {
    let mut s = shield(sim_cfg());
    let bots: Vec<String> = (0..n).map(|i| format!("10.{}.{}.{}", 50 + (i >> 16), (i >> 8) & 255, i & 255)).collect();
    let mut passes = vec![String::new(); n as usize];
    if solved {
        for (i, b) in bots.iter().enumerate() { advance_ms(&s, 10); passes[i] = get_pass(&mut s, b); }
        advance_ms(&s, 60_000);
    }
    let t0 = now(&s);
    let mut rng = Lcg(7);
    let secs = 20u64;
    let total = n * 10 * secs;
    let (mut bot_ok, mut vis_ok, mut vis, mut api_ok) = (0u64, 0u64, 0u64, 0u64);
    let mut next_vis = 0u64;
    for i in 0..total {
        let ms = i * secs * 1000 / total;
        set(&s, t0 + ms);
        let b = (i % n) as usize;
        bot_ok += passed(&bot(&mut s, &bots[b])) as u64;
        if ms >= next_vis {
            next_vis = ms + 20 + rng.below(60);
            vis += 1;
            let a = format!("172.16.{}.{}", vis >> 8, vis & 255);
            vis_ok += (browser(&mut s, &a, "").action == Action::Challenge) as u64;
            let a = format!("172.20.{}.{}", vis >> 8, vis & 255);
            api_ok += passed(&bot(&mut s, &a)) as u64;
        }
    }
    format!("{n} bots x 10 req/s (solved one puzzle each: {solved}): {} bot req/s reach the origin; newcomers offered a puzzle {vis_ok}/{vis}; new API clients served {api_ok}/{vis}", bot_ok / secs)
}

#[test]
fn new_client_budget_fair() {
    for (n, solved) in [(100, false), (1000, false), (5000, false), (5000, true)] {
        println!("{}", starve(n, solved));
    }
}
