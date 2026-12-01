//! The shield decision pipeline, cheapest checks first (early exit):
//!
//! 1. invalid address        -> Block
//! 2. banned                 -> Block; then search-engine crawlers (`Request::crawler`, set
//!    by the caller from `crawler.rs`): Verified -> own rate bucket (4x the client rate),
//!    then Scrub; no challenge, no group limits, no strike or ban, never earns trust.
//!    Pending (claim being checked) -> an unverified non-browser on the new-client budget and
//!    the normal per-client and group limits, but no strike, ban or challenge while pending.
//! 3. rate limit per client (/64 or IPv4 address; higher for higher trust, never unlimited)
//!    -> Block + strike (one per burst)
//! 4. rate limits per group (IPv6 /56 and /48, optionally IPv4 /24; High trust skips these and
//!    keeps its own limit) -> Block, no strike (the group is throttled, nobody is banned for
//!    a neighbour's traffic)
//! 5. High trust and the trust breaker closed -> Direct (fast lane)
//! 6. browser: valid pass -> Scrub (+trust); solved challenge -> Scrub (+trust, new pass);
//!    otherwise -> Challenge
//! 7. non-browser -> Scrub (never earns trust here)
//!
//! In steps 6 and 7, a client with no trust record ("brand new") first draws from the global
//! new-client budget; when it is empty the request gets the tiny 503 instead of a challenge or
//! a pass to the origin. Clients presenting a valid pass or a solved challenge are verified
//! before the budget is looked at, so people who did the work are never starved by a flood.
//!
//! Block = tiny "503 + Retry-After" page by default, or a silent drop.
//! The shield never sends traffic back at a source address.

use crate::breaker::{BreakerConfig, TrustBreaker};
use crate::challenge::Challenger;
use crate::clock::{Clock, SECOND};
use crate::key::ClientKey;
use crate::persist::{self, LoadOutcome, StateSnapshot};
use crate::ratelimit::{RateLimiter, TokenBucket};
use crate::trust::{Level, Standing, TrustConfig, TrustStore};
use lru::LruCache;
use std::num::NonZeroUsize;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    Direct,
    Scrub,
    Challenge,
    Tiny503,
    Drop,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Decision {
    pub action: Action,
    pub reason: &'static str,
    pub challenge_token: Option<String>,
    pub pass_token: Option<String>,
}

impl Decision {
    fn new(action: Action, reason: &'static str) -> Self {
        Self {
            action,
            reason,
            challenge_token: None,
            pass_token: None,
        }
    }
}

/// A rate limit for a group of clients sharing an address prefix.
#[derive(Debug, Clone, PartialEq)]
pub struct LevelLimit {
    /// Prefix length: 1..=63 for IPv6, 1..=31 for IPv4 (the /64 and the /32 are the base level).
    pub prefix: u8,
    pub rate_per_s: f64,
    pub burst: f64,
}

/// Budget shared by all clients that have no trust record yet.
#[derive(Debug, Clone, PartialEq)]
pub struct NewClientBudget {
    pub rate_per_s: f64,
    pub burst: f64,
}

/// Hierarchical limits (docs/PROJECT.md §21.2 item 2). A request must pass the client's own
/// limit and then every level here, finest first.
#[derive(Debug, Clone)]
pub struct HierarchyConfig {
    pub v6: Vec<LevelLimit>,
    pub v4: Vec<LevelLimit>,
    /// Cap on tracked groups per level (LRU).
    pub max_groups: usize,
    /// `None` disables the new-client budget.
    pub new_clients: Option<NewClientBudget>,
}

impl Default for HierarchyConfig {
    /// A /64 gets `rate_per_s`/`burst` (10/s, 40 by default). A /56 (a home or small office
    /// allocation) gets 10x that, a /48 (a site: 65,536 /64s) 40x. IPv4 /24 is off by default:
    /// a /24 can legitimately be a whole campus or a carrier NAT; turn it on per site.
    /// Brand-new clients share 500 requests/s (burst 1000) to the whole shield.
    fn default() -> Self {
        Self {
            v6: vec![
                LevelLimit {
                    prefix: 56,
                    rate_per_s: 100.0,
                    burst: 400.0,
                },
                LevelLimit {
                    prefix: 48,
                    rate_per_s: 400.0,
                    burst: 1600.0,
                },
            ],
            v4: vec![],
            max_groups: 200_000,
            new_clients: Some(NewClientBudget {
                rate_per_s: 500.0,
                burst: 1000.0,
            }),
        }
    }
}

impl HierarchyConfig {
    /// Plain-language check; `Shield::try_new` refuses a config that fails it.
    pub fn validate(&self) -> Result<(), String> {
        fn check(name: &str, max: u8, levels: &[LevelLimit]) -> Result<(), String> {
            let mut last = 0;
            for l in levels {
                if l.prefix == 0 || l.prefix > max {
                    return Err(format!(
                        "{name} level /{}: prefix must be between 1 and {max}",
                        l.prefix
                    ));
                }
                if l.prefix >= last && last != 0 {
                    return Err(format!(
                        "{name} levels must go from finest to coarsest (/{} after /{last})",
                        l.prefix
                    ));
                }
                last = l.prefix;
                if !(l.rate_per_s.is_finite() && l.rate_per_s > 0.0)
                    || !(l.burst.is_finite() && l.burst >= 1.0)
                {
                    return Err(format!(
                        "{name} level /{}: rate must be > 0 and burst >= 1",
                        l.prefix
                    ));
                }
            }
            Ok(())
        }
        check("IPv6", 63, &self.v6)?;
        check("IPv4", 31, &self.v4)?;
        if let Some(b) = &self.new_clients {
            if !(b.rate_per_s.is_finite() && b.rate_per_s > 0.0)
                || !(b.burst.is_finite() && b.burst >= 1.0)
            {
                return Err("new-client budget: rate must be > 0 and burst >= 1".into());
            }
        }
        Ok(())
    }
}

/// Counters for the operator (aggregates only).
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ShieldStats {
    pub group_limited: u64,
    pub new_client_shed: u64,
}

/// What `Shield::load_state` did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RestoreReport {
    NoFile,
    Restored {
        trust_records: usize,
    },
    /// Unusable file: the shield starts fresh; log `warning`.
    Fresh {
        warning: String,
    },
}

#[derive(Debug, Clone)]
pub struct ShieldConfig {
    pub rate_per_s: f64,
    pub burst: f64,
    pub strikes_before_ban: u32,
    pub strike_window_ms: u64,
    pub strike_cooldown_ms: u64,
    pub difficulty: u32,
    pub challenge_ttl_s: u64,
    pub pass_ttl_s: u64,
    pub block_with_tiny_503: bool,
    pub max_tracked: usize,
    pub secret: Option<[u8; 32]>,
    pub trust: TrustConfig,
    pub breaker: BreakerConfig,
    pub hierarchy: HierarchyConfig,
}

impl Default for ShieldConfig {
    fn default() -> Self {
        Self {
            rate_per_s: 10.0,
            burst: 40.0,
            strikes_before_ban: 3,
            strike_window_ms: 600 * SECOND,
            strike_cooldown_ms: 10 * SECOND,
            difficulty: 16,
            challenge_ttl_s: 120,
            pass_ttl_s: 86_400,
            block_with_tiny_503: true,
            max_tracked: 500_000,
            secret: None,
            trust: TrustConfig::default(),
            breaker: BreakerConfig::default(),
            hierarchy: HierarchyConfig::default(),
        }
    }
}

/// What the caller knows about a crawler claim (see `crawler::Status::crawler_status`).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum CrawlerStatus {
    /// Not a crawler claim, or a failed one (impostor): the normal path.
    #[default]
    None,
    /// The User-Agent claims a known crawler; verification is still running.
    Pending,
    /// Proven by published ranges or reverse DNS + forward confirm.
    Verified,
}

/// One incoming request, as seen by the shield.
#[derive(Debug, Default, Clone)]
pub struct Request<'a> {
    pub addr: &'a str,
    pub is_browser: bool,
    pub challenge_token: &'a str,
    pub nonce: &'a str,
    pub pass_cookie: &'a str,
    pub crawler: CrawlerStatus,
}

/// Verified crawlers get their own bucket at this multiple of the per-client rate and burst.
pub const CRAWLER_RATE_MULTIPLIER: f64 = 4.0;
const MAX_TRACKED_CRAWLERS: usize = 10_000;

struct Strikes {
    count: u32,
    window_start_ms: u64,
    last_ms: Option<u64>,
}

pub struct Shield<C: Clock> {
    cfg: ShieldConfig,
    clock: C,
    pub trust: TrustStore,
    limiter: RateLimiter,
    challenger: Challenger,
    breaker: TrustBreaker,
    strikes: LruCache<ClientKey, Strikes>,
    v6_levels: Vec<(u8, RateLimiter<u64>)>,
    v4_levels: Vec<(u8, RateLimiter<u64>)>,
    new_budget: Option<TokenBucket>,
    crawler_limiter: RateLimiter,
    pub stats: ShieldStats,
}

const TINY_BODY: &str = "<!doctype html><title>Busy</title>Busy, please retry shortly.";

/// The tiny block response: a few bytes, and search engines read it as "busy", not "gone".
pub fn tiny_503() -> String {
    format!(
        "HTTP/1.1 503 Service Unavailable\r\nRetry-After: 30\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        TINY_BODY.len(),
        TINY_BODY
    )
}

impl<C: Clock> Shield<C> {
    /// Panics on an invalid hierarchy config; use `try_new` to get the message instead.
    pub fn new(cfg: ShieldConfig, clock: C) -> Self {
        match Self::try_new(cfg, clock) {
            Ok(s) => s,
            Err(e) => panic!("invalid shield config: {e}"),
        }
    }

    pub fn try_new(cfg: ShieldConfig, clock: C) -> Result<Self, String> {
        cfg.hierarchy.validate()?;
        let groups = cfg.hierarchy.max_groups;
        let mk = |ls: &[LevelLimit]| -> Vec<(u8, RateLimiter<u64>)> {
            ls.iter()
                .map(|l| (l.prefix, RateLimiter::new(l.rate_per_s, l.burst, groups)))
                .collect()
        };
        let (v6_levels, v4_levels) = (mk(&cfg.hierarchy.v6), mk(&cfg.hierarchy.v4));
        let new_budget = cfg
            .hierarchy
            .new_clients
            .as_ref()
            .map(|b| TokenBucket::new(b.rate_per_s, b.burst));
        let cap = NonZeroUsize::new(cfg.max_tracked.max(1)).unwrap();
        Ok(Self {
            v6_levels,
            v4_levels,
            new_budget,
            crawler_limiter: RateLimiter::new(
                cfg.rate_per_s * CRAWLER_RATE_MULTIPLIER,
                cfg.burst * CRAWLER_RATE_MULTIPLIER,
                MAX_TRACKED_CRAWLERS.min(cfg.max_tracked.max(1)),
            ),
            stats: ShieldStats::default(),
            trust: TrustStore::new(TrustConfig {
                max_records: cfg.max_tracked,
                ..cfg.trust.clone()
            }),
            limiter: RateLimiter::new(cfg.rate_per_s, cfg.burst, cfg.max_tracked),
            challenger: Challenger::new(
                cfg.secret,
                cfg.difficulty,
                cfg.challenge_ttl_s,
                cfg.max_tracked,
            ),
            breaker: TrustBreaker::new(cfg.breaker.clone()),
            strikes: LruCache::new(cap),
            cfg,
            clock,
        })
    }

    /// The shield's clock (tests move a FakeClock through this).
    pub fn clock(&self) -> &C {
        &self.clock
    }

    fn block(&self, reason: &'static str) -> Decision {
        Decision::new(
            if self.cfg.block_with_tiny_503 {
                Action::Tiny503
            } else {
                Action::Drop
            },
            reason,
        )
    }

    pub fn decide(&mut self, req: &Request) -> Decision {
        let now = self.clock.now_ms();
        let now_s = now / 1000;

        let Ok(key) = ClientKey::parse(req.addr) else {
            return self.block("invalid client address");
        };

        let is_new = !self.trust.contains(key);
        let level = match self.trust.standing(key, now) {
            Standing::Banned => return self.block("banned"),
            Standing::Trusted(l) => l,
        };

        match req.crawler {
            CrawlerStatus::Verified => {
                // No strike: a real crawler is never banned by mistake; it is only slowed.
                if !self.crawler_limiter.allow(key, now, 1.0) {
                    return self.block("verified crawler rate limited");
                }
                return Decision::new(Action::Scrub, "verified crawler");
            }
            CrawlerStatus::Pending => {
                if !self.limiter.allow(key, now, 1.0) {
                    return self.block("rate limited (crawler claim pending)");
                }
                if !self.groups_allow(key, now, 1.0) {
                    self.stats.group_limited += 1;
                    return self.block("group rate limited");
                }
                if !self.new_client_allowed(now) {
                    return self.block("too many new clients");
                }
                return Decision::new(Action::Scrub, "crawler claim pending");
            }
            CrawlerStatus::None => {}
        }

        let multiplier = match level {
            Level::High => 4.0,
            Level::Medium => 2.0,
            _ => 1.0,
        };
        if !self.limiter.allow(key, now, multiplier) {
            return self.strike(key, now);
        }

        if level != Level::High && !self.groups_allow(key, now, multiplier) {
            self.stats.group_limited += 1;
            return self.block("group rate limited");
        }

        if level == Level::High && self.breaker.record_trusted(now) {
            return Decision::new(Action::Direct, "trusted");
        }

        if req.is_browser {
            if !req.pass_cookie.is_empty()
                && self.challenger.verify_pass(key, req.pass_cookie, now_s)
            {
                self.trust.reward(key, now);
                return Decision::new(Action::Scrub, "valid pass");
            }
            if !req.challenge_token.is_empty()
                && self
                    .challenger
                    .verify(key, req.challenge_token, req.nonce, now_s)
            {
                self.trust.reward(key, now);
                let mut d = Decision::new(Action::Scrub, "challenge solved");
                d.pass_token = Some(self.challenger.issue_pass(key, now_s, self.cfg.pass_ttl_s));
                return d;
            }
            if is_new && !self.new_client_allowed(now) {
                return self.block("too many new clients");
            }
            let mut d = Decision::new(Action::Challenge, "first contact");
            d.challenge_token = Some(self.challenger.issue(key, now_s));
            return d;
        }

        if is_new && !self.new_client_allowed(now) {
            return self.block("too many new clients");
        }
        Decision::new(Action::Scrub, "unverified client")
    }

    /// Finest level first; every level must allow. A request refused at one level does not
    /// use up the coarser levels' budget.
    fn groups_allow(&mut self, key: ClientKey, now: u64, multiplier: f64) -> bool {
        let levels = match key {
            ClientKey::V4(_) => &mut self.v4_levels,
            ClientKey::V6Prefix(_) => &mut self.v6_levels,
        };
        for (prefix, limiter) in levels.iter_mut() {
            if let Some(g) = key.group(*prefix) {
                if !limiter.allow(g, now, multiplier) {
                    return false;
                }
            }
        }
        true
    }

    /// Number of tracked groups per level (IPv6 levels, then IPv4 levels): for tests and metrics.
    pub fn group_table_sizes(&self) -> Vec<usize> {
        self.v6_levels
            .iter()
            .chain(self.v4_levels.iter())
            .map(|(_, l)| l.len())
            .collect()
    }

    fn new_client_allowed(&mut self, now: u64) -> bool {
        let ok = self.new_budget.as_mut().is_none_or(|b| b.allow(now));
        if !ok {
            self.stats.new_client_shed += 1;
        }
        ok
    }

    fn wall_ms() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0)
    }

    /// Everything worth keeping across a restart (see `persist`).
    pub fn export_state(&self, wall_now_ms: u64) -> StateSnapshot {
        StateSnapshot {
            saved_wall_ms: wall_now_ms,
            breaker_baseline: self.breaker.baseline(),
            trust: self.trust.export(self.clock.now_ms()),
        }
    }

    /// Load a snapshot taken at `snap.saved_wall_ms`; `wall_now_ms` is the wall clock now.
    pub fn import_state(&mut self, snap: &StateSnapshot, wall_now_ms: u64) {
        let downtime = wall_now_ms.saturating_sub(snap.saved_wall_ms);
        self.trust
            .import(&snap.trust, self.clock.now_ms(), downtime);
        self.breaker.set_baseline(snap.breaker_baseline);
    }

    /// Write the state file atomically. Call it periodically and on shutdown.
    pub fn save_state(&self, path: &Path) -> std::io::Result<()> {
        persist::write_atomic(path, &self.export_state(Self::wall_ms()))
    }

    /// Restore from the state file at startup. Never fails and never panics: a missing file is
    /// a first run, an unusable one means a fresh start (the report carries the warning).
    pub fn load_state(&mut self, path: &Path) -> RestoreReport {
        match persist::read(path) {
            LoadOutcome::NoFile => RestoreReport::NoFile,
            LoadOutcome::Fresh { warning } => RestoreReport::Fresh { warning },
            LoadOutcome::Loaded(snap) => {
                self.import_state(&snap, Self::wall_ms());
                RestoreReport::Restored {
                    trust_records: self.trust.len(),
                }
            }
        }
    }

    fn strike(&mut self, key: ClientKey, now: u64) -> Decision {
        let window = self.cfg.strike_window_ms;
        let s = self.strikes.get_or_insert_mut(key, || Strikes {
            count: 0,
            window_start_ms: now,
            last_ms: None,
        });
        if now.saturating_sub(s.window_start_ms) > window {
            *s = Strikes {
                count: 0,
                window_start_ms: now,
                last_ms: None,
            };
        }
        if let Some(last) = s.last_ms {
            if now.saturating_sub(last) < self.cfg.strike_cooldown_ms {
                return self.block("rate limited"); // same burst: no extra strike
            }
        }
        s.last_ms = Some(now);
        s.count += 1;
        let count = s.count;
        self.trust.strike(key, now);
        if count >= self.cfg.strikes_before_ban {
            self.strikes.pop(&key);
            self.trust.ban(key, now);
            return self.block("rate limit exceeded repeatedly: banned");
        }
        self.block("rate limited")
    }
}
