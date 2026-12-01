//! The shield decision pipeline, cheapest checks first (early exit):
//!
//! 1. invalid address        -> Block
//! 2. banned                 -> Block; then search-engine crawlers (`Request::crawler`, set
//!    by the caller from `crawler.rs`): Verified -> own rate bucket (4x the client rate),
//!    then Scrub; no challenge, no group limits, no strike or ban, never earns trust.
//!    Pending (claim being checked) -> the unverified non-browser rate class, group limits
//!    and the new-client budget, but no strike, ban or challenge while pending.
//! 3. rate limit per client (a valid pass has its own bucket; strikes only for pass-less traffic;
//!    unverified non-browsers get a lower rate class) (/64 or IPv4 address; higher for higher trust, never unlimited)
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
use crate::clock::{Clock, DAY, HOUR, SECOND};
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
    /// The request carried a pass cookie that is dead (revoked, expired, wrong): the proxy
    /// should delete the cookie so the browser starts a fresh challenge.
    pub clear_pass: bool,
}

impl Decision {
    fn new(action: Action, reason: &'static str) -> Self {
        Self {
            action,
            reason,
            challenge_token: None,
            pass_token: None,
            clear_pass: false,
        }
    }
}

/// What brand-new clients get when the new-client budget is empty (a flood of unknown sources).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum FloodMode {
    /// Every new client gets the tiny 503 (cheapest; real newcomers are shed with the bots).
    #[default]
    Shed,
    /// Non-browser new clients get the tiny 503; browser new clients still get a challenge,
    /// drawn from `ShieldConfig::reserved_challenge`; only when that is empty too, the 503.
    Tiered,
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
    /// High-trust clients count against their own group buckets, this many times larger than
    /// the ordinary ones: trust makes things cheaper, never unlimited.
    pub trusted_factor: f64,
    /// Requests carrying a valid pass count against their own group buckets, this many times
    /// the ordinary ones (real users of a big /48 each hold a pass; pass-less traffic keeps the
    /// strict budget).
    pub pass_factor: f64,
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
            trusted_factor: 4.0,
            pass_factor: 4.0,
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
        if !(self.trusted_factor.is_finite() && self.trusted_factor >= 1.0) {
            return Err("trusted_factor must be at least 1".into());
        }
        if !(self.pass_factor.is_finite() && self.pass_factor >= 1.0) {
            return Err("pass_factor must be at least 1".into());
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
    /// `log_only`: requests a group limit would have refused.
    pub group_would_limit: u64,
    /// `log_only`: new clients the budget would have shed.
    pub new_client_would_shed: u64,
    /// Tiered mode: challenges issued from the reserved budget while the main one was empty.
    pub reserved_challenge_issued: u64,
    /// Tiered mode: new browsers shed because the reserved budget was empty too.
    pub reserved_challenge_shed: u64,
    /// `log_only`: reserved-budget refusals that were not enforced.
    pub reserved_would_shed: u64,
    /// Requests refused for a rate limit on a pass (identity) or a shared-address pass bucket.
    pub pass_limited: u64,
    /// Bans skipped because the address shows many distinct valid passes.
    pub shared_address_ban_skipped: u64,
    /// Passes struck and revoked for abusing their own bucket.
    pub passes_revoked: u64,
    /// Requests refused because the address is in pass-only mode.
    pub pass_only_blocked: u64,
    /// Times a shared address went into pass-only mode instead of being banned.
    pub pass_only_entered: u64,
    /// Challenge solutions refused because the address hit its hourly puzzle cap.
    pub solves_capped: u64,
    /// Second pass on one connection (not counted as another person).
    pub minting_suspected: u64,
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
    /// What new clients get when the new-client budget is empty. Default `Shed`.
    pub flood_mode: FloodMode,
    /// Tiered mode only: challenges for new browsers once the main budget is empty.
    pub reserved_challenge: NewClientBudget,
    /// Count budget exhaustion (group limits, new-client budget, reserved budget) in
    /// `ShieldStats` but do not enforce it: for the first days of a new deployment.
    pub log_only: bool,
    /// Rate class of unverified non-browser clients (a fraction of the browser rate).
    pub non_browser_factor: f64,
    /// A valid pass has its own bucket (`rate_per_s`/`burst`); the pass traffic of a whole
    /// address may use this many times the address limit.
    pub shared_addr_factor: f64,
    /// An address that showed at least this many distinct valid passes within
    /// `shared_window_ms` is a shared address (CGNAT, office): it is never banned.
    pub shared_min_passes: usize,
    pub shared_window_ms: u64,
    /// Day one of an address: its pass traffic may use this many times the per-client limit
    /// however many passes it shows. It grows by 2 for each further day with pass traffic,
    /// up to `shared_addr_factor`, and never beyond the number of distinct recent passes.
    pub pass_addr_floor: f64,
    /// Puzzle solutions accepted per address per hour (bounds pass minting).
    pub max_solves_per_addr_hour: u32,
    /// Revoked passes remembered (LRU-capped, persisted with the state).
    pub max_revoked: usize,
    /// How long a shared address stays in pass-only mode after a pass-less flood.
    pub pass_only_ms: u64,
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
            flood_mode: FloodMode::Shed,
            reserved_challenge: NewClientBudget {
                rate_per_s: 50.0,
                burst: 100.0,
            },
            log_only: false,
            non_browser_factor: 0.5,
            shared_addr_factor: 8.0,
            shared_min_passes: 3,
            shared_window_ms: 10 * 60 * SECOND,
            pass_addr_floor: 2.0,
            max_solves_per_addr_hour: 60,
            max_revoked: 100_000,
            pass_only_ms: 3_600_000,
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
    /// Identifies the client connection (any number unique per connection). Optional: with
    /// it, a second *different* pass on the same connection counts as minting, not as another
    /// person behind a shared address.
    pub conn_id: Option<u64>,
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
    /// Group buckets for High-trust clients (larger, but they exist).
    v6_trusted: Vec<(u8, RateLimiter<u64>)>,
    v4_trusted: Vec<(u8, RateLimiter<u64>)>,
    /// Group buckets for valid-pass traffic.
    v6_pass: Vec<(u8, RateLimiter<u64>)>,
    v4_pass: Vec<(u8, RateLimiter<u64>)>,
    revoked: LruCache<u64, u64>,
    pass_strikes: LruCache<u64, Strikes>,
    conn_pass: LruCache<u64, u64>,
    solves: LruCache<ClientKey, (u64, u32)>,
    pass_only: LruCache<ClientKey, u64>,
    new_budget: Option<TokenBucket>,
    crawler_limiter: RateLimiter,
    reserved_budget: TokenBucket,
    /// Set only inside `decide_deferred`: leave challenge tokens to the caller.
    defer_mint: bool,
    /// One small bucket per valid pass.
    pass_limiter: RateLimiter<u64>,
    /// Pass traffic of one address, bigger than the pass-less limit.
    pass_addr_limiter: RateLimiter,
    /// Recently seen distinct valid passes per address (only earned entries; LRU-capped).
    passes_seen: LruCache<ClientKey, AddrPasses>,
    pub stats: ShieldStats,
}

const MAX_PASSES_PER_ADDR: usize = 16;

/// What an address has shown: recent distinct passes and on how many days it had pass traffic.
#[derive(Default)]
struct AddrPasses {
    ids: Vec<(u64, u64)>,
    active_days: u32,
    last_day: u64,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum GroupKind {
    Normal,
    Pass,
    Trusted,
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
        let scaled = |ls: &[LevelLimit], f: f64| -> Vec<LevelLimit> {
            ls.iter()
                .map(|l| LevelLimit {
                    prefix: l.prefix,
                    rate_per_s: l.rate_per_s * f,
                    burst: l.burst * f,
                })
                .collect()
        };
        let (v6_trusted, v4_trusted) = (
            mk(&scaled(&cfg.hierarchy.v6, cfg.hierarchy.trusted_factor)),
            mk(&scaled(&cfg.hierarchy.v4, cfg.hierarchy.trusted_factor)),
        );
        let (v6_pass, v4_pass) = (
            mk(&scaled(&cfg.hierarchy.v6, cfg.hierarchy.pass_factor)),
            mk(&scaled(&cfg.hierarchy.v4, cfg.hierarchy.pass_factor)),
        );
        let rc = &cfg.reserved_challenge;
        if !(rc.rate_per_s.is_finite()
            && rc.rate_per_s > 0.0
            && rc.burst.is_finite()
            && rc.burst >= 1.0)
        {
            return Err("reserved_challenge: rate must be > 0 and burst >= 1".into());
        }
        if !(cfg.non_browser_factor.is_finite()
            && cfg.non_browser_factor > 0.0
            && cfg.non_browser_factor <= 1.0)
        {
            return Err("non_browser_factor must be above 0 and at most 1".into());
        }
        if !(cfg.shared_addr_factor.is_finite() && cfg.shared_addr_factor >= 1.0) {
            return Err("shared_addr_factor must be at least 1".into());
        }
        let reserved_budget = TokenBucket::new(rc.rate_per_s, rc.burst);
        let pass_limiter = RateLimiter::new(cfg.rate_per_s, cfg.burst, cfg.max_tracked);
        let pass_addr_limiter = RateLimiter::new(cfg.rate_per_s, cfg.burst, cfg.max_tracked);
        let new_budget = cfg
            .hierarchy
            .new_clients
            .as_ref()
            .map(|b| TokenBucket::new(b.rate_per_s, b.burst));
        let cap = NonZeroUsize::new(cfg.max_tracked.max(1)).unwrap();
        Ok(Self {
            v6_levels,
            v4_levels,
            v6_trusted,
            v4_trusted,
            v6_pass,
            v4_pass,
            revoked: LruCache::new(
                NonZeroUsize::new(cfg.max_revoked.max(1)).unwrap_or(NonZeroUsize::MIN),
            ),
            pass_strikes: LruCache::new(cap),
            conn_pass: LruCache::new(cap),
            solves: LruCache::new(cap),
            pass_only: LruCache::new(cap),
            new_budget,
            crawler_limiter: RateLimiter::new(
                cfg.rate_per_s * CRAWLER_RATE_MULTIPLIER,
                cfg.burst * CRAWLER_RATE_MULTIPLIER,
                MAX_TRACKED_CRAWLERS.min(cfg.max_tracked.max(1)),
            ),
            reserved_budget,
            pass_limiter,
            pass_addr_limiter,
            passes_seen: LruCache::new(cap),

            defer_mint: false,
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

    /// Like [`Self::decide`], but a `Challenge` decision comes back with `challenge_token:
    /// None`: the caller mints it with [`Self::minter`] (bound to the same client key and
    /// wall-clock second), typically after releasing the lock around the shield. Every other
    /// decision is identical to `decide`.
    pub fn decide_deferred(&mut self, req: &Request) -> Decision {
        self.defer_mint = true;
        let d = self.decide(req);
        self.defer_mint = false;
        d
    }

    /// A cloneable token minter sharing this shield's secret, difficulty and token lifetime.
    pub fn minter(&self) -> crate::challenge::Minter {
        self.challenger.minter()
    }

    /// Wall-clock seconds as the shield sees them (what to pass to `Minter::issue`).
    pub fn unix_now_s(&self) -> u64 {
        self.clock.unix_ms() / 1000
    }

    pub fn flood_mode(&self) -> FloodMode {
        self.cfg.flood_mode
    }

    /// Change the flood mode at run time (an operator or an "under attack" switch).
    pub fn set_flood_mode(&mut self, mode: FloodMode) {
        self.cfg.flood_mode = mode;
    }

    /// Resize the reserved challenge budget at run time; the bucket starts full.
    pub fn set_reserved_challenge(&mut self, b: NewClientBudget) -> Result<(), String> {
        if !(b.rate_per_s.is_finite()
            && b.rate_per_s > 0.0
            && b.burst.is_finite()
            && b.burst >= 1.0)
        {
            return Err("reserved_challenge: rate must be > 0 and burst >= 1".into());
        }
        self.reserved_budget = TokenBucket::new(b.rate_per_s, b.burst);
        self.cfg.reserved_challenge = b;
        Ok(())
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
        // Token expiry is wall-clock time (same meaning after a restart and on every worker).
        let now_s = self.clock.unix_ms() / 1000;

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
                // An unverified non-browser (lower rate class), but never struck, banned or
                // challenged while the claim is being checked.
                if !self.limiter.allow(key, now, self.cfg.non_browser_factor) {
                    return self.block("rate limited (crawler claim pending)");
                }
                if !self.groups_allow(key, now, 1.0, GroupKind::Normal) {
                    if self.cfg.log_only {
                        self.stats.group_would_limit += 1;
                    } else {
                        self.stats.group_limited += 1;
                        return self.block("group rate limited");
                    }
                }
                if !self.new_client_allowed(now, false) {
                    return self.block("too many new clients");
                }
                return Decision::new(Action::Scrub, "crawler claim pending");
            }
            CrawlerStatus::None => {}
        }

        // A valid pass is an identity (its id is in the token). A pass issued before the
        // client's latest ban is dead, and so is a revoked one.
        let epoch = self.trust.ban_count(key);
        let cookie_present = req.is_browser && !req.pass_cookie.is_empty();
        let mut pass = if cookie_present {
            self.challenger
                .verify_pass_info(key, req.pass_cookie, now_s, epoch)
        } else {
            None
        };
        let mut clear_pass = cookie_present && pass.is_none();
        if let Some(info) = pass {
            if self.revoked.peek(&info.id).is_some_and(|exp| *exp >= now_s) {
                pass = None;
                clear_pass = true;
            }
        }
        let pass_id = pass.map(|i| i.id);

        // Pass-only mode: this (shared) address's pass-less traffic is blocked for a while;
        // people holding a valid pass keep working.
        if pass_id.is_none() {
            if let Some(until) = self.pass_only.peek(&key).copied() {
                if until > now {
                    self.stats.pass_only_blocked += 1;
                    let mut d = self.block("banned: pass-less traffic of a shared address");
                    d.clear_pass = clear_pass;
                    return d;
                }
                self.pass_only.pop(&key);
            }
        }

        // With the breaker open, trust buys nothing: everyone is back to multiplier 1.
        let breaker_closed = self.breaker.is_closed(now);
        let multiplier = if !breaker_closed {
            1.0
        } else {
            match level {
                Level::High => 4.0,
                Level::Medium => 2.0,
                _ => 1.0,
            }
        };
        if let Some(info) = pass {
            let id = info.id;
            // Two different passes on one connection is minting, not two people.
            let minting = req
                .conn_id
                .is_some_and(|c| match self.conn_pass.get(&c).copied() {
                    Some(prev) if prev != id => true,
                    Some(_) => false,
                    None => {
                        self.conn_pass.put(c, id);
                        false
                    }
                });
            if minting {
                self.stats.minting_suspected += 1;
            }
            // The pass's own bucket: over it, the PASS is struck and, repeatedly, revoked.
            if !self.pass_limiter.allow(id, now, multiplier) {
                self.stats.pass_limited += 1;
                return self.strike_pass(info.id, info.expires, now);
            }
            // The address's pass traffic: collective overflow throttles, it strikes nobody
            // (innocent neighbours must not lose their passes to someone else's traffic).
            let factor = self.addr_pass_factor(key, now);
            if !self.pass_addr_limiter.allow(key, now, factor) {
                self.stats.pass_limited += 1;
                return self.block("rate limited");
            }
            if !minting {
                self.note_pass(key, id, now);
            }
        } else {
            let class = if req.is_browser {
                1.0
            } else {
                self.cfg.non_browser_factor
            };
            if !self.limiter.allow(key, now, multiplier * class) {
                let mut d = self.strike(key, now);
                d.clear_pass = clear_pass;
                return d;
            }
        }

        let kind = if level == Level::High && breaker_closed {
            GroupKind::Trusted
        } else if pass.is_some() {
            GroupKind::Pass
        } else {
            GroupKind::Normal
        };
        let gm = if kind == GroupKind::Normal {
            multiplier
        } else {
            1.0
        };
        if !self.groups_allow(key, now, gm, kind) {
            if self.cfg.log_only {
                self.stats.group_would_limit += 1;
            } else {
                self.stats.group_limited += 1;
                return self.block("group rate limited");
            }
        }

        if level == Level::High && self.breaker.record_trusted(now) {
            return Decision::new(Action::Direct, "trusted");
        }

        if req.is_browser {
            if pass_id.is_some() {
                self.trust.reward(key, now);
                return Decision::new(Action::Scrub, "valid pass");
            }
            if !req.challenge_token.is_empty() && self.solves_exhausted(key, now) {
                // Bounds pass minting: one address can only mint so many passes an hour.
                self.stats.solves_capped += 1;
                return self.block("too many puzzle solves from this address");
            }
            if !req.challenge_token.is_empty()
                && self
                    .challenger
                    .verify(key, req.challenge_token, req.nonce, now_s)
            {
                self.record_solve(key, now);
                self.trust.reward(key, now);
                let epoch = self.trust.ban_count(key);
                let mut d = Decision::new(Action::Scrub, "challenge solved");
                d.pass_token =
                    Some(
                        self.challenger
                            .issue_pass_epoch(key, now_s, self.cfg.pass_ttl_s, epoch),
                    );
                return d;
            }
            if is_new && !self.new_client_allowed(now, true) {
                return self.block("too many new clients");
            }
            let mut d = Decision::new(Action::Challenge, "first contact");
            if !self.defer_mint {
                d.challenge_token = Some(self.challenger.issue(key, now_s));
            }
            d.clear_pass = clear_pass;
            return d;
        }

        if is_new && !self.new_client_allowed(now, false) {
            return self.block("too many new clients");
        }
        Decision::new(Action::Scrub, "unverified client")
    }

    /// Remember that this address showed this valid pass (bounded: 16 per address, LRU-capped)
    /// and count the days on which the address had pass traffic.
    fn note_pass(&mut self, key: ClientKey, id: u64, now: u64) {
        let day = self.clock.unix_ms() / DAY;
        let a = self.passes_seen.get_or_insert_mut(key, AddrPasses::default);
        if a.last_day != day || a.active_days == 0 {
            a.last_day = day;
            a.active_days = a.active_days.saturating_add(1);
        }
        let v = &mut a.ids;
        if let Some(e) = v.iter_mut().find(|(i, _)| *i == id) {
            e.1 = now;
            return;
        }
        if v.len() >= MAX_PASSES_PER_ADDR {
            if let Some(oldest) = (0..v.len()).min_by_key(|i| v[*i].1) {
                v.swap_remove(oldest);
            }
        }
        v.push((id, now));
    }

    fn recent_passes(&self, key: ClientKey, now: u64) -> usize {
        let window = self.cfg.shared_window_ms;
        self.passes_seen.peek(&key).map_or(0, |a| {
            a.ids
                .iter()
                .filter(|(_, t)| now.saturating_sub(*t) <= window)
                .count()
        })
    }

    /// Many distinct valid passes recently: a shared address (CGNAT, office, school).
    fn shared_address(&mut self, key: ClientKey, now: u64) -> bool {
        self.recent_passes(key, now) >= self.cfg.shared_min_passes
    }

    /// How many times the per-client limit this address's pass traffic may use: the number of
    /// distinct recent passes, but at least the day-one floor, and at most what the address's
    /// history over days justifies (floor + 2 per further active day, up to the maximum).
    /// Minting eight passes today therefore buys the floor, not 8x.
    fn addr_pass_factor(&self, key: ClientKey, now: u64) -> f64 {
        let days = self.passes_seen.peek(&key).map_or(0, |a| a.active_days);
        let floor = self.cfg.pass_addr_floor;
        let earned = floor + 2.0 * days.saturating_sub(1) as f64;
        let cap = earned.min(self.cfg.shared_addr_factor).max(floor);
        (self.recent_passes(key, now) as f64).clamp(floor, cap)
    }

    /// Strike a pass that exceeded its own bucket; enough strikes revoke it (the proxy clears
    /// the cookie). The address is not struck: only the pass is, so the neighbours behind a
    /// shared address are not collateral.
    fn strike_pass(&mut self, id: u64, expires_s: u64, now: u64) -> Decision {
        let window = self.cfg.strike_window_ms;
        let cooldown = self.cfg.strike_cooldown_ms;
        let s = self.pass_strikes.get_or_insert_mut(id, || Strikes {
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
        if s.last_ms.is_some_and(|l| now.saturating_sub(l) < cooldown) {
            return self.block("rate limited");
        }
        s.last_ms = Some(now);
        s.count += 1;
        if s.count >= self.cfg.strikes_before_ban {
            self.pass_strikes.pop(&id);
            self.revoked.put(id, expires_s);
            self.stats.passes_revoked += 1;
            let mut d = self.block("pass revoked");
            d.clear_pass = true;
            return d;
        }
        self.block("rate limited")
    }

    fn solves_exhausted(&mut self, key: ClientKey, now: u64) -> bool {
        let cap = self.cfg.max_solves_per_addr_hour;
        match self.solves.peek(&key) {
            Some((start, n)) if now.saturating_sub(*start) < HOUR => *n >= cap,
            _ => false,
        }
    }

    fn record_solve(&mut self, key: ClientKey, now: u64) {
        let e = self.solves.get_or_insert_mut(key, || (now, 0));
        if now.saturating_sub(e.0) >= HOUR {
            *e = (now, 0);
        }
        e.1 += 1;
    }

    /// Finest level first; every level must allow. A request refused at one level does not
    /// use up the coarser levels' budget.
    fn groups_allow(&mut self, key: ClientKey, now: u64, multiplier: f64, kind: GroupKind) -> bool {
        let levels = match (key, kind) {
            (ClientKey::V4(_), GroupKind::Normal) => &mut self.v4_levels,
            (ClientKey::V6Prefix(_), GroupKind::Normal) => &mut self.v6_levels,
            (ClientKey::V4(_), GroupKind::Trusted) => &mut self.v4_trusted,
            (ClientKey::V6Prefix(_), GroupKind::Trusted) => &mut self.v6_trusted,
            (ClientKey::V4(_), GroupKind::Pass) => &mut self.v4_pass,
            (ClientKey::V6Prefix(_), GroupKind::Pass) => &mut self.v6_pass,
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
            .chain(self.v6_trusted.iter())
            .chain(self.v4_trusted.iter())
            .chain(self.v6_pass.iter())
            .chain(self.v4_pass.iter())
            .map(|(_, l)| l.len())
            .collect()
    }

    /// The new-client gate. `true`: carry on (challenge or pass on); `false`: refuse.
    /// Main budget first. When it is empty: `Shed` refuses; `Tiered` lets a new *browser*
    /// through on the reserved budget and refuses only when that is empty too. In `log_only`
    /// the refusals are counted (`*_would_*`) and not enforced.
    fn new_client_allowed(&mut self, now: u64, is_browser: bool) -> bool {
        if self.new_budget.as_mut().is_none_or(|b| b.allow(now)) {
            return true;
        }
        let tiered = is_browser && self.cfg.flood_mode == FloodMode::Tiered;
        if tiered && self.reserved_budget.allow(now) {
            self.stats.reserved_challenge_issued += 1;
            return true;
        }
        if self.cfg.log_only {
            self.stats.new_client_would_shed += 1;
            if tiered {
                self.stats.reserved_would_shed += 1;
            }
            return true;
        }
        self.stats.new_client_shed += 1;
        if tiered {
            self.stats.reserved_challenge_shed += 1;
        }
        false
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
            breaker_weekly: self.breaker.weekly(),
            revoked_passes: self
                .revoked
                .iter()
                .filter(|(_, exp)| **exp >= wall_now_ms / 1000)
                .map(|(id, exp)| (*id, *exp))
                .collect(),
            address_days: self
                .passes_seen
                .iter()
                .filter(|(_, a)| a.active_days >= 2)
                .map(|(k, a)| (*k, a.active_days))
                .collect(),
        }
    }

    /// Load a snapshot taken at `snap.saved_wall_ms`; `wall_now_ms` is the wall clock now.
    pub fn import_state(&mut self, snap: &StateSnapshot, wall_now_ms: u64) {
        let downtime = wall_now_ms.saturating_sub(snap.saved_wall_ms);
        self.trust
            .import(&snap.trust, self.clock.now_ms(), downtime);
        self.breaker.set_baseline(snap.breaker_baseline);
        self.breaker
            .set_weekly(snap.breaker_weekly.0, &snap.breaker_weekly.1);
        let wall_s = wall_now_ms / 1000;
        for (id, exp) in &snap.revoked_passes {
            if *exp >= wall_s {
                self.revoked.put(*id, *exp);
            }
        }
        let today = self.clock.unix_ms() / DAY;
        for (k, days) in &snap.address_days {
            self.passes_seen.put(
                *k,
                AddrPasses {
                    ids: Vec::new(),
                    active_days: (*days).min(10_000),
                    last_day: today,
                },
            );
        }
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
            if self.shared_address(key, now) {
                // Many distinct people use this address: not banned, but its pass-less
                // traffic is blocked for the ban time (pass-only mode). Pass holders keep
                // working, a pass-less flood gets nothing.
                self.strikes.pop(&key);
                self.pass_only
                    .put(key, now.saturating_add(self.cfg.pass_only_ms));
                self.stats.pass_only_entered += 1;
                self.stats.shared_address_ban_skipped += 1;
                return self.block("banned: pass-less traffic of a shared address");
            }
            self.strikes.pop(&key);
            self.trust.ban(key, now);
            return self.block("rate limit exceeded repeatedly: banned");
        }
        self.block("rate limited")
    }
}
