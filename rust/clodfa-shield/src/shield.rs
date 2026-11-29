//! The shield decision pipeline, cheapest checks first (early exit):
//!
//! 1. invalid address        -> Block
//! 2. banned                 -> Block
//! 3. rate limit (higher for higher trust, never unlimited) -> Block + strike (one per burst)
//! 4. High trust and the trust breaker closed -> Direct (fast lane)
//! 5. browser: valid pass -> Scrub (+trust); solved challenge -> Scrub (+trust, new pass);
//!    otherwise -> Challenge
//! 6. non-browser -> Scrub (never earns trust here)
//!
//! Block = tiny "503 + Retry-After" page by default, or a silent drop.
//! The shield never sends traffic back at a source address.

use crate::breaker::{BreakerConfig, TrustBreaker};
use crate::challenge::Challenger;
use crate::clock::{Clock, SECOND};
use crate::key::ClientKey;
use crate::ratelimit::RateLimiter;
use crate::trust::{Level, Standing, TrustConfig, TrustStore};
use lru::LruCache;
use std::num::NonZeroUsize;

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
        }
    }
}

/// One incoming request, as seen by the shield.
#[derive(Debug, Default, Clone)]
pub struct Request<'a> {
    pub addr: &'a str,
    pub is_browser: bool,
    pub challenge_token: &'a str,
    pub nonce: &'a str,
    pub pass_cookie: &'a str,
}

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
    pub fn new(cfg: ShieldConfig, clock: C) -> Self {
        let cap = NonZeroUsize::new(cfg.max_tracked.max(1)).unwrap();
        Self {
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
        }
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

        let level = match self.trust.standing(key, now) {
            Standing::Banned => return self.block("banned"),
            Standing::Trusted(l) => l,
        };

        let multiplier = match level {
            Level::High => 4.0,
            Level::Medium => 2.0,
            _ => 1.0,
        };
        if !self.limiter.allow(key, now, multiplier) {
            return self.strike(key, now);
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
            let mut d = Decision::new(Action::Challenge, "first contact");
            d.challenge_token = Some(self.challenger.issue(key, now_s));
            return d;
        }

        Decision::new(Action::Scrub, "unverified client")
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
