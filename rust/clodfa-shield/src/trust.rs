//! Trust as a score (docs/PROJECT.md §22): rises slowly, falls fast, erodes with inactivity.
//!
//! - A client only gets a record after passing a real check (`reward`) or abusing (`punish`):
//!   unknown clients cost no memory.
//! - Gains are capped per day, so trust can't be inflated quickly.
//! - Benefits are graduated by level; only `High` gets the fast lane, and even then a
//!   (higher) rate limit still applies.

use crate::clock::DAY;
use crate::key::ClientKey;
use lru::LruCache;
use std::num::NonZeroUsize;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Level {
    Unknown,
    Low,
    Medium,
    High,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Standing {
    Banned,
    Trusted(Level),
}

#[derive(Debug, Clone)]
pub struct TrustConfig {
    pub gain_per_check: f64,
    pub max_gain_per_day: f64,
    pub strike_loss: f64,
    pub idle_loss_per_day: f64,
    pub medium_at: f64,
    pub high_at: f64,
    pub base_ban_ms: u64,
    pub max_ban_ms: u64,
    pub max_records: usize,
}

impl Default for TrustConfig {
    fn default() -> Self {
        Self {
            gain_per_check: 4.0,
            max_gain_per_day: 15.0, // ~7 good days to reach High (100 * 0.7)
            strike_loss: 40.0,
            idle_loss_per_day: 3.0,
            medium_at: 35.0,
            high_at: 70.0,
            base_ban_ms: 3_600_000,
            max_ban_ms: 7 * DAY,
            max_records: 500_000,
        }
    }
}

struct Record {
    score: f64,
    last_seen_ms: u64,
    day: u64,
    gained_today: f64,
    banned_until_ms: u64,
    bans: u32,
}

pub struct TrustStore {
    cfg: TrustConfig,
    records: LruCache<ClientKey, Record>,
}

impl TrustStore {
    pub fn new(cfg: TrustConfig) -> Self {
        let cap = NonZeroUsize::new(cfg.max_records.max(1)).unwrap();
        Self {
            cfg,
            records: LruCache::new(cap),
        }
    }

    fn erode(cfg: &TrustConfig, r: &mut Record, now_ms: u64) {
        // A visitor who comes back every day is not idle: only full days of absence beyond the
        // first count.
        let idle_days = now_ms.saturating_sub(r.last_seen_ms) / DAY;
        if idle_days >= 2 {
            r.score = (r.score - (idle_days - 1) as f64 * cfg.idle_loss_per_day).max(0.0);
        }
    }

    fn level(&self, score: f64) -> Level {
        if score >= self.cfg.high_at {
            Level::High
        } else if score >= self.cfg.medium_at {
            Level::Medium
        } else if score > 0.0 {
            Level::Low
        } else {
            Level::Unknown
        }
    }

    /// Look up a client. Refreshes recency (so a banned attacker who keeps knocking stays banned).
    pub fn standing(&mut self, key: ClientKey, now_ms: u64) -> Standing {
        let cfg = self.cfg.clone();
        match self.records.get_mut(&key) {
            None => Standing::Trusted(Level::Unknown),
            Some(r) if r.banned_until_ms > now_ms => Standing::Banned,
            Some(r) => {
                Self::erode(&cfg, r, now_ms);
                r.last_seen_ms = now_ms;
                let s = r.score;
                Standing::Trusted(self.level(s))
            }
        }
    }

    /// The client passed a real check (solved puzzle, valid pass). Gains are capped per day.
    pub fn reward(&mut self, key: ClientKey, now_ms: u64) {
        let cfg = self.cfg.clone();
        let day = now_ms / DAY;
        let r = self.records.get_or_insert_mut(key, || Record {
            score: 0.0,
            last_seen_ms: now_ms,
            day,
            gained_today: 0.0,
            banned_until_ms: 0,
            bans: 0,
        });
        if r.banned_until_ms > now_ms {
            return;
        }
        Self::erode(&cfg, r, now_ms);
        if r.day != day {
            r.day = day;
            r.gained_today = 0.0;
        }
        let gain = cfg
            .gain_per_check
            .min(cfg.max_gain_per_day - r.gained_today)
            .max(0.0);
        r.score = (r.score + gain).min(100.0);
        r.gained_today += gain;
        r.last_seen_ms = now_ms;
    }

    /// A strike: lose a lot of trust at once.
    pub fn strike(&mut self, key: ClientKey, now_ms: u64) {
        if let Some(r) = self.records.get_mut(&key) {
            r.score = (r.score - self.cfg.strike_loss).max(0.0);
            r.last_seen_ms = now_ms;
        }
    }

    /// Abuse: trust to zero and a ban that doubles for repeat offenders (capped).
    pub fn ban(&mut self, key: ClientKey, now_ms: u64) {
        let cfg = self.cfg.clone();
        let r = self.records.get_or_insert_mut(key, || Record {
            score: 0.0,
            last_seen_ms: now_ms,
            day: now_ms / DAY,
            gained_today: 0.0,
            banned_until_ms: 0,
            bans: 0,
        });
        r.bans = r.bans.saturating_add(1);
        let factor = 1u64 << (r.bans - 1).min(20);
        r.banned_until_ms = now_ms + cfg.base_ban_ms.saturating_mul(factor).min(cfg.max_ban_ms);
        r.score = 0.0;
        r.last_seen_ms = now_ms;
    }

    pub fn len(&self) -> usize {
        self.records.len()
    }

    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn k() -> ClientKey {
        ClientKey::parse("192.0.2.1").unwrap()
    }

    #[test]
    fn unknown_costs_nothing() {
        let mut t = TrustStore::new(TrustConfig::default());
        for i in 0..1000u32 {
            t.standing(ClientKey::V4(i), 0);
        }
        assert!(t.is_empty());
    }

    #[test]
    fn rises_slowly_capped_per_day() {
        let mut t = TrustStore::new(TrustConfig::default());
        for _ in 0..1000 {
            t.reward(k(), 0); // many checks on one day
        }
        assert_eq!(t.standing(k(), 0), Standing::Trusted(Level::Low));
        let mut now = 0;
        for _ in 0..6 {
            now += DAY;
            for _ in 0..10 {
                t.reward(k(), now);
            }
        }
        assert_eq!(t.standing(k(), now), Standing::Trusted(Level::High));
    }

    #[test]
    fn falls_fast_and_ban_wins() {
        let mut t = TrustStore::new(TrustConfig::default());
        let mut now = 0;
        for _ in 0..7 {
            for _ in 0..10 {
                t.reward(k(), now);
            }
            now += DAY;
        }
        t.strike(k(), now);
        assert_ne!(t.standing(k(), now), Standing::Trusted(Level::High));
        t.ban(k(), now);
        assert_eq!(t.standing(k(), now + 1), Standing::Banned);
    }

    #[test]
    fn erodes_when_idle() {
        let mut t = TrustStore::new(TrustConfig::default());
        let mut now = 0;
        for _ in 0..7 {
            for _ in 0..10 {
                t.reward(k(), now);
            }
            now += DAY;
        }
        assert_eq!(t.standing(k(), now), Standing::Trusted(Level::High));
        assert_ne!(
            t.standing(k(), now + 30 * DAY),
            Standing::Trusted(Level::High)
        );
    }

    #[test]
    fn daily_visitor_does_not_erode() {
        let mut t = TrustStore::new(TrustConfig::default());
        let mut now = 0;
        for _ in 0..8 {
            for _ in 0..10 {
                t.reward(k(), now);
            }
            now += DAY;
        }
        for _ in 0..10 {
            assert_eq!(t.standing(k(), now), Standing::Trusted(Level::High));
            now += DAY; // keeps visiting once a day
        }
    }

    #[test]
    fn many_bans_do_not_overflow() {
        let mut t = TrustStore::new(TrustConfig::default());
        for _ in 0..5000 {
            t.ban(k(), 0);
        }
        assert_eq!(t.standing(k(), 1), Standing::Banned);
    }
}
