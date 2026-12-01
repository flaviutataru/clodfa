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
    /// High (the fast lane) needs a score of `high_at` AND at least this much time since the
    /// first good check (the Python reference's 7 days)...
    pub high_min_age_ms: u64,
    /// ...AND good checks on at least this many different days.
    pub high_min_active_days: u32,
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
            high_min_age_ms: 7 * DAY,
            high_min_active_days: 4,
        }
    }
}

/// One trust record in a portable form (all times relative, see `TrustStore::export`).
#[derive(Debug, Clone, PartialEq)]
pub struct TrustEntry {
    pub key: ClientKey,
    pub score: f64,
    pub idle_ms: u64,
    pub gained_today: f64,
    pub ban_remaining_ms: u64,
    pub bans: u32,
    pub age_ms: u64,
    pub active_days: u32,
}

struct Record {
    /// Age of the record at `ref_ms` (the clock restarts at 0 with the process, so the age is
    /// kept as a base plus the time elapsed since the reference point).
    age_base_ms: u64,
    ref_ms: u64,
    active_days: u32,
    last_active_day: u64,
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

    fn level(cfg: &TrustConfig, r: &Record, now_ms: u64) -> Level {
        let score = r.score;
        let age = r
            .age_base_ms
            .saturating_add(now_ms.saturating_sub(r.ref_ms));
        if score >= cfg.high_at
            && age >= cfg.high_min_age_ms
            && r.active_days >= cfg.high_min_active_days
        {
            Level::High
        } else if score >= cfg.medium_at {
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
                Standing::Trusted(Self::level(&cfg, r, now_ms))
            }
        }
    }

    /// The client passed a real check (solved puzzle, valid pass). Gains are capped per day.
    pub fn reward(&mut self, key: ClientKey, now_ms: u64) {
        let cfg = self.cfg.clone();
        let day = now_ms / DAY;
        let r = self.records.get_or_insert_mut(key, || Record {
            age_base_ms: 0,
            ref_ms: now_ms,
            active_days: 0,
            last_active_day: u64::MAX,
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
        if r.last_active_day != day {
            r.last_active_day = day;
            r.active_days = r.active_days.saturating_add(1);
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
            age_base_ms: 0,
            ref_ms: now_ms,
            active_days: 0,
            last_active_day: u64::MAX,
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
        // A ban revokes everything: the 7 days start again.
        r.age_base_ms = 0;
        r.ref_ms = now_ms;
        r.active_days = 0;
    }

    /// How many times this client has been banned (0 if unknown). Does not touch recency.
    pub fn ban_count(&self, key: ClientKey) -> u32 {
        self.records.peek(&key).map_or(0, |r| r.bans)
    }

    /// Does this client have a record (a past check passed, or abuse)? Does not touch recency
    /// and never creates a record: used to tell brand-new clients from known ones.
    pub fn contains(&self, key: ClientKey) -> bool {
        self.records.contains(&key)
    }

    /// Records worth keeping across a restart, least recently used first (so that importing
    /// them in order restores the same recency). Expired bans with a zero score carry nothing
    /// and are left out. Times are relative to `now_ms`, so they survive a clock restart.
    pub fn export(&self, now_ms: u64) -> Vec<TrustEntry> {
        let mut out: Vec<TrustEntry> = self
            .records
            .iter()
            .filter_map(|(k, r)| {
                let ban_remaining_ms = r.banned_until_ms.saturating_sub(now_ms);
                if ban_remaining_ms == 0 && r.score <= 0.0 {
                    return None;
                }
                Some(TrustEntry {
                    key: *k,
                    score: r.score,
                    idle_ms: now_ms.saturating_sub(r.last_seen_ms),
                    gained_today: r.gained_today,
                    ban_remaining_ms,
                    bans: r.bans,
                    age_ms: r
                        .age_base_ms
                        .saturating_add(now_ms.saturating_sub(r.ref_ms)),
                    active_days: r.active_days,
                })
            })
            .collect();
        out.reverse(); // iter() is most recent first
        out
    }

    /// Load exported records. `downtime_ms` is how long the shield was off: it counts as idle
    /// time (trust erodes) and as ban time served. Untrusted input is clamped, never trusted:
    /// scores to 0..=100, bans to `max_ban_ms`. Entries that are worth nothing after the
    /// downtime are dropped. The LRU cap still applies.
    pub fn import(&mut self, entries: &[TrustEntry], now_ms: u64, downtime_ms: u64) {
        let cfg = self.cfg.clone();
        for e in entries {
            let mut r = Record {
                age_base_ms: e.age_ms.saturating_add(downtime_ms),
                ref_ms: now_ms,
                active_days: e.active_days,
                last_active_day: u64::MAX,
                score: if e.score.is_finite() {
                    e.score.clamp(0.0, 100.0)
                } else {
                    0.0
                },
                last_seen_ms: now_ms,
                day: now_ms / DAY,
                gained_today: if e.gained_today.is_finite() {
                    e.gained_today.clamp(0.0, cfg.max_gain_per_day)
                } else {
                    cfg.max_gain_per_day
                },
                banned_until_ms: 0,
                bans: e.bans,
            };
            // Erode as if the record had been looked at after the idle time + the downtime.
            let idle = e.idle_ms.saturating_add(downtime_ms);
            let idle_days = idle / DAY;
            if idle_days >= 2 {
                r.score = (r.score - (idle_days - 1) as f64 * cfg.idle_loss_per_day).max(0.0);
            }
            let remaining = e
                .ban_remaining_ms
                .min(cfg.max_ban_ms)
                .saturating_sub(downtime_ms);
            if remaining > 0 {
                r.banned_until_ms = now_ms.saturating_add(remaining);
            }
            if remaining == 0 && r.score <= 0.0 {
                continue;
            }
            self.records.put(e.key, r);
        }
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
        for _ in 0..8 {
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

    #[test]
    fn export_import_roundtrip_and_skips_worthless() {
        let mut t = TrustStore::new(TrustConfig::default());
        let now = 10 * DAY;
        for _ in 0..3 {
            t.reward(k(), now);
        }
        let banned = ClientKey::parse("192.0.2.2").unwrap();
        t.ban(banned, now);
        let expired = ClientKey::parse("192.0.2.3").unwrap();
        t.ban(expired, now - DAY); // ban long over, score 0
        let ex = t.export(now);
        assert_eq!(ex.len(), 2, "expired ban with zero score is not exported");

        let mut t2 = TrustStore::new(TrustConfig::default());
        t2.import(&ex, 5, 1000); // a fresh clock domain
        assert_eq!(t2.standing(banned, 6), Standing::Banned);
        assert_eq!(t2.standing(k(), 6), Standing::Trusted(Level::Low));
        assert!(!t2.contains(expired));
    }

    #[test]
    fn import_counts_downtime_and_clamps() {
        let mut t = TrustStore::new(TrustConfig::default());
        let key = ClientKey::V4(1);
        let evil = ClientKey::V4(2);
        let entries = vec![
            TrustEntry {
                key,
                score: 90.0,
                idle_ms: 0,
                gained_today: 0.0,
                ban_remaining_ms: 2000,
                bans: 1,
                age_ms: 8 * DAY,
                active_days: 8,
            },
            TrustEntry {
                key: evil,
                score: f64::NAN,
                idle_ms: 0,
                gained_today: f64::INFINITY,
                ban_remaining_ms: u64::MAX,
                bans: 1,
                age_ms: 8 * DAY,
                active_days: 8,
            },
        ];
        t.import(&entries, 0, 5000); // downtime longer than the ban
        assert_eq!(t.standing(key, 0), Standing::Trusted(Level::High));
        assert_eq!(t.standing(evil, 0), Standing::Banned);
    }

    #[test]
    fn import_erodes_by_downtime() {
        let mut t = TrustStore::new(TrustConfig::default());
        let key = ClientKey::V4(1);
        let e = TrustEntry {
            key,
            score: 80.0,
            idle_ms: 0,
            gained_today: 0.0,
            ban_remaining_ms: 0,
            bans: 0,
            age_ms: 8 * DAY,
            active_days: 8,
        };
        t.import(&[e], 0, 30 * DAY);
        assert_ne!(t.standing(key, 0), Standing::Trusted(Level::High));
    }

    #[test]
    fn import_respects_lru_cap() {
        let mut t = TrustStore::new(TrustConfig {
            max_records: 5,
            ..Default::default()
        });
        let entries: Vec<TrustEntry> = (0..100u32)
            .map(|i| TrustEntry {
                key: ClientKey::V4(i),
                score: 10.0,
                idle_ms: 0,
                gained_today: 0.0,
                ban_remaining_ms: 0,
                bans: 0,
                age_ms: 8 * DAY,
                active_days: 8,
            })
            .collect();
        t.import(&entries, 0, 0);
        assert_eq!(t.len(), 5);
        assert!(t.contains(ClientKey::V4(99)), "most recent kept");
    }

    #[test]
    fn high_needs_seven_days_and_several_active_days() {
        let mut t = TrustStore::new(TrustConfig::default());
        // Fastest possible climb: the daily cap gives the score in 5 days, but not the age.
        let mut now = 10 * DAY;
        for _ in 0..5 {
            for _ in 0..10 {
                t.reward(k(), now);
            }
            now += DAY;
        }
        assert_eq!(t.standing(k(), now), Standing::Trusted(Level::Medium));
        now += 3 * DAY; // 8 days since the first check, still active every... no: idle days
        for _ in 0..10 {
            t.reward(k(), now);
        }
        assert_eq!(t.standing(k(), now), Standing::Trusted(Level::High));
        // A client with a high score but activity on only 2 days never gets High.
        let k2 = ClientKey::parse("192.0.2.9").unwrap();
        let mut t2 = TrustStore::new(TrustConfig {
            max_gain_per_day: 100.0,
            gain_per_check: 50.0,
            ..Default::default()
        });
        t2.reward(k2, 0);
        t2.reward(k2, 0);
        t2.reward(k2, 8 * DAY);
        assert_eq!(t2.standing(k2, 8 * DAY), Standing::Trusted(Level::Medium));
    }

    #[test]
    fn ban_restarts_the_clock() {
        let mut t = TrustStore::new(TrustConfig::default());
        let mut now = 0;
        for _ in 0..9 {
            for _ in 0..10 {
                t.reward(k(), now);
            }
            now += DAY;
        }
        assert_eq!(t.standing(k(), now), Standing::Trusted(Level::High));
        t.ban(k(), now);
        now += 8 * DAY;
        for _ in 0..10 {
            t.reward(k(), now);
        }
        assert_ne!(t.standing(k(), now), Standing::Trusted(Level::High));
        assert_eq!(t.ban_count(k()), 1);
    }
}
