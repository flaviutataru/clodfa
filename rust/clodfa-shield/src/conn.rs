//! Connection-level defenses that run before `Shield::decide` (pure logic, no sockets).
//!
//! - [`ConnectionGuard`]: global and per-client open-connection caps, a cap on connections still
//!   in TLS handshake, a new-connection rate limit, and a short penalty box for clients whose
//!   handshakes keep failing.
//! - [`ReadBudget`]: Apache `mod_reqtimeout`-style slowloris defense. A short initial deadline
//!   that is extended in proportion to the bytes received (a minimum data rate), up to a hard
//!   maximum, plus a hard byte cap.
//!
//! Memory is bounded without an LRU: the per-client table only holds clients with at least one
//! open connection, so it can never be larger than `max_total`.

use crate::key::ClientKey;
use crate::ratelimit::RateLimiter;
use lru::LruCache;
use std::collections::HashMap;
use std::net::IpAddr;
use std::num::NonZeroUsize;

#[derive(Debug, Clone, Copy)]
pub struct ConnLimits {
    pub max_total: usize,
    pub max_per_client: u32,
    /// Above this fraction of `max_total`, per-client cap drops to `pressure_per_client`.
    pub pressure_ratio: f64,
    pub pressure_per_client: u32,
    pub max_handshaking_total: usize,
    pub max_handshaking_per_client: u32,
    pub new_conn_rate_per_s: f64,
    pub new_conn_burst: f64,
    /// Failed handshakes tolerated per client before it goes in the penalty box.
    pub handshake_fail_budget: f64,
    pub penalty_ms: u64,
    pub max_tracked_clients: usize,
}

impl Default for ConnLimits {
    fn default() -> Self {
        Self {
            max_total: 20_000,
            max_per_client: 100,
            pressure_ratio: 0.8,
            pressure_per_client: 20,
            max_handshaking_total: 2_000,
            max_handshaking_per_client: 8,
            new_conn_rate_per_s: 20.0,
            new_conn_burst: 60.0,
            handshake_fail_budget: 10.0,
            penalty_ms: 60_000,
            max_tracked_clients: 100_000,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Admit {
    Accept,
    /// Global connection cap reached: close without reading anything.
    RejectTotal,
    RejectPerClient,
    RejectHandshakes,
    RejectRate,
    RejectPenalty,
}

#[derive(Default)]
struct Entry {
    open: u32,
    handshaking: u32,
}

pub struct ConnectionGuard {
    lim: ConnLimits,
    table: HashMap<ClientKey, Entry>,
    total: usize,
    handshaking: usize,
    new_rate: RateLimiter,
    fail_rate: RateLimiter,
    penalty: LruCache<ClientKey, u64>,
}

impl ConnectionGuard {
    pub fn new(lim: ConnLimits) -> Self {
        let n = lim.max_tracked_clients.max(1);
        Self {
            new_rate: RateLimiter::new(lim.new_conn_rate_per_s, lim.new_conn_burst, n),
            // one token per failure, refilled slowly: budget failures per ~minute
            fail_rate: RateLimiter::new(
                lim.handshake_fail_budget / 60.0,
                lim.handshake_fail_budget,
                n,
            ),
            penalty: LruCache::new(NonZeroUsize::new(n).unwrap()),
            lim,
            table: HashMap::new(),
            total: 0,
            handshaking: 0,
        }
    }

    pub fn open_total(&self) -> usize {
        self.total
    }

    pub fn open_for(&self, ip: IpAddr) -> u32 {
        self.table
            .get(&ClientKey::from_ip(ip))
            .map_or(0, |e| e.open)
    }

    /// Call right after `accept()`, before any read or TLS work. On `Accept` the connection is
    /// counted as open and handshaking; the caller must later call [`Self::release`] exactly once
    /// and [`Self::handshake_done`] or [`Self::handshake_failed`] once.
    pub fn admit(&mut self, ip: IpAddr, now_ms: u64) -> Admit {
        let key = ClientKey::from_ip(ip);
        if let Some(&until) = self.penalty.peek(&key) {
            if now_ms < until {
                return Admit::RejectPenalty;
            }
            self.penalty.pop(&key);
        }
        if self.total >= self.lim.max_total {
            return Admit::RejectTotal;
        }
        let under_pressure =
            self.total as f64 >= self.lim.pressure_ratio * self.lim.max_total as f64;
        let cap = if under_pressure {
            self.lim.pressure_per_client
        } else {
            self.lim.max_per_client
        };
        let (open, hs) = self
            .table
            .get(&key)
            .map_or((0, 0), |e| (e.open, e.handshaking));
        if open >= cap {
            return Admit::RejectPerClient;
        }
        if self.handshaking >= self.lim.max_handshaking_total
            || hs >= self.lim.max_handshaking_per_client
        {
            return Admit::RejectHandshakes;
        }
        if !self.new_rate.allow(key, now_ms, 1.0) {
            return Admit::RejectRate;
        }
        let e = self.table.entry(key).or_default();
        e.open += 1;
        e.handshaking += 1;
        self.total += 1;
        self.handshaking += 1;
        Admit::Accept
    }

    fn end_handshake(&mut self, key: ClientKey) {
        if let Some(e) = self.table.get_mut(&key) {
            if e.handshaking > 0 {
                e.handshaking -= 1;
                self.handshaking -= 1;
            }
        }
    }

    pub fn handshake_done(&mut self, ip: IpAddr) {
        self.end_handshake(ClientKey::from_ip(ip));
    }

    /// A handshake that errored or timed out. Too many in a short time puts the client in a
    /// penalty box: new connections are refused (closed silently) until it expires.
    pub fn handshake_failed(&mut self, ip: IpAddr, now_ms: u64) {
        let key = ClientKey::from_ip(ip);
        self.end_handshake(key);
        if !self.fail_rate.allow(key, now_ms, 1.0) {
            self.penalty
                .put(key, now_ms.saturating_add(self.lim.penalty_ms));
        }
    }

    /// Connection closed (any reason). Safe to call for an unknown client.
    pub fn release(&mut self, ip: IpAddr) {
        let key = ClientKey::from_ip(ip);
        let Some(e) = self.table.get_mut(&key) else {
            return;
        };
        if e.open == 0 {
            return;
        }
        e.open -= 1;
        self.total -= 1;
        // a connection closed mid-handshake still counted as handshaking
        if e.handshaking > e.open {
            e.handshaking -= 1;
            self.handshaking -= 1;
        }
        if e.open == 0 {
            self.table.remove(&key);
        }
    }
}

// ------------------------------------------------------------ slowloris

#[derive(Debug, Clone, Copy)]
pub struct ReadPolicy {
    /// Time allowed before the first byte counts for anything.
    pub initial_ms: u64,
    /// Hard upper bound from the start, however well the client behaves.
    pub max_ms: u64,
    /// Minimum average data rate; every `1/min_rate` seconds of credit per byte extends the deadline.
    pub min_rate_bytes_per_s: u64,
    pub max_bytes: usize,
}

impl ReadPolicy {
    /// Request line + headers: 10 s to start, 500 B/s minimum, at most 30 s and 64 KiB.
    pub fn headers() -> Self {
        Self {
            initial_ms: 10_000,
            max_ms: 30_000,
            min_rate_bytes_per_s: 500,
            max_bytes: 64 * 1024,
        }
    }

    /// Request body: 20 s to start, 500 B/s minimum, at most 5 minutes.
    pub fn body(max_bytes: usize) -> Self {
        Self {
            initial_ms: 20_000,
            max_ms: 300_000,
            min_rate_bytes_per_s: 500,
            max_bytes,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReadVerdict {
    Ok,
    /// Deadline passed (too slow): close the connection, no response owed.
    Timeout,
    /// More bytes than allowed: 431 / 413 or close.
    TooLarge,
}

pub struct ReadBudget {
    pol: ReadPolicy,
    start_ms: u64,
    deadline_ms: u64,
    bytes: usize,
}

impl ReadBudget {
    pub fn new(pol: ReadPolicy, now_ms: u64) -> Self {
        Self {
            pol,
            start_ms: now_ms,
            deadline_ms: now_ms.saturating_add(pol.initial_ms.min(pol.max_ms)),
            bytes: 0,
        }
    }

    pub fn check(&self, now_ms: u64) -> ReadVerdict {
        if now_ms > self.deadline_ms {
            ReadVerdict::Timeout
        } else {
            ReadVerdict::Ok
        }
    }

    /// Record `n` bytes received at `now_ms`. Bytes arriving after the deadline do not rescue it.
    pub fn on_bytes(&mut self, now_ms: u64, n: usize) -> ReadVerdict {
        if now_ms > self.deadline_ms {
            return ReadVerdict::Timeout;
        }
        self.bytes = self.bytes.saturating_add(n);
        if self.bytes > self.pol.max_bytes {
            return ReadVerdict::TooLarge;
        }
        let credit_ms = (n as u64).saturating_mul(1000) / self.pol.min_rate_bytes_per_s.max(1);
        let hard = self.start_ms.saturating_add(self.pol.max_ms);
        self.deadline_ms = self.deadline_ms.saturating_add(credit_ms).min(hard);
        ReadVerdict::Ok
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn lim() -> ConnLimits {
        ConnLimits {
            max_total: 10,
            max_per_client: 3,
            pressure_ratio: 0.8,
            pressure_per_client: 1,
            max_handshaking_total: 100,
            max_handshaking_per_client: 100,
            new_conn_rate_per_s: 1000.0,
            new_conn_burst: 1000.0,
            ..ConnLimits::default()
        }
    }

    #[test]
    fn per_client_cap_and_release() {
        let mut g = ConnectionGuard::new(lim());
        let a = ip("203.0.113.5");
        for _ in 0..3 {
            assert_eq!(g.admit(a, 0), Admit::Accept);
        }
        assert_eq!(g.admit(a, 0), Admit::RejectPerClient);
        assert_eq!(g.admit(ip("203.0.113.6"), 0), Admit::Accept);
        g.release(a);
        assert_eq!(g.admit(a, 0), Admit::Accept);
        assert_eq!(g.open_for(a), 3);
    }

    #[test]
    fn ipv6_clients_share_a_64() {
        let mut g = ConnectionGuard::new(lim());
        for i in 0..3 {
            assert_eq!(
                g.admit(ip(&format!("2001:db8:1:2::{i:x}")), 0),
                Admit::Accept
            );
        }
        assert_eq!(
            g.admit(ip("2001:db8:1:2:ffff::1"), 0),
            Admit::RejectPerClient
        );
        assert_eq!(g.admit(ip("2001:db8:1:3::1"), 0), Admit::Accept);
    }

    #[test]
    fn global_cap_and_pressure_tightening() {
        let mut g = ConnectionGuard::new(lim());
        // fill to 8 = 80% with distinct clients
        for i in 0..8u8 {
            assert_eq!(g.admit(ip(&format!("198.51.100.{i}")), 0), Admit::Accept);
        }
        // under pressure the per-client cap is 1: a second connection from a known client fails
        assert_eq!(g.admit(ip("198.51.100.0"), 0), Admit::RejectPerClient);
        assert_eq!(g.admit(ip("198.51.100.100"), 0), Admit::Accept);
        assert_eq!(g.admit(ip("198.51.100.101"), 0), Admit::Accept);
        assert_eq!(g.open_total(), 10);
        assert_eq!(g.admit(ip("198.51.100.102"), 0), Admit::RejectTotal);
    }

    #[test]
    fn table_is_bounded_by_open_connections() {
        let mut g = ConnectionGuard::new(lim());
        for round in 0..1000u32 {
            let a = IpAddr::from(std::net::Ipv4Addr::from(0x0a00_0000 + round));
            assert_eq!(g.admit(a, 0), Admit::Accept);
            g.release(a);
        }
        assert_eq!(g.table.len(), 0);
        assert_eq!(g.open_total(), 0);
    }

    #[test]
    fn release_of_unknown_or_twice_is_harmless() {
        let mut g = ConnectionGuard::new(lim());
        g.release(ip("192.0.2.1"));
        let a = ip("192.0.2.2");
        g.admit(a, 0);
        g.release(a);
        g.release(a);
        assert_eq!(g.open_total(), 0);
        assert_eq!(g.handshaking, 0);
    }

    #[test]
    fn handshake_flood_is_capped() {
        let mut l = lim();
        l.max_per_client = 100;
        l.max_handshaking_per_client = 2;
        let mut g = ConnectionGuard::new(l);
        let a = ip("192.0.2.9");
        assert_eq!(g.admit(a, 0), Admit::Accept);
        assert_eq!(g.admit(a, 0), Admit::Accept);
        assert_eq!(g.admit(a, 0), Admit::RejectHandshakes);
        g.handshake_done(a);
        assert_eq!(g.admit(a, 0), Admit::Accept);
    }

    #[test]
    fn repeated_failed_handshakes_get_a_penalty_box() {
        let mut l = lim();
        l.max_per_client = 100;
        l.handshake_fail_budget = 3.0;
        l.penalty_ms = 5_000;
        let mut g = ConnectionGuard::new(l);
        let a = ip("192.0.2.77");
        for _ in 0..6 {
            if g.admit(a, 0) == Admit::Accept {
                g.handshake_failed(a, 0);
                g.release(a);
            }
        }
        assert_eq!(g.admit(a, 1_000), Admit::RejectPenalty);
        assert_eq!(g.admit(ip("192.0.2.78"), 1_000), Admit::Accept);
        assert_eq!(g.admit(a, 6_000), Admit::Accept, "penalty expires");
    }

    #[test]
    fn new_connection_rate_is_limited() {
        let mut l = lim();
        l.max_per_client = 1000;
        l.max_total = 1000;
        l.new_conn_rate_per_s = 1.0;
        l.new_conn_burst = 5.0;
        let mut g = ConnectionGuard::new(l);
        let a = ip("192.0.2.50");
        let ok = (0..20).filter(|_| g.admit(a, 0) == Admit::Accept).count();
        assert_eq!(ok, 5);
    }

    #[test]
    fn slowloris_one_byte_at_a_time_times_out() {
        let mut b = ReadBudget::new(ReadPolicy::headers(), 0);
        let mut t = 0;
        let mut verdict = ReadVerdict::Ok;
        while verdict == ReadVerdict::Ok && t < 120_000 {
            t += 5_000;
            verdict = b.on_bytes(t, 1);
        }
        assert_eq!(verdict, ReadVerdict::Timeout);
        assert!(t <= 15_000, "closed after ~10 s, not minutes: {t}");
    }

    #[test]
    fn honest_slow_client_is_extended_but_capped() {
        // 60 KB of headers at 5 KB/s needs 12 s: more than the 10 s initial, below the 30 s max
        let mut b = ReadBudget::new(ReadPolicy::headers(), 0);
        let mut t = 0;
        for _ in 0..12 {
            t += 1_000;
            assert_eq!(b.on_bytes(t, 5_000), ReadVerdict::Ok);
        }
        // a client trickling at exactly the minimum rate still dies at the hard maximum
        let mut b = ReadBudget::new(ReadPolicy::headers(), 0);
        let mut t = 0;
        let mut v = ReadVerdict::Ok;
        while v == ReadVerdict::Ok && t < 100_000 {
            t += 1_000;
            v = b.on_bytes(t, 500);
        }
        assert_eq!(v, ReadVerdict::Timeout);
    }

    #[test]
    fn byte_cap_and_late_bytes() {
        let mut b = ReadBudget::new(ReadPolicy::headers(), 0);
        assert_eq!(b.on_bytes(10, 70_000), ReadVerdict::TooLarge);
        let mut b = ReadBudget::new(ReadPolicy::headers(), 0);
        assert_eq!(b.check(5_000), ReadVerdict::Ok);
        assert_eq!(b.on_bytes(10_001, 100_000), ReadVerdict::Timeout);
        assert_eq!(b.check(10_001), ReadVerdict::Timeout);
    }
}
