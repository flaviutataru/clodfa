//! Verified crawlers (task T4): pure logic, no network.
//!
//! A client that says "I am Googlebot" in its User-Agent proves nothing. Search engines publish
//! two ways to check it, and Clodfa supports both:
//!
//! 1. **Published IP ranges** (JSON, CIDR lists): a cheap in-memory lookup, no DNS, preferred.
//! 2. **Reverse DNS + forward confirm**: PTR of the IP must end in an official domain (on a dot
//!    boundary), and the forward lookup of that name must return the same IP.
//!
//! Rules enforced here (docs/HANDOFF.md section 4 and docs/EDGE_DEFENSES.md):
//! - Verification never blocks the request path: [`CrawlerVerifier::classify`] only reads caches
//!   and queues work. A worker drains the queue with [`CrawlerVerifier::next_pending`] and either
//!   calls [`CrawlerVerifier::verify`] with a blocking [`Resolver`], or drives the same logic
//!   step by step with an async resolver and no lock held during DNS:
//!   [`CrawlerVerifier::rdns_candidates`] → forward lookups → [`conclude`] →
//!   [`CrawlerVerifier::record`].
//! - A *pending* claimant is never struck or banned, but it is not free either: it shares one
//!   small global budget ([`PendingBudget`]) so a flood of fake "Googlebot" requests cannot
//!   skate through.
//! - A verified crawler is exempt from challenges and bans, never from rate limiting, and it
//!   **never earns trust**: [`Status`] carries no trust information on purpose.
//! - Unknown clients cost no memory and no DNS: only a client whose User-Agent claims a crawler
//!   is ever queued, and every table here is a bounded LRU.

use lru::LruCache;
use std::net::IpAddr;
use std::num::NonZeroUsize;

// ---------------------------------------------------------------- resolver

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DnsError {
    /// NXDOMAIN or no record: a definite "no".
    NotFound,
    /// Timeout, SERVFAIL, network trouble: says nothing about the client; retry later.
    Temporary,
}

/// DNS access behind a trait so tests never touch the network. The real implementation lives in
/// the proxy crate and must apply its own timeout (1 to 2 s) and run off the request path.
pub trait Resolver {
    /// PTR names for an address.
    fn reverse(&self, ip: IpAddr) -> Result<Vec<String>, DnsError>;
    /// A and AAAA records for a name.
    fn forward(&self, host: &str) -> Result<Vec<IpAddr>, DnsError>;
}

// ---------------------------------------------------------------- profiles

/// One crawler operator: how it announces itself and which DNS domains are officially its own.
#[derive(Debug, Clone)]
pub struct CrawlerProfile {
    pub name: &'static str,
    /// Lower-case substrings looked for in the User-Agent (a claim, not proof).
    pub ua_tokens: Vec<&'static str>,
    /// Official reverse-DNS domains, without a leading dot.
    pub rdns_suffixes: Vec<&'static str>,
}

impl CrawlerProfile {
    /// Domains from Google's "Verify requests from Google crawlers and fetchers".
    pub fn google() -> Self {
        Self {
            name: "google",
            ua_tokens: vec![
                "googlebot",
                "google-inspectiontool",
                "googleother",
                "adsbot-google",
                "mediapartners-google",
                "apis-google",
                "storebot-google",
                "google-extended",
            ],
            rdns_suffixes: vec!["googlebot.com", "google.com", "googleusercontent.com"],
        }
    }

    /// Bing documents `search.msn.com` for Bingbot (not re-fetched in this session: re-check).
    pub fn bing() -> Self {
        Self {
            name: "bing",
            ua_tokens: vec!["bingbot", "bingpreview", "adidxbot"],
            rdns_suffixes: vec!["search.msn.com"],
        }
    }

    /// Apple documents `applebot.apple.com` (not re-fetched in this session: re-check).
    pub fn apple() -> Self {
        Self {
            name: "apple",
            ua_tokens: vec!["applebot"],
            rdns_suffixes: vec!["applebot.apple.com"],
        }
    }

    /// Yandex documents these domains (not re-fetched in this session: re-check).
    pub fn yandex() -> Self {
        Self {
            name: "yandex",
            ua_tokens: vec!["yandexbot", "yandeximages", "yandexmobilebot"],
            rdns_suffixes: vec!["yandex.ru", "yandex.net", "yandex.com"],
        }
    }

    pub fn defaults() -> Vec<Self> {
        vec![Self::google(), Self::bing(), Self::apple(), Self::yandex()]
    }
}

// ---------------------------------------------------------------- CIDR sets

/// Safety limits for a downloaded range list. A poisoned or corrupted file claiming `0.0.0.0/0`
/// would turn into "everybody is Googlebot", so overly broad prefixes are rejected outright.
#[derive(Debug, Clone, Copy)]
pub struct RangeLimits {
    pub max_bytes: usize,
    pub max_prefixes: usize,
    pub min_v4_len: u8,
    pub min_v6_len: u8,
}

impl Default for RangeLimits {
    fn default() -> Self {
        Self {
            max_bytes: 2 * 1024 * 1024,
            max_prefixes: 20_000,
            min_v4_len: 16,
            min_v6_len: 32,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RangeError {
    TooLarge,
    TooMany,
    Empty,
    BadPrefix(String),
    TooBroad(String),
}

#[derive(Debug, Clone, Default)]
pub struct CidrSet {
    v4: Vec<(u32, u8)>,
    v6: Vec<(u128, u8)>,
}

fn mask4(len: u8) -> u32 {
    if len == 0 {
        0
    } else {
        u32::MAX << (32 - u32::from(len))
    }
}

fn mask6(len: u8) -> u128 {
    if len == 0 {
        0
    } else {
        u128::MAX << (128 - u32::from(len))
    }
}

impl CidrSet {
    pub fn len(&self) -> usize {
        self.v4.len() + self.v6.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Parse and add `a.b.c.d/len` or `v6/len`. Host bits are cleared.
    pub fn add(&mut self, cidr: &str, limits: &RangeLimits) -> Result<(), RangeError> {
        let bad = || RangeError::BadPrefix(cidr.chars().take(64).collect());
        let (addr, len) = cidr.split_once('/').ok_or_else(bad)?;
        let len: u8 = len.parse().map_err(|_| bad())?;
        match addr.parse::<IpAddr>().map_err(|_| bad())? {
            IpAddr::V4(a) => {
                if len > 32 {
                    return Err(bad());
                }
                if len < limits.min_v4_len {
                    return Err(RangeError::TooBroad(cidr.chars().take(64).collect()));
                }
                self.v4.push((u32::from(a) & mask4(len), len));
            }
            IpAddr::V6(a) => {
                if len > 128 {
                    return Err(bad());
                }
                if len < limits.min_v6_len {
                    return Err(RangeError::TooBroad(cidr.chars().take(64).collect()));
                }
                self.v6.push((u128::from(a) & mask6(len), len));
            }
        }
        Ok(())
    }

    /// Add every prefix of `other` (several published files for one operator).
    pub fn extend(&mut self, other: CidrSet) {
        self.v4.extend(other.v4);
        self.v6.extend(other.v6);
    }

    /// Linear scan: published lists hold a few hundred prefixes, and this runs only for clients
    /// that claim to be a crawler. Switch to a sorted/trie layout if a list ever exceeds ~5k.
    pub fn contains(&self, ip: IpAddr) -> bool {
        match normalise(ip) {
            IpAddr::V4(a) => {
                let x = u32::from(a);
                self.v4.iter().any(|&(n, l)| x & mask4(l) == n)
            }
            IpAddr::V6(a) => {
                let x = u128::from(a);
                self.v6.iter().any(|&(n, l)| x & mask6(l) == n)
            }
        }
    }
}

/// Result of parsing one published JSON file.
#[derive(Debug, Clone)]
pub struct RangeList {
    pub creation_time: Option<String>,
    pub set: CidrSet,
}

/// Read the strings of a JSON text, yielding `(is_key, value)`. Not a general JSON parser: it
/// understands only what the Google/Bing range files use (objects, arrays, string values), and
/// that is enough because we only look for the keys `ipv4Prefix`, `ipv6Prefix`, `creationTime`.
fn json_strings(text: &str) -> Vec<(bool, String)> {
    let chars: Vec<char> = text.chars().collect();
    let mut out = Vec::new();
    let mut i = 0;
    while i < chars.len() {
        if chars[i] != '"' {
            i += 1;
            continue;
        }
        i += 1;
        let mut s = String::new();
        while i < chars.len() && chars[i] != '"' {
            if chars[i] == '\\' && i + 1 < chars.len() {
                i += 1; // keep the escaped char literally: prefixes never contain escapes
            }
            s.push(chars[i]);
            i += 1;
        }
        i += 1;
        let mut j = i;
        while j < chars.len() && chars[j].is_whitespace() {
            j += 1;
        }
        out.push((j < chars.len() && chars[j] == ':', s));
    }
    out
}

/// Load a Google/Bing style range file:
/// `{"creationTime": "...", "prefixes": [{"ipv4Prefix": "66.249.64.0/27"}, {"ipv6Prefix": "2001:4860:4801::/48"}]}`.
/// All-or-nothing: any bad entry rejects the whole file so the caller keeps the previous list.
pub fn load_ranges_json(json: &str, limits: &RangeLimits) -> Result<RangeList, RangeError> {
    if json.len() > limits.max_bytes {
        return Err(RangeError::TooLarge);
    }
    let mut set = CidrSet::default();
    let mut creation_time = None;
    let mut key: Option<String> = None;
    for (is_key, s) in json_strings(json) {
        if is_key {
            key = Some(s);
            continue;
        }
        match key.take().as_deref() {
            Some("ipv4Prefix") | Some("ipv6Prefix") => {
                if set.len() >= limits.max_prefixes {
                    return Err(RangeError::TooMany);
                }
                set.add(&s, limits)?;
            }
            Some("creationTime") => creation_time = Some(s.chars().take(64).collect()),
            _ => {}
        }
    }
    if set.is_empty() {
        return Err(RangeError::Empty);
    }
    Ok(RangeList { creation_time, set })
}

// ---------------------------------------------------------------- verifier

fn normalise(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
        v4 => v4,
    }
}

/// What the shield learns about a client at this instant. There is deliberately no trust here.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    /// The User-Agent does not claim to be a crawler, and the IP is not in a published list.
    NotClaimed,
    /// Proven by published ranges or reverse DNS + forward confirm. Index into the profiles.
    Verified(usize),
    /// Claims to be a crawler; verification is queued or waiting for a DNS retry.
    Pending(usize),
    /// Claims to be a crawler and failed verification: treat as an ordinary client.
    Impostor(usize),
}

/// How the shield should treat a status.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Handling {
    /// Normal path (challenge, strikes, ban, trust earning). Also used for impostors.
    Normal,
    /// No challenge, no ban, no trust; still rate-limited with the crawler's own bucket.
    VerifiedCrawler,
    /// No challenge, no strike, no ban, no trust; limited by the shared [`PendingBudget`].
    PendingClaim,
}

/// Outcome of one reverse + forward DNS check, before caching.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verification {
    /// Proven: index into the profiles.
    Verified(usize),
    /// A definite no (no PTR, wrong domain, forward mismatch).
    Rejected,
    /// DNS trouble: says nothing about the client; retry after `error_ttl_ms`.
    Temporary,
}

/// Decide from the forward lookups of the candidate names (as returned by
/// [`CrawlerVerifier::rdns_candidates`]): verified if any candidate resolves back to `ip`.
pub fn conclude(ip: IpAddr, forward: &[(usize, Result<Vec<IpAddr>, DnsError>)]) -> Verification {
    let ip = normalise(ip);
    let mut temporary = false;
    for (idx, res) in forward {
        match res {
            Ok(addrs) if addrs.iter().any(|a| normalise(*a) == ip) => {
                return Verification::Verified(*idx)
            }
            Ok(_) | Err(DnsError::NotFound) => {}
            Err(DnsError::Temporary) => temporary = true,
        }
    }
    if temporary {
        Verification::Temporary
    } else {
        Verification::Rejected
    }
}

impl Status {
    /// What the shield's `Request::crawler` should say. Impostors are ordinary clients.
    pub fn crawler_status(self) -> crate::shield::CrawlerStatus {
        use crate::shield::CrawlerStatus;
        match self {
            Status::Verified(_) => CrawlerStatus::Verified,
            Status::Pending(_) => CrawlerStatus::Pending,
            Status::NotClaimed | Status::Impostor(_) => CrawlerStatus::None,
        }
    }

    pub fn handling(self) -> Handling {
        match self {
            Status::Verified(_) => Handling::VerifiedCrawler,
            Status::Pending(_) => Handling::PendingClaim,
            Status::NotClaimed | Status::Impostor(_) => Handling::Normal,
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct CrawlerConfig {
    pub positive_ttl_ms: u64,
    pub negative_ttl_ms: u64,
    /// After a temporary DNS failure, wait this long before queueing the address again.
    pub error_ttl_ms: u64,
    pub max_cache: usize,
    pub max_pending: usize,
    /// PTR names examined per address (an attacker can publish huge PTR sets).
    pub max_ptr_names: usize,
}

impl Default for CrawlerConfig {
    fn default() -> Self {
        Self {
            positive_ttl_ms: 24 * 3600 * 1000,
            negative_ttl_ms: 3600 * 1000,
            error_ttl_ms: 30 * 1000,
            max_cache: 50_000,
            max_pending: 1_000,
            max_ptr_names: 4,
        }
    }
}

#[derive(Clone, Copy)]
enum Cached {
    Verified(usize),
    Rejected,
    Error,
}

struct Entry {
    what: Cached,
    expires_ms: u64,
}

pub struct CrawlerVerifier {
    cfg: CrawlerConfig,
    profiles: Vec<CrawlerProfile>,
    ranges: Vec<CidrSet>,
    cache: LruCache<IpAddr, Entry>,
    pending: LruCache<IpAddr, usize>,
}

fn lru<K: std::hash::Hash + Eq, V>(n: usize) -> LruCache<K, V> {
    LruCache::new(NonZeroUsize::new(n.max(1)).unwrap())
}

impl CrawlerVerifier {
    pub fn new(cfg: CrawlerConfig, profiles: Vec<CrawlerProfile>) -> Self {
        let ranges = profiles.iter().map(|_| CidrSet::default()).collect();
        Self {
            cache: lru(cfg.max_cache),
            pending: lru(cfg.max_pending),
            cfg,
            profiles,
            ranges,
        }
    }

    pub fn profile_name(&self, idx: usize) -> &'static str {
        self.profiles.get(idx).map_or("unknown", |p| p.name)
    }

    /// Replace one operator's published ranges. Call only with a list that passed
    /// [`load_ranges_json`]; a failed refresh keeps the previous list.
    pub fn set_ranges(&mut self, idx: usize, list: RangeList) {
        if let Some(slot) = self.ranges.get_mut(idx) {
            *slot = list.set;
        }
    }

    fn claim(&self, ua: &str) -> Option<usize> {
        let ua = ua.to_ascii_lowercase();
        self.profiles
            .iter()
            .position(|p| p.ua_tokens.iter().any(|t| ua.contains(t)))
    }

    /// Request-path call: caches and queue only, never DNS.
    pub fn classify(&mut self, ip: IpAddr, user_agent: &str, now_ms: u64) -> Status {
        let ip = normalise(ip);
        if let Some(i) = self.ranges.iter().position(|r| r.contains(ip)) {
            return Status::Verified(i);
        }
        let claim = self.claim(user_agent);
        let fresh = match self.cache.get(&ip) {
            Some(e) if e.expires_ms > now_ms => Some(e.what),
            _ => None,
        };
        match (fresh, claim) {
            (Some(Cached::Verified(i)), _) => Status::Verified(i),
            (Some(Cached::Rejected), Some(c)) => Status::Impostor(c),
            (Some(Cached::Rejected), None) => Status::NotClaimed,
            (Some(Cached::Error), Some(c)) => Status::Pending(c),
            (Some(Cached::Error), None) => Status::NotClaimed,
            (None, None) => Status::NotClaimed,
            (None, Some(c)) => {
                // Bounded: when full, the oldest waiting address is forgotten (it will be
                // queued again by its next request).
                self.pending.put(ip, c);
                Status::Pending(c)
            }
        }
    }

    /// Worker side: take the next address waiting for verification.
    pub fn next_pending(&mut self) -> Option<(IpAddr, usize)> {
        self.pending.pop_lru()
    }

    pub fn pending_len(&self) -> usize {
        self.pending.len()
    }

    /// Worker side (blocking resolver): reverse DNS + forward confirm, then cache the outcome.
    pub fn verify<R: Resolver>(&mut self, ip: IpAddr, resolver: &R, now_ms: u64) -> Status {
        let ip = normalise(ip);
        let v = match resolver.reverse(ip) {
            Err(DnsError::NotFound) => Verification::Rejected,
            Err(DnsError::Temporary) => Verification::Temporary,
            Ok(names) => {
                let forward: Vec<_> = self
                    .rdns_candidates(&names)
                    .into_iter()
                    .map(|(name, idx)| (idx, resolver.forward(&name)))
                    .collect();
                conclude(ip, &forward)
            }
        };
        self.record(ip, v, now_ms)
    }

    /// Async step 2: the PTR names worth a forward lookup (official domain on a dot boundary,
    /// normalised, at most `max_ptr_names` examined), with their profile index.
    pub fn rdns_candidates(&self, ptr_names: &[String]) -> Vec<(String, usize)> {
        ptr_names
            .iter()
            .take(self.cfg.max_ptr_names)
            .filter_map(|raw| {
                let name = raw.trim_end_matches('.').to_ascii_lowercase();
                self.profile_for_host(&name).map(|i| (name, i))
            })
            .collect()
    }

    /// Async step 4: cache an outcome (from [`conclude`], or `Rejected`/`Temporary` when the
    /// reverse lookup itself failed) and return the status the next request will see.
    pub fn record(&mut self, ip: IpAddr, v: Verification, now_ms: u64) -> Status {
        let ip = normalise(ip);
        let (what, ttl) = match v {
            Verification::Verified(i) => (Cached::Verified(i), self.cfg.positive_ttl_ms),
            Verification::Rejected => (Cached::Rejected, self.cfg.negative_ttl_ms),
            Verification::Temporary => (Cached::Error, self.cfg.error_ttl_ms),
        };
        self.cache.put(
            ip,
            Entry {
                what,
                expires_ms: now_ms.saturating_add(ttl),
            },
        );
        match what {
            Cached::Verified(i) => Status::Verified(i),
            Cached::Rejected => Status::NotClaimed,
            Cached::Error => Status::NotClaimed,
        }
    }

    /// Suffix match on a dot boundary: `crawl-1.googlebot.com` yes, `evilgooglebot.com` no,
    /// `googlebot.com.evil.net` no.
    fn profile_for_host(&self, host: &str) -> Option<usize> {
        self.profiles.iter().position(|p| {
            p.rdns_suffixes.iter().any(|s| {
                host.len() > s.len()
                    && host.ends_with(s)
                    && host.as_bytes()[host.len() - s.len() - 1] == b'.'
            })
        })
    }
}

// ---------------------------------------------------------------- pending budget

/// One global token bucket for every client whose crawler claim is still being verified.
/// Fake-Googlebot floods drain it and then fall back to the normal path.
pub struct PendingBudget {
    rate_per_s: f64,
    burst: f64,
    tokens: f64,
    updated_ms: u64,
}

impl PendingBudget {
    pub fn new(rate_per_s: f64, burst: f64) -> Self {
        assert!(rate_per_s.is_finite() && rate_per_s > 0.0);
        assert!(burst.is_finite() && burst > 0.0);
        Self {
            rate_per_s,
            burst,
            tokens: burst,
            updated_ms: 0,
        }
    }

    /// `true` = serve under the pending exemption; `false` = use the normal path.
    pub fn allow(&mut self, now_ms: u64) -> bool {
        let dt = now_ms.saturating_sub(self.updated_ms) as f64 / 1000.0;
        self.updated_ms = now_ms.max(self.updated_ms);
        self.tokens = (self.tokens + dt * self.rate_per_s).min(self.burst);
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            true
        } else {
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;
    use std::collections::HashMap;
    use std::net::Ipv4Addr;

    #[derive(Default)]
    struct Fake {
        ptr: HashMap<IpAddr, Result<Vec<String>, DnsError>>,
        fwd: HashMap<String, Result<Vec<IpAddr>, DnsError>>,
        lookups: Cell<u32>,
    }

    impl Resolver for Fake {
        fn reverse(&self, ip: IpAddr) -> Result<Vec<String>, DnsError> {
            self.lookups.set(self.lookups.get() + 1);
            self.ptr
                .get(&ip)
                .cloned()
                .unwrap_or(Err(DnsError::NotFound))
        }
        fn forward(&self, host: &str) -> Result<Vec<IpAddr>, DnsError> {
            self.lookups.set(self.lookups.get() + 1);
            self.fwd
                .get(host)
                .cloned()
                .unwrap_or(Err(DnsError::NotFound))
        }
    }

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn verifier() -> CrawlerVerifier {
        CrawlerVerifier::new(CrawlerConfig::default(), CrawlerProfile::defaults())
    }

    fn good_google() -> Fake {
        let mut f = Fake::default();
        f.ptr.insert(
            ip("66.249.66.1"),
            Ok(vec!["crawl-66-249-66-1.googlebot.com.".into()]),
        );
        f.fwd.insert(
            "crawl-66-249-66-1.googlebot.com".into(),
            Ok(vec![ip("66.249.66.1")]),
        );
        f
    }

    const GB: &str = "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)";

    #[test]
    fn rdns_forward_confirm_verifies() {
        let mut v = verifier();
        let f = good_google();
        let a = ip("66.249.66.1");
        assert_eq!(v.classify(a, GB, 0), Status::Pending(0));
        assert_eq!(v.next_pending(), Some((a, 0)));
        assert_eq!(v.verify(a, &f, 10), Status::Verified(0));
        assert_eq!(v.classify(a, GB, 20), Status::Verified(0));
        // verified by IP, whatever the UA says afterwards
        assert_eq!(v.classify(a, "curl/8", 20), Status::Verified(0));
        assert_eq!(v.profile_name(0), "google");
    }

    #[test]
    fn forward_mismatch_is_impostor() {
        let mut v = verifier();
        let mut f = good_google();
        // attacker owns the PTR of 6.6.6.6 and points it at a Google name, but cannot change
        // the forward record of googlebot.com
        f.ptr.insert(
            ip("6.6.6.6"),
            Ok(vec!["crawl-66-249-66-1.googlebot.com".into()]),
        );
        let a = ip("6.6.6.6");
        v.classify(a, GB, 0);
        v.verify(a, &f, 1);
        assert_eq!(v.classify(a, GB, 2), Status::Impostor(0));
        assert_eq!(v.classify(a, "Mozilla/5.0 Firefox", 2), Status::NotClaimed);
        assert_eq!(Status::Impostor(0).handling(), Handling::Normal);
    }

    #[test]
    fn suffix_must_sit_on_a_dot_boundary() {
        let mut v = verifier();
        let mut f = Fake::default();
        for (addr, name) in [
            ("1.1.1.1", "evilgooglebot.com"),
            ("1.1.1.2", "googlebot.com.evil.net"),
            ("1.1.1.3", "googlebot.com"), // the bare domain itself is not a crawler host
        ] {
            f.ptr.insert(ip(addr), Ok(vec![name.into()]));
            f.fwd.insert(name.into(), Ok(vec![ip(addr)]));
            v.classify(ip(addr), GB, 0);
            v.verify(ip(addr), &f, 1);
            assert_eq!(v.classify(ip(addr), GB, 2), Status::Impostor(0), "{name}");
        }
    }

    #[test]
    fn case_and_trailing_dot_are_normalised() {
        let mut v = verifier();
        let mut f = Fake::default();
        f.ptr.insert(
            ip("40.77.167.1"),
            Ok(vec!["MSNBOT-40-77-167-1.Search.MSN.com.".into()]),
        );
        f.fwd.insert(
            "msnbot-40-77-167-1.search.msn.com".into(),
            Ok(vec![ip("40.77.167.1")]),
        );
        assert_eq!(v.verify(ip("40.77.167.1"), &f, 0), Status::Verified(1));
        assert_eq!(v.profile_name(1), "bing");
    }

    #[test]
    fn temporary_dns_failure_never_condemns() {
        let mut v = verifier();
        let mut f = good_google();
        f.ptr.insert(ip("66.249.66.2"), Err(DnsError::Temporary));
        let a = ip("66.249.66.2");
        assert_eq!(v.classify(a, GB, 0), Status::Pending(0));
        v.next_pending();
        v.verify(a, &f, 1);
        // still pending (never Impostor), and not re-queued until the error TTL passes
        assert_eq!(v.classify(a, GB, 100), Status::Pending(0));
        assert_eq!(v.pending_len(), 0);
        assert_eq!(Status::Pending(0).handling(), Handling::PendingClaim);
        // after the error TTL it is queued again
        assert_eq!(v.classify(a, GB, 31_000), Status::Pending(0));
        assert_eq!(v.pending_len(), 1);
    }

    #[test]
    fn forward_temporary_failure_is_not_a_rejection() {
        let mut v = verifier();
        let mut f = Fake::default();
        f.ptr
            .insert(ip("66.249.66.3"), Ok(vec!["crawl-3.googlebot.com".into()]));
        f.fwd
            .insert("crawl-3.googlebot.com".into(), Err(DnsError::Temporary));
        let a = ip("66.249.66.3");
        v.classify(a, GB, 0);
        v.verify(a, &f, 1);
        assert_eq!(v.classify(a, GB, 2), Status::Pending(0));
    }

    #[test]
    fn non_claiming_clients_cost_nothing() {
        let mut v = verifier();
        for i in 0..1000u32 {
            let a = IpAddr::V4(Ipv4Addr::from(0x0a00_0000 + i));
            assert_eq!(
                v.classify(a, "Mozilla/5.0 Firefox/130", 0),
                Status::NotClaimed
            );
        }
        assert_eq!(v.pending_len(), 0);
        assert!(v.cache.is_empty());
    }

    #[test]
    fn pending_queue_and_cache_are_bounded() {
        let cfg = CrawlerConfig {
            max_pending: 10,
            max_cache: 5,
            ..CrawlerConfig::default()
        };
        let mut v = CrawlerVerifier::new(cfg, CrawlerProfile::defaults());
        let f = Fake::default();
        for i in 0..100u32 {
            v.classify(IpAddr::V4(Ipv4Addr::from(0x0a00_0000 + i)), GB, 0);
        }
        assert_eq!(v.pending_len(), 10);
        for i in 0..100u32 {
            v.verify(IpAddr::V4(Ipv4Addr::from(0x0b00_0000 + i)), &f, 0);
        }
        assert_eq!(v.cache.len(), 5);
    }

    #[test]
    fn ptr_names_examined_are_capped() {
        let mut v = verifier();
        let mut f = Fake::default();
        let mut names: Vec<String> = (0..10).map(|i| format!("junk{i}.example.net")).collect();
        names.push("crawl-9.googlebot.com".into()); // 11th: beyond max_ptr_names
        f.ptr.insert(ip("66.249.66.9"), Ok(names));
        f.fwd
            .insert("crawl-9.googlebot.com".into(), Ok(vec![ip("66.249.66.9")]));
        v.verify(ip("66.249.66.9"), &f, 0);
        assert_eq!(f.lookups.get(), 1, "junk names cost no forward lookups");
        assert_eq!(v.classify(ip("66.249.66.9"), GB, 1), Status::Impostor(0));
    }

    #[test]
    fn ipv4_mapped_addresses_match_ipv4_results() {
        let mut v = verifier();
        let f = good_google();
        v.verify(ip("::ffff:66.249.66.1"), &f, 0);
        assert_eq!(v.classify(ip("66.249.66.1"), GB, 1), Status::Verified(0));
    }

    #[test]
    fn expired_positive_entries_are_rechecked() {
        let mut v = verifier();
        let f = good_google();
        let a = ip("66.249.66.1");
        v.verify(a, &f, 0);
        let day = 24 * 3600 * 1000;
        assert_eq!(v.classify(a, GB, day - 1), Status::Verified(0));
        assert_eq!(v.classify(a, GB, day + 1), Status::Pending(0));
    }

    const SAMPLE: &str = r#"{
      "creationTime": "2026-11-30T08:00:00.000000",
      "prefixes": [
        {"ipv4Prefix": "66.249.64.0/27"},
        {"ipv6Prefix": "2001:4860:4801:10::/64"},
        {"ipv4Prefix": "192.178.5.0/27"}
      ]
    }"#;

    #[test]
    fn ranges_load_and_match_without_dns() {
        let list = load_ranges_json(SAMPLE, &RangeLimits::default()).unwrap();
        assert_eq!(
            list.creation_time.as_deref(),
            Some("2026-11-30T08:00:00.000000")
        );
        assert_eq!(list.set.len(), 3);
        let mut v = verifier();
        v.set_ranges(0, list);
        assert_eq!(
            v.classify(ip("66.249.64.5"), "curl/8", 0),
            Status::Verified(0)
        );
        assert_eq!(
            v.classify(ip("2001:4860:4801:10::abcd"), "", 0),
            Status::Verified(0)
        );
        assert_eq!(
            v.classify(ip("66.249.64.40"), "curl/8", 0),
            Status::NotClaimed
        );
        assert_eq!(v.pending_len(), 0);
    }

    #[test]
    fn hostile_range_files_are_rejected_whole() {
        let l = RangeLimits::default();
        let broad = r#"{"prefixes":[{"ipv4Prefix":"0.0.0.0/0"}]}"#;
        assert!(matches!(
            load_ranges_json(broad, &l),
            Err(RangeError::TooBroad(_))
        ));
        let broad6 = r#"{"prefixes":[{"ipv6Prefix":"2000::/3"}]}"#;
        assert!(matches!(
            load_ranges_json(broad6, &l),
            Err(RangeError::TooBroad(_))
        ));
        let bad = r#"{"prefixes":[{"ipv4Prefix":"66.249.64.0/27"},{"ipv4Prefix":"nonsense"}]}"#;
        assert!(matches!(
            load_ranges_json(bad, &l),
            Err(RangeError::BadPrefix(_))
        ));
        let bad2 = r#"{"prefixes":[{"ipv4Prefix":"1.2.3.4/33"}]}"#;
        assert!(matches!(
            load_ranges_json(bad2, &l),
            Err(RangeError::BadPrefix(_))
        ));
        assert_eq!(load_ranges_json("{}", &l).unwrap_err(), RangeError::Empty);
        assert_eq!(load_ranges_json("", &l).unwrap_err(), RangeError::Empty);
        let tiny = RangeLimits { max_bytes: 10, ..l };
        assert_eq!(
            load_ranges_json(SAMPLE, &tiny).unwrap_err(),
            RangeError::TooLarge
        );
        let few = RangeLimits {
            max_prefixes: 2,
            ..l
        };
        assert_eq!(
            load_ranges_json(SAMPLE, &few).unwrap_err(),
            RangeError::TooMany
        );
    }

    #[test]
    fn failed_refresh_keeps_previous_ranges() {
        let mut v = verifier();
        v.set_ranges(
            0,
            load_ranges_json(SAMPLE, &RangeLimits::default()).unwrap(),
        );
        // a corrupt download is an Err: the caller simply does not call set_ranges
        assert!(load_ranges_json("<html>502</html>", &RangeLimits::default()).is_err());
        assert_eq!(v.classify(ip("66.249.64.5"), "", 0), Status::Verified(0));
    }

    #[test]
    fn host_bits_are_cleared_in_prefixes() {
        let mut s = CidrSet::default();
        s.add("66.249.64.9/24", &RangeLimits::default()).unwrap();
        assert!(s.contains(ip("66.249.64.200")));
        assert!(!s.contains(ip("66.249.65.1")));
    }

    #[test]
    fn verified_crawler_has_no_trust_path() {
        // Status exposes no trust; the only exemptions are the ones listed in Handling.
        assert_eq!(Status::Verified(0).handling(), Handling::VerifiedCrawler);
        assert_eq!(Status::NotClaimed.handling(), Handling::Normal);
    }

    #[test]
    fn pending_budget_drains_then_refills() {
        let mut b = PendingBudget::new(10.0, 5.0);
        let granted = (0..20).filter(|_| b.allow(0)).count();
        assert_eq!(granted, 5);
        assert!(!b.allow(50));
        assert!(b.allow(1_000)); // 10 tokens/s refilled
    }
}
