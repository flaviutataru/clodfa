//! Token-bucket rate limiter per client key, in a bounded LRU (O(1) eviction).

use crate::key::ClientKey;
use lru::LruCache;
use std::hash::Hash;
use std::num::NonZeroUsize;

struct Bucket {
    tokens: f64,
    updated_ms: u64,
}

/// Keyed by client by default; the hierarchical limits reuse it keyed by prefix group.
pub struct RateLimiter<K: Hash + Eq = ClientKey> {
    rate_per_s: f64,
    burst: f64,
    buckets: LruCache<K, Bucket>,
}

impl<K: Hash + Eq> RateLimiter<K> {
    /// `rate_per_s` requests per second on average, bursts up to `burst`.
    pub fn new(rate_per_s: f64, burst: f64, max_keys: usize) -> Self {
        assert!(
            rate_per_s.is_finite() && rate_per_s > 0.0,
            "rate must be finite and > 0"
        );
        assert!(
            burst.is_finite() && burst > 0.0,
            "burst must be finite and > 0"
        );
        Self {
            rate_per_s,
            burst,
            buckets: LruCache::new(NonZeroUsize::new(max_keys.max(1)).unwrap()),
        }
    }

    /// `multiplier` raises the limit (trusted clients get a higher limit, never none).
    pub fn allow(&mut self, key: K, now_ms: u64, multiplier: f64) -> bool {
        let burst = (self.burst * multiplier).max(1.0); // a bucket can always hold one request
        let rate = self.rate_per_s * multiplier;
        let b = self.buckets.get_or_insert_mut(key, || Bucket {
            tokens: burst,
            updated_ms: now_ms,
        });
        let elapsed_s = now_ms.saturating_sub(b.updated_ms) as f64 / 1000.0; // clock can't go backwards
        b.tokens = (b.tokens + elapsed_s * rate).min(burst);
        b.updated_ms = now_ms;
        if b.tokens >= 1.0 {
            b.tokens -= 1.0;
            true
        } else {
            false
        }
    }

    pub fn len(&self) -> usize {
        self.buckets.len()
    }

    pub fn is_empty(&self) -> bool {
        self.buckets.is_empty()
    }
}

/// One global token bucket (no keys, no memory growth): used as the budget for brand-new clients.
pub struct TokenBucket {
    rate_per_s: f64,
    burst: f64,
    tokens: f64,
    updated_ms: u64,
}

impl TokenBucket {
    pub fn new(rate_per_s: f64, burst: f64) -> Self {
        assert!(
            rate_per_s.is_finite() && rate_per_s > 0.0,
            "rate must be finite and > 0"
        );
        assert!(
            burst.is_finite() && burst >= 1.0,
            "burst must be finite and >= 1"
        );
        Self {
            rate_per_s,
            burst,
            tokens: burst,
            updated_ms: 0,
        }
    }

    pub fn allow(&mut self, now_ms: u64) -> bool {
        let elapsed_s = now_ms.saturating_sub(self.updated_ms) as f64 / 1000.0;
        self.tokens = (self.tokens + elapsed_s * self.rate_per_s).min(self.burst);
        self.updated_ms = self.updated_ms.max(now_ms);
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

    fn k(s: &str) -> ClientKey {
        ClientKey::parse(s).unwrap()
    }

    #[test]
    fn burst_then_refill() {
        let mut rl = RateLimiter::new(1.0, 3.0, 100);
        let r: Vec<bool> = (0..4).map(|_| rl.allow(k("192.0.2.1"), 0, 1.0)).collect();
        assert_eq!(r, vec![true, true, true, false]);
        assert!(rl.allow(k("192.0.2.1"), 1000, 1.0));
    }

    #[test]
    fn bounded() {
        let mut rl = RateLimiter::new(1.0, 1.0, 10);
        for i in 0..1000u32 {
            rl.allow(ClientKey::V4(i), 0, 1.0);
        }
        assert_eq!(rl.len(), 10);
    }

    #[test]
    fn multiplier_raises_limit() {
        let mut rl = RateLimiter::new(1.0, 2.0, 10);
        let n = (0..10).filter(|_| rl.allow(k("192.0.2.2"), 0, 3.0)).count();
        assert_eq!(n, 6);
    }

    #[test]
    fn token_bucket_burst_and_refill() {
        let mut b = TokenBucket::new(2.0, 3.0);
        let r: Vec<bool> = (0..4).map(|_| b.allow(5000)).collect();
        assert_eq!(r, vec![true, true, true, false]);
        assert!(b.allow(5500)); // 1 token after 500 ms at 2/s
        assert!(!b.allow(5500));
        assert!(!b.allow(1)); // clock going backwards gives nothing
    }

    #[test]
    fn generic_keys() {
        let mut rl: RateLimiter<u64> = RateLimiter::new(1.0, 1.0, 4);
        assert!(rl.allow(7, 0, 1.0));
        assert!(!rl.allow(7, 0, 1.0));
        assert!(rl.allow(8, 0, 1.0));
    }
}
