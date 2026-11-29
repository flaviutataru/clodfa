//! Token-bucket rate limiter per client key, in a bounded LRU (O(1) eviction).

use crate::key::ClientKey;
use lru::LruCache;
use std::num::NonZeroUsize;

struct Bucket {
    tokens: f64,
    updated_ms: u64,
}

pub struct RateLimiter {
    rate_per_s: f64,
    burst: f64,
    buckets: LruCache<ClientKey, Bucket>,
}

impl RateLimiter {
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
    pub fn allow(&mut self, key: ClientKey, now_ms: u64, multiplier: f64) -> bool {
        let burst = self.burst * multiplier;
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
}
