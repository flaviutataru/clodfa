//! Light proof-of-work challenge and pass tokens (stateless, HMAC-signed).
//!
//! Same formats as the Python reference (shield/challenge.py):
//! - challenge: `{expires}.{difficulty}.{rand}.{sig}`; the browser finds a nonce so that
//!   sha256("{token}:{nonce}") starts with `difficulty` zero bits.
//! - pass (cookie): `{expires}.{rand}.{sig}`, bound to the client key.
//!
//! Only the exact canonical form is accepted; client strings are length- and ASCII-checked;
//! solved challenges are remembered (bounded) to block replays.

use crate::key::ClientKey;
use hmac::{Hmac, KeyInit, Mac};
use lru::LruCache;
use sha2::{Digest, Sha256};
use std::num::NonZeroUsize;

type HmacSha256 = Hmac<Sha256>;

pub struct Challenger {
    secret: [u8; 32],
    pub difficulty: u32,
    pub ttl_s: u64,
    used: LruCache<String, u64>,
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn ct_eq(a: &str, b: &str) -> bool {
    a.len() == b.len()
        && a.bytes()
            .zip(b.bytes())
            .fold(0u8, |acc, (x, y)| acc | (x ^ y))
            == 0
}

fn plain(s: &str, max: usize) -> bool {
    !s.is_empty() && s.len() <= max && s.bytes().all(|b| b.is_ascii_graphic())
}

pub fn leading_zero_bits(d: &[u8]) -> u32 {
    let mut bits = 0;
    for &b in d {
        if b == 0 {
            bits += 8;
        } else {
            return bits + b.leading_zeros();
        }
    }
    bits
}

fn digest(token: &str, nonce: &str) -> Vec<u8> {
    let mut h = Sha256::new();
    h.update(token.as_bytes());
    h.update(b":");
    h.update(nonce.as_bytes());
    h.finalize().to_vec()
}

impl Challenger {
    /// `secret`: pass a persistent secret shared by all workers; `None` draws a random one
    /// (then a restart or another worker rejects outstanding tokens).
    pub fn new(secret: Option<[u8; 32]>, difficulty: u32, ttl_s: u64, max_used: usize) -> Self {
        let secret = secret.unwrap_or_else(|| {
            let mut s = [0u8; 32];
            getrandom::getrandom(&mut s).expect("OS randomness");
            s
        });
        Self {
            secret,
            difficulty,
            ttl_s,
            used: LruCache::new(NonZeroUsize::new(max_used.max(1)).unwrap()),
        }
    }

    fn sign(&self, payload: &str) -> String {
        let mut m = <HmacSha256 as KeyInit>::new_from_slice(&self.secret).expect("any key length");
        m.update(payload.as_bytes());
        hex(&m.finalize().into_bytes())[..32].to_string()
    }

    fn rand_hex() -> String {
        let mut r = [0u8; 8];
        getrandom::getrandom(&mut r).expect("OS randomness");
        hex(&r)
    }

    pub fn issue(&self, key: ClientKey, now_s: u64) -> String {
        let expires = now_s + self.ttl_s;
        let rand = Self::rand_hex();
        let sig = self.sign(&format!("{key}|{expires}|{}|{rand}", self.difficulty));
        format!("{expires}.{}.{rand}.{sig}", self.difficulty)
    }

    pub fn verify(&mut self, key: ClientKey, token: &str, nonce: &str, now_s: u64) -> bool {
        if !plain(token, 100) || !plain(nonce, 32) {
            return false;
        }
        let parts: Vec<&str> = token.split('.').collect();
        if parts.len() != 4 {
            return false;
        }
        let (Ok(expires), Ok(diff)) = (parts[0].parse::<u64>(), parts[1].parse::<u32>()) else {
            return false;
        };
        let (rand, sig) = (parts[2], parts[3]);
        if format!("{expires}.{diff}.{rand}.{sig}") != token || expires < now_s || diff > 64 {
            return false; // non-canonical, expired or absurd
        }
        if !ct_eq(sig, &self.sign(&format!("{key}|{expires}|{diff}|{rand}"))) {
            return false; // forged, or issued to another client
        }
        if self.used.contains(sig) {
            return false; // replayed
        }
        if leading_zero_bits(&digest(token, nonce)) < diff {
            return false;
        }
        self.used.put(sig.to_string(), expires);
        true
    }

    pub fn issue_pass(&self, key: ClientKey, now_s: u64, ttl_s: u64) -> String {
        let expires = now_s + ttl_s;
        let rand = Self::rand_hex();
        let sig = self.sign(&format!("pass|{key}|{expires}|{rand}"));
        format!("{expires}.{rand}.{sig}")
    }

    pub fn verify_pass(&self, key: ClientKey, token: &str, now_s: u64) -> bool {
        if !plain(token, 80) {
            return false;
        }
        let parts: Vec<&str> = token.split('.').collect();
        if parts.len() != 3 {
            return false;
        }
        let Ok(expires) = parts[0].parse::<u64>() else {
            return false;
        };
        if expires.to_string() != parts[0] || expires < now_s {
            return false;
        }
        ct_eq(
            parts[2],
            &self.sign(&format!("pass|{key}|{expires}|{}", parts[1])),
        )
    }
}

/// Reference solver (what the browser JS does). Used in tests.
pub fn solve(token: &str) -> Option<String> {
    let diff: u32 = token.split('.').nth(1)?.parse().ok()?;
    (0..50_000_000u64)
        .map(|n| n.to_string())
        .find(|n| leading_zero_bits(&digest(token, n)) >= diff)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn k(s: &str) -> ClientKey {
        ClientKey::parse(s).unwrap()
    }

    #[test]
    fn solve_verify_no_replay() {
        let mut c = Challenger::new(None, 8, 120, 100);
        let t = c.issue(k("192.0.2.1"), 0);
        let n = solve(&t).unwrap();
        assert!(c.verify(k("192.0.2.1"), &t, &n, 1));
        assert!(!c.verify(k("192.0.2.1"), &t, &n, 1), "replay");
    }

    #[test]
    fn bound_to_client_and_expires() {
        let mut c = Challenger::new(None, 8, 10, 100);
        let t = c.issue(k("192.0.2.1"), 0);
        let n = solve(&t).unwrap();
        assert!(!c.verify(k("192.0.2.2"), &t, &n, 1));
        assert!(!c.verify(k("192.0.2.1"), &t, &n, 11));
    }

    #[test]
    fn garbage_and_variants_rejected() {
        let mut c = Challenger::new(None, 8, 120, 100);
        for g in [
            "99999.ab.é",
            "é",
            "1.2.3.é",
            &"a".repeat(10_000),
            "1.2",
            "....",
            "\n",
        ] {
            assert!(!c.verify(k("192.0.2.1"), g, "1", 0));
            assert!(!c.verify_pass(k("192.0.2.1"), g, 0));
        }
        let t = c.issue(k("192.0.2.1"), 0);
        let v = format!("0{t}");
        let n = solve(&v).unwrap();
        assert!(!c.verify(k("192.0.2.1"), &v, &n, 1), "zero-padded variant");
    }

    #[test]
    fn pass_tokens() {
        let c = Challenger::new(None, 8, 120, 100);
        let p = c.issue_pass(k("192.0.2.1"), 0, 86_400);
        assert!(c.verify_pass(k("192.0.2.1"), &p, 10));
        assert!(!c.verify_pass(k("192.0.2.2"), &p, 10));
        assert!(!c.verify_pass(k("192.0.2.1"), &p, 86_401));
    }

    #[test]
    fn replay_table_bounded() {
        let mut c = Challenger::new(None, 1, 120, 50);
        for _ in 0..200 {
            let t = c.issue(k("192.0.2.1"), 0);
            let n = solve(&t).unwrap();
            c.verify(k("192.0.2.1"), &t, &n, 1);
        }
        assert!(c.used.len() <= 50);
    }
}
