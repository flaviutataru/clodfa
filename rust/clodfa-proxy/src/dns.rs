//! Crawler verification off the request path.
//!
//! The request path only calls `CrawlerVerifier::classify` (cache lookups, no I/O). A
//! background task drains the queue and runs reverse DNS + forward confirm through an
//! [`AsyncResolver`]; the verifier's lock is never held during a DNS query.

use crate::io::now_ms;
use clodfa_shield::crawler::{conclude, CrawlerVerifier, DnsError, Verification};
use hickory_resolver::TokioResolver;
use std::collections::HashSet;
use std::future::Future;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::{Notify, Semaphore};

pub type DnsFuture<'a, T> = Pin<Box<dyn Future<Output = Result<T, DnsError>> + Send + 'a>>;

/// DNS behind a trait so tests use a fake.
pub trait AsyncResolver: Send + Sync + 'static {
    /// PTR names for an address.
    fn reverse(&self, ip: IpAddr) -> DnsFuture<'_, Vec<String>>;
    /// A and AAAA records for a name.
    fn forward(&self, host: String) -> DnsFuture<'_, Vec<IpAddr>>;
}

/// The system's resolvers (from /etc/resolv.conf), via hickory.
pub struct SystemResolver(TokioResolver);

impl SystemResolver {
    pub fn new() -> Result<Self, String> {
        let r = TokioResolver::builder_tokio()
            .and_then(|b| b.build())
            .map_err(|e| format!("could not set up DNS from the system configuration: {e}"))?;
        Ok(Self(r))
    }
}

fn map_err(e: hickory_resolver::net::NetError) -> DnsError {
    if e.is_nx_domain() || e.is_no_records_found() {
        DnsError::NotFound
    } else {
        DnsError::Temporary
    }
}

impl AsyncResolver for SystemResolver {
    fn reverse(&self, ip: IpAddr) -> DnsFuture<'_, Vec<String>> {
        Box::pin(async move {
            let name = hickory_resolver::proto::rr::Name::from(ip);
            let lookup = self.0.reverse_lookup(name).await.map_err(map_err)?;
            Ok(lookup
                .answers()
                .iter()
                .filter_map(|r| match &r.data {
                    hickory_resolver::proto::rr::RData::PTR(p) => Some(p.0.to_ascii()),
                    _ => None,
                })
                .collect())
        })
    }

    fn forward(&self, host: String) -> DnsFuture<'_, Vec<IpAddr>> {
        Box::pin(async move {
            let lookup = self.0.lookup_ip(host.as_str()).await.map_err(map_err)?;
            Ok(lookup.iter().collect())
        })
    }
}

/// Per-query timeout: a slow DNS server must not keep a claim pending for long.
const DNS_TIMEOUT: Duration = Duration::from_secs(2);
/// Verifications running at once.
const MAX_IN_FLIGHT: usize = 8;

async fn timed<T>(f: DnsFuture<'_, T>) -> Result<T, DnsError> {
    tokio::time::timeout(DNS_TIMEOUT, f)
        .await
        .unwrap_or(Err(DnsError::Temporary))
}

/// Reverse lookup, keep official names, forward-confirm them, cache the outcome.
pub async fn verify_one(
    verifier: &Mutex<CrawlerVerifier>,
    resolver: &dyn AsyncResolver,
    ip: IpAddr,
) {
    let v = match timed(resolver.reverse(ip)).await {
        Err(DnsError::NotFound) => Verification::Rejected,
        Err(DnsError::Temporary) => Verification::Temporary,
        Ok(names) => {
            let candidates = lock(verifier).rdns_candidates(&names);
            let mut forward = Vec::with_capacity(candidates.len());
            for (name, idx) in candidates {
                forward.push((idx, timed(resolver.forward(name)).await));
            }
            conclude(ip, &forward)
        }
    };
    lock(verifier).record(ip, v, now_ms());
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|p| p.into_inner())
}

/// Background worker: wakes when a claim is queued, verifies a few at a time, never the same
/// address twice concurrently.
pub async fn worker(
    verifier: Arc<Mutex<CrawlerVerifier>>,
    resolver: Arc<dyn AsyncResolver>,
    wake: Arc<Notify>,
) {
    let slots = Arc::new(Semaphore::new(MAX_IN_FLIGHT));
    let in_flight: Arc<Mutex<HashSet<IpAddr>>> = Arc::default();
    loop {
        wake.notified().await;
        loop {
            let Some((ip, _)) = lock(&verifier).next_pending() else {
                break;
            };
            if !lock(&in_flight).insert(ip) {
                continue;
            }
            let Ok(permit) = slots.clone().acquire_owned().await else {
                return;
            };
            let (v, r, f) = (verifier.clone(), resolver.clone(), in_flight.clone());
            tokio::spawn(async move {
                verify_one(&v, r.as_ref(), ip).await;
                lock(&f).remove(&ip);
                drop(permit);
            });
        }
    }
}
