//! Aggregate counters for the operator: responses and bytes sent per kind of answer.
//! No per-client data (privacy rule: aggregates only).

use hyper::body::{Body, Frame, SizeHint};
use hyper::Response;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};

/// What kind of answer a response is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// Forwarded to the upstream (Direct or Scrub).
    Proxied,
    /// Challenge page.
    Challenge,
    /// The tiny 503 block page.
    Tiny503,
    /// The verify endpoint (204 / 403 / 405 / 413).
    Verify,
    /// The solver script (200 or 304).
    Solver,
    /// Proxy-generated errors (502, 504, 400).
    Error,
}

pub const KINDS: [Kind; 6] = [
    Kind::Proxied,
    Kind::Challenge,
    Kind::Tiny503,
    Kind::Verify,
    Kind::Solver,
    Kind::Error,
];

impl Kind {
    pub fn name(self) -> &'static str {
        match self {
            Kind::Proxied => "proxied",
            Kind::Challenge => "challenge",
            Kind::Tiny503 => "tiny503",
            Kind::Verify => "verify",
            Kind::Solver => "solver",
            Kind::Error => "error",
        }
    }
    fn idx(self) -> usize {
        KINDS.iter().position(|k| *k == self).unwrap_or(0)
    }
}

#[derive(Default)]
pub struct Metrics {
    responses: [AtomicU64; 6],
    bytes: [AtomicU64; 6],
    /// Connections closed without an answer (`Drop` decisions).
    pub dropped: AtomicU64,
    /// Requests that went through `Shield::decide` (the auto switch's denominator).
    pub decisions: AtomicU64,
}

/// Snapshot: (kind, responses, bytes sent including status line and headers).
pub type Snapshot = Vec<(Kind, u64, u64)>;

impl Metrics {
    pub fn add_response(&self, kind: Kind, head_bytes: u64) {
        self.responses[kind.idx()].fetch_add(1, Ordering::Relaxed);
        self.bytes[kind.idx()].fetch_add(head_bytes, Ordering::Relaxed);
    }
    pub fn add_bytes(&self, kind: Kind, n: u64) {
        self.bytes[kind.idx()].fetch_add(n, Ordering::Relaxed);
    }
    pub fn snapshot(&self) -> Snapshot {
        KINDS
            .iter()
            .map(|k| {
                (
                    *k,
                    self.responses[k.idx()].load(Ordering::Relaxed),
                    self.bytes[k.idx()].load(Ordering::Relaxed),
                )
            })
            .collect()
    }
}

/// Bytes of the status line and headers as written by hyper (title case, `: `, CRLF).
pub fn head_bytes<B>(r: &Response<B>) -> u64 {
    let status = r.status();
    let reason = status.canonical_reason().unwrap_or("");
    let mut n = "HTTP/1.1 ".len() + 3 + 1 + reason.len() + 2;
    for (k, v) in r.headers() {
        n += k.as_str().len() + 2 + v.len() + 2;
    }
    (n + 2) as u64
}

/// Counts the body bytes of a response as hyper pulls them.
pub struct CountingBody<B> {
    inner: B,
    kind: Kind,
    metrics: Arc<Metrics>,
}

impl<B> CountingBody<B> {
    pub fn new(inner: B, kind: Kind, metrics: Arc<Metrics>) -> Self {
        Self {
            inner,
            kind,
            metrics,
        }
    }
}

impl<B: Body<Data = bytes::Bytes> + Unpin> Body for CountingBody<B> {
    type Data = bytes::Bytes;
    type Error = B::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<bytes::Bytes>, B::Error>>> {
        let p = Pin::new(&mut self.inner).poll_frame(cx);
        if let Poll::Ready(Some(Ok(f))) = &p {
            if let Some(d) = f.data_ref() {
                self.metrics.add_bytes(self.kind, d.len() as u64);
            }
        }
        p
    }
    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }
    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}
