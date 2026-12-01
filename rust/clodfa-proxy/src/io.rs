//! Slowloris defence (minimum data rate), applied with `clodfa_shield::conn::ReadBudget`.
//!
//! - [`BudgetedIo`] wraps the client socket. From the first byte of a request until hyper hands
//!   the parsed request to the handler, reads must keep up a minimum average rate (deadline
//!   extended per byte, up to a hard maximum). While a request is being served the wrapper is
//!   passive; it re-arms when the response body is finished (see [`PhaseReset`]). The time
//!   before the first byte (idle keep-alive, or a connection that never speaks) is bounded by
//!   hyper's own `header_read_timeout`.
//! - [`TimedBody`] applies the body budget to a request body as it is read (proxied uploads and
//!   the verify endpoint).
//!
//! Byte caps are not enforced here: hyper caps headers, the verify endpoint caps its body, and
//! proxied bodies are bounded by time and rate only.

use bytes::Bytes;
use clodfa_shield::conn::{ReadBudget, ReadPolicy, ReadVerdict};
use hyper::body::{Body, Frame, Incoming, SizeHint};
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::{Arc, OnceLock};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::time::Sleep;

/// Milliseconds on one process-wide monotonic clock (connection guard, crawler cache, budgets).
pub fn now_ms() -> u64 {
    static START: OnceLock<Instant> = OnceLock::new();
    START.get_or_init(Instant::now).elapsed().as_millis() as u64
}

/// How often a stalled read re-checks its deadline.
const TICK: Duration = Duration::from_millis(100);

const AWAITING: u8 = 0;
const HEADERS: u8 = 1;
const PASSIVE: u8 = 2;

/// Where a connection is in its request cycle; shared by the socket wrapper and the handler.
#[derive(Clone, Default)]
pub struct Phase(Arc<AtomicU8>);

impl Phase {
    /// The handler got the request: headers are done.
    pub fn serving(&self) {
        self.0.store(PASSIVE, Ordering::Release);
    }
    /// The response is finished: the next bytes start a new request.
    pub fn idle(&self) {
        self.0.store(AWAITING, Ordering::Release);
    }
}

pub fn header_policy(initial: Duration, max: Duration, min_rate: u64) -> ReadPolicy {
    ReadPolicy {
        initial_ms: initial.as_millis() as u64,
        max_ms: max.as_millis() as u64,
        min_rate_bytes_per_s: min_rate,
        max_bytes: usize::MAX,
    }
}

pub struct BudgetedIo<T> {
    inner: T,
    phase: Phase,
    policy: ReadPolicy,
    budget: Option<ReadBudget>,
    tick: Pin<Box<Sleep>>,
}

impl<T> BudgetedIo<T> {
    pub fn new(inner: T, phase: Phase, policy: ReadPolicy) -> Self {
        Self {
            inner,
            phase,
            policy,
            budget: None,
            tick: Box::pin(tokio::time::sleep(TICK)),
        }
    }
}

fn too_slow() -> io::Error {
    io::Error::new(io::ErrorKind::TimedOut, "client too slow")
}

impl<T: AsyncRead + Unpin> AsyncRead for BudgetedIo<T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = &mut *self;
        let phase = this.phase.0.load(Ordering::Acquire);
        if phase == PASSIVE {
            this.budget = None;
            return Pin::new(&mut this.inner).poll_read(cx, buf);
        }
        if phase == AWAITING {
            this.budget = None;
        }
        let before = buf.filled().len();
        match Pin::new(&mut this.inner).poll_read(cx, buf) {
            Poll::Ready(Ok(())) => {
                let n = buf.filled().len() - before;
                if n > 0 {
                    let now = now_ms();
                    if this.budget.is_none() {
                        this.budget = Some(ReadBudget::new(this.policy, now));
                        let _ = this.phase.0.compare_exchange(
                            AWAITING,
                            HEADERS,
                            Ordering::AcqRel,
                            Ordering::Acquire,
                        );
                    }
                    if let Some(b) = this.budget.as_mut() {
                        if b.on_bytes(now, n) == ReadVerdict::Timeout {
                            return Poll::Ready(Err(too_slow()));
                        }
                    }
                }
                Poll::Ready(Ok(()))
            }
            Poll::Pending => {
                let Some(b) = this.budget.as_ref() else {
                    return Poll::Pending;
                };
                loop {
                    if b.check(now_ms()) == ReadVerdict::Timeout {
                        return Poll::Ready(Err(too_slow()));
                    }
                    if this.tick.as_mut().poll(cx).is_pending() {
                        return Poll::Pending;
                    }
                    let next = tokio::time::Instant::now() + TICK;
                    this.tick.as_mut().reset(next);
                }
            }
            other => other,
        }
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for BudgetedIo<T> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write_vectored(cx, bufs)
    }
    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }
}

pub type BoxError = Box<dyn std::error::Error + Send + Sync>;

/// A request body that must arrive at a minimum rate.
pub struct TimedBody {
    inner: Incoming,
    budget: ReadBudget,
    tick: Pin<Box<Sleep>>,
}

impl TimedBody {
    pub fn new(inner: Incoming, policy: ReadPolicy) -> Self {
        Self {
            inner,
            budget: ReadBudget::new(policy, now_ms()),
            tick: Box::pin(tokio::time::sleep(TICK)),
        }
    }
}

impl Body for TimedBody {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        let this = &mut *self;
        match Pin::new(&mut this.inner).poll_frame(cx) {
            Poll::Ready(Some(Ok(frame))) => {
                if let Some(d) = frame.data_ref() {
                    if this.budget.on_bytes(now_ms(), d.len()) == ReadVerdict::Timeout {
                        return Poll::Ready(Some(Err(Box::new(too_slow()))));
                    }
                }
                Poll::Ready(Some(Ok(frame)))
            }
            Poll::Ready(Some(Err(e))) => Poll::Ready(Some(Err(Box::new(e)))),
            Poll::Ready(None) => Poll::Ready(None),
            Poll::Pending => loop {
                if this.budget.check(now_ms()) == ReadVerdict::Timeout {
                    return Poll::Ready(Some(Err(Box::new(too_slow()))));
                }
                if this.tick.as_mut().poll(cx).is_pending() {
                    return Poll::Pending;
                }
                let next = tokio::time::Instant::now() + TICK;
                this.tick.as_mut().reset(next);
            },
        }
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

/// Wraps a response body; when hyper is done with it, the connection's header budget re-arms.
pub struct PhaseReset<B> {
    inner: B,
    phase: Phase,
}

impl<B> PhaseReset<B> {
    pub fn new(inner: B, phase: Phase) -> Self {
        Self { inner, phase }
    }
}

impl<B> Drop for PhaseReset<B> {
    fn drop(&mut self) {
        self.phase.idle();
    }
}

impl<B: Body + Unpin> Body for PhaseReset<B> {
    type Data = B::Data;
    type Error = B::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<B::Data>, B::Error>>> {
        Pin::new(&mut self.inner).poll_frame(cx)
    }
    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }
    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}
