//! Time source. Monotonic in production; a settable fake in tests.

use std::cell::Cell;
use std::time::Instant;

/// Milliseconds on a monotonic clock.
pub trait Clock {
    fn now_ms(&self) -> u64;
}

pub struct MonotonicClock {
    start: Instant,
}

impl MonotonicClock {
    pub fn new() -> Self {
        Self {
            start: Instant::now(),
        }
    }
}

impl Default for MonotonicClock {
    fn default() -> Self {
        Self::new()
    }
}

impl Clock for MonotonicClock {
    fn now_ms(&self) -> u64 {
        self.start.elapsed().as_millis() as u64
    }
}

/// Test clock you can move by hand.
#[derive(Default)]
pub struct FakeClock {
    pub t: Cell<u64>,
}

impl FakeClock {
    pub fn advance_s(&self, s: u64) {
        self.t.set(self.t.get() + s * 1000);
    }
}

impl Clock for FakeClock {
    fn now_ms(&self) -> u64 {
        self.t.get()
    }
}

pub const SECOND: u64 = 1000;
pub const MINUTE: u64 = 60 * SECOND;
pub const HOUR: u64 = 60 * MINUTE;
pub const DAY: u64 = 24 * HOUR;
