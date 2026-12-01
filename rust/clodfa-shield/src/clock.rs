//! Time source. Monotonic in production; a settable fake in tests.

use std::cell::Cell;
use std::time::Instant;

/// Milliseconds on a monotonic clock.
pub trait Clock {
    fn now_ms(&self) -> u64;

    /// Wall-clock time, milliseconds since the Unix epoch. Used for everything that must mean
    /// the same thing across restarts and between workers (token expiry). The monotonic
    /// `now_ms` restarts at zero with the process and must not be used for that.
    fn unix_ms(&self) -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0)
    }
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
    /// Wall clock of the fake machine. `None`: same as `t` (one timeline).
    pub wall_ms: Cell<Option<u64>>,
}

impl FakeClock {
    /// Give the fake machine its own wall clock, independent of the uptime clock `t`.
    pub fn set_wall_ms(&self, ms: u64) {
        self.wall_ms.set(Some(ms));
    }

    pub fn advance_s(&self, s: u64) {
        self.t.set(self.t.get() + s * 1000);
    }
}

impl Clock for FakeClock {
    fn now_ms(&self) -> u64 {
        self.t.get()
    }

    fn unix_ms(&self) -> u64 {
        self.wall_ms.get().unwrap_or_else(|| self.t.get())
    }
}

pub const SECOND: u64 = 1000;
pub const MINUTE: u64 = 60 * SECOND;
pub const HOUR: u64 = 60 * MINUTE;
pub const DAY: u64 = 24 * HOUR;
