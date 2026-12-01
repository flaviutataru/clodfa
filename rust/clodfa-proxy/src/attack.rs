//! The automatic "under attack" switch: pure logic with hysteresis, no clock of its own.
//!
//! The signal is the share of decided requests that met an empty new-client budget (shed,
//! would-have-been shed in `log_only`, or let through on the reserved challenge budget). It is
//! the same whichever flood mode is active, so switching does not hide its own trigger.
//!
//! Engage: the share stays at or above `engage_ratio` for `engage_s` seconds.
//! Release: once engaged, the share stays at or below `release_ratio` for `release_s` seconds.
//! Anything in between resets both timers (hysteresis), so the switch does not flap.

/// Too few requests in a window says nothing: never engage on them.
pub const MIN_REQUESTS_PER_WINDOW: u64 = 100;

#[derive(Debug, Clone)]
pub struct AutoSwitch {
    engage_ratio: f64,
    engage_s: u64,
    release_ratio: f64,
    release_s: u64,
    engaged: bool,
    high_since: Option<u64>,
    low_since: Option<u64>,
}

impl AutoSwitch {
    pub fn new(engage_ratio: f64, engage_s: u64, release_ratio: f64, release_s: u64) -> Self {
        Self {
            engage_ratio,
            engage_s,
            release_ratio,
            release_s,
            engaged: false,
            high_since: None,
            low_since: None,
        }
    }

    pub fn engaged(&self) -> bool {
        self.engaged
    }

    /// Feed one observation window: `pressure` of `requests` met an empty budget, at `now_s`.
    /// Returns `Some(true)` / `Some(false)` when the switch flips.
    pub fn observe(&mut self, pressure: u64, requests: u64, now_s: u64) -> Option<bool> {
        let ratio = if requests == 0 {
            0.0
        } else {
            pressure as f64 / requests as f64
        };
        let high = requests >= MIN_REQUESTS_PER_WINDOW && ratio >= self.engage_ratio;
        let low = ratio <= self.release_ratio;
        if !self.engaged {
            self.low_since = None;
            if !high {
                self.high_since = None;
                return None;
            }
            let since = *self.high_since.get_or_insert(now_s);
            if now_s.saturating_sub(since) >= self.engage_s {
                self.engaged = true;
                self.high_since = None;
                return Some(true);
            }
        } else {
            self.high_since = None;
            if !low {
                self.low_since = None;
                return None;
            }
            let since = *self.low_since.get_or_insert(now_s);
            if now_s.saturating_sub(since) >= self.release_s {
                self.engaged = false;
                self.low_since = None;
                return Some(false);
            }
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn engages_after_sustained_pressure_and_releases_after_calm() {
        let mut a = AutoSwitch::new(0.2, 60, 0.05, 120);
        // 30% for 50 s: not yet.
        for t in (0..=50).step_by(10) {
            assert_eq!(a.observe(300, 1000, t), None);
        }
        assert_eq!(a.observe(300, 1000, 60), Some(true));
        assert!(a.engaged());
        // Middle ground (10%) keeps it on and resets the calm timer.
        assert_eq!(a.observe(10, 1000, 100), None);
        assert_eq!(a.observe(100, 1000, 110), None);
        assert_eq!(a.observe(10, 1000, 200), None);
        assert_eq!(a.observe(10, 1000, 310), None);
        assert_eq!(a.observe(10, 1000, 320), Some(false));
        assert!(!a.engaged());
    }

    #[test]
    fn a_dip_restarts_the_engage_timer_and_tiny_traffic_never_engages() {
        let mut a = AutoSwitch::new(0.2, 60, 0.05, 120);
        assert_eq!(a.observe(500, 1000, 0), None);
        assert_eq!(a.observe(100, 1000, 30), None); // 10%: dip
        assert_eq!(a.observe(500, 1000, 40), None);
        assert_eq!(a.observe(500, 1000, 90), None); // only 50 s since the dip
        assert_eq!(a.observe(500, 1000, 100), Some(true));
        let mut b = AutoSwitch::new(0.2, 10, 0.05, 10);
        for t in 0..100 {
            assert_eq!(b.observe(50, 50, t), None, "50 requests: too few to judge");
        }
    }
}
