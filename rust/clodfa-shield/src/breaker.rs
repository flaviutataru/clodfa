//! Trust circuit breaker (docs/PROJECT.md §22.3).
//!
//! Watches the rate of requests from trusted clients as a whole. The baseline is learned only
//! while the breaker is closed (calm periods), so an attack can't teach it bad habits. If trusted
//! traffic jumps far above the baseline, the breaker opens: everyone goes back through the normal
//! checks. It closes again after a calm cool-down.

use crate::clock::{DAY, MINUTE};

#[derive(Debug, Clone)]
pub struct BreakerConfig {
    /// Open when the current rate exceeds `trip_factor` × baseline.
    pub trip_factor: f64,
    /// Never trip below this many requests per window (avoids noise on tiny sites).
    pub min_requests: u64,
    pub window_ms: u64,
    /// Stay open at least this long, and until a full calm window is seen.
    pub cooldown_ms: u64,
    /// Baseline smoothing (exponential moving average weight of a new window).
    pub alpha: f64,
    /// One window can teach at most this multiple of the current baseline, however much
    /// traffic it carried: a slow ramp can't pull the baseline up fast.
    pub window_growth_cap: f64,
    /// The baseline can rise at most by this fraction over `growth_period_ms` (a day).
    pub daily_growth_cap: f64,
    pub growth_period_ms: u64,
    /// Absolute ceiling: the baseline never exceeds this multiple of the lowest weekly
    /// baseline of the last ~30 days. The daily cap alone compounds (+20% a day is about 285x
    /// in a month); this anchors it to what the site looked like before any ramp began.
    pub ceiling_factor: f64,
    /// Length of one history sample, and how many are kept (5 x 7 days covers 30 days).
    pub week_ms: u64,
    pub history_weeks: usize,
    /// Operator ceiling: the most trusted requests per second the site can ever see. The
    /// baseline (requests per window) never exceeds `max_trusted_rps` x window. `None`: off.
    pub max_trusted_rps: Option<f64>,
}

impl Default for BreakerConfig {
    fn default() -> Self {
        Self {
            trip_factor: 5.0,
            min_requests: 200,
            window_ms: MINUTE,
            cooldown_ms: 10 * MINUTE,
            alpha: 0.05,
            window_growth_cap: 1.5,
            daily_growth_cap: 0.20,
            growth_period_ms: DAY,
            ceiling_factor: 2.0,
            week_ms: 7 * DAY,
            history_weeks: 5,
            max_trusted_rps: None,
        }
    }
}

pub struct TrustBreaker {
    cfg: BreakerConfig,
    window_start_ms: u64,
    started: bool,
    count: u64,
    baseline: Option<f64>,
    /// Baseline at the start of the current growth period, and when it started.
    period_start_ms: u64,
    period_baseline: Option<f64>,
    /// Weekly baseline samples (oldest first) and uptime progress into the current week.
    weekly: Vec<f64>,
    week_progress_ms: u64,
    last_close_ms: u64,
    open_until_ms: Option<u64>,
    pub trips: u64,
}

impl TrustBreaker {
    pub fn new(cfg: BreakerConfig) -> Self {
        Self {
            cfg,
            window_start_ms: 0,
            started: false,
            count: 0,
            baseline: None,
            period_start_ms: 0,
            period_baseline: None,
            weekly: Vec::new(),
            week_progress_ms: 0,
            last_close_ms: 0,
            open_until_ms: None,
            trips: 0,
        }
    }

    /// Record one trusted request. Returns true if the fast lane is allowed (breaker closed).
    pub fn record_trusted(&mut self, now_ms: u64) -> bool {
        if !self.started {
            // The first window starts at the first request: the time before it (the clock
            // starts at 0 when the process starts) is not a calm window to learn from, or the
            // baseline would start at 0 and the breaker would trip on normal traffic.
            self.started = true;
            self.window_start_ms = now_ms;
        }
        if now_ms.saturating_sub(self.window_start_ms) >= self.cfg.window_ms {
            self.close_window(now_ms);
        }
        self.count += 1;
        let limit = self
            .baseline
            .map(|b| (b * self.cfg.trip_factor).max(self.cfg.min_requests as f64));
        if self.open_until_ms.is_none() {
            if let Some(l) = limit {
                if self.count as f64 > l {
                    self.open_until_ms = Some(now_ms + self.cfg.cooldown_ms);
                    self.trips += 1;
                }
            }
        }
        self.is_closed(now_ms)
    }

    fn close_window(&mut self, now_ms: u64) {
        let n = self.count as f64;
        match self.open_until_ms {
            None => {
                // calm: learn, but slowly (growth caps, see `BreakerConfig`)
                if now_ms.saturating_sub(self.period_start_ms) >= self.cfg.growth_period_ms
                    || self.period_baseline.is_none()
                {
                    self.period_start_ms = now_ms;
                    self.period_baseline = self.baseline;
                }
                let learned = match self.baseline {
                    None => n,
                    Some(b) => {
                        let n = n.min(b * self.cfg.window_growth_cap);
                        let mut v = b * (1.0 - self.cfg.alpha) + n * self.cfg.alpha;
                        if let Some(p) = self.period_baseline {
                            v = v.min((p * (1.0 + self.cfg.daily_growth_cap)).max(b));
                        }
                        if let Some(c) = self.ceiling() {
                            v = v.min(c.max(b)); // never forced down, only stopped from rising
                        }
                        v
                    }
                };
                self.baseline = Some(learned);
                self.sample_week(now_ms, learned);
                if self.period_baseline.is_none() {
                    self.period_baseline = self.baseline;
                }
            }
            Some(until) => {
                let calm = self
                    .baseline
                    .map(|b| n <= b * 1.5 || n < self.cfg.min_requests as f64)
                    .unwrap_or(true);
                if now_ms >= until && calm {
                    self.open_until_ms = None;
                }
            }
        }
        self.window_start_ms = now_ms;
        self.count = 0;
        self.last_close_ms = now_ms;
    }

    /// The absolute ceiling for the baseline, if there is any history to anchor it to.
    pub fn ceiling(&self) -> Option<f64> {
        let anchored = self
            .weekly
            .iter()
            .copied()
            .reduce(f64::min)
            .map(|low| low * self.cfg.ceiling_factor);
        let operator = self
            .cfg
            .max_trusted_rps
            .map(|rps| rps * self.cfg.window_ms as f64 / 1000.0);
        match (anchored, operator) {
            (Some(a), Some(o)) => Some(a.min(o)),
            (a, o) => a.or(o),
        }
    }

    /// Record the weekly baseline sample (the first one immediately, then once per `week_ms`
    /// of running time; downtime does not count, so restarts can only make the ceiling
    /// stricter, never looser).
    fn sample_week(&mut self, now_ms: u64, baseline: f64) {
        if self.last_close_ms != 0 {
            self.week_progress_ms += now_ms.saturating_sub(self.last_close_ms);
        }
        if self.weekly.is_empty() {
            self.weekly.push(baseline);
        } else if self.week_progress_ms >= self.cfg.week_ms {
            self.week_progress_ms = 0;
            self.weekly.push(baseline);
            let keep = self.cfg.history_weeks.max(1);
            if self.weekly.len() > keep {
                self.weekly.drain(..self.weekly.len() - keep);
            }
        }
    }

    /// For the state snapshot: (progress into the current week in ms, weekly samples).
    pub fn weekly(&self) -> (u64, Vec<f64>) {
        (self.week_progress_ms, self.weekly.clone())
    }

    /// Restore the weekly history (sane numbers only).
    pub fn set_weekly(&mut self, progress_ms: u64, samples: &[f64]) {
        self.weekly = samples
            .iter()
            .copied()
            .filter(|b| b.is_finite() && *b >= 0.0)
            .collect();
        let keep = self.cfg.history_weeks.max(1);
        if self.weekly.len() > keep {
            self.weekly.drain(..self.weekly.len() - keep);
        }
        self.week_progress_ms = progress_ms.min(self.cfg.week_ms);
    }

    pub fn is_closed(&self, _now_ms: u64) -> bool {
        self.open_until_ms.is_none()
    }

    pub fn baseline(&self) -> Option<f64> {
        self.baseline
    }

    /// Restore a baseline learned before a restart (ignored if not a sane number). The breaker
    /// itself starts closed: the baseline is what lets it trip right away after a restart.
    pub fn set_baseline(&mut self, baseline: Option<f64>) {
        self.baseline = baseline.filter(|b| b.is_finite() && *b >= 0.0);
        self.period_baseline = self.baseline;
        self.period_start_ms = 0;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run_window(b: &mut TrustBreaker, start: u64, n: u64) -> bool {
        let mut ok = true;
        for i in 0..n {
            ok = b.record_trusted(start + i * (MINUTE / (n + 1)));
        }
        ok
    }

    #[test]
    fn learns_calm_then_trips_on_spike_then_recovers() {
        let mut b = TrustBreaker::new(BreakerConfig::default());
        let mut t = 0;
        for _ in 0..30 {
            assert!(run_window(&mut b, t, 300));
            t += MINUTE;
        }
        let base = b.baseline().unwrap();
        assert!((base - 300.0).abs() < 1.0);
        assert!(!run_window(&mut b, t, 5000), "spike must open the breaker");
        assert_eq!(b.trips, 1);
        t += MINUTE;
        for _ in 0..12 {
            run_window(&mut b, t, 300);
            t += MINUTE;
        }
        assert!(b.record_trusted(t + 1), "closes again after calm cool-down");
        assert!(
            (b.baseline().unwrap() - 300.0).abs() < 5.0,
            "baseline not poisoned by the spike"
        );
    }

    #[test]
    fn small_sites_do_not_trip_on_noise() {
        let mut b = TrustBreaker::new(BreakerConfig::default());
        let mut t = 0;
        for _ in 0..10 {
            run_window(&mut b, t, 5);
            t += MINUTE;
        }
        assert!(run_window(&mut b, t, 100), "under min_requests: no trip");
    }

    #[test]
    fn late_first_request_does_not_teach_a_zero_baseline() {
        let mut b = TrustBreaker::new(BreakerConfig::default());
        let mut t = 10 * MINUTE; // the process has been up for a while before the first request
        for _ in 0..5 {
            assert!(run_window(&mut b, t, 300), "normal traffic must not trip");
            t += MINUTE;
        }
        assert_eq!(b.trips, 0);
        assert!(b.baseline().unwrap() > 100.0);
    }
}
