//! HTTP/2 per-connection abuse budget (pure logic; the HTTP/2 library feeds it frame events).
//!
//! One [`H2Budget`] per connection. It answers "is this connection still behaving?" for:
//! - Rapid Reset (CVE-2023-44487): client opens streams and resets them at once, so
//!   `MAX_CONCURRENT_STREAMS` never bites. Budget: client RST_STREAM rate and ratio.
//! - MadeYouReset (CVE-2025-8671): the client makes the *server* emit RST_STREAM (invalid frames),
//!   which the client-reset counter never sees. Budget: server-sent resets, and cancelled streams
//!   whose backend work has not been released.
//! - CONTINUATION flood (CVE-2024-27983 and others): an endless header block. Budget: bytes and
//!   frames per header block, and a time limit for completing it.
//! - Control-frame floods (PING, SETTINGS, PRIORITY, empty DATA): per-window count.
//! - Connection reuse: a lifetime cap on streams, after which the connection drains gracefully.
//!
//! A `GoAway` verdict means: send GOAWAY with the given code, close, and report the client key
//! to the shield as a strike (a connection that trips a budget is not a browser).

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum H2Code {
    NoError = 0x0,
    ProtocolError = 0x1,
    /// "Enhance your calm": the standard code for abusive peers.
    EnhanceYourCalm = 0xb,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum H2Verdict {
    Ok,
    /// Send GOAWAY(NO_ERROR), finish in-flight streams, close. Not an accusation.
    Drain,
    GoAway(H2Code, &'static str),
}

#[derive(Debug, Clone, Copy)]
pub struct H2Limits {
    pub max_concurrent_streams: u32,
    pub window_ms: u64,
    pub max_client_resets_per_window: u32,
    /// Once this many streams were opened in a window, resets above `reset_ratio` of them are abuse.
    pub ratio_min_streams: u32,
    pub reset_ratio: f64,
    pub max_server_resets_per_window: u32,
    /// Streams reset/cancelled but still holding backend work.
    pub max_cancelled_in_flight: u32,
    pub max_header_block_bytes: usize,
    pub max_continuation_frames: u32,
    pub header_block_timeout_ms: u64,
    pub max_control_frames_per_window: u32,
    pub max_streams_per_connection: u64,
}

impl Default for H2Limits {
    fn default() -> Self {
        Self {
            max_concurrent_streams: 100,
            window_ms: 10_000,
            max_client_resets_per_window: 100,
            ratio_min_streams: 50,
            reset_ratio: 0.5,
            max_server_resets_per_window: 20,
            max_cancelled_in_flight: 64,
            max_header_block_bytes: 64 * 1024,
            max_continuation_frames: 8,
            header_block_timeout_ms: 5_000,
            max_control_frames_per_window: 100,
            max_streams_per_connection: 1_000,
        }
    }
}

pub struct H2Budget {
    lim: H2Limits,
    window_start_ms: u64,
    opened_in_window: u32,
    client_resets: u32,
    server_resets: u32,
    control_frames: u32,
    open_streams: u32,
    cancelled_in_flight: u32,
    streams_total: u64,
    block: Option<Block>,
}

struct Block {
    started_ms: u64,
    bytes: usize,
    continuations: u32,
}

const CALM: H2Code = H2Code::EnhanceYourCalm;

impl H2Budget {
    pub fn new(lim: H2Limits, now_ms: u64) -> Self {
        Self {
            lim,
            window_start_ms: now_ms,
            opened_in_window: 0,
            client_resets: 0,
            server_resets: 0,
            control_frames: 0,
            open_streams: 0,
            cancelled_in_flight: 0,
            streams_total: 0,
            block: None,
        }
    }

    fn roll(&mut self, now_ms: u64) {
        if now_ms.saturating_sub(self.window_start_ms) >= self.lim.window_ms {
            self.window_start_ms = now_ms;
            self.opened_in_window = 0;
            self.client_resets = 0;
            self.server_resets = 0;
            self.control_frames = 0;
        }
    }

    /// HEADERS frame that opens a stream (call once the header block is complete).
    pub fn on_stream_opened(&mut self, now_ms: u64) -> H2Verdict {
        self.roll(now_ms);
        self.streams_total += 1;
        self.opened_in_window += 1;
        self.open_streams += 1;
        if self.open_streams > self.lim.max_concurrent_streams {
            return H2Verdict::GoAway(CALM, "too many concurrent streams");
        }
        if self.streams_total >= self.lim.max_streams_per_connection {
            return H2Verdict::Drain;
        }
        H2Verdict::Ok
    }

    /// A stream ended normally (both sides done).
    pub fn on_stream_closed(&mut self) {
        self.open_streams = self.open_streams.saturating_sub(1);
    }

    /// RST_STREAM received from the client. `backend_started`: request already sent upstream.
    pub fn on_client_reset(&mut self, now_ms: u64, backend_started: bool) -> H2Verdict {
        self.roll(now_ms);
        self.client_resets += 1;
        self.open_streams = self.open_streams.saturating_sub(1);
        if backend_started {
            self.cancelled_in_flight += 1;
        }
        self.check_resets()
    }

    /// RST_STREAM we sent because of something the client did (protocol error, refused stream,
    /// invalid frame on a stream). This is the MadeYouReset counter.
    pub fn on_server_reset(&mut self, now_ms: u64, backend_started: bool) -> H2Verdict {
        self.roll(now_ms);
        self.server_resets += 1;
        self.open_streams = self.open_streams.saturating_sub(1);
        if backend_started {
            self.cancelled_in_flight += 1;
        }
        self.check_resets()
    }

    /// The upstream work of a cancelled stream has really stopped (connection returned/aborted).
    pub fn on_backend_released(&mut self) {
        self.cancelled_in_flight = self.cancelled_in_flight.saturating_sub(1);
    }

    fn check_resets(&self) -> H2Verdict {
        let l = &self.lim;
        if self.cancelled_in_flight > l.max_cancelled_in_flight {
            return H2Verdict::GoAway(CALM, "too many cancelled streams still running");
        }
        if self.client_resets > l.max_client_resets_per_window {
            return H2Verdict::GoAway(CALM, "stream reset flood");
        }
        if self.server_resets > l.max_server_resets_per_window {
            return H2Verdict::GoAway(CALM, "client keeps provoking stream resets");
        }
        let resets = self.client_resets + self.server_resets;
        if self.opened_in_window >= l.ratio_min_streams
            && f64::from(resets) > l.reset_ratio * f64::from(self.opened_in_window)
        {
            return H2Verdict::GoAway(CALM, "reset ratio too high");
        }
        H2Verdict::Ok
    }

    /// PING, SETTINGS, PRIORITY, and DATA frames with no payload and no END_STREAM.
    /// Do not count WINDOW_UPDATE: browsers send many while downloading.
    pub fn on_control_frame(&mut self, now_ms: u64) -> H2Verdict {
        self.roll(now_ms);
        self.control_frames += 1;
        if self.control_frames > self.lim.max_control_frames_per_window {
            return H2Verdict::GoAway(CALM, "control frame flood");
        }
        H2Verdict::Ok
    }

    /// First HEADERS/PUSH_PROMISE fragment of a header block.
    pub fn on_header_block_start(
        &mut self,
        now_ms: u64,
        fragment_len: usize,
        end_headers: bool,
    ) -> H2Verdict {
        self.block = Some(Block {
            started_ms: now_ms,
            bytes: 0,
            continuations: 0,
        });
        self.add_fragment(now_ms, fragment_len, end_headers)
    }

    /// A CONTINUATION frame. Without an open block this is a protocol error.
    pub fn on_continuation(
        &mut self,
        now_ms: u64,
        fragment_len: usize,
        end_headers: bool,
    ) -> H2Verdict {
        match self.block.as_mut() {
            None => return H2Verdict::GoAway(H2Code::ProtocolError, "unexpected CONTINUATION"),
            Some(b) => b.continuations += 1,
        }
        self.add_fragment(now_ms, fragment_len, end_headers)
    }

    fn add_fragment(&mut self, now_ms: u64, len: usize, end_headers: bool) -> H2Verdict {
        let Some(b) = self.block.as_mut() else {
            return H2Verdict::Ok;
        };
        b.bytes = b.bytes.saturating_add(len);
        let verdict = if b.bytes > self.lim.max_header_block_bytes {
            H2Verdict::GoAway(CALM, "header block too large")
        } else if b.continuations > self.lim.max_continuation_frames {
            H2Verdict::GoAway(CALM, "too many CONTINUATION frames")
        } else if now_ms.saturating_sub(b.started_ms) > self.lim.header_block_timeout_ms {
            H2Verdict::GoAway(CALM, "header block too slow")
        } else {
            H2Verdict::Ok
        };
        if end_headers || verdict != H2Verdict::Ok {
            self.block = None;
        }
        verdict
    }

    /// Timer tick: an open header block must not wait forever for its next frame.
    pub fn on_tick(&mut self, now_ms: u64) -> H2Verdict {
        if let Some(b) = &self.block {
            if now_ms.saturating_sub(b.started_ms) > self.lim.header_block_timeout_ms {
                return H2Verdict::GoAway(CALM, "header block never finished");
            }
        }
        H2Verdict::Ok
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn is_goaway(v: H2Verdict) -> bool {
        matches!(v, H2Verdict::GoAway(..))
    }

    #[test]
    fn normal_browsing_passes() {
        let mut b = H2Budget::new(H2Limits::default(), 0);
        for i in 0..60u64 {
            assert_eq!(b.on_stream_opened(i * 100), H2Verdict::Ok);
            b.on_stream_closed();
        }
        // a few user-cancelled loads
        for i in 0..5u64 {
            b.on_stream_opened(6_000 + i);
            assert_eq!(b.on_client_reset(6_000 + i, true), H2Verdict::Ok);
            b.on_backend_released();
        }
    }

    #[test]
    fn rapid_reset_is_cut_off() {
        let mut b = H2Budget::new(H2Limits::default(), 0);
        let mut cut = None;
        for i in 0..1000u64 {
            b.on_stream_opened(i);
            let v = b.on_client_reset(i, true);
            b.on_backend_released();
            if is_goaway(v) {
                cut = Some(i);
                break;
            }
        }
        let n = cut.expect("must be cut off");
        assert!(n <= 100, "cut after {n} resets");
    }

    #[test]
    fn rapid_reset_with_backend_still_busy_is_cut_earlier() {
        let mut b = H2Budget::new(H2Limits::default(), 0);
        let mut n = 0;
        loop {
            b.on_stream_opened(n);
            if is_goaway(b.on_client_reset(n, true)) {
                break;
            }
            n += 1;
            assert!(n < 1000);
        }
        assert!(n <= 64, "cancelled-in-flight budget trips first: {n}");
    }

    #[test]
    fn reset_ratio_catches_slow_rapid_reset() {
        let l = H2Limits {
            max_client_resets_per_window: 10_000,
            ..H2Limits::default()
        };
        let mut b = H2Budget::new(l, 0);
        let mut tripped = false;
        for i in 0..200u64 {
            b.on_stream_opened(i);
            if is_goaway(b.on_client_reset(i, false)) {
                tripped = true;
                break;
            }
        }
        assert!(tripped);
    }

    #[test]
    fn made_you_reset_counts_server_resets() {
        let mut b = H2Budget::new(H2Limits::default(), 0);
        let mut tripped_at = None;
        for i in 0..100u64 {
            b.on_stream_opened(i);
            // client sends e.g. a zero WINDOW_UPDATE: we reset; the client never sent RST_STREAM
            if is_goaway(b.on_server_reset(i, true)) {
                tripped_at = Some(i);
                break;
            }
        }
        assert!(tripped_at.unwrap() <= 21);
    }

    #[test]
    fn counters_roll_with_the_window() {
        let mut b = H2Budget::new(H2Limits::default(), 0);
        for i in 0..15u64 {
            b.on_stream_opened(i);
            b.on_server_reset(i, false);
        }
        // a new window starts: the old resets are forgotten
        b.on_stream_opened(20_000);
        assert_eq!(b.on_server_reset(20_000, false), H2Verdict::Ok);
    }

    #[test]
    fn continuation_flood_by_frames_and_bytes() {
        let mut b = H2Budget::new(H2Limits::default(), 0);
        assert_eq!(b.on_header_block_start(0, 100, false), H2Verdict::Ok);
        let mut v = H2Verdict::Ok;
        for _ in 0..20 {
            v = b.on_continuation(1, 1, false); // one-byte fragments
            if v != H2Verdict::Ok {
                break;
            }
        }
        assert!(is_goaway(v));

        let mut b = H2Budget::new(H2Limits::default(), 0);
        b.on_header_block_start(0, 16_000, false);
        assert_eq!(b.on_continuation(1, 16_000, false), H2Verdict::Ok);
        assert_eq!(b.on_continuation(1, 16_000, false), H2Verdict::Ok);
        assert_eq!(b.on_continuation(1, 16_000, false), H2Verdict::Ok);
        assert!(is_goaway(b.on_continuation(1, 16_000, false)));
    }

    #[test]
    fn legit_large_header_block_passes() {
        let mut b = H2Budget::new(H2Limits::default(), 0);
        b.on_header_block_start(0, 16_000, false);
        b.on_continuation(10, 16_000, false);
        assert_eq!(b.on_continuation(20, 4_000, true), H2Verdict::Ok);
        // block closed: a stray CONTINUATION is now a protocol error
        assert_eq!(
            b.on_continuation(30, 1, true),
            H2Verdict::GoAway(H2Code::ProtocolError, "unexpected CONTINUATION")
        );
    }

    #[test]
    fn stalled_header_block_times_out() {
        let mut b = H2Budget::new(H2Limits::default(), 0);
        b.on_header_block_start(0, 100, false);
        assert_eq!(b.on_tick(4_000), H2Verdict::Ok);
        assert!(is_goaway(b.on_tick(6_000)));
        let mut b = H2Budget::new(H2Limits::default(), 0);
        b.on_header_block_start(0, 100, false);
        assert!(is_goaway(b.on_continuation(6_000, 10, false)));
    }

    #[test]
    fn control_frame_flood() {
        let mut b = H2Budget::new(H2Limits::default(), 0);
        let mut v = H2Verdict::Ok;
        for i in 0..200u64 {
            v = b.on_control_frame(i);
            if v != H2Verdict::Ok {
                break;
            }
        }
        assert!(is_goaway(v));
    }

    #[test]
    fn concurrency_overrun_and_lifetime_drain() {
        let l = H2Limits {
            max_concurrent_streams: 3,
            max_streams_per_connection: 6,
            ..H2Limits::default()
        };
        let mut b = H2Budget::new(l, 0);
        for _ in 0..3 {
            assert_eq!(b.on_stream_opened(0), H2Verdict::Ok);
        }
        assert!(is_goaway(b.on_stream_opened(0)));
        let mut b = H2Budget::new(l, 0);
        let mut last = H2Verdict::Ok;
        for _ in 0..6 {
            last = b.on_stream_opened(0);
            b.on_stream_closed();
        }
        assert_eq!(last, H2Verdict::Drain);
    }
}
