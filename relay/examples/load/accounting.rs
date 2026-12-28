use super::*;
use serde_json::{Value, json};
use std::collections::BTreeMap;

#[derive(Default)]
pub struct Samples {
    bins: BTreeMap<u64, u64>,
    pub n: u64,
}

impl Samples {
    pub fn record(&mut self, time: Duration) {
        *self
            .bins
            .entry(time.as_nanos().div_ceil(1_000_000) as u64)
            .or_default() += 1;
        self.n += 1;
    }

    fn percentile(&self, p: u64) -> u64 {
        let mut rank = (self.n * p).div_ceil(100);
        for (&ms, &n) in &self.bins {
            if rank <= n {
                return ms;
            }
            rank -= n;
        }
        0
    }

    fn report(&self) -> Value {
        json!({"samples":self.n, "p50_ms":self.percentile(50), "p95_ms":self.percentile(95),
            "p99_ms":self.percentile(99), "max_ms":self.percentile(100)})
    }
}

#[derive(Default)]
pub struct Timings {
    all: Samples,
    windows: BTreeMap<u64, Samples>,
    streams: BTreeMap<usize, Samples>,
}

impl Timings {
    pub fn record(&mut self, elapsed: Duration, stream: usize, delay: Duration) {
        self.all.record(delay);
        self.windows
            .entry(elapsed.as_secs() / 300)
            .or_default()
            .record(delay);
        self.streams.entry(stream).or_default().record(delay);
    }

    fn worst_window(&self) -> (u64, u64) {
        self.windows
            .iter()
            .map(|(i, s)| (s.percentile(95), i + 1))
            .max()
            .unwrap_or_default()
    }

    fn worst_stream(&self) -> u64 {
        self.streams
            .values()
            .map(|s| s.percentile(95))
            .max()
            .unwrap_or_default()
    }

    fn exceeds(&self, limit: u64) -> bool {
        self.all.percentile(95) > limit || self.worst_window().0 > limit
    }

    fn report(&self) -> Value {
        let mut report = self.all.report();
        let (delay, window) = self.worst_window();
        report["worst_window"] = json!(window);
        report["worst_window_p95_ms"] = json!(delay);
        report["worst_stream_p95_ms"] = json!(self.worst_stream());
        report
    }
}

#[derive(Default)]
pub struct Totals {
    pub connect: Timings,
    pub delivery: Samples,
    pub echo: Timings,
    pub sent: u64,
    pub received: u64,
    pub sent_bytes: u64,
    pub received_bytes: u64,
    pub renewals: u64,
    pub refused: u64,
    pub reasons: BTreeMap<u16, u64>,
}

impl Totals {
    pub fn check(
        &self,
        streams: usize,
        target: u64,
        echo_limit: u64,
        setup_limit: u64,
    ) -> Result<()> {
        if self.received != self.sent {
            return Err("loss");
        }
        if (0..streams).any(|i| {
            self.echo
                .streams
                .get(&i)
                .is_none_or(|s| s.n * 100 < target * 99)
        }) {
            return Err("rate");
        }
        if self.echo.exceeds(echo_limit) || self.echo.worst_stream() > echo_limit {
            return Err("echo");
        }
        if self.connect.exceeds(setup_limit) {
            return Err("setup");
        }
        if self.renewals != self.reasons.get(&142).copied().unwrap_or_default() {
            return Err("takeover");
        }
        Ok(())
    }

    pub fn report(&self, result: Result<()>) -> Value {
        json!({"result":result.err().unwrap_or("pass"), "connect":self.connect.report(),
            "delivery":self.delivery.report(), "echo":self.echo.report(), "sent":self.sent,
            "received":self.received, "loss":self.sent.saturating_sub(self.received),
            "sent_bytes":self.sent_bytes, "received_bytes":self.received_bytes,
            "renewals":self.renewals, "reasons":self.reasons, "refused":self.refused})
    }
}

#[test]
fn nearest_rank_and_gates() {
    let mut t = Totals::default();
    for n in 1..=100 {
        t.echo.record(Duration::ZERO, 0, Duration::from_millis(n))
    }
    assert_eq!(
        t.echo.all.report(),
        json!({"samples":100,"p50_ms":50,"p95_ms":95,"p99_ms":99,"max_ms":100})
    );
    assert_eq!(t.check(1, 100, 95, 0), Ok(()));
    assert_eq!(t.check(1, 100, 94, 0), Err("echo"));
    assert_eq!(t.check(1, 102, 95, 0), Err("rate"));
    t.sent = 1;
    assert_eq!(t.check(1, 100, 95, 0), Err("loss"));
    assert_eq!(t.report(Err("loss"))["loss"], 1);
}

#[test]
fn bursts_and_outliers_cannot_hide_in_a_day() {
    // Populate histograms directly to cover a full day at ten echoes a second.
    let mut t = Totals::default();
    for minute in 0..1440 {
        let ms = if minute < 58 { 1900 } else { 10 };
        for samples in [
            &mut t.echo.all,
            t.echo.windows.entry(minute / 5).or_default(),
            t.echo.streams.entry(0).or_default(),
        ] {
            *samples.bins.entry(ms).or_default() += 600;
            samples.n += 600;
        }
    }
    assert_eq!(t.echo.all.percentile(95), 10);
    assert_eq!(t.check(1, 864000, 100, 1000), Err("echo"));
    assert_eq!(t.echo.report()["worst_window_p95_ms"], 1900);
    let mut t = Totals::default();
    for i in 0..100 {
        let ms = if i < 4 { 1900 } else { 10 };
        t.echo.record(Duration::ZERO, i, Duration::from_millis(ms));
        t.connect
            .record(Duration::ZERO, i, Duration::from_millis(10));
    }
    assert_eq!(t.echo.all.percentile(95), 10);
    assert_eq!(t.check(100, 1, 100, 1000), Err("echo"));
    assert_eq!(t.echo.report()["worst_stream_p95_ms"], 1900);
    t.connect
        .record(Duration::from_secs(300), 0, Duration::from_secs(2));
    assert_eq!(t.check(100, 1, 2000, 1000), Err("setup"));
}

#[test]
fn isolated_slow_setups_are_visible_without_failing_the_pair() {
    // At 2,000 connections a short run gives each pair only four to six setups.
    for (every, slow_ms, limit) in [(4300, 1100, 1000), (100, 180, 160)] {
        let mut t = Totals::default();
        for i in 0..4300 {
            let delay = if i % every == 0 { slow_ms } else { 100 };
            let pair = i % 2000 / 2;
            t.connect.record(
                Duration::from_secs(i as u64 / 3),
                pair,
                Duration::from_millis(delay),
            );
        }
        let report = t.connect.report();
        assert_eq!(report["p95_ms"], 100);
        assert_eq!(report["worst_window_p95_ms"], 100);
        assert_eq!(report["worst_stream_p95_ms"], slow_ms);
        assert_eq!(t.check(0, 0, 100, limit), Ok(()));
    }
}

#[test]
fn one_silent_stream_fails_at_ninety_nine_percent_total_rate() {
    let mut t = Totals::default();
    for stream in 0..99 {
        for _ in 0..10 {
            t.echo
                .record(Duration::ZERO, stream, Duration::from_millis(10));
        }
    }
    assert_eq!(t.check(99, 10, 100, 1000), Ok(()));
    assert_eq!(t.check(100, 10, 100, 1000), Err("rate"));
}
