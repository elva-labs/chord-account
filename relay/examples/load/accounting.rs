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
pub struct Totals {
    pub connect: Samples,
    pub delivery: Samples,
    pub echo: Samples,
    pub sent: u64,
    pub received: u64,
    pub sent_bytes: u64,
    pub received_bytes: u64,
    pub renewals: u64,
    pub refused: u64,
    pub reasons: BTreeMap<u16, u64>,
}

impl Totals {
    pub fn check(&self, target: u64, echo_limit: u64, setup_limit: u64) -> Result<()> {
        if self.received != self.sent {
            return Err("loss");
        }
        if self.echo.n * 100 < target * 99 {
            return Err("rate");
        }
        if self.echo.percentile(95) > echo_limit {
            return Err("echo");
        }
        if self.connect.percentile(95) > setup_limit {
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
        t.echo.record(Duration::from_millis(n))
    }
    assert_eq!(
        t.echo.report(),
        json!({"samples":100,"p50_ms":50,"p95_ms":95,"p99_ms":99,"max_ms":100})
    );
    assert_eq!(t.check(100, 95, 0), Ok(()));
    assert_eq!(t.check(100, 94, 0), Err("echo"));
    assert_eq!(t.check(102, 95, 0), Err("rate"));
    t.sent = 1;
    assert_eq!(t.check(100, 95, 0), Err("loss"));
    assert_eq!(t.report(Err("loss"))["loss"], 1);
}
