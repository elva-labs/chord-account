//! Only fixed event names and interval totals cross the logging boundary.
use std::io::Write;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};

macro_rules! counters {
    ($($name:ident),*) => {
        $(pub static $name: AtomicU64 = AtomicU64::new(0);)*

        pub fn report(mut output:impl Write,open:usize,queued:usize,memory:Option<u64>) {
            let memory=memory.map_or_else(||"unknown".into(),|bytes|bytes.to_string());
            let mut line=format!("relay OPEN={open} QUEUED_BYTES={queued} MEMORY_BYTES={memory}");
            $(line.push_str(&format!(" {}={}", stringify!($name), $name.swap(0, Relaxed)));)*
            let _=writeln!(output,"{line}");
        }
    };
}

counters!(
    ACCEPT_ERROR,
    SOURCE_LIMIT,
    CAPACITY,
    SOCKET_ERROR,
    ADMITTED,
    DENIED,
    CHECK_UNAVAILABLE,
    STALE_REVISION,
    DEVICE_RATE,
    SUPERSEDED,
    MEMORY_STOP,
    RECHECK_COUNT,
    RECHECK_MS,
    CHECK_MS,
    RECHECK_FAILED,
    DROPPED,
    OVERFLOW,
    PACED,
    COMMAND_DENIED,
    LOSS,
    TAKEOVER,
    END_COMMAND,
    POLICY_DENIED,
    VERSION_DENIED,
    CREDENTIAL_EXPIRED,
    GRACE_EXPIRED
);
pub fn count(event: &AtomicU64) {
    event.fetch_add(1, Relaxed);
}

/// Only aggregate service and host counters are available to the load reader.
pub(crate) fn snapshot(state: &std::sync::Mutex<crate::policy::State>) -> std::io::Result<String> {
    use crate::{router::GLOBAL, stream::invalid};
    use std::{fs, sync::LazyLock, time::Instant};
    static START: LazyLock<Instant> = LazyLock::new(Instant::now);
    let elapsed = START.elapsed().as_millis();
    let mut network = [0u64; 2];
    for line in fs::read_to_string("/proc/net/dev")?.lines().skip(2) {
        let (name, counts) = line.split_once(':').ok_or_else(invalid)?;
        if name.trim() != "lo" {
            let mut fields = counts.split_whitespace();
            for (dest, skip) in network.iter_mut().zip([0, 7]) {
                *dest += fields
                    .nth(skip)
                    .and_then(|v| v.parse::<u64>().ok())
                    .ok_or_else(invalid)?;
            }
        }
    }
    let memory = crate::server::memory_bytes().ok_or_else(invalid)?;
    let s = state.lock().unwrap();
    Ok(serde_json::json!({
        "commit": option_env!("RELAY_COMMIT"), "failed_rechecks": s.failed_rechecks,
        "uptime_ms": elapsed, "in": network[0], "out": network[1],
        "memory": memory, "rechecks": s.rechecks, "recheck_ms": s.recheck_ms, "entries": s.entries,
        "open": s.router.peers.len(), "queue": GLOBAL - s.router.global.available_permits(),
    })
    .to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn minute_report_survives_a_closed_reader() {
        struct Broken;
        impl Write for Broken {
            fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
                Err(std::io::ErrorKind::BrokenPipe.into())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        report(Broken, 0, 0, None);
        let mut bytes = Vec::new();
        report(&mut bytes, 17, 1234, Some(5678));
        let line = String::from_utf8(bytes).unwrap();
        assert!(line.starts_with("relay OPEN=17 QUEUED_BYTES=1234 MEMORY_BYTES=5678 "));
        for name in [
            "RECHECK_COUNT",
            "RECHECK_MS",
            "CREDENTIAL_EXPIRED",
            "GRACE_EXPIRED",
            "POLICY_DENIED",
            "VERSION_DENIED",
            "END_COMMAND",
            "CHECK_UNAVAILABLE",
            "STALE_REVISION",
            "DEVICE_RATE",
            "SUPERSEDED",
            "MEMORY_STOP",
        ] {
            assert!(line.contains(&format!(" {name}=")));
        }
    }
}
