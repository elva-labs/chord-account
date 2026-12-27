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
