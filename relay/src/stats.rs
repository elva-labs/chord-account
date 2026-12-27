//! Only fixed event names and interval totals cross the logging boundary.
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};

macro_rules! counters {
    ($($name:ident),*) => {
        $(pub static $name: AtomicU64 = AtomicU64::new(0);)*

        pub fn report() {
            let mut line = String::from("relay");
            $(line.push_str(&format!(" {}={}", stringify!($name), $name.swap(0, Relaxed)));)*
            eprintln!("{line}");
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
    UNAVAILABLE,
    CHECK_MS,
    RECHECK_FAILED,
    DROPPED,
    OVERFLOW,
    PACED,
    COMMAND_DENIED,
    LOSS,
    TAKEOVER,
    REVOKED
);
pub fn count(event: &AtomicU64) {
    event.fetch_add(1, Relaxed);
}
