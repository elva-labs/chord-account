//! The time the API acts on, in seconds since 1970.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone, Default)]
pub enum Clock {
    /// The system's clock.
    #[default]
    System,
    /// A time that changes only when it is set, for tests.
    Fixed(Arc<AtomicU64>),
}

impl Clock {
    pub fn fixed(now: u64) -> Self {
        Self::Fixed(Arc::new(AtomicU64::new(now)))
    }

    pub fn now(&self) -> u64 {
        match self {
            Self::System => SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |elapsed| elapsed.as_secs()),
            Self::Fixed(now) => now.load(Ordering::SeqCst),
        }
    }

    /// Moves a fixed clock forward. The system's clock is left alone.
    pub fn advance(&self, seconds: u64) {
        if let Self::Fixed(now) = self {
            now.fetch_add(seconds, Ordering::SeqCst);
        }
    }
}
