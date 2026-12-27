//! Each direction has its own cache. Only successful reads extend its lifetime.
use aws_sdk_ssm::error::ProvideErrorMetadata;
use tokio::time::{Duration, Instant, timeout};

const REFRESH_TIMEOUT: Duration = Duration::from_millis(400);
pub(crate) const RETRY_SECONDS: u64 = 2;

#[derive(Debug)]
pub(crate) struct Cache<T> {
    cold_timeout: Duration,
    next: Instant,
    value: Option<(Instant, T)>,
}

impl<T: Clone> Cache<T> {
    pub fn new() -> Self {
        Self {
            cold_timeout: Duration::from_millis(1500),
            next: Instant::now(),
            value: None,
        }
    }

    /// Reading the secret and sending commands share one second.
    pub fn commands() -> Self {
        Self {
            cold_timeout: REFRESH_TIMEOUT,
            ..Self::new()
        }
    }

    /// Disconnections can retry a missing value during the read backoff.
    pub fn retry_missing(&mut self) {
        if self
            .value
            .as_ref()
            .is_none_or(|(until, _)| Instant::now() >= *until)
        {
            self.next = Instant::now();
        }
    }

    pub async fn get(&mut self, read: impl Future<Output = Option<T>>) -> Option<T> {
        if Instant::now() >= self.next {
            let budget = match &self.value {
                Some((until, _)) if Instant::now() < *until => REFRESH_TIMEOUT,
                _ => self.cold_timeout,
            };
            let result = timeout(budget, read).await;
            let now = Instant::now();
            if let Ok(Some(value)) = result {
                self.value = Some((now + Duration::from_secs(900), value));
                self.next = now + Duration::from_secs(60);
            } else {
                if result.is_err() {
                    tracing::warn!(reason = "parameter_timeout");
                }
                self.next = now + Duration::from_secs(RETRY_SECONDS);
            }
        }
        self.value
            .as_ref()
            .filter(|(until, _)| Instant::now() < *until)
            .map(|(_, value)| value.clone())
    }
}

pub async fn read<T>(
    client: &aws_sdk_ssm::Client,
    name: &str,
    parse: impl FnOnce(&str) -> Option<T>,
) -> Option<T> {
    let output = client
        .get_parameter()
        .name(name)
        .with_decryption(true)
        .send()
        .await
        .map_err(|error| {
            tracing::warn!(
                reason = "parameter_read",
                code = error.code().unwrap_or("transport")
            );
        })
        .ok()?;
    let result = output
        .parameter()
        .filter(|p| p.r#type() == Some(&aws_sdk_ssm::types::ParameterType::SecureString))
        .and_then(|p| p.value())
        .and_then(parse);
    if result.is_none() {
        tracing::warn!(reason = "parameter_invalid");
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::time::advance;

    #[tokio::test(start_paused = true)]
    async fn only_cold_non_command_reads_can_take_a_second() {
        let slow = || async {
            tokio::time::sleep(Duration::from_secs(1)).await;
            Some(1)
        };
        let mut commands = Cache::commands();
        let start = Instant::now();
        assert_eq!(commands.get(slow()).await, None);
        assert_eq!(start.elapsed(), Duration::from_millis(400));
        let mut cache = Cache::new();
        assert_eq!(cache.get(slow()).await, Some(1));
        advance(Duration::from_secs(900)).await;
        assert_eq!(cache.get(slow()).await, Some(1));
    }

    #[tokio::test(start_paused = true)]
    async fn relay_secret_retry_rotation_and_outage_limit() {
        let mut cache = Cache::new();
        let start = Instant::now();
        assert_eq!(cache.get(std::future::pending()).await, None);
        assert_eq!(start.elapsed(), Duration::from_millis(1500));
        assert_eq!(cache.get(async { Some(1) }).await, None);
        advance(Duration::from_secs(3)).await;
        assert_eq!(cache.get(async { Some(1) }).await, Some(1));
        advance(Duration::from_secs(59)).await;
        assert_eq!(cache.get(async { Some(2) }).await, Some(1));
        advance(Duration::from_secs(1)).await;
        assert_eq!(cache.get(async { Some(2) }).await, Some(2));
        advance(Duration::from_secs(60)).await;
        let refresh = Instant::now();
        assert_eq!(cache.get(std::future::pending()).await, Some(2));
        assert_eq!(refresh.elapsed(), Duration::from_millis(400));
        advance(Duration::from_secs(4)).await;
        assert_eq!(cache.get(async { Some(3) }).await, Some(3));
        advance(Duration::from_secs(899)).await;
        assert_eq!(cache.get(async { None }).await, Some(3));
        advance(Duration::from_secs(1)).await;
        assert_eq!(cache.get(async { Some(4) }).await, None);
    }
}
