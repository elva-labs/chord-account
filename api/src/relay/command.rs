//! Commands use a separate credential from admission checks.
use crate::relay_secret::{self, Cache};
use tokio::time::{Duration, Instant, sleep, timeout};

use chord_account_wire::Id;
use reqwest::header::HeaderValue;
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::sync::Mutex;

use super::Connections;

#[derive(Debug)]
pub(super) enum Commands {
    Http(Box<Client>),
    Memory(Connections),
}

impl std::fmt::Debug for Client {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("relay command client")
    }
}

pub(super) struct Client {
    http: reqwest::Client,
    url: String,
    ssm: aws_sdk_ssm::Client,
    parameter: String,
    cache: Mutex<Cache<HeaderValue>>,
    hints: std::sync::Mutex<Hints>,
}

#[derive(Deserialize)]
struct Parameter {
    current: String,
}

impl Client {
    pub(super) fn new(
        host: &str,
        parameter: String,
        ssm: aws_sdk_ssm::Client,
    ) -> reqwest::Result<Self> {
        Ok(Self {
            http: reqwest::Client::builder()
                .http1_only()
                .redirect(reqwest::redirect::Policy::none())
                .build()?,
            url: format!("https://{host}:8443/command"),
            ssm,
            parameter,
            cache: Mutex::new(Cache::commands()),
            hints: Default::default(),
        })
    }

    fn parse(value: &str) -> Option<HeaderValue> {
        let Parameter { current } = serde_json::from_str(value).ok()?;
        if current.len() < 32 || !current.bytes().all(|byte| byte.is_ascii_graphic()) {
            return None;
        }
        let mut secret = HeaderValue::from_str(&current).ok()?;
        secret.set_sensitive(true);
        Some(secret)
    }

    async fn secret(&self, end: bool) -> Option<HeaderValue> {
        let mut cache = self.cache.lock().await;
        if end {
            cache.retry_missing();
        }
        cache
            .get(relay_secret::read(&self.ssm, &self.parameter, Self::parse))
            .await
    }

    async fn post(&self, body: &str, end: bool) -> Result<(), Failure> {
        let secret = self.secret(end).await.ok_or(Failure::Missing)?;
        let response = self
            .http
            .post(&self.url)
            .header("X-Relay-Secret", secret)
            .header("Content-Type", "application/json")
            .body(body.to_owned())
            .send()
            .await
            .map_err(|error| {
                if error.is_timeout() {
                    Failure::Timeout
                } else if error.is_connect() {
                    Failure::Connect
                } else {
                    Failure::Transport
                }
            })?;
        match response.status().as_u16() {
            200 => Ok(()),
            status => Err(Failure::Status(status)),
        }
    }
}

#[derive(Default)]
struct Hints {
    timeouts: u8,
    resume: Option<Instant>,
}

impl Hints {
    fn record(&mut self, result: &Result<(), Failure>) {
        if matches!(result, Err(Failure::Timeout)) {
            self.timeouts += 1;
            if self.timeouts >= 3 {
                self.resume = Some(Instant::now() + Duration::from_secs(10));
                self.timeouts = 0;
            }
        } else {
            self.timeouts = 0;
        }
    }
}

enum Failure {
    Missing,
    Timeout,
    Connect,
    Transport,
    Status(u16),
}

impl Commands {
    async fn send(&self, operation: &'static str, body: Value) {
        let client = match self {
            Self::Memory(log) => {
                log.commands
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .push(body);
                return;
            }
            Self::Http(client) => client,
        };
        let end = operation == "end";
        let hints = || {
            client
                .hints
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
        };
        if !end && hints().resume.is_some_and(|until| Instant::now() < until) {
            return;
        }
        let body = body.to_string();
        // Two attempts and a short pause fit inside the IoT disconnection budget.
        let limit = if end {
            (super::CALL_TIMEOUT - Duration::from_millis(200)) / 2
        } else {
            super::HINT_TIMEOUT
        };
        let attempt = || async {
            timeout(limit, client.post(&body, end))
                .await
                .unwrap_or(Err(Failure::Timeout))
        };
        let mut result = attempt().await;
        if end && result.is_err() {
            sleep(Duration::from_millis(100)).await;
            result = attempt().await;
        } else if !end {
            hints().record(&result);
        }
        if let Err(error) = result {
            let reason = match error {
                Failure::Missing => "no_secret",
                Failure::Timeout => "timeout",
                Failure::Connect => "connect",
                Failure::Transport => "transport",
                Failure::Status(_) => "status",
            };
            let status = match error {
                Failure::Status(code) => Some(code),
                _ => None,
            };
            tracing::warn!(
                relay = "own",
                operation,
                reason,
                status,
                "relay command failed"
            );
        }
    }

    pub(super) async fn end(&self, account: &Id, devices: &[Id]) {
        futures_util::future::join_all(
            devices.chunks(24).map(|batch| {
                self.send("end", json!({"op":"end","account":account,"devices":batch}))
            }),
        )
        .await;
    }

    pub(super) async fn feed(&self, account: &Id, position: u64) {
        self.send(
            "hint",
            json!({"op":"hint","account":account,"position":position}),
        )
        .await;
    }

    pub(super) async fn mail(&self, account: &Id, device: &Id) {
        self.send(
            "hint",
            json!({"op":"hint","account":account,"device":device}),
        )
        .await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::relay::{Broker, Relay};
    use crate::testing::{Log, closed_endpoint, endpoint};
    use aws_sdk_ssm::config::{Credentials, Region};
    use std::sync::Arc;

    const SECRET: &str = "a-local-command-test-header-value";

    fn client(kind: &str, url: &str) -> Client {
        let parameter = json!({"current":SECRET});
        let body = json!({"Parameter":{"Type":kind,"Value":parameter.to_string()}}).to_string();
        let ssm = endpoint(Some(format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )));
        let config = aws_sdk_ssm::Config::builder()
            .behavior_version_latest()
            .credentials_provider(Credentials::new("local", "local", None, None, "test"))
            .region(Region::new("eu-north-1"))
            .endpoint_url(ssm)
            .build();
        let mut client = Client::new(
            "link-1.example.com",
            "command".into(),
            aws_sdk_ssm::Client::from_conf(config),
        )
        .unwrap();
        assert_eq!(client.url, "https://link-1.example.com:8443/command");
        client.url = format!("{url}/command");
        client
    }

    #[tokio::test]
    async fn commands_match_the_shared_examples_even_when_iot_fails() {
        let log = Connections::default();
        log.fail(true);
        let relay = Relay::memory(log.clone());
        let account = Id::from([0xa0; 16]);
        let devices = [Id::from([1; 16]), Id::from([2; 16])];
        relay.end(&account, &devices).await;
        relay.committed(&account, &[], Some(258)).await;
        relay.mail(&account, &devices[0]).await;
        let examples: Vec<Value> =
            serde_json::from_str(include_str!("../../tests/vectors/relay/command.json")).unwrap();
        assert_eq!(
            log.commands(),
            examples
                .iter()
                .map(|e| e["request"].clone())
                .collect::<Vec<_>>()
        );
        assert!(log.ended().is_empty() && log.published().is_empty());
    }

    #[tokio::test]
    async fn disabled_sends_only_to_iot() {
        let log = Connections::default();
        let relay = Relay {
            iot: Broker::Memory(log.clone()),
            own: None,
        };
        let account = Id::from([1; 16]);
        let device = Id::from([2; 16]);
        relay.committed(&account, &[device], Some(3)).await;
        relay.mail(&account, &device).await;
        assert!(log.commands().is_empty());
        assert_eq!(log.ended(), [device.to_string()]);
        assert_eq!(log.published().len(), 2);
    }

    #[tokio::test]
    async fn a_wrong_secret_is_sent_only_in_the_header_and_refusal_is_harmless() {
        use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
        let (log, _guard) = Log::start();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        assert!(client("String", &url).secret(false).await.is_none());
        let client = client("SecureString", &url);
        let iot = Connections::default();
        let relay = Relay {
            iot: Broker::Memory(iot.clone()),
            own: Some(Arc::new(Commands::Http(Box::new(client)))),
        };
        let server = async {
            let (stream, _) = listener.accept().await.unwrap();
            let mut reader = BufReader::new(stream);
            let mut headers = String::new();
            while reader.read_line(&mut headers).await.unwrap() > 2 {}
            assert!(headers.starts_with("POST /command HTTP/1.1\r\n"));
            assert!(
                headers
                    .lines()
                    .any(|line| line == format!("x-relay-secret: {SECRET}"))
            );
            let len = headers
                .lines()
                .find_map(|line| line.strip_prefix("content-length: "))
                .unwrap()
                .parse()
                .unwrap();
            let mut body = vec![0; len];
            reader.read_exact(&mut body).await.unwrap();
            assert!(!String::from_utf8(body).unwrap().contains(SECRET));
            reader
                .get_mut()
                .write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")
                .await
                .unwrap();
        };
        let device = Id::from([2; 16]);
        tokio::time::timeout(Duration::from_secs(2), async {
            let account = Id::from([1; 16]);
            tokio::join!(server, relay.mail(&account, &device));
        })
        .await
        .unwrap();
        assert_eq!(iot.published().len(), 1);
        for field in [
            r#"relay="own""#,
            r#"operation="hint""#,
            r#"reason="status""#,
            "status=403",
        ] {
            assert!(log.text().contains(field), "{}", log.text());
        }
        assert!(!log.text().contains(&device.to_string()));
        let diagnostics = format!("{relay:?}{}", log.text());
        assert!(!diagnostics.contains(SECRET) && !diagnostics.contains(&url));
    }

    #[tokio::test]
    async fn only_ends_bypass_a_cached_missing_secret() {
        let client = client("SecureString", &closed_endpoint());
        assert!(
            client
                .cache
                .lock()
                .await
                .get(async { None })
                .await
                .is_none()
        );
        assert!(client.secret(false).await.is_none());
        assert!(client.secret(true).await.is_some());
    }

    #[tokio::test]
    async fn ends_retry_once_even_while_hints_are_paused() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let client = client("SecureString", &url);

        let iot = Connections::default();
        let relay = Relay {
            iot: Broker::Memory(iot.clone()),
            own: Some(Arc::new(Commands::Http(Box::new(client)))),
        };
        let account = Id::from([1; 16]);
        let device = Id::from([2; 16]);
        let (log, _guard) = Log::start();
        let mut held = Vec::new();
        // Hold the first three hints open until their deadlines.
        for _ in 0..3 {
            relay.mail(&account, &device).await;
            held.push(
                timeout(Duration::from_secs(1), listener.accept())
                    .await
                    .unwrap()
                    .unwrap(),
            );
        }
        timeout(
            Duration::from_millis(200),
            relay.committed(&account, &[], Some(5)),
        )
        .await
        .unwrap();
        assert_eq!(iot.published().len(), 4);
        let attempts = async {
            for _ in 0..2 {
                let (stream, _) = listener.accept().await.unwrap();
                drop(stream);
            }
        };
        timeout(Duration::from_secs(2), async {
            let devices = [device];
            tokio::join!(attempts, relay.end(&account, &devices));
        })
        .await
        .unwrap();
        assert_eq!(iot.ended(), [device.to_string()]);
        assert_eq!(log.text().matches(r#"operation="end""#).count(), 1);
        assert_eq!(log.text().matches(r#"reason="timeout""#).count(), 3);
        assert!(
            timeout(Duration::from_millis(50), listener.accept())
                .await
                .is_err()
        );
    }

    #[tokio::test(start_paused = true)]
    async fn hint_pause_requires_consecutive_timeouts_and_expires() {
        let mut hints = Hints::default();
        hints.record(&Err(Failure::Timeout));
        hints.record(&Ok(()));
        hints.record(&Err(Failure::Timeout));
        hints.record(&Err(Failure::Timeout));
        assert!(hints.resume.is_none());
        hints.record(&Err(Failure::Timeout));
        assert!(hints.resume.unwrap() > Instant::now());
        tokio::time::advance(Duration::from_secs(10)).await;
        assert!(hints.resume.unwrap() <= Instant::now());
    }

    #[tokio::test]
    async fn down_refusing_or_slow_commands_leave_iot_running() {
        for url in [
            closed_endpoint(),
            endpoint(Some(
                "HTTP/1.1 503 Unavailable\r\nContent-Length: 0\r\n\r\n".into(),
            )),
            endpoint(None),
        ] {
            let iot = Connections::default();
            let relay = Relay {
                iot: Broker::Memory(iot.clone()),
                own: Some(Arc::new(Commands::Http(Box::new(client(
                    "SecureString",
                    &url,
                ))))),
            };
            let device = Id::from([2; 16]);
            let start = Instant::now();
            relay
                .committed(&Id::from([1; 16]), &[device], Some(32))
                .await;
            assert!(start.elapsed() < Duration::from_millis(3400));
            assert_eq!(iot.ended(), [device.to_string()]);
            assert_eq!(iot.published().len(), 1);
        }
    }
}
