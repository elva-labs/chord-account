//! Commands use a separate credential from admission checks.
use std::time::{Duration, Instant};

use chord_account_wire::Id;
use reqwest::header::HeaderValue;
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::sync::Mutex;

use super::Connections;

#[derive(Debug)]
pub(super) enum Commands {
    Http(Client),
    Memory(Connections),
}

#[derive(Debug)]
pub(super) struct Client {
    http: reqwest::Client,
    url: String,
    ssm: aws_sdk_ssm::Client,
    parameter: String,
    cache: Mutex<(Instant, Option<HeaderValue>)>,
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
            cache: Mutex::new((Instant::now(), None)),
        })
    }

    async fn read(&self) -> Option<HeaderValue> {
        let response = self
            .ssm
            .get_parameter()
            .name(&self.parameter)
            .with_decryption(true)
            .send()
            .await
            .ok()?;
        let p = response.parameter()?;
        if p.r#type()? != &aws_sdk_ssm::types::ParameterType::SecureString {
            return None;
        }
        let Parameter { current } = serde_json::from_str(p.value()?).ok()?;
        if current.len() < 32 || !current.bytes().all(|byte| byte.is_ascii_graphic()) {
            return None;
        }
        let mut secret = HeaderValue::from_str(&current).ok()?;
        secret.set_sensitive(true);
        Some(secret)
    }

    async fn secret(&self) -> Option<HeaderValue> {
        let mut cache = self.cache.lock().await;
        if Instant::now() >= cache.0 {
            let value = self.read().await;
            let seconds = if value.is_some() { 60 } else { 5 };
            *cache = (Instant::now() + Duration::from_secs(seconds), value);
        }
        cache.1.clone()
    }
}

impl Commands {
    async fn send(&self, body: Value) {
        match self {
            Self::Memory(log) => log
                .commands
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push(body),
            Self::Http(client) => {
                let Some(secret) = client.secret().await else {
                    tracing::warn!("relay command secret unavailable");
                    return;
                };
                let result = client
                    .http
                    .post(&client.url)
                    .header("X-Relay-Secret", secret)
                    .header("Content-Type", "application/json")
                    .body(body.to_string())
                    .send()
                    .await;
                if !result.is_ok_and(|response| response.status() == 200) {
                    tracing::warn!("relay command failed");
                }
            }
        }
    }

    pub(super) async fn end(&self, account: &Id, devices: &[Id]) {
        futures_util::future::join_all(
            devices
                .chunks(24)
                .map(|batch| self.send(json!({"op":"end","account":account,"devices":batch}))),
        )
        .await;
    }

    pub(super) async fn feed(&self, account: &Id, position: u64) {
        self.send(json!({"op":"hint","account":account,"position":position}))
            .await;
    }

    pub(super) async fn mail(&self, account: &Id, device: &Id) {
        self.send(json!({"op":"hint","account":account,"device":device}))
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
        assert!(client("String", &url).secret().await.is_none());
        let client = client("SecureString", &url);
        let iot = Connections::default();
        let relay = Relay {
            iot: Broker::Memory(iot.clone()),
            own: Some(Arc::new(Commands::Http(client))),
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
        assert!(log.text().contains("relay command failed"));
        assert!(!format!("{relay:?}{}", log.text()).contains(SECRET));
    }

    #[tokio::test]
    async fn down_refusing_or_slow_commands_share_one_second_and_leave_iot_running() {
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
                own: Some(Arc::new(Commands::Http(client("SecureString", &url)))),
            };
            let device = Id::from([2; 16]);
            let start = Instant::now();
            relay
                .committed(&Id::from([1; 16]), &[device], Some(32))
                .await;
            assert!(start.elapsed() < Duration::from_millis(1600));
            assert_eq!(iot.ended(), [device.to_string()]);
            assert_eq!(iot.published().len(), 1);
        }
    }
}
