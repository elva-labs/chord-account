//! What the API does at the relay. It ends a removed device's connections:
//! a call that fails is logged and left, and the authorizer refuses the
//! device at the connection's next refresh, within about ten minutes. It
//! also hints to a computer that a message waits, and to every device that the
//! feed has moved on: a hint that fails is left as well, and the devices find
//! what it was of when they next ask. A failure is
//! logged by its kind and its code, without an id or the call's answer, which
//! can hold one.

use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use aws_sdk_iotdataplane::error::SdkError;
use aws_sdk_iotdataplane::operation::delete_connection::DeleteConnectionError;
use aws_sdk_iotdataplane::primitives::Blob;
use chord_account_wire::{FrameHeader, FrameKind, Id, NO_SESSION, Topic};
use tokio::task::JoinSet;

/// How long one `DeleteConnection` may take before it is left.
const CALL_TIMEOUT: Duration = Duration::from_secs(3);
/// How long a hint may take, which the request that causes it waits for.
const HINT_TIMEOUT: Duration = Duration::from_secs(1);

#[derive(Debug, Clone)]
enum Broker {
    /// No relay is deployed, so there is no connection to end.
    None,
    Iot(aws_sdk_iotdataplane::Client),
    Memory(Connections),
}

/// Topics with the frame published to each.
pub type Published = Vec<(String, Vec<u8>)>;

/// The client ids whose connections were ended and what was published, in
/// order, standing in for IoT in tests. Set to fail, it ends none and logs
/// each as IoT's failure would be, and publishes nothing.
#[derive(Debug, Clone, Default)]
pub struct Connections {
    ended: Arc<Mutex<Vec<String>>>,
    published: Arc<Mutex<Published>>,
    commands: Arc<Mutex<Vec<serde_json::Value>>>,
    failing: Arc<Mutex<bool>>,
}

mod command;
use command::Commands;

#[derive(Debug, Clone)]
pub struct Relay {
    iot: Broker,
    own: Option<Arc<Commands>>,
}

impl Relay {
    pub const NONE: Self = Self {
        iot: Broker::None,
        own: None,
    };

    pub fn iot(client: aws_sdk_iotdataplane::Client) -> Self {
        Self {
            iot: Broker::Iot(client),
            own: None,
        }
    }

    pub fn memory(log: Connections) -> Self {
        Self {
            iot: Broker::Memory(log.clone()),
            own: Some(Arc::new(Commands::Memory(log))),
        }
    }

    pub fn with_commands(
        mut self,
        host: &str,
        parameter: String,
        ssm: aws_sdk_ssm::Client,
    ) -> Self {
        match command::Client::new(host, parameter, ssm) {
            Ok(client) => self.own = Some(Arc::new(Commands::Http(Box::new(client)))),
            Err(_) => tracing::warn!("relay command client unavailable"),
        }
        self
    }

    pub async fn end(&self, account: &Id, devices: &[Id]) {
        self.committed(account, devices, None).await;
    }

    pub(crate) async fn committed(&self, account: &Id, devices: &[Id], position: Option<u64>) {
        if devices.is_empty() && position.is_none() {
            return;
        }
        let hint = async {
            if let Some(position) = position {
                self.iot.feed(account, position).await;
            }
        };
        let Some(own) = &self.own else {
            hint.await;
            self.iot.end(devices).await;
            return;
        };
        tokio::join!(
            self.iot.end(devices),
            hint,
            own.end(account, devices),
            async {
                if let Some(position) = position {
                    own.feed(account, position).await;
                }
            }
        );
    }

    pub async fn mail(&self, account: &Id, device: &Id) {
        let hint = self.iot.mail(account, device);
        let Some(own) = &self.own else {
            return hint.await;
        };
        tokio::join!(hint, own.mail(account, device));
    }
}

impl Connections {
    pub fn commands(&self) -> Vec<serde_json::Value> {
        self.commands
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    pub fn ended(&self) -> Vec<String> {
        self.ended
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// The topics published to, each with its frame.
    pub fn published(&self) -> Published {
        self.published
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    pub fn fail(&self, failing: bool) {
        *self.failing.lock().unwrap_or_else(PoisonError::into_inner) = failing;
    }
}

impl Broker {
    /// Ends the connections of `devices`, whose client ids are their ids,
    /// all at once. The broker publishes each one's will, so the others
    /// learn it is gone.
    pub async fn end(&self, devices: &[Id]) {
        match self {
            Self::None => {}
            Self::Memory(connections) => {
                let failing = *connections
                    .failing
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                for device in devices {
                    if failing {
                        tracing::warn!("the relay connection was not ended");
                    } else {
                        connections
                            .ended
                            .lock()
                            .unwrap_or_else(PoisonError::into_inner)
                            .push(device.to_string());
                    }
                }
            }
            Self::Iot(client) => {
                let mut calls = JoinSet::new();
                for device in devices {
                    let call = client.delete_connection().client_id(device.to_string());
                    calls.spawn(async move {
                        match tokio::time::timeout(CALL_TIMEOUT, call.send()).await {
                            Ok(Ok(_)) => {}
                            Ok(Err(error)) if not_connected(&error) => {}
                            Ok(Err(error)) => tracing::warn!(
                                relay = "iot",
                                operation = "end",
                                reason = failure(&error),
                                status = error.raw_response().map(|r| r.status().as_u16()),
                                "the relay connection was not ended"
                            ),
                            Err(_) => {
                                tracing::warn!(
                                    relay = "iot",
                                    operation = "end",
                                    reason = "timeout",
                                    "the relay connection was not ended in time"
                                );
                            }
                        }
                    });
                }
                while calls.join_next().await.is_some() {}
            }
        }
    }
}

impl Broker {
    /// Tells `computer` that a message waits for it, with a `mail` frame on
    /// its own topic.
    pub async fn mail(&self, account: &Id, computer: &Id) {
        let topic = Topic::ServerTo {
            account: *account,
            to: *computer,
        };
        self.hint(topic, FrameKind::Mail, 0).await;
    }

    /// Tells every device of the account that its feed has moved on to
    /// `position`, with a `feed` frame.
    pub async fn feed(&self, account: &Id, position: u64) {
        let topic = Topic::Server { account: *account };
        self.hint(topic, FrameKind::Feed, position).await;
    }

    /// Publishes a frame that is its header alone, once.
    async fn hint(&self, topic: Topic, kind: FrameKind, counter: u64) {
        let topic = topic.to_string();
        let frame = FrameHeader {
            kind,
            session: NO_SESSION,
            counter,
        }
        .to_bytes()
        .to_vec();
        match self {
            Self::None => {}
            Self::Memory(connections) => {
                let failing = *connections
                    .failing
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                if !failing {
                    connections
                        .published
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .push((topic, frame));
                }
            }
            Self::Iot(client) => {
                let call = client
                    .publish()
                    .topic(topic)
                    .qos(0)
                    .payload(Blob::new(frame));
                match tokio::time::timeout(HINT_TIMEOUT, call.send()).await {
                    Ok(Ok(_)) => {}
                    Ok(Err(error)) => tracing::warn!(
                        ?kind,
                        operation = "hint",
                        relay = "iot",
                        reason = failure(&error),
                        status = error.raw_response().map(|r| r.status().as_u16()),
                        "a hint was not published"
                    ),
                    Err(_) => tracing::warn!(
                        ?kind,
                        relay = "iot",
                        operation = "hint",
                        reason = "timeout",
                        "a hint was not published in time"
                    ),
                }
            }
        }
    }
}

/// The kind of a call's failure, which says whether IoT was reached. Only one
/// that IoT answered, `service`, has a code.
fn failure<E, R>(error: &SdkError<E, R>) -> &'static str {
    match error {
        SdkError::ConstructionFailure(_) => "construction",
        SdkError::TimeoutError(_) => "timeout",
        SdkError::DispatchFailure(_) => "dispatch",
        SdkError::ResponseError(_) => "response",
        SdkError::ServiceError(_) => "service",
        _ => "other",
    }
}

/// Whether IoT answered that the client id has no connection.
fn not_connected<R>(error: &SdkError<DeleteConnectionError, R>) -> bool {
    matches!(
        error.as_service_error(),
        Some(DeleteConnectionError::ResourceNotFoundException(_))
    )
}

#[cfg(test)]
mod tests {
    use std::time::Instant;

    use aws_sdk_iotdataplane::config::retry::RetryConfig;
    use aws_sdk_iotdataplane::config::timeout::TimeoutConfig;
    use aws_sdk_iotdataplane::config::{BehaviorVersion, Credentials, Region};
    use aws_sdk_iotdataplane::error::DisplayErrorContext;

    use super::*;
    use crate::testing::{Log, closed_endpoint, endpoint};

    /// A client of an IoT data endpoint at `endpoint`.
    fn client(endpoint: &str) -> aws_sdk_iotdataplane::Client {
        aws_sdk_iotdataplane::Client::from_conf(
            aws_sdk_iotdataplane::Config::builder()
                .behavior_version(BehaviorVersion::latest())
                .region(Region::new("eu-north-1"))
                .credentials_provider(Credentials::new("id", "secret", None, None, "test"))
                .endpoint_url(endpoint)
                .build(),
        )
    }

    const NOT_FOUND: &str = "HTTP/1.1 404 Not Found\r\nx-amzn-ErrorType: ResourceNotFoundException\r\ncontent-type: application/json\r\ncontent-length: 2\r\nconnection: close\r\n\r\n{}";
    const FAILED: &str = "HTTP/1.1 500 Internal Server Error\r\nx-amzn-ErrorType: InternalFailureException\r\ncontent-type: application/json\r\ncontent-length: 2\r\nconnection: close\r\n\r\n{}";

    #[tokio::test]
    async fn a_stalled_iot_endpoint_does_not_hold_back_commands() {
        let log = Connections::default();
        let relay = Relay {
            iot: Broker::Iot(client(&endpoint(None))),
            own: Some(Arc::new(Commands::Memory(log.clone()))),
        };
        let account = Id::from([1; 16]);
        let device = Id::from([2; 16]);
        let devices = [device];
        let calls = relay.committed(&account, &devices, Some(42));
        tokio::pin!(calls);
        assert!(
            tokio::time::timeout(Duration::from_millis(100), &mut calls)
                .await
                .is_err()
        );
        let commands = log.commands();
        assert!(
            commands
                .contains(&serde_json::json!({"op":"end","account":account,"devices":[device]}))
        );
        assert!(
            commands.contains(&serde_json::json!({"op":"hint","account":account,"position":42}))
        );
        let start = Instant::now();
        tokio::time::timeout(CALL_TIMEOUT + Duration::from_millis(500), calls)
            .await
            .unwrap();
        assert!(start.elapsed() > Duration::from_secs(2));
    }

    #[tokio::test]
    async fn an_endpoint_that_never_answers_is_left_after_the_timeout() {
        let relay = Broker::Iot(client(&endpoint(None)));
        let devices: Vec<Id> = (1..=5).map(|n| Id::from([n; 16])).collect();
        let started = Instant::now();
        relay.end(&devices).await;
        let took = started.elapsed();
        assert!(took >= CALL_TIMEOUT, "{took:?}");
        assert!(took < CALL_TIMEOUT * 2, "{took:?}");
    }

    #[tokio::test]
    async fn a_failing_endpoint_is_logged_and_left() {
        let (log, _guard) = Log::start();
        let device = Id::from([1; 16]);
        // An answer that names the client id, which is the device's id.
        let body = format!(r#"{{"message":"{device}"}}"#);
        let named = format!(
            "HTTP/1.1 403 Forbidden\r\nx-amzn-ErrorType: ForbiddenException\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
            body.len()
        );
        for response in [FAILED.to_owned(), named] {
            let relay = Broker::Iot(client(&endpoint(Some(response))));
            let started = Instant::now();
            relay.end(&[device, Id::from([2; 16])]).await;
            assert!(started.elapsed() < CALL_TIMEOUT * 2);
        }
        let logged = log.text();
        for code in ["status=500", "status=403"] {
            assert!(logged.contains(code), "{code} is not in {logged}");
        }
        for id in [device, Id::from([2; 16])] {
            assert!(!logged.contains(&id.to_string()), "{id} is in {logged}");
        }
    }

    #[tokio::test]
    async fn a_failure_is_logged_by_its_kind() {
        // The end of the connection before the response's own.
        let cut = "HTTP/1.1 200 OK\r\ncontent-length: 9\r\nconnection: close\r\n\r\n{}";
        let (account, device) = (Id::from([1; 16]), Id::from([2; 16]));
        for (kind, endpoint) in [
            ("dispatch", closed_endpoint()),
            ("timeout", endpoint(None)),
            ("response", endpoint(Some(cut.to_owned()))),
            ("service", endpoint(Some(FAILED.to_owned()))),
        ] {
            let config = client(&endpoint)
                .config()
                .to_builder()
                .retry_config(RetryConfig::disabled())
                .timeout_config(
                    TimeoutConfig::builder()
                        .operation_timeout(HINT_TIMEOUT / 4)
                        .build(),
                )
                .build();
            let relay = Broker::Iot(aws_sdk_iotdataplane::Client::from_conf(config));
            let (log, _guard) = Log::start();
            relay.end(&[device]).await;
            relay.mail(&account, &device).await;
            let logged = log.text();
            let failure = format!("reason=\"{kind}\"");
            assert_eq!(logged.matches(&failure).count(), 2, "{kind}: {logged}");
            for id in [account, device] {
                assert!(!logged.contains(&id.to_string()), "{id} is in {logged}");
            }
        }
    }

    #[tokio::test]
    async fn a_device_with_no_connection_is_not_a_failure() {
        let iot = client(&endpoint(Some(NOT_FOUND.to_owned())));
        let error = iot
            .delete_connection()
            .client_id(Id::from([1; 16]).to_string())
            .send()
            .await
            .expect_err("the endpoint answers 404");
        assert!(not_connected(&error), "{}", DisplayErrorContext(&error));

        let failed = client(&endpoint(Some(FAILED.to_owned())))
            .delete_connection()
            .client_id(Id::from([1; 16]).to_string())
            .send()
            .await
            .expect_err("the endpoint answers 500");
        assert!(!not_connected(&failed));
    }

    #[tokio::test]
    async fn the_memory_relay_records_or_fails() {
        let connections = Connections::default();
        let relay = Broker::Memory(connections.clone());
        let (a, b) = (Id::from([1; 16]), Id::from([2; 16]));
        relay.end(&[a]).await;
        connections.fail(true);
        relay.end(&[b]).await;
        assert_eq!(connections.ended(), [a.to_string()]);
        Broker::None.end(&[a, b]).await;
    }

    #[tokio::test]
    async fn a_hint_is_a_header_on_the_computer_s_own_topic() {
        let connections = Connections::default();
        let relay = Broker::Memory(connections.clone());
        let (account, computer) = (Id::from([1; 16]), Id::from([2; 16]));
        relay.mail(&account, &computer).await;
        connections.fail(true);
        relay.mail(&account, &computer).await;
        let mut frame = vec![0; 26];
        (frame[0], frame[1]) = (1, 8);
        assert_eq!(
            connections.published(),
            [(format!("chord/v1/{account}/{computer}/server"), frame)]
        );
        Broker::None.mail(&account, &computer).await;
    }

    #[tokio::test]
    async fn a_nudge_carries_the_feed_position_to_every_device() {
        let connections = Connections::default();
        let relay = Broker::Memory(connections.clone());
        let account = Id::from([1; 16]);
        relay.feed(&account, 0x0102).await;
        let mut frame = vec![0; 26];
        (frame[0], frame[1]) = (1, 7);
        (frame[24], frame[25]) = (1, 2);
        assert_eq!(
            connections.published(),
            [(format!("chord/v1/{account}/all/server"), frame)]
        );
    }

    #[tokio::test]
    async fn a_hint_does_not_hold_its_request_up() {
        let (account, computer) = (Id::from([1; 16]), Id::from([2; 16]));
        let started = Instant::now();
        let silent = Broker::Iot(client(&endpoint(None)));
        silent.mail(&account, &computer).await;
        let failing = Broker::Iot(client(&endpoint(Some(FAILED.to_owned()))));
        failing.mail(&account, &computer).await;
        assert!(started.elapsed() < HINT_TIMEOUT * 3);
    }
}
