//! What the API does at the relay. It ends a removed device's connections:
//! a call that fails is logged and left, and the authorizer refuses the
//! device at the connection's next refresh, within about ten minutes. It
//! also hints to a computer that a message waits: one that fails is left as
//! well, and the computer finds the message when it next asks.

use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use aws_sdk_iotdataplane::error::ProvideErrorMetadata;
use aws_sdk_iotdataplane::error::{DisplayErrorContext, SdkError};
use aws_sdk_iotdataplane::operation::delete_connection::DeleteConnectionError;
use aws_sdk_iotdataplane::primitives::Blob;
use chord_account_wire::{FrameHeader, FrameKind, Id, NO_SESSION, Topic};
use tokio::task::JoinSet;

/// How long one `DeleteConnection` may take before it is left.
const CALL_TIMEOUT: Duration = Duration::from_secs(3);
/// How long a hint may take, which the phone that deposits waits for.
const HINT_TIMEOUT: Duration = Duration::from_secs(1);

#[derive(Debug, Clone)]
pub enum Relay {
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
    failing: Arc<Mutex<bool>>,
}

impl Connections {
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

impl Relay {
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
                        tracing::warn!(%device, "the relay connection was not ended");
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
                    let device = *device;
                    calls.spawn(async move {
                        match tokio::time::timeout(CALL_TIMEOUT, call.send()).await {
                            Ok(Ok(_)) => {}
                            Ok(Err(error)) if not_connected(&error) => {}
                            Ok(Err(error)) => tracing::warn!(
                                %device,
                                error = %DisplayErrorContext(error),
                                "the relay connection was not ended"
                            ),
                            Err(_) => tracing::warn!(
                                %device,
                                "the relay connection was not ended in time"
                            ),
                        }
                    });
                }
                while calls.join_next().await.is_some() {}
            }
        }
    }
}

impl Relay {
    /// Tells `computer` that a message waits for it, with a `mail` frame on
    /// its own topic. Nothing that is logged names either.
    pub async fn mail(&self, account: &Id, computer: &Id) {
        let topic = Topic::ServerTo {
            account: *account,
            to: *computer,
        }
        .to_string();
        let frame = FrameHeader {
            kind: FrameKind::Mail,
            session: NO_SESSION,
            counter: 0,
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
                        code = error.code().unwrap_or("none"),
                        "a computer was not told of a message"
                    ),
                    Err(_) => tracing::warn!("a computer was not told of a message in time"),
                }
            }
        }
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
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::time::Instant;

    use aws_sdk_iotdataplane::config::{BehaviorVersion, Credentials, Region};

    use super::*;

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

    /// An endpoint that answers every request with `response`, or, given
    /// none, accepts the connection and never answers.
    fn endpoint(response: Option<&'static str>) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").expect("a port");
        let address = listener.local_addr().expect("an address");
        std::thread::spawn(move || {
            let mut held = Vec::new();
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { continue };
                match response {
                    None => held.push(stream),
                    Some(response) => {
                        let mut buffer = [0; 4096];
                        let _ = stream.read(&mut buffer);
                        let _ = stream.write_all(response.as_bytes());
                    }
                }
            }
        });
        format!("http://{address}")
    }

    const NOT_FOUND: &str = "HTTP/1.1 404 Not Found\r\nx-amzn-ErrorType: ResourceNotFoundException\r\ncontent-type: application/json\r\ncontent-length: 2\r\nconnection: close\r\n\r\n{}";
    const FAILED: &str = "HTTP/1.1 500 Internal Server Error\r\nx-amzn-ErrorType: InternalFailureException\r\ncontent-type: application/json\r\ncontent-length: 2\r\nconnection: close\r\n\r\n{}";

    #[tokio::test]
    async fn an_endpoint_that_never_answers_is_left_after_the_timeout() {
        let relay = Relay::Iot(client(&endpoint(None)));
        let devices: Vec<Id> = (1..=5).map(|n| Id::from([n; 16])).collect();
        let started = Instant::now();
        relay.end(&devices).await;
        let took = started.elapsed();
        assert!(took >= CALL_TIMEOUT, "{took:?}");
        assert!(took < CALL_TIMEOUT * 2, "{took:?}");
    }

    #[tokio::test]
    async fn a_failing_endpoint_is_logged_and_left() {
        let relay = Relay::Iot(client(&endpoint(Some(FAILED))));
        let started = Instant::now();
        relay.end(&[Id::from([1; 16]), Id::from([2; 16])]).await;
        assert!(started.elapsed() < CALL_TIMEOUT * 2);
    }

    #[tokio::test]
    async fn a_device_with_no_connection_is_not_a_failure() {
        let iot = client(&endpoint(Some(NOT_FOUND)));
        let error = iot
            .delete_connection()
            .client_id(Id::from([1; 16]).to_string())
            .send()
            .await
            .expect_err("the endpoint answers 404");
        assert!(not_connected(&error), "{}", DisplayErrorContext(&error));

        let failed = client(&endpoint(Some(FAILED)))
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
        let relay = Relay::Memory(connections.clone());
        let (a, b) = (Id::from([1; 16]), Id::from([2; 16]));
        relay.end(&[a]).await;
        connections.fail(true);
        relay.end(&[b]).await;
        assert_eq!(connections.ended(), [a.to_string()]);
        Relay::None.end(&[a, b]).await;
    }

    #[tokio::test]
    async fn a_hint_is_a_header_on_the_computer_s_own_topic() {
        let connections = Connections::default();
        let relay = Relay::Memory(connections.clone());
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
        Relay::None.mail(&account, &computer).await;
    }

    #[tokio::test]
    async fn a_hint_does_not_hold_the_deposit_up() {
        let (account, computer) = (Id::from([1; 16]), Id::from([2; 16]));
        let started = Instant::now();
        let silent = Relay::Iot(client(&endpoint(None)));
        silent.mail(&account, &computer).await;
        let failing = Relay::Iot(client(&endpoint(Some(FAILED))));
        failing.mail(&account, &computer).await;
        assert!(started.elapsed() < HINT_TIMEOUT * 3);
    }
}
