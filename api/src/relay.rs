//! Ending a removed device's connections to the relay. A call that fails is
//! logged and left: the authorizer refuses the device at the connection's
//! next refresh, within about ten minutes.

use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use aws_sdk_iotdataplane::error::{DisplayErrorContext, SdkError};
use aws_sdk_iotdataplane::operation::delete_connection::DeleteConnectionError;
use chord_account_wire::Id;
use tokio::task::JoinSet;

/// How long one `DeleteConnection` may take before it is left.
const CALL_TIMEOUT: Duration = Duration::from_secs(3);

#[derive(Debug, Clone)]
pub enum Relay {
    /// No relay is deployed, so there is no connection to end.
    None,
    Iot(aws_sdk_iotdataplane::Client),
    Memory(Connections),
}

/// The client ids whose connections were ended, in order, standing in for
/// IoT in tests. Set to fail, it ends none and logs each as IoT's failure
/// would be.
#[derive(Debug, Clone, Default)]
pub struct Connections {
    ended: Arc<Mutex<Vec<String>>>,
    failing: Arc<Mutex<bool>>,
}

impl Connections {
    pub fn ended(&self) -> Vec<String> {
        self.ended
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
}
