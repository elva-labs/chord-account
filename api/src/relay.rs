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
