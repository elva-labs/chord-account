//! The account's sync API, run as one Lambda function. Its endpoints are
//! described in the design; each request and response is a type from the
//! wire crate.

pub mod admission;
pub mod authorizer;
pub mod check;
pub mod clock;
pub mod config;
pub mod error;
pub mod http;
pub mod push;
pub mod queue;
pub mod relay;
pub mod relay_ticket;
pub mod signing;
pub mod storage;
pub use chord_version as version;

mod auth;
mod feed;
mod inbox;
mod messages;
mod notifications;
mod rate;
mod relay_secret;
mod removals;
mod routes;
mod sender;
mod store;
mod sweep;
#[cfg(test)]
mod testing;

use serde_json::Value;

pub use authorizer::Keys;
pub use clock::Clock;
pub use config::Config;
pub use inbox::run as inbox;
pub use queue::Queue;
pub use relay::Relay;
pub use sender::run as send;
pub use storage::Storage;
pub use sweep::{Budget, run as sweep};

use crate::error::ApiError;
use crate::http::{Request, Response};

/// What every invocation is given.
#[derive(Debug, Clone)]
pub struct App {
    pub db: aws_sdk_dynamodb::Client,
    pub storage: Storage,
    pub relay: Relay,
    /// The issuer's signing keys, which the relay's authorizer checks
    /// tokens with.
    pub keys: Keys,
    pub tickets: Option<std::sync::Arc<relay_ticket::Tickets>>,
    /// Where messages to phones are queued.
    pub queue: Queue,
    /// What sends them to FCM, in the sender's function alone.
    pub fcm: Option<std::sync::Arc<push::Sender>>,
    /// Each Apple environment has its own signing key and connection pool.
    pub apns: std::collections::HashMap<
        chord_account_wire::PushEnvironment,
        std::sync::Arc<push::apns::Sender>,
    >,
    pub config: Config,
    pub clock: Clock,
}

/// Answers one invocation: IoT's call to the relay's authorizer, the hourly
/// sweep's event, the inbox worker's event of every minute, messages from
/// the queue for the sender, or an HTTP API request.
pub async fn handle(app: &App, event: Value) -> Value {
    if authorizer::is_event(&event) {
        return authorizer::authorize(app, &event).await;
    }
    if sender::is_event(&event) {
        return sender::run(app, &event).await;
    }
    if event.get("source").and_then(Value::as_str) == Some("chord.sweep") {
        return sweep::run(app, sweep::Budget::default()).await;
    }
    if event.get("source").and_then(Value::as_str) == Some("chord.inbox") {
        return inbox::run(app, inbox::RUN_ITEMS).await;
    }
    let response = match Request::from_event(event) {
        Ok(request) => routes::serve(app, &request).await,
        Err(error) => Response::error(&ApiError::bad_request(format!(
            "The request could not be read: {error}"
        ))),
    };
    response.into_event()
}
