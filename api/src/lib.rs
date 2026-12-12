//! The account's sync API, run as one Lambda function. Its endpoints are
//! described in the design; each request and response is a type from the
//! wire crate.

pub mod clock;
pub mod config;
pub mod error;
pub mod http;
pub mod relay;
pub mod signing;
pub mod storage;
pub mod version;

mod auth;
mod feed;
mod rate;
mod removals;
mod routes;
mod store;
mod sweep;

use serde_json::Value;

pub use clock::Clock;
pub use config::Config;
pub use relay::Relay;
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
    pub config: Config,
    pub clock: Clock,
}

/// Answers one invocation: the hourly sweep's event, or an HTTP API request.
pub async fn handle(app: &App, event: Value) -> Value {
    if event.get("source").and_then(Value::as_str) == Some("chord.sweep") {
        return sweep::run(app, sweep::Budget::default()).await;
    }
    let response = match Request::from_event(event) {
        Ok(request) => routes::serve(app, &request).await,
        Err(error) => Response::error(&ApiError::bad_request(format!(
            "The request could not be read: {error}"
        ))),
    };
    response.into_event()
}
