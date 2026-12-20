//! The function that proves its role can send through FCM. It has no route
//! and no schedule: someone who may invoke it in the AWS account does.

use aws_config::environment::EnvironmentVariableCredentialsProvider;
use aws_credential_types::provider::SharedCredentialsProvider;
use chord_account_api::Clock;
use chord_account_api::push::{PushConfig, Sender, Tokens, http_client, proof};
use lambda_runtime::{Error, LambdaEvent, service_fn};
use serde_json::Value;

#[tokio::main]
async fn main() -> Result<(), Error> {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .without_time()
        .with_ansi(false)
        .init();
    let config = PushConfig::from_env()?;
    let http = http_client()?;
    // Lambda gives a function its role's credentials in the environment.
    let credentials = SharedCredentialsProvider::new(EnvironmentVariableCredentialsProvider::new());
    let tokens = Tokens::new(config.clone(), credentials, http.clone(), Clock::System);
    let sender = Sender::new(&config, tokens, http, Clock::System);
    let sender = &sender;
    lambda_runtime::run(service_fn(move |event: LambdaEvent<Value>| async move {
        Ok::<Value, Error>(proof::prove(sender, event.payload).await)
    }))
    .await
}
