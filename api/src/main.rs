use std::sync::Arc;

use aws_credential_types::provider::SharedCredentialsProvider;
use chord_account_api::push::{PushConfig, Sender, Tokens, http_client};
use chord_account_api::{App, Clock, Config, Keys, Queue, Relay, Storage, handle};
use lambda_runtime::{Error, LambdaEvent, service_fn};
use serde_json::Value;

/// The stack of every thread the runtime starts, the one that serves
/// requests included. The API's tests run in CI with the same stack, so a
/// request that needs more fails there first.
const THREAD_STACK: usize = 2 * 1024 * 1024;

fn main() -> Result<(), Error> {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .thread_stack_size(THREAD_STACK)
        .build()?;
    // Requests are served on the thread that blocks on `serve` or, when the
    // runtime runs handlers concurrently, on the runtime's threads, so both
    // have the stack above.
    std::thread::Builder::new()
        .name("serve".into())
        .stack_size(THREAD_STACK)
        .spawn(move || runtime.block_on(serve()))?
        .join()
        .map_err(|_| Error::from("the serving thread panicked"))?
}

async fn serve() -> Result<(), Error> {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .without_time()
        .with_ansi(false)
        .init();
    let config = Config::from_env()?;
    let aws = aws_config::load_defaults(aws_config::BehaviorVersion::latest()).await;
    let relay = match &config.relay.data_endpoint {
        None => Relay::None,
        Some(endpoint) => Relay::Iot(aws_sdk_iotdataplane::Client::from_conf(
            aws_sdk_iotdataplane::config::Builder::from(&aws)
                .endpoint_url(format!("https://{endpoint}"))
                .build(),
        )),
    };
    let keys = config
        .relay
        .issuer
        .as_deref()
        .map(Keys::of_issuer)
        .unwrap_or_default();
    let queue = match &config.notifications.queue {
        None => Queue::None,
        Some(url) => Queue::Sqs {
            client: aws_sdk_sqs::Client::new(&aws),
            url: url.clone(),
        },
    };
    // Only the sender's function is given where messages go and as whom.
    let push = match std::env::var_os("CHORD_PUSH_PROJECT") {
        None => None,
        Some(_) => {
            let push = PushConfig::from_env()?;
            let http = http_client()?;
            let credentials = aws
                .credentials_provider()
                .map(SharedCredentialsProvider::new)
                .ok_or("the function has no AWS credentials")?;
            let tokens = Tokens::new(push.clone(), credentials, http.clone(), Clock::System);
            Some(Arc::new(Sender::new(&push, tokens, http, Clock::System)))
        }
    };
    let app = App {
        db: aws_sdk_dynamodb::Client::new(&aws),
        relay,
        keys,
        queue,
        push,
        storage: Storage::S3 {
            client: aws_sdk_s3::Client::new(&aws),
            bucket: config.bucket.clone(),
        },
        config,
        clock: Clock::System,
    };
    let app = &app;
    lambda_runtime::run(service_fn(move |event: LambdaEvent<Value>| async move {
        Ok::<Value, Error>(handle(app, event.payload).await)
    }))
    .await
}
