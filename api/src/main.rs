use chord_account_api::{App, Clock, Config, Storage, handle};
use lambda_runtime::{Error, LambdaEvent, service_fn};
use serde_json::Value;

#[tokio::main]
async fn main() -> Result<(), Error> {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .without_time()
        .with_ansi(false)
        .init();
    let config = Config::from_env()?;
    let aws = aws_config::load_defaults(aws_config::BehaviorVersion::latest()).await;
    let app = App {
        db: aws_sdk_dynamodb::Client::new(&aws),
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
