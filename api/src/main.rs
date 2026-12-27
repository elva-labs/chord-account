use std::sync::Arc;

use aws_credential_types::provider::SharedCredentialsProvider;
use chord_account_api::push::{PushConfig, Sender, Tokens, apns, http_client};
use chord_account_api::{App, Clock, Config, Keys, Queue, Relay, Storage, handle};
use lambda_runtime::{Error, LambdaEvent, service_fn};
use serde_json::Value;
use tracing_subscriber::prelude::*;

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
    // Transport and runtime diagnostics can contain the device path,
    // authorization headers and raw request bodies.
    tracing_subscriber::registry()
        .with(tracing_subscriber::EnvFilter::from_default_env())
        .with(tracing_subscriber::filter::filter_fn(|meta| {
            meta.target().starts_with("chord_account_api") || *meta.level() <= tracing::Level::WARN
        }))
        .with(
            tracing_subscriber::fmt::layer()
                .without_time()
                .with_ansi(false),
        )
        .init();
    let mut config = Config::from_env()?;
    let aws = aws_config::load_defaults(aws_config::BehaviorVersion::latest()).await;
    let relay = match &config.relay.data_endpoint {
        None => Relay::NONE,
        Some(endpoint) => Relay::iot(aws_sdk_iotdataplane::Client::from_conf(
            aws_sdk_iotdataplane::config::Builder::from(&aws)
                .endpoint_url(format!("https://{endpoint}"))
                .build(),
        )),
    };
    let relay = match (
        std::env::var("CHORD_RELAY_COMMAND_HOST"),
        std::env::var("CHORD_RELAY_COMMAND_PARAMETER"),
    ) {
        (Ok(host), Ok(parameter)) => {
            relay.with_commands(&host, parameter, aws_sdk_ssm::Client::new(&aws))
        }
        _ => relay,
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
    let fcm = match std::env::var_os("CHORD_PUSH_PROJECT") {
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
    let (apns, pending) = apns::configure(
        &mut config.notifications.senders,
        |name| std::env::var(name).ok(),
        || aws_sdk_secretsmanager::Client::new(&aws),
        Clock::System,
    )
    .await?;
    let required = std::env::var("CHORD_RELAY_REQUIRE_TICKETS").as_deref() == Ok("true");
    let tickets = std::env::var("CHORD_RELAY_TICKET_PARAMETER")
        .ok()
        .map(|name| {
            Arc::new(chord_account_api::relay_ticket::Tickets::new(
                aws_sdk_ssm::Client::new(&aws),
                name,
                required,
            ))
        });
    if required && tickets.is_none() {
        return Err("required relay tickets need a parameter".into());
    }
    let app = App {
        tickets,
        db: aws_sdk_dynamodb::Client::new(&aws),
        relay,
        keys,
        queue,
        fcm,
        apns,
        storage: Storage::S3 {
            client: aws_sdk_s3::Client::new(&aws),
            bucket: config.bucket.clone(),
        },
        config,
        clock: Clock::System,
    };
    if let Some(name) = std::env::var_os("CHORD_RELAY_CHECK_PARAMETER") {
        let check = chord_account_api::check::Check::new(
            aws_sdk_ssm::Client::new(&aws),
            name.into_string()
                .map_err(|_| "invalid check parameter name")?,
        );
        let (app, check) = (&app, &check);
        return lambda_runtime::run(service_fn(move |event: LambdaEvent<Value>| async move {
            Ok::<Value, Error>(check.handle(app, event.payload).await)
        }))
        .await;
    }
    // Take a consistent sender list for each invocation. No lock is held
    // while the request runs.
    let state = tokio::sync::Mutex::new((Arc::new(app), pending));
    let state = &state;
    lambda_runtime::run(service_fn(move |event: LambdaEvent<Value>| async move {
        let app = {
            let mut state = state.lock().await;
            let (app, pending) = &mut *state;
            let now = app.clock.now();
            if pending.due(now) {
                pending
                    .refresh(&mut Arc::make_mut(app).config.notifications.senders, now)
                    .await;
            }
            Arc::clone(app)
        };
        Ok::<Value, Error>(handle(&app, event.payload).await)
    }))
    .await
}
