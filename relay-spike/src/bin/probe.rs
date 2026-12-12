//! Throwaway: the relay spike's probe.
//!
//! An IoT rule on `spike/probe/<account>/<device>` invokes it with what a made-up account's device asks for, and a
//! custom resource invokes it with `seed` on each deploy. It removes a device's connection with `DeleteConnection`,
//! removes or restores a made-up device in the spike's table, and answers on `spike/result/<account>`. It acts only
//! on the spike's made-up accounts.

use aws_sdk_dynamodb::types::AttributeValue;
use lambda_runtime::{LambdaEvent, service_fn};
use relay_spike::{TEST_ACCOUNTS, TEST_DEVICES, test_account, test_device};
use serde_json::{Value, json};

struct State {
    db: aws_sdk_dynamodb::Client,
    iot: aws_sdk_iotdataplane::Client,
    table: String,
}

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

#[tokio::main]
async fn main() -> Result<(), lambda_runtime::Error> {
    tracing_subscriber::fmt()
        .json()
        .without_time()
        .with_target(false)
        .init();
    let config = aws_config::load_from_env().await;
    let endpoint = std::env::var("CHORD_IOT_ENDPOINT").unwrap_or_default();
    let iot_config = aws_sdk_iotdataplane::config::Builder::from(&config)
        .endpoint_url(format!("https://{endpoint}"))
        .build();
    let state = std::sync::Arc::new(State {
        db: aws_sdk_dynamodb::Client::new(&config),
        iot: aws_sdk_iotdataplane::Client::from_conf(iot_config),
        table: std::env::var("CHORD_SPIKE_TABLE").unwrap_or_default(),
    });
    lambda_runtime::run(service_fn(move |event: LambdaEvent<Value>| {
        let state = state.clone();
        async move { Ok::<Value, lambda_runtime::Error>(handle(&state, event.payload).await) }
    }))
    .await
}

async fn put(state: &State, pk: &str, sk: &str, extra: &[(&str, u64)]) -> Result<(), String> {
    let mut request = state
        .db
        .put_item()
        .table_name(&state.table)
        .item("pk", AttributeValue::S(pk.to_owned()))
        .item("sk", AttributeValue::S(sk.to_owned()));
    for (name, value) in extra {
        request = request.item(*name, AttributeValue::N(value.to_string()));
    }
    request
        .send()
        .await
        .map(|_| ())
        .map_err(|e| aws_sdk_dynamodb::error::DisplayErrorContext(e).to_string())
}

async fn seed(state: &State) -> Value {
    let mut errors = Vec::new();
    for name in TEST_ACCOUNTS {
        let account = test_account(name);
        let pk = format!("ACCOUNT#{account}");
        if let Err(e) = put(state, &pk, "META", &[("signed_out_at", 0)]).await {
            errors.push(e);
        }
        for n in 0..TEST_DEVICES {
            let device = test_device(name, n);
            if let Err(e) = put(
                state,
                &pk,
                &format!("DEVICE#{device}"),
                &[("registered", 1)],
            )
            .await
            {
                errors.push(e);
            }
        }
    }
    json!({ "seeded": errors.is_empty(), "errors": errors })
}

async fn handle(state: &State, event: Value) -> Value {
    let action = event["action"].as_str().unwrap_or("");
    if action == "seed" {
        let answer = seed(state).await;
        tracing::info!(%answer, "seed");
        return answer;
    }
    let started_ms = now_ms();
    let account = event["from_account"].as_str().unwrap_or("").to_owned();
    let target = event["target"].as_str().unwrap_or("").to_owned();
    let is_test = TEST_ACCOUNTS.iter().any(|name| {
        test_account(name) == account && (0..TEST_DEVICES).any(|n| test_device(name, n) == target)
    });
    let result: Result<(), String> = if !is_test {
        Err("not a made-up device of the asking account".into())
    } else {
        let pk = format!("ACCOUNT#{account}");
        match action {
            "delete_connection" => state
                .iot
                .delete_connection()
                .client_id(&target)
                .send()
                .await
                .map(|_| ())
                .map_err(|e| aws_sdk_iotdataplane::error::DisplayErrorContext(e).to_string()),
            "remove_device" => put(state, &pk, &format!("REVOKED#{target}"), &[]).await,
            "restore_device" => state
                .db
                .delete_item()
                .table_name(&state.table)
                .key("pk", AttributeValue::S(pk))
                .key("sk", AttributeValue::S(format!("REVOKED#{target}")))
                .send()
                .await
                .map(|_| ())
                .map_err(|e| aws_sdk_dynamodb::error::DisplayErrorContext(e).to_string()),
            other => Err(format!("unknown action {other}")),
        }
    };
    let answer = json!({
        "action": action,
        "target": target,
        "tag": event["tag"],
        "rule_ms": event["rule_ms"],
        "started_ms": started_ms,
        "done_ms": now_ms(),
        "error": result.err(),
    });
    tracing::info!(%answer, "probe");
    if !account.is_empty() {
        let published = state
            .iot
            .publish()
            .topic(format!("spike/result/{account}"))
            .qos(1)
            .payload(aws_sdk_iotdataplane::primitives::Blob::new(
                answer.to_string(),
            ))
            .send()
            .await;
        if let Err(e) = published {
            tracing::warn!(error = %aws_sdk_iotdataplane::error::DisplayErrorContext(e), "answer not published");
        }
    }
    answer
}
