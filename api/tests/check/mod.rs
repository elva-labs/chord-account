//! Function URL events against the same table and signing keys as IoT.
use super::*;
use chord_account_api::check::Secrets;

pub(super) async fn select(app: &App, destination: &str) {
    app.db
        .put_item()
        .table_name(&app.config.table)
        .item("pk", AttributeValue::S("RELAY".into()))
        .item("sk", AttributeValue::S("SWITCH".into()))
        .item("destination", AttributeValue::S(destination.into()))
        .item("revision", AttributeValue::N("7".into()))
        .send()
        .await
        .unwrap();
}

async fn post(app: &App, body: &Value, status: u16) -> Value {
    let secret = "s".repeat(32);
    let keys = Secrets::parse(&json!({"current":secret}).to_string()).unwrap();
    let event = json!({"requestContext":{"http":{"method":"POST"}},"headers":{"x-relay-secret":secret},"body":body.to_string(),"isBase64Encoded":false});
    let (log, guard) = Captured::start();
    let response = keys.handle(app, event).await;
    drop(guard);
    let log = log.text();
    for field in [
        Some(secret.as_str()),
        body["password"].as_str(),
        body["device"].as_str(),
        Some(&Id::from([0xa0; 16]).to_string()),
        Some("auth_time"),
    ]
    .into_iter()
    .flatten()
    .filter(|v| !v.is_empty())
    {
        assert!(!log.contains(field), "sensitive check log");
    }
    assert_eq!(response["statusCode"], status);
    if status != 200 {
        assert_eq!(response["body"], "");
        return Value::Null;
    }
    assert_eq!(response["headers"]["cache-control"], "no-store");
    serde_json::from_str(response["body"].as_str().unwrap()).unwrap()
}

pub(super) async fn admission(
    app: &App,
    device: &str,
    version: &str,
    password: &str,
    expected: Option<bool>,
) {
    let body = json!({"op":"admit","device":device,"version":version,"password":password});
    let answer = post(app, &body, if expected.is_none() { 503 } else { 200 }).await;
    if let Some(allowed) = expected {
        assert_eq!(answer["revision"], 7);
        assert_eq!(!answer.get("grant").unwrap().is_null(), allowed);
    }
}

#[tokio::test]
async fn relay_check_contract() {
    let Some(account) =
        relay_account(&[("CHORD_RELAY_OWN_HOST", "link-1.account.example.com")]).await
    else {
        return;
    };
    account.first_machine(device(1)).await;
    let seen = Arc::new(Mutex::new(Vec::new()));
    let intercepted = |fail| {
        let reads = RelayReads {
            seen: seen.clone(),
            fail,
        };
        let db = account.app.db.config().to_builder().interceptor(reads);
        App {
            db: aws_sdk_dynamodb::Client::from_conf(db.build()),
            ..account.app.clone()
        }
    };
    let vectors: Vec<Value> =
        serde_json::from_str(include_str!("../vectors/relay/check.json")).unwrap();
    let admit = &vectors[0]["request"];
    let mixed = &vectors[2]["request"];
    let empty = &vectors[3]["request"];
    let app = intercepted(Some(format!("DEVICE#{}", device(3))));
    let reads = || std::mem::take(&mut *seen.lock().unwrap());
    assert_eq!(post(&app, empty, 200).await["revision"], 0);
    assert_eq!(reads(), ["SWITCH"]);
    select(&account.app, "iot").await;
    assert_eq!(post(&app, admit, 200).await, vectors[1]["answer"]);
    assert_eq!(
        post(&app, mixed, 200).await["decisions"],
        json!([false, false, false])
    );
    assert_eq!(reads(), ["SWITCH", "SWITCH"]);
    select(&account.app, "own").await;
    for (vector, count) in vectors.iter().zip([4, 1, 10, 1]) {
        let start = std::time::Instant::now();
        let response = post(&app, &vector["request"], 200).await;
        eprintln!("check with {count} reads took {:?}", start.elapsed());
        assert_eq!(response, vector["answer"]);
        assert_eq!(reads().len(), count);
    }
    let mut escaped = admit.clone();
    escaped["password"] = json!("\x01".repeat(3000));
    assert_eq!(post(&app, &escaped, 200).await, vectors[1]["answer"]);
    assert_eq!(reads(), ["SWITCH"]);
    let failed = intercepted(Some("SWITCH".into()));
    for request in [admit, mixed, empty] {
        post(&failed, request, 503).await;
        assert_eq!(reads(), ["SWITCH"]);
    }
    post(&intercepted(Some("META".into())), admit, 503).await;
    assert_eq!(reads().len(), 4);
    let revocation = async |ttl: u64| {
        account
            .app
            .db
            .put_item()
            .table_name(&account.app.config.table)
            .item("pk", AttributeValue::S(account.pk()))
            .item("sk", AttributeValue::S(format!("REVOKED#{}", device(1))))
            .item("ttl", AttributeValue::N(ttl.to_string()))
            .send()
            .await
            .unwrap();
    };
    let failed_meta = intercepted(Some("META".into()));
    revocation(NOW + 1).await;
    assert_eq!(
        post(&failed_meta, mixed, 200).await["decisions"],
        json!([false, false, false])
    );
    revocation(NOW - 1).await;
    assert_eq!(
        post(&failed_meta, mixed, 200).await["decisions"],
        json!([null, false, false])
    );
    reads();
    let entries: Vec<_> = (1..=100)
        .map(|n| {
            json!({
                "account":account.id, "device":device(n), "auth_time":NOW-3600
            })
        })
        .collect();
    let mut batch = json!({"op":"recheck","entries":entries});
    let start = std::time::Instant::now();
    let response = post(&app, &batch, 200).await;
    eprintln!("100 entries took {:?}", start.elapsed());
    let mut expected = vec![Some(false); 100];
    expected[0] = Some(true);
    expected[2] = None;
    assert_eq!(response["decisions"], json!(expected));
    let calls = reads();
    assert_eq!(calls.len(), 301);
    assert_eq!(calls.iter().filter(|s| *s == "SWITCH").count(), 1);
    batch["entries"]
        .as_array_mut()
        .unwrap()
        .push(mixed["entries"][0].clone());
    post(&app, &batch, 400).await;
    assert!(reads().is_empty());
    for (name, value) in [("signed_out_at", NOW), ("relay_blocked", 1)] {
        account
            .app
            .db
            .put_item()
            .table_name(&account.app.config.table)
            .item("pk", AttributeValue::S(account.pk()))
            .item("sk", AttributeValue::S("META".into()))
            .item(name, AttributeValue::N(value.to_string()))
            .send()
            .await
            .unwrap();
        for sk in ["DEVICE", "REVOKED"] {
            let failed = intercepted(Some(format!("{sk}#{}", device(1))));
            assert_eq!(
                post(&failed, mixed, 200).await["decisions"],
                json!([false, false, false])
            );
            assert_eq!(post(&failed, admit, 200).await, vectors[1]["answer"]);
        }
    }
    account
        .app
        .db
        .delete_item()
        .table_name(&account.app.config.table)
        .key("pk", AttributeValue::S(account.pk()))
        .key("sk", AttributeValue::S("META".into()))
        .send()
        .await
        .unwrap();
    assert_eq!(post(&app, admit, 200).await, vectors[1]["answer"]);
    assert_eq!(
        post(&app, mixed, 200).await["decisions"],
        json!([false, false, false])
    );
}

#[path = "../../../relay/tests/support/mod.rs"]
mod lab;

// Hold the second successful check between the function and the broker.
struct Local {
    app: App,
    calls: AtomicU32,
    checked: Arc<tokio::sync::Notify>,
    resume: Arc<tokio::sync::Notify>,
}

impl Local {
    async fn call<T: DeserializeOwned>(&self, op: &str, mut body: Value) -> Option<T> {
        body["op"] = json!(op);
        let key = "s".repeat(32);
        let secrets = Secrets::parse(&json!({"current":key}).to_string()).unwrap();
        let response = secrets
            .handle(
                &self.app,
                json!({
                    "requestContext":{"http":{"method":"POST"}}, "headers":{"x-relay-secret":key},
                    "body":body.to_string(),"isBase64Encoded":false
                }),
            )
            .await;
        serde_json::from_str(response["body"].as_str()?).ok()
    }
}

use relay::check::{Admission, Admit, Check, Decisions, Recheck};
impl Check for Local {
    async fn admit(&self, request: Admit<'_>) -> Option<Admission> {
        let reply: Admission = self.call("admit", json!(request)).await?;
        if self.calls.fetch_add(1, Ordering::Relaxed) == 1 {
            assert!(reply.grant.is_some());
            self.checked.notify_one();
            self.resume.notified().await;
        }
        Some(reply)
    }
    async fn recheck(&self, request: Recheck<'_>) -> Option<Decisions> {
        self.call("recheck", json!(request)).await
    }
}

#[tokio::test]
async fn removal_closes_live_tls_and_invalidates_inflight_admission() {
    use tokio::io::AsyncWriteExt;
    let Some(account) =
        relay_account(&[("CHORD_RELAY_OWN_HOST", "link-1.account.example.com")]).await
    else {
        return;
    };
    let (a, b) = (device(1), device(2));
    account.first_machine(a).await;
    account.register(b).await;
    select(&account.app, "own").await;
    let checked = Arc::new(tokio::sync::Notify::new());
    let resume = Arc::new(tokio::sync::Notify::new());
    let server = lab::Lab::start(Local {
        app: account.app.clone(),
        calls: AtomicU32::new(0),
        checked: checked.clone(),
        resume: resume.clone(),
    })
    .await;
    let token = access_token(account.id, b, |c| c["exp"] = json!(4_000_000_000_u64));
    let connect = lab::request(account.id, b, &token);
    let mut live = server.tls(true).await;
    live.write_all(&connect).await.unwrap();
    lab::expect(&mut live, &relay::packet::connack(0)).await;
    let mut late = server.tls(true).await;
    late.write_all(&connect).await.unwrap();
    tokio::time::timeout(std::time::Duration::from_secs(3), checked.notified())
        .await
        .unwrap();
    assert_eq!(
        account
            .call(a, "DELETE", &format!("/v1/devices/{b}"), None)
            .await
            .status,
        204
    );
    let end = account
        .relay
        .commands()
        .into_iter()
        .find(|c| c["op"] == "end")
        .unwrap();
    assert!(
        server
            .command(lab::SECRET, &end.to_string())
            .await
            .starts_with("HTTP/1.1 200")
    );
    lab::expect(&mut live, &[224, 2, 135, 0]).await;
    resume.notify_one();
    lab::expect(&mut late, &relay::packet::connack(0x87)).await;
    admission(&account.app, &b.to_string(), VERSION, &token, Some(false)).await;
}
