//! Throwaway: IoT Core's custom authorizer for the relay spike.
//!
//! Checks the access token in the MQTT password as the sync API's authorizer and `authenticate` do, requires the
//! client id to be the token's `did`, and answers with a policy that holds the device to its own account's topics.
//! Tokens of the real issuer are checked against the stage's account table. Tokens signed by one of the spike's test
//! keys (issuer `urn:chord:relay-spike`) are checked against the spike's own table, which holds made-up accounts, so
//! that the spike measures the same work without a signed-in device.

use std::collections::HashMap;
use std::sync::{Arc, OnceLock};
use std::time::Instant;

use aws_sdk_dynamodb::types::AttributeValue;
use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use jsonwebtoken::{Algorithm, DecodingKey, Validation, decode, decode_header};
use lambda_runtime::{LambdaEvent, service_fn};
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::sync::RwLock;

const TEST_ISSUER: &str = "urn:chord:relay-spike";
const AUDIENCE: &str = "chord-account-api";
const SCOPE: &str = "chord.sync";

struct State {
    db: aws_sdk_dynamodb::Client,
    http: reqwest::Client,
    issuer: String,
    account_table: String,
    spike_table: String,
    refresh_after: u64,
    test_keys: HashMap<String, DecodingKey>,
    issuer_keys: RwLock<HashMap<String, DecodingKey>>,
    started: Instant,
}

static INVOCATIONS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

#[derive(Deserialize)]
struct Jwk {
    kid: String,
    n: String,
    e: String,
}

#[derive(Deserialize)]
struct Jwks {
    keys: Vec<Jwk>,
}

#[derive(Deserialize)]
struct Claims {
    iss: String,
    sub: String,
    did: Option<String>,
    exp: u64,
    auth_time: Option<Value>,
    scope: Option<Value>,
}

fn keys(jwks: Jwks) -> HashMap<String, DecodingKey> {
    jwks.keys
        .into_iter()
        .filter_map(|key| {
            DecodingKey::from_rsa_components(&key.n, &key.e)
                .ok()
                .map(|decoding| (key.kid, decoding))
        })
        .collect()
}

#[tokio::main]
async fn main() -> Result<(), lambda_runtime::Error> {
    tracing_subscriber::fmt()
        .json()
        .with_current_span(false)
        .without_time()
        .with_target(false)
        .init();
    let config = aws_config::load_from_env().await;
    let env = |name: &str| std::env::var(name).unwrap_or_default();
    let test_keys: Jwks =
        serde_json::from_str(&env("CHORD_SPIKE_TEST_KEYS")).unwrap_or(Jwks { keys: vec![] });
    let state = Arc::new(State {
        db: aws_sdk_dynamodb::Client::new(&config),
        http: reqwest::Client::new(),
        issuer: env("CHORD_ISSUER"),
        account_table: env("CHORD_ACCOUNT_TABLE"),
        spike_table: env("CHORD_SPIKE_TABLE"),
        refresh_after: env("CHORD_SPIKE_REFRESH_AFTER").parse().unwrap_or(300),
        test_keys: keys(test_keys),
        issuer_keys: RwLock::new(HashMap::new()),
        started: Instant::now(),
    });
    lambda_runtime::run(service_fn(move |event: LambdaEvent<Value>| {
        let state = state.clone();
        async move { Ok::<Value, lambda_runtime::Error>(handle(&state, event.payload).await) }
    }))
    .await
}

fn deny() -> Value {
    json!({ "isAuthenticated": false })
}

async fn issuer_key(state: &State, kid: &str) -> Option<DecodingKey> {
    if let Some(key) = state.issuer_keys.read().await.get(kid) {
        return Some(key.clone());
    }
    let url = format!("{}.well-known/jwks", state.issuer);
    let jwks: Jwks = state.http.get(url).send().await.ok()?.json().await.ok()?;
    let fetched = keys(jwks);
    let found = fetched.get(kid).cloned();
    *state.issuer_keys.write().await = fetched;
    found
}

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn hex(id: &str) -> Option<String> {
    let bytes = URL_SAFE_NO_PAD.decode(id).ok()?;
    if bytes.len() != 16 {
        return None;
    }
    Some(bytes.iter().map(|b| format!("{b:02x}")).collect())
}

fn has_scope(scope: &Option<Value>) -> bool {
    match scope {
        Some(Value::String(text)) => text.split(' ').any(|s| s == SCOPE),
        Some(Value::Array(items)) => items.iter().any(|s| s.as_str() == Some(SCOPE)),
        _ => false,
    }
}

fn number(value: &Option<Value>) -> Option<u64> {
    match value {
        Some(Value::Number(n)) => n.as_u64(),
        Some(Value::String(text)) => text.parse().ok(),
        _ => None,
    }
}

async fn get(
    state: &State,
    table: &str,
    pk: &str,
    sk: &str,
) -> Result<Option<HashMap<String, AttributeValue>>, String> {
    state
        .db
        .get_item()
        .table_name(table)
        .key("pk", AttributeValue::S(pk.to_owned()))
        .key("sk", AttributeValue::S(sk.to_owned()))
        .send()
        .await
        .map(|out| out.item)
        .map_err(|e| aws_sdk_dynamodb::error::DisplayErrorContext(e).to_string())
}

fn num(item: &HashMap<String, AttributeValue>, name: &str) -> Option<u64> {
    item.get(name)?.as_n().ok()?.parse().ok()
}

async fn handle(state: &State, event: Value) -> Value {
    let invocation = INVOCATIONS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let began = Instant::now();
    let mqtt = &event["protocolData"]["mqtt"];
    let username = mqtt["username"].as_str().unwrap_or("");
    let client_id = mqtt["clientId"].as_str().unwrap_or("");
    let password = mqtt["password"].as_str().unwrap_or("");
    let protocols = event["protocols"].clone();
    let connection = event["connectionMetadata"]["id"]
        .as_str()
        .unwrap_or("")
        .to_owned();
    let version = username
        .split_once('?')
        .map(|(_, query)| query)
        .unwrap_or("")
        .split('&')
        .find_map(|pair| pair.strip_prefix("v="))
        .unwrap_or("")
        .to_owned();
    let token = STANDARD
        .decode(password)
        .ok()
        .and_then(|bytes| String::from_utf8(bytes).ok())
        .unwrap_or_default();

    let outcome = check(state, &token, client_id).await;
    let (answer, reason, path, exp_in, timings) = match outcome {
        Ok(ok) => {
            let policy = policy(&ok.account, &ok.device, ok.test);
            (
                json!({
                    "isAuthenticated": true,
                    "principalId": ok.principal,
                    "disconnectAfterInSeconds": 86_400,
                    "refreshAfterInSeconds": state.refresh_after,
                    "policyDocuments": [policy],
                }),
                "allowed".to_owned(),
                if ok.test { "test" } else { "issuer" },
                ok.exp_in,
                ok.timings,
            )
        }
        Err(refusal) => (
            deny(),
            refusal.reason,
            refusal.path,
            refusal.exp_in,
            refusal.timings,
        ),
    };
    // No address, token or claim values are logged: only what the spike measures.
    tracing::info!(
        invocation,
        instance_age_ms = state.started.elapsed().as_millis() as u64,
        connection_id = %connection,
        protocols = %protocols,
        has_password = !password.is_empty(),
        client_id_len = client_id.len(),
        version = %version,
        path,
        exp_in,
        reason = %reason,
        verify_us = timings.0,
        reads_us = timings.1,
        total_us = began.elapsed().as_micros() as u64,
        "authorize"
    );
    answer
}

struct Allowed {
    account: String,
    device: String,
    principal: String,
    test: bool,
    exp_in: i64,
    timings: (u64, u64),
}

struct Refusal {
    reason: String,
    path: &'static str,
    exp_in: i64,
    timings: (u64, u64),
}

fn refuse(
    reason: impl Into<String>,
    path: &'static str,
    exp_in: i64,
    timings: (u64, u64),
) -> Refusal {
    Refusal {
        reason: reason.into(),
        path,
        exp_in,
        timings,
    }
}

async fn check(state: &State, token: &str, client_id: &str) -> Result<Allowed, Refusal> {
    let began = Instant::now();
    let header = decode_header(token).map_err(|_| refuse("no token", "-", 0, (0, 0)))?;
    let kid = header.kid.unwrap_or_default();
    let (key, test) = match state.test_keys.get(&kid) {
        Some(key) => (key.clone(), true),
        None => (
            issuer_key(state, &kid)
                .await
                .ok_or_else(|| refuse("unknown key", "issuer", 0, (0, 0)))?,
            false,
        ),
    };
    let path = if test { "test" } else { "issuer" };
    let mut validation = Validation::new(Algorithm::RS256);
    validation.set_audience(&[AUDIENCE]);
    validation.set_issuer(&[if test {
        TEST_ISSUER
    } else {
        state.issuer.as_str()
    }]);
    validation.leeway = 0;
    // Expiry is checked below, so that a refresh carrying an expired token is told apart from a bad one.
    validation.validate_exp = false;
    validation.set_required_spec_claims(&["exp", "iss", "aud", "sub"]);
    let claims = decode::<Claims>(token, &key, &validation)
        .map_err(|e| refuse(format!("invalid: {e}"), path, 0, (0, 0)))?
        .claims;
    let verify_us = began.elapsed().as_micros() as u64;
    let exp_in = claims.exp as i64 - now() as i64;
    let timings = (verify_us, 0);
    if exp_in <= 0 {
        return Err(refuse("expired", path, exp_in, timings));
    }
    let _ = &claims.iss;
    if !has_scope(&claims.scope) {
        return Err(refuse("no scope", path, exp_in, timings));
    }
    let did = claims
        .did
        .clone()
        .ok_or_else(|| refuse("no did", path, exp_in, timings))?;
    if did != client_id {
        return Err(refuse("client id is not the did", path, exp_in, timings));
    }
    let (Some(account_hex), Some(device_hex)) = (hex(&claims.sub), hex(&did)) else {
        return Err(refuse("malformed ids", path, exp_in, timings));
    };
    let table = if test {
        &state.spike_table
    } else {
        &state.account_table
    };
    let pk = format!("ACCOUNT#{}", claims.sub);
    let reads = Instant::now();
    let (device_sk, revoked_sk) = (format!("DEVICE#{did}"), format!("REVOKED#{did}"));
    let (meta, device, revoked) = tokio::join!(
        get(state, table, &pk, "META"),
        get(state, table, &pk, &device_sk),
        get(state, table, &pk, &revoked_sk),
    );
    let timings = (verify_us, reads.elapsed().as_micros() as u64);
    let read =
        |r: Result<_, String>| r.map_err(|e| refuse(format!("read: {e}"), path, exp_in, timings));
    let (meta, device, revoked) = (read(meta)?, read(device)?, read(revoked)?);
    let Some(meta) = meta else {
        return Err(refuse("no account", path, exp_in, timings));
    };
    let auth_time = number(&claims.auth_time).unwrap_or(0);
    if auth_time < num(&meta, "signed_out_at").unwrap_or(0) {
        return Err(refuse("signed out", path, exp_in, timings));
    }
    if let Some(revoked) = revoked
        && num(&revoked, "ttl").is_none_or(|ttl| ttl > now())
    {
        return Err(refuse("device removed", path, exp_in, timings));
    }
    if device.is_none() {
        return Err(refuse("device not registered", path, exp_in, timings));
    }
    Ok(Allowed {
        account: claims.sub,
        device: did,
        principal: format!("{account_hex}{device_hex}"),
        test,
        exp_in,
        timings,
    })
}

fn policy(account: &str, device: &str, test: bool) -> String {
    let arn = |kind: &str, rest: &str| {
        format!(
            "arn:aws:iot:{}:{}:{kind}/{rest}",
            std::env::var("AWS_REGION").unwrap_or_default(),
            account_id()
        )
    };
    let mut statements = vec![
        json!({ "Effect": "Allow", "Action": "iot:Connect", "Resource": arn("client", device) }),
        json!({ "Effect": "Allow", "Action": "iot:Publish", "Resource": arn("topic", &format!("chord/v1/{account}/*/{device}")) }),
        json!({ "Effect": "Allow", "Action": "iot:Subscribe", "Resource": [
            arn("topicfilter", &format!("chord/v1/{account}/{device}/+")),
            arn("topicfilter", &format!("chord/v1/{account}/all/+")),
        ] }),
        json!({ "Effect": "Allow", "Action": "iot:Receive", "Resource": [
            arn("topic", &format!("chord/v1/{account}/{device}/*")),
            arn("topic", &format!("chord/v1/{account}/all/*")),
        ] }),
    ];
    if test {
        // Made-up accounts may ask the probe to act on their own devices, and hear its answers.
        statements.push(json!({ "Effect": "Allow", "Action": "iot:Publish", "Resource": arn("topic", &format!("spike/probe/{account}/{device}")) }));
        statements.push(json!({ "Effect": "Allow", "Action": "iot:Subscribe", "Resource": arn("topicfilter", &format!("spike/result/{account}")) }));
        statements.push(json!({ "Effect": "Allow", "Action": "iot:Receive", "Resource": arn("topic", &format!("spike/result/{account}")) }));
    }
    json!({ "Version": "2012-10-17", "Statement": statements }).to_string()
}

fn account_id() -> &'static str {
    static ID: OnceLock<String> = OnceLock::new();
    ID.get_or_init(|| std::env::var("CHORD_AWS_ACCOUNT").unwrap_or_default())
}
