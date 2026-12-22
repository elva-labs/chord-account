//! The relay's authorizer. IoT Core calls it at every connect to
//! `relay.<domain>` and at every refresh of a connection's policy, with the
//! same event for both, and it allows the connection only for a registered
//! device of an account the relay is on for. The checks are the design's;
//! each refusal is logged with its reason, and never with an address, a
//! token or the value of a claim.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use aws_sdk_dynamodb::error::DisplayErrorContext;
use aws_sdk_dynamodb::types::AttributeValue;
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use chord_account_wire::{Id, TOPIC_PREFIX, all_filter, device_filter};
use jsonwebtoken::{Algorithm, DecodingKey, Validation};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::App;
use crate::store::{self, Item, META};
use crate::version;

/// The audience of the issuer's access tokens for the API and the relay.
const AUDIENCE: &str = "chord-account-api";
/// The scope a token needs.
const SCOPE: &str = "chord.sync";
/// How often IoT asks again, in seconds.
const REFRESH_AFTER: u64 = 300;
/// The least `disconnectAfterInSeconds` IoT takes.
const LEAST_DISCONNECT: u64 = 300;
/// A key set is read again for a `kid` it does not hold at most this often.
const REFETCH_AFTER: Duration = Duration::from_secs(60);
/// How long reading the key set may take. IoT waits five seconds for the
/// whole answer.
const FETCH_TIMEOUT: Duration = Duration::from_secs(2);

/// Whether `event` is IoT's call to a custom authorizer.
pub fn is_event(event: &Value) -> bool {
    event.get("protocolData").is_some() && event.get("connectionMetadata").is_some()
}

/// The issuer's signing keys by `kid`. The key set is read once per
/// instance, and again for a `kid` it does not hold, at most once a minute.
#[derive(Clone, Default)]
pub struct Keys(Arc<KeysInner>);

#[derive(Default)]
struct KeysInner {
    /// Where the key set is read from. `None` reads nothing, so only the
    /// keys given at the start are known.
    url: Option<String>,
    http: Option<reqwest::Client>,
    cache: tokio::sync::Mutex<Cache>,
}

#[derive(Default)]
struct Cache {
    keys: HashMap<String, DecodingKey>,
    fetched: Option<Instant>,
}

impl std::fmt::Debug for Keys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Keys").field("url", &self.0.url).finish()
    }
}

#[derive(Deserialize)]
struct Jwks {
    keys: Vec<Jwk>,
}

#[derive(Deserialize)]
struct Jwk {
    kid: Option<String>,
    kty: String,
    n: Option<String>,
    e: Option<String>,
}

/// The RSA keys of a key set, by `kid`.
fn read_jwks(bytes: &[u8]) -> Result<HashMap<String, DecodingKey>, String> {
    let jwks: Jwks = serde_json::from_slice(bytes).map_err(|error| error.to_string())?;
    Ok(jwks
        .keys
        .into_iter()
        .filter(|key| key.kty == "RSA")
        .filter_map(|key| {
            let decoding = DecodingKey::from_rsa_components(key.n.as_deref()?, key.e.as_deref()?);
            Some((key.kid?, decoding.ok()?))
        })
        .collect())
}

impl Keys {
    /// The keys of the key set the issuer at `issuer`, which ends in a
    /// slash, publishes.
    pub fn of_issuer(issuer: &str) -> Self {
        let http = reqwest::Client::builder()
            .http1_only()
            .timeout(FETCH_TIMEOUT)
            .build()
            .ok();
        Self(Arc::new(KeysInner {
            url: Some(format!("{issuer}.well-known/jwks")),
            http,
            cache: tokio::sync::Mutex::default(),
        }))
    }

    /// The keys of `jwks`, a key set, and no others.
    pub fn fixed(jwks: &str) -> Self {
        let keys = read_jwks(jwks.as_bytes()).unwrap_or_default();
        Self(Arc::new(KeysInner {
            url: None,
            http: None,
            cache: tokio::sync::Mutex::new(Cache {
                keys,
                fetched: None,
            }),
        }))
    }

    async fn get(&self, kid: &str) -> Option<DecodingKey> {
        let mut cache = self.0.cache.lock().await;
        if let Some(key) = cache.keys.get(kid) {
            return Some(key.clone());
        }
        let (Some(url), Some(http)) = (&self.0.url, &self.0.http) else {
            return None;
        };
        if cache
            .fetched
            .is_some_and(|fetched| fetched.elapsed() < REFETCH_AFTER)
        {
            return None;
        }
        cache.fetched = Some(Instant::now());
        match fetch(http, url).await {
            Ok(keys) => cache.keys = keys,
            Err(error) => tracing::warn!(%error, "the issuer's key set was not read"),
        }
        cache.keys.get(kid).cloned()
    }
}

async fn fetch(http: &reqwest::Client, url: &str) -> Result<HashMap<String, DecodingKey>, String> {
    let response = http
        .get(url)
        .send()
        .await
        .map_err(|error| error.to_string())?;
    if !response.status().is_success() {
        return Err(format!("the key set answered {}", response.status()));
    }
    let bytes = response.bytes().await.map_err(|error| error.to_string())?;
    read_jwks(&bytes)
}

#[derive(Deserialize)]
struct Claims {
    exp: u64,
    sub: String,
    did: Option<String>,
    auth_time: Option<Value>,
    scope: Option<Value>,
}

/// A device the relay lets connect.
#[derive(Debug)]
struct Allowed {
    account: Id,
    device: Id,
    exp: u64,
}

/// IoT's answer to `event`.
pub async fn authorize(app: &App, event: &Value) -> Value {
    match check(app, event).await {
        Ok(allowed) => answer(app, &allowed),
        Err(reason) => {
            tracing::info!(reason, "a relay connection is refused");
            json!({ "isAuthenticated": false })
        }
    }
}

async fn check(app: &App, event: &Value) -> Result<Allowed, &'static str> {
    let settings = &app.config.relay;
    let issuer = settings
        .issuer
        .as_deref()
        .ok_or("the authorizer is not configured")?;
    if settings.iot_arn.is_none() {
        return Err("the authorizer is not configured");
    }
    let mqtt = &event["protocolData"]["mqtt"];
    let token = mqtt["password"]
        .as_str()
        .and_then(|password| STANDARD.decode(password).ok())
        .and_then(|bytes| String::from_utf8(bytes).ok())
        .filter(|token| !token.is_empty())
        .ok_or("no token")?;

    // 1. The signature, against the issuer's key set.
    let header = jsonwebtoken::decode_header(&token).map_err(|_| "the token does not read")?;
    if header.alg != Algorithm::RS256 {
        return Err("the token is not RS256");
    }
    let kid = header.kid.ok_or("the token names no key")?;
    let key = app
        .keys
        .get(&kid)
        .await
        .ok_or("the token's key is unknown")?;
    let mut validation = Validation::new(Algorithm::RS256);
    validation.set_issuer(&[issuer]);
    validation.set_audience(&[AUDIENCE]);
    validation.set_required_spec_claims(&["exp", "iss", "aud", "sub"]);
    validation.leeway = 0;
    // The expiry is checked below against the function's clock.
    validation.validate_exp = false;
    validation.validate_nbf = false;
    let claims = jsonwebtoken::decode::<Claims>(&token, &key, &validation)
        .map_err(|_| "the token does not verify")?
        .claims;

    // 2. The claims.
    let now = app.clock.now();
    if now >= claims.exp {
        return Err("the token has expired");
    }
    if !has_scope(claims.scope.as_ref()) {
        return Err("the token lacks the scope");
    }
    let account: Id = claims.sub.parse().map_err(|_| "sub is not an id")?;
    let device: Id = claims
        .did
        .as_deref()
        .ok_or("the token has no did")?
        .parse()
        .map_err(|_| "did is not an id")?;
    let auth_time = match &claims.auth_time {
        Some(Value::Number(number)) => number.as_u64(),
        Some(Value::String(text)) => text.parse().ok(),
        _ => None,
    }
    .ok_or("the token has no auth_time")?;

    // 3. The client id.
    if mqtt["clientId"].as_str() != Some(device.to_string().as_str()) {
        return Err("the client id is not the token's did");
    }

    // 4. The Chord version.
    let chord_version = mqtt["username"]
        .as_str()
        .and_then(chord_version)
        .ok_or("the user name carries no Chord version")?;
    if !version::at_least(chord_version, &settings.min_version) {
        return Err("the Chord version is below the relay's minimum");
    }

    // 6, apart from the block, before reading anything.
    if !settings.on_for(&account) {
        return Err("the relay is off for the account");
    }

    // 5. The account, the sign-out, the removal and the registration.
    let pk = store::pk(&account);
    let (revoked_sk, device_sk) = (store::revoked_sk(&device), store::device_sk(&device));
    let (meta, revoked, registered) = tokio::join!(
        get(app, &pk, META, &["signed_out_at", "relay_blocked"]),
        get(app, &pk, &revoked_sk, &["ttl"]),
        get(app, &pk, &device_sk, &[]),
    );
    let (meta, revoked, registered) = (meta?, revoked?, registered?);
    let meta = meta.ok_or("the account does not exist")?;
    let signed_out_at = match meta.get("signed_out_at") {
        None => 0,
        Some(AttributeValue::N(value)) => value
            .parse()
            .map_err(|_| "the account's signed_out_at is malformed")?,
        Some(_) => return Err("the account's signed_out_at is malformed"),
    };
    if auth_time < signed_out_at {
        return Err("the account was signed out everywhere after the sign-in");
    }
    if let Some(revoked) = revoked {
        let ttl = match revoked.get("ttl") {
            None => None,
            Some(AttributeValue::N(value)) => value.parse::<u64>().ok(),
            Some(_) => None,
        };
        if ttl.is_none_or(|ttl| ttl > now) {
            return Err("the device was removed");
        }
    }
    if registered.is_none() {
        return Err("the device is not registered");
    }

    // 6. The block.
    if store::relay_blocked(&meta) {
        return Err("the account is blocked from the relay");
    }
    Ok(Allowed {
        account,
        device,
        exp: claims.exp,
    })
}

/// A strongly consistent read of one item's `pk` and `attributes`, the
/// only attributes the function's role may read.
async fn get(
    app: &App,
    pk: &str,
    sk: &str,
    attributes: &[&str],
) -> Result<Option<Item>, &'static str> {
    let mut names = HashMap::from([("#pk".to_owned(), "pk".to_owned())]);
    let mut projection = vec!["#pk".to_owned()];
    for (index, attribute) in attributes.iter().enumerate() {
        names.insert(format!("#a{index}"), (*attribute).to_owned());
        projection.push(format!("#a{index}"));
    }
    app.db
        .get_item()
        .table_name(&app.config.table)
        .set_key(Some(store::key(pk, sk)))
        .consistent_read(true)
        .projection_expression(projection.join(", "))
        .set_expression_attribute_names(Some(names))
        .send()
        .await
        .map(|output| output.item)
        .map_err(|error| {
            tracing::error!(
                error = %DisplayErrorContext(error),
                "the account table was not read"
            );
            "the account table was not read"
        })
}

/// The version in a user name of the form `?v=<version>`, among any other
/// query parameters, which are ignored.
fn chord_version(username: &str) -> Option<&str> {
    let (_, query) = username.split_once('?')?;
    query
        .split('&')
        .find_map(|pair| pair.strip_prefix("v="))
        .filter(|version| !version.is_empty())
}

fn has_scope(scope: Option<&Value>) -> bool {
    match scope {
        Some(Value::String(text)) => text.split(' ').any(|scope| scope == SCOPE),
        Some(Value::Array(scopes)) => scopes.iter().any(|scope| scope.as_str() == Some(SCOPE)),
        _ => false,
    }
}

fn hex(id: &Id) -> String {
    id.as_bytes().iter().map(|b| format!("{b:02x}")).collect()
}

fn answer(app: &App, allowed: &Allowed) -> Value {
    let arn = app.config.relay.iot_arn.as_deref().unwrap_or_default();
    let (account, device) = (allowed.account, allowed.device);
    let policy = json!({
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": "iot:Connect",
                "Resource": format!("{arn}:client/{device}"),
            },
            {
                "Effect": "Allow",
                "Action": "iot:Publish",
                "Resource": format!("{arn}:topic/{TOPIC_PREFIX}/{account}/*/{device}"),
            },
            {
                "Effect": "Allow",
                "Action": "iot:Subscribe",
                "Resource": [
                    format!("{arn}:topicfilter/{}", device_filter(&account, &device)),
                    format!("{arn}:topicfilter/{}", all_filter(&account)),
                ],
            },
            {
                "Effect": "Allow",
                "Action": "iot:Receive",
                "Resource": [
                    format!("{arn}:topic/{TOPIC_PREFIX}/{account}/{device}/*"),
                    format!("{arn}:topic/{TOPIC_PREFIX}/{account}/all/*"),
                ],
            },
        ],
    });
    let left = allowed.exp.saturating_sub(app.clock.now());
    json!({
        "isAuthenticated": true,
        "principalId": format!("{}{}", hex(&account), hex(&device)),
        "refreshAfterInSeconds": REFRESH_AFTER,
        "disconnectAfterInSeconds": left.max(LEAST_DISCONNECT),
        "policyDocuments": [policy.to_string()],
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn issuer_and_google_offer_only_http_1_1() {
        use tokio::io::AsyncReadExt;
        // Inspect the ALPN extension in the first TLS record, before
        // either client can send an HTTP request.
        let keys = Keys::of_issuer("https://localhost/");
        for client in [
            keys.0.http.clone().unwrap(),
            crate::push::http_client().unwrap(),
        ] {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let url = format!("https://{}/", listener.local_addr().unwrap());
            let hello = async {
                let (mut socket, _) = listener.accept().await.unwrap();
                let mut header = [0; 5];
                socket.read_exact(&mut header).await.unwrap();
                let mut record = vec![0; usize::from(u16::from_be_bytes([header[3], header[4]]))];
                socket.read_exact(&mut record).await.unwrap();
                let alpn = b"\x00\x10\x00\x0b\x00\x09\x08http/1.1";
                assert!(record.windows(alpn.len()).any(|bytes| bytes == alpn));
            };
            tokio::select! {
                () = hello => (),
                _ = client.get(url).send() => panic!("missing TLS handshake"),
            }
        }
    }

    #[test]
    fn the_version_is_read_from_the_user_name() {
        assert_eq!(chord_version("?v=1.0.0-beta.21"), Some("1.0.0-beta.21"));
        assert_eq!(chord_version("?x=1&v=1.2.0&y"), Some("1.2.0"));
        assert_eq!(chord_version("?v="), None);
        assert_eq!(chord_version("v=1.2.0"), None);
        assert_eq!(chord_version(""), None);
    }

    #[test]
    fn the_scope_is_a_string_or_a_list() {
        assert!(has_scope(Some(&json!("openid chord.sync"))));
        assert!(has_scope(Some(&json!(["offline_access", "chord.sync"]))));
        assert!(!has_scope(Some(&json!("chord.syncs"))));
        assert!(!has_scope(None));
    }

    #[test]
    fn only_iots_event_is_taken_for_one() {
        assert!(is_event(&json!({
            "protocolData": { "mqtt": {} },
            "connectionMetadata": { "id": "c" },
        })));
        assert!(!is_event(&json!({ "source": "chord.sweep" })));
        assert!(!is_event(
            &json!({ "rawPath": "/v1/relay", "protocolData": {} })
        ));
    }

    #[test]
    fn a_key_set_keeps_its_rsa_keys() {
        let keys = read_jwks(include_bytes!("../tests/vectors/relay/jwks.json")).unwrap();
        assert_eq!(keys.keys().collect::<Vec<_>>(), ["test-key"]);
        let mixed = br#"{"keys":[{"kid":"ec","kty":"EC","x":"a","y":"b"},{"kty":"RSA","n":"AQAB","e":"AQAB"}]}"#;
        assert!(read_jwks(mixed).unwrap().is_empty());
        assert!(read_jwks(b"[]").is_err());
    }
}
