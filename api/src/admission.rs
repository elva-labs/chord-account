//! Relay admission and the account checks for an admitted device.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use aws_sdk_dynamodb::error::ProvideErrorMetadata;
use aws_sdk_dynamodb::types::AttributeValue;
use chord_account_wire::Id;
use jsonwebtoken::{Algorithm, DecodingKey, Validation};
use serde::Deserialize;
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::App;
use crate::config::RelaySettings;
use crate::store::{self, Item, META};
use crate::version;

use Failure::{Refused, Unavailable};

/// Both outcomes deny admission. Only an unavailable check can be retried
/// without treating the credentials or account as refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Failure {
    Refused(&'static str),
    Unavailable(&'static str),
}

impl Failure {
    pub fn reason(self) -> &'static str {
        match self {
            Refused(reason) | Unavailable(reason) => reason,
        }
    }
}

/// The audience of the issuer's access tokens for the API and the relay.
const AUDIENCE: &str = "chord-account-api";
/// The scope a token needs.
const SCOPE: &str = "chord.sync";
/// A key set is read again for a `kid` it does not hold at most this often.
const REFETCH_AFTER: Duration = Duration::from_secs(60);
/// How long reading the key set may take.
const FETCH_TIMEOUT: Duration = Duration::from_secs(2);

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
    /// A miss is definitive only after a successful read.
    readable: bool,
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
            .redirect(reqwest::redirect::Policy::none())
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
        let keys = read_jwks(jwks.as_bytes());
        Self(Arc::new(KeysInner {
            url: None,
            http: None,
            cache: tokio::sync::Mutex::new(Cache {
                readable: keys.is_ok(),
                keys: keys.unwrap_or_default(),
                fetched: None,
            }),
        }))
    }

    async fn get(&self, kid: &str) -> Result<HashMap<String, DecodingKey>, Failure> {
        const UNKNOWN: &str = "the token's key is unknown";
        let mut cache = self.0.cache.lock().await;
        if cache.keys.contains_key(kid) {
            return Ok(cache.keys.clone());
        }
        if let (Some(url), Some(http)) = (&self.0.url, &self.0.http)
            && cache.fetched.is_none_or(|at| at.elapsed() >= REFETCH_AFTER)
        {
            cache.fetched = Some(Instant::now());
            match fetch(http, url).await {
                Ok(keys) => {
                    cache.keys = keys;
                    cache.readable = true;
                }
                Err(_) => {
                    cache.readable = false;
                    tracing::warn!(reason = "jwks_read", "the issuer's key set was not read");
                }
            }
        }
        if !cache.readable {
            return Err(Unavailable(UNKNOWN));
        }
        cache
            .keys
            .contains_key(kid)
            .then(|| cache.keys.clone())
            .ok_or(Refused(UNKNOWN))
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

/// The verified identity, credential lifetime and settings for one connection.
pub struct Allowed<'a> {
    pub account: Id,
    pub device: Id,
    pub auth_time: u64,
    pub exp: u64,
    pub settings: &'a RelaySettings,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Broker {
    Iot,
    Own,
}

pub(crate) fn account_hash(account: &Id) -> String {
    use std::fmt::Write;
    let mut hash = String::with_capacity(64);
    for byte in Sha256::digest(account.to_string().as_bytes()) {
        write!(hash, "{byte:02x}").expect("writing to a string");
    }
    hash
}

#[derive(Clone)]
enum Placement {
    Iot,
    All,
    Listed(Arc<str>),
}

impl Placement {
    fn broker(&self, account: &Id) -> Broker {
        match self {
            Self::Iot => Broker::Iot,
            Self::All => Broker::Own,
            Self::Listed(list) => {
                let digest = account_hash(account);
                if list.split(',').any(|entry| entry == digest) {
                    Broker::Own
                } else {
                    Broker::Iot
                }
            }
        }
    }

    fn own(
        first: Option<&str>,
        minimum: &str,
        required: bool,
        enrolment: Option<&str>,
    ) -> Result<Self, Failure> {
        if let Some(first) = first
            && (!required || first != minimum || enrolment.is_none())
        {
            return Ok(Self::Iot);
        }
        let list = enrolment.unwrap_or("*");
        if list == "*" {
            return Ok(Self::All);
        }
        if list.split(',').count() > 32
            || !list.split(',').all(|entry| {
                entry.len() == 64
                    && entry
                        .bytes()
                        .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
            })
        {
            return Err(Unavailable("malformed relay enrolment"));
        }
        Ok(Self::Listed(Arc::from(list)))
    }
}

/// A single request shares one strong switch read across all accounts in the batch.
#[derive(Clone)]
pub struct Assignment {
    relay: Broker,
    destination: Option<Placement>,
}

impl From<Broker> for Assignment {
    fn from(relay: Broker) -> Self {
        Self {
            relay,
            destination: None,
        }
    }
}

impl Assignment {
    pub(crate) async fn own(app: &App) -> Result<(Self, u64), Failure> {
        let (placement, revision) = bounded_read(switch(app)).await?;
        Ok((
            Self {
                relay: Broker::Own,
                destination: Some(placement),
            },
            revision,
        ))
    }

    pub(crate) fn moved(&self) -> bool {
        matches!(self.destination, Some(Placement::Iot))
    }

    async fn check(&self, app: &App, account: &Id) -> Result<(), Failure> {
        let assigned = match &self.destination {
            Some(placement) => placement.broker(account),
            None => destination(app, account).await?.0,
        };
        if assigned != self.relay {
            return Err(Refused("the account is assigned to the other relay"));
        }
        Ok(())
    }
}

pub(crate) async fn destination<'a>(
    app: &'a App,
    account: &Id,
) -> Result<(Broker, &'a str), Failure> {
    let settings = &app.config.relay;
    let Some(own) = settings.own_host.as_deref() else {
        return Ok((Broker::Iot, &settings.host));
    };
    let (placement, _) = switch(app).await?;
    let broker = placement.broker(account);
    Ok((
        broker,
        match broker {
            Broker::Own => own,
            Broker::Iot => &settings.host,
        },
    ))
}

async fn switch(app: &App) -> Result<(Placement, u64), Failure> {
    let Some(item) = get(
        app,
        "RELAY",
        "SWITCH",
        &["destination", "revision", "enrolment"],
    )
    .await?
    else {
        return Ok((Placement::Iot, 0));
    };
    let revision = item
        .get("revision")
        .and_then(|v| v.as_n().ok())
        .and_then(|n| n.parse().ok())
        .ok_or(Unavailable("the relay revision is malformed"))?;
    let settings = &app.config.relay;
    let placement = match item
        .get("destination")
        .and_then(|v| v.as_s().ok())
        .map(String::as_str)
    {
        Some("iot") => Placement::Iot,
        Some("own") => Placement::own(
            settings.first_ticket_version.as_deref(),
            &settings.min_version,
            app.tickets.as_ref().is_some_and(|tickets| tickets.required),
            item.get("enrolment")
                .map(|v| {
                    v.as_s()
                        .map(String::as_str)
                        .map_err(|_| Unavailable("malformed relay enrolment"))
                })
                .transpose()?,
        )?,
        _ => return Err(Unavailable("the relay destination is malformed")),
    };
    Ok((placement, revision))
}

async fn access(
    app: &App,
    issuer: &str,
    token: &str,
    now: u64,
) -> Result<(Id, Id, u64, u64), Failure> {
    // 1. The signature, against the issuer's key set.
    let header =
        jsonwebtoken::decode_header(token).map_err(|_| Refused("the token does not read"))?;
    if header.alg != Algorithm::RS256 {
        return Err(Refused("the token is not RS256"));
    }
    let kid = header.kid.ok_or(Refused("the token names no key"))?;
    let keys = app.keys.get(&kid).await?;
    let mut validation = Validation::new(Algorithm::RS256);
    validation.set_issuer(&[issuer]);
    validation.set_audience(&[AUDIENCE]);
    validation.set_required_spec_claims(&["exp", "iss", "aud", "sub"]);
    validation.leeway = 0;
    // The expiry is checked below against the function's clock.
    validation.validate_exp = false;
    validation.validate_nbf = false;
    // Only the issuer supplies RSA keys. Match the signed id after verification.
    let claims = keys
        .iter()
        .find_map(|(id, key)| {
            let data = jsonwebtoken::decode::<Claims>(token, key, &validation).ok()?;
            (id == &kid).then_some(data.claims)
        })
        .ok_or(Refused("the token does not verify"))?;

    // 2. The claims.
    if now >= claims.exp {
        return Err(Refused("the token has expired"));
    }
    if !has_scope(claims.scope.as_ref()) {
        return Err(Refused("the token lacks the scope"));
    }
    let account: Id = claims
        .sub
        .parse()
        .map_err(|_| Refused("sub is not an id"))?;
    let device: Id = claims
        .did
        .as_deref()
        .ok_or(Refused("the token has no did"))?
        .parse()
        .map_err(|_| Refused("did is not an id"))?;
    let auth_time = match &claims.auth_time {
        Some(Value::Number(number)) => number.as_u64(),
        Some(Value::String(text)) => text.parse().ok(),
        _ => None,
    }
    .ok_or(Refused("the token has no auth_time"))?;

    Ok((account, device, auth_time, claims.exp))
}

/// Check the CONNECT password against the CONNECT client id and version.
pub async fn admit<'a>(
    app: &'a App,
    relay: impl Into<Assignment>,
    token: &str,
    client_id: Option<&str>,
    chord_version: Option<&str>,
) -> Result<Allowed<'a>, Failure> {
    let settings = &app.config.relay;
    let issuer = settings
        .issuer
        .as_deref()
        .ok_or(Refused("the authorizer is not configured"))?;
    if token.is_empty() {
        return Err(Refused("no token"));
    }

    let now = app.clock.now();
    let (account, device, auth_time, exp) = match &app.tickets {
        None => access(app, issuer, token, now).await?,
        Some(tickets) => match tickets.verify(token, now).await {
            Ok(Some(t)) => (t.sub, t.did, t.auth_time, t.exp),
            Ok(None) if tickets.required => {
                return Err(Refused("ticket_required"));
            }
            Err(error) => return Err(error),
            Ok(None) => access(app, issuer, token, now).await?,
        },
    };

    // 3. The client id.
    if client_id != Some(device.to_string().as_str()) {
        return Err(Refused("the client id is not the token's did"));
    }

    // 4. The Chord version.
    let chord_version = chord_version
        .filter(|v| !v.is_empty())
        .ok_or(Refused("the user name carries no Chord version"))?;
    if !version::at_least(chord_version, &settings.min_version) {
        return Err(Refused("the Chord version is below the relay's minimum"));
    }

    check_account(app, relay, account, device, auth_time, now).await?;
    Ok(Allowed {
        account,
        device,
        auth_time,
        exp,
        settings,
    })
}

/// Check an admitted identity against current rollout and account state.
/// The caller enforces credential expiry and the minimum version.
/// Use the same timestamp for credential expiry and revocation on admission.
pub async fn check_account(
    app: &App,
    relay: impl Into<Assignment>,
    account: Id,
    device: Id,
    auth_time: u64,
    now: u64,
) -> Result<(), Failure> {
    // 6, apart from the block, before reading anything.
    if !app.config.relay.on_for(&account) {
        return Err(Refused("the relay is off for the account"));
    }

    // 5. The account, the sign-out, the removal and the registration.
    let pk = store::pk(&account);
    let (revoked_sk, device_sk) = (store::revoked_sk(&device), store::device_sk(&device));
    let relay = relay.into();
    let read = async |sk: &str, attributes: &[&str]| {
        let request = get(app, &pk, sk, attributes);
        if relay.destination.is_some() {
            bounded_read(request).await
        } else {
            request.await
        }
    };
    let (assigned, meta, revoked, registered) = tokio::join!(
        relay.check(app, &account),
        read(META, &["signed_out_at", "relay_blocked"]),
        read(&revoked_sk, &["ttl"]),
        read(&device_sk, &[]),
    );
    let checks = [
        meta.and_then(|item| check_meta(item, auth_time)),
        revoked.and_then(|item| check_revocation(item, now)),
        registered.and_then(|item| {
            item.map(|_| ())
                .ok_or(Refused("the device is not registered"))
        }),
        assigned,
    ];
    // A definite refusal closes the connection even when another read failed.
    if let Some(error) = checks.iter().find(|r| matches!(r, Err(Refused(_)))) {
        return *error;
    }
    checks.into_iter().collect()
}

async fn bounded_read<T>(read: impl Future<Output = Result<T, Failure>>) -> Result<T, Failure> {
    tokio::time::timeout(Duration::from_millis(500), read)
        .await
        .map_err(|_| {
            tracing::warn!(reason = "table_timeout");
            Unavailable("the account table read timed out")
        })?
}

fn check_meta(meta: Option<Item>, auth_time: u64) -> Result<(), Failure> {
    let meta = meta.ok_or(Refused("the account does not exist"))?;
    let signed_out_at = match meta.get("signed_out_at") {
        None => 0,
        Some(AttributeValue::N(value)) => value
            .parse()
            .map_err(|_| Refused("the account's signed_out_at is malformed"))?,
        Some(_) => return Err(Refused("the account's signed_out_at is malformed")),
    };
    if auth_time < signed_out_at {
        return Err(Refused(
            "the account was signed out everywhere after the sign-in",
        ));
    }
    if store::relay_blocked(&meta) {
        return Err(Refused("the account is blocked from the relay"));
    }
    Ok(())
}

fn check_revocation(revoked: Option<Item>, now: u64) -> Result<(), Failure> {
    if let Some(revoked) = revoked {
        let ttl = match revoked.get("ttl") {
            None => None,
            Some(AttributeValue::N(value)) => value.parse::<u64>().ok(),
            Some(_) => None,
        };
        if ttl.is_none_or(|ttl| ttl > now) {
            return Err(Refused("the device was removed"));
        }
    }
    Ok(())
}

/// A strongly consistent read of one item's `pk` and `attributes`, the
/// only attributes the function's role may read.
async fn get(app: &App, pk: &str, sk: &str, attributes: &[&str]) -> Result<Option<Item>, Failure> {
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
                reason = "table_read",
                code = error.code().unwrap_or("transport"),
                "the account table was not read"
            );
            Unavailable("the account table was not read")
        })
}

fn has_scope(scope: Option<&Value>) -> bool {
    match scope {
        Some(Value::String(text)) => text.split(' ').any(|scope| scope == SCOPE),
        Some(Value::Array(scopes)) => scopes.iter().any(|scope| scope.as_str() == Some(SCOPE)),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn production_placement_requires_the_pinned_release_tickets_and_enrolment() {
        let a = Id::from([1; 16]);
        let b = Id::from([2; 16]);
        let hash = account_hash(&a);
        let pin = Some("1.0.0");
        let listed = Placement::own(pin, "1.0.0", true, Some(&hash)).unwrap();
        assert_eq!(listed.broker(&a), Broker::Own);
        assert_eq!(listed.broker(&b), Broker::Iot);
        for (minimum, required, list) in [
            ("1.0.0", false, Some("*")),
            ("0.0.0", true, Some("*")),
            ("1.0.0", true, None),
        ] {
            assert_eq!(
                Placement::own(pin, minimum, required, list)
                    .unwrap()
                    .broker(&a),
                Broker::Iot
            );
        }
        assert!(Placement::own(pin, "1.0.0", true, Some("")).is_err());
        assert_eq!(
            Placement::own(pin, "1.0.0", true, Some("*"))
                .unwrap()
                .broker(&b),
            Broker::Own
        );
    }

    #[tokio::test(start_paused = true)]
    async fn relay_read_deadline() {
        let start = tokio::time::Instant::now();
        let result = bounded_read::<()>(std::future::pending()).await;
        assert!(matches!(result, Err(Unavailable(_))));
        assert_eq!(start.elapsed(), Duration::from_millis(500));
    }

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
    fn the_scope_is_a_string_or_a_list() {
        assert!(has_scope(Some(&json!("openid chord.sync"))));
        assert!(has_scope(Some(&json!(["offline_access", "chord.sync"]))));
        assert!(!has_scope(Some(&json!("chord.syncs"))));
        assert!(!has_scope(None));
    }

    #[tokio::test]
    async fn a_key_miss_depends_on_the_last_read_even_during_the_refetch_limit() {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let keys = Keys::of_issuer(&format!("http://{}/", listener.local_addr().unwrap()));
        let serve = async |body: &str| {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut lines = BufReader::new(&mut socket).lines();
            while !lines
                .next_line()
                .await
                .unwrap()
                .expect("request header")
                .is_empty()
            {}
            let response = format!(
                "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            );
            socket.write_all(response.as_bytes()).await.unwrap();
        };
        let reason = "the token's key is unknown";
        for (body, expected) in [
            ("invalid", Unavailable(reason)),
            (
                include_str!("../tests/vectors/relay/jwks.json"),
                Refused(reason),
            ),
            ("invalid", Unavailable(reason)),
        ] {
            keys.0.cache.lock().await.fetched = None;
            let (served, result) = tokio::join!(
                tokio::time::timeout(FETCH_TIMEOUT, serve(body)),
                keys.get("missing")
            );
            served.expect("the key set is requested");
            assert_eq!(result.err(), Some(expected));
            let fetched = keys.0.cache.lock().await.fetched;
            assert!(fetched.is_some());
            assert_eq!(keys.get("another").await.err(), Some(expected));
            assert_eq!(keys.0.cache.lock().await.fetched, fetched);
        }
        assert!(keys.get("test-key").await.is_ok());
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
