//! One connection pool and one provider token per APNs environment.
//! Only the sender reads the signing material. The cache holds the signed
//! token, so rotation takes effect on renewal.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use aws_sdk_secretsmanager::Client;
use aws_sdk_secretsmanager::error::ProvideErrorMetadata;
use chord_account_wire::{APNS_DEVICE_TOKEN, Id, PushEnvironment, PushProvider, PushSender};
use jsonwebtoken::{Algorithm, EncodingKey, Header, encode};
use reqwest::header::{AUTHORIZATION, HeaderValue};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::Digest;
use tokio::sync::Mutex;

use super::{CALL_TIMEOUT, PushError, Step, answer};
use crate::Clock;

const TOKEN_STEP: u64 = 20 * 60;
const RENEW_AFTER: u64 = 50 * 60;

#[derive(Deserialize)]
struct Key {
    key_id: String,
    team_id: String,
    p8: String,
}

struct Token {
    authorization: HeaderValue,
    issued: u64,
}

fn sign(secret: &str, now: u64) -> Result<Token, PushError> {
    let key: Key = serde_json::from_str(secret).map_err(|_| PushError::BadKey)?;
    if key.key_id.is_empty() || key.team_id.is_empty() {
        return Err(PushError::BadKey);
    }
    let mut header = Header::new(Algorithm::ES256);
    header.typ = None;
    header.kid = Some(key.key_id);
    let issued = now - now % TOKEN_STEP;
    let claims = json!({"iss": key.team_id, "iat": issued});
    let key = EncodingKey::from_ec_pem(key.p8.as_bytes()).map_err(|_| PushError::BadKey)?;
    let jwt = encode(&header, &claims, &key).map_err(|_| PushError::BadKey)?;
    let mut authorization =
        HeaderValue::from_str(&format!("bearer {jwt}")).map_err(|_| PushError::BadKey)?;
    authorization.set_sensitive(true);
    Ok(Token {
        authorization,
        issued,
    })
}

type Senders = HashMap<PushEnvironment, Arc<Sender>>;

struct Check {
    environment: PushEnvironment,
    secret: String,
    client: Client,
}

/// Only unavailable environments need another metadata lookup.
#[derive(Default)]
pub struct Pending {
    checks: Vec<Check>,
    next: u64,
}

fn capability(environment: PushEnvironment) -> PushSender {
    PushSender {
        provider: PushProvider::Apns,
        environment,
        address_versions: vec![APNS_DEVICE_TOKEN],
    }
}

impl Pending {
    pub fn due(&self, now: u64) -> bool {
        !self.checks.is_empty() && now >= self.next
    }

    pub async fn refresh(&mut self, offered: &mut Vec<PushSender>, now: u64) {
        if !self.due(now) {
            return;
        }
        self.next = now + 60;
        let mut index = 0;
        while let Some(check) = self.checks.get(index) {
            let request = check
                .client
                .describe_secret()
                .secret_id(&check.secret)
                .send();
            let ready = tokio::time::timeout(std::time::Duration::from_secs(2), request)
                .await
                .is_ok_and(|answer| {
                    answer.is_ok_and(|metadata| {
                        metadata.deleted_date().is_none()
                            && metadata.version_ids_to_stages().is_some_and(|versions| {
                                versions
                                    .values()
                                    .flatten()
                                    .any(|label| label == "AWSCURRENT")
                            })
                    })
                });
            if ready {
                offered.push(capability(check.environment));
                self.checks.remove(index);
            } else {
                tracing::warn!(environment = ?check.environment, "APNs has no current secret available");
                index += 1;
            }
        }
    }
}

/// The API gets only the secret ARN and can check for a current version
/// without reading its contents. Only the sending function gets a topic.
pub async fn configure(
    offered: &mut Vec<PushSender>,
    lookup: impl Fn(&str) -> Option<String>,
    client: impl Fn() -> Client,
    clock: Clock,
) -> Result<(Senders, Pending), PushError> {
    let mut pending = Pending::default();
    let mut senders = HashMap::new();
    for (name, environment) in [
        ("SANDBOX", PushEnvironment::Sandbox),
        ("PRODUCTION", PushEnvironment::Production),
    ] {
        let Some(secret) =
            lookup(&format!("CHORD_APNS_{name}_SECRET_ARN")).filter(|v| !v.is_empty())
        else {
            continue;
        };
        let secrets = client();
        if let Some(topic) = lookup(&format!("CHORD_APNS_{name}_TOPIC")).filter(|v| !v.is_empty()) {
            let sender = Sender::new(environment, topic, secret, secrets, clock.clone())?;
            senders.insert(environment, Arc::new(sender));
            offered.push(capability(environment));
        } else {
            pending.checks.push(Check {
                environment,
                secret,
                client: secrets,
            });
        }
    }
    pending.refresh(offered, clock.now()).await;
    Ok((senders, pending))
}

pub struct Sender {
    origin: String,
    topic: String,
    secret: String,
    secrets: Client,
    clock: Clock,
    session: Mutex<Session>,
}

// Each invocation delivers one message. Keep the token, its connection pool
// and the limit on forced renewals together across invocations.
struct Session {
    http: reqwest::Client,
    token: Option<Token>,
    renew_allowed: u64,
    last_mismatch: Option<([u8; 32], u64)>,
}

impl Session {
    async fn post(
        &self,
        sender: &Sender,
        authorization: HeaderValue,
        address: &str,
        id: &str,
        ends: u64,
        remaining: u64,
    ) -> reqwest::Result<reqwest::Response> {
        self.http
            .post(format!("{}/3/device/{address}", sender.origin))
            .timeout(CALL_TIMEOUT.min(Duration::from_secs(remaining)))
            .header(AUTHORIZATION, authorization)
            .header("content-type", "application/json")
            .header("apns-topic", &sender.topic)
            .header("apns-push-type", "alert")
            .header("apns-priority", "10")
            .header("apns-expiration", ends)
            .header("apns-collapse-id", id)
            .body(
                json!({"aps":{"alert":"A session needs you","sound":"default"},"id":id})
                    .to_string(),
            )
            .send()
            .await
    }

    fn mismatch_alarm(&mut self, address: &str, refreshed: u64, now: u64) -> bool {
        let fingerprint = sha2::Sha256::digest(address.to_ascii_lowercase()).into();
        let other = self.last_mismatch.replace((fingerprint, now));
        now.saturating_sub(refreshed) < 300
            || other.is_some_and(|(previous, at)| {
                previous != fingerprint && now.saturating_sub(at) < 900
            })
    }
}

impl std::fmt::Debug for Sender {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("apns::Sender(..)")
    }
}

impl Sender {
    pub fn new(
        environment: PushEnvironment,
        topic: String,
        secret: String,
        secrets: Client,
        clock: Clock,
    ) -> Result<Self, PushError> {
        let origin = match environment {
            PushEnvironment::Sandbox => "https://api.sandbox.push.apple.com",
            PushEnvironment::Production => "https://api.push.apple.com",
            _ => return Err(PushError::BadKey),
        };
        Ok(Self {
            origin: origin.into(),
            topic,
            secret,
            secrets,
            clock,
            session: Mutex::new(Session {
                http: Self::client()?,
                token: None,
                renew_allowed: 0,
                last_mismatch: None,
            }),
        })
    }

    fn client() -> Result<reqwest::Client, PushError> {
        reqwest::Client::builder()
            .http2_prior_knowledge()
            .redirect(reqwest::redirect::Policy::none())
            .retry(reqwest::retry::never())
            .timeout(CALL_TIMEOUT)
            .build()
            .map_err(|_| PushError::Unreachable(Step::Apns))
    }

    async fn authorization(&self, session: &mut Session) -> Result<HeaderValue, PushError> {
        let now = self.clock.now();
        if let Some(token) = &session.token
            && now >= token.issued
            && now - token.issued < RENEW_AFTER
        {
            return Ok(token.authorization.clone());
        }
        let token = match self.read_token().await {
            Ok(token) => token,
            Err(error) => {
                if error == PushError::BadKey {
                    session.token = None;
                    session.renew_allowed = now + TOKEN_STEP;
                }
                return Err(error);
            }
        };
        // The current connection may have first used the old token only
        // moments ago, even though its issue time is much older.
        if session.token.is_some() {
            session.http = Self::client()?;
        }
        let authorization = token.authorization.clone();
        session.token = Some(token);
        Ok(authorization)
    }

    async fn read_token(&self) -> Result<Token, PushError> {
        let request = self
            .secrets
            .get_secret_value()
            .secret_id(&self.secret)
            .send();
        // Bound the entire read, including SDK retries. Only failures that
        // require fixing the secret or its permissions pause the sender.
        let value = tokio::time::timeout(CALL_TIMEOUT, request)
            .await
            .map_err(|_| PushError::Unreachable(Step::ApnsKey))?
            .map_err(|error| match error.code() {
                Some(
                    "AccessDenied"
                    | "AccessDeniedException"
                    | "NotAuthorized"
                    | "DecryptionFailure"
                    | "InvalidParameterException"
                    | "InvalidRequestException"
                    | "ResourceNotFoundException"
                    | "ValidationException",
                ) => PushError::BadKey,
                _ => PushError::Unreachable(Step::ApnsKey),
            })?;
        sign(
            value.secret_string().ok_or(PushError::BadKey)?,
            self.clock.now(),
        )
    }

    /// The caller validates the hexadecimal address with the wire contract.
    pub(crate) async fn send(
        &self,
        address: &str,
        refreshed: u64,
        event: Id,
        ends: u64,
    ) -> Result<(), PushError> {
        let mut session = self.session.lock().await;
        let mut reconnected = false;
        let mut renewed = false;
        let id = event.to_string();
        loop {
            let now = self.clock.now();
            if now >= ends {
                return Err(PushError::Later {
                    step: Step::Apns,
                    at: ends,
                });
            }
            if session.token.is_none() && now < session.renew_allowed {
                return Err(PushError::BadKey);
            }
            let authorization = self.authorization(&mut session).await?;
            if renewed {
                session.renew_allowed = self.clock.now() + TOKEN_STEP;
            }
            let remaining = ends.saturating_sub(self.clock.now());
            if remaining == 0 {
                return Err(PushError::Later {
                    step: Step::Apns,
                    at: ends,
                });
            }
            let result = session
                .post(self, authorization, address, &id, ends, remaining)
                .await;
            let response = match result {
                Ok(response) => response,
                Err(error) if error.is_builder() => return Err(PushError::BadKey),
                Err(_) => {
                    // A frozen Lambda cannot ping the peer. Abandon the
                    // entire pool even when this message has no tries left.
                    session.http = Self::client()?;
                    if reconnected {
                        return Err(PushError::Unreachable(Step::Apns));
                    }
                    reconnected = true;
                    continue;
                }
            };
            let now = self.clock.now();
            let status = response.status().as_u16();
            match status {
                200 => return Ok(()),
                429 => {
                    let wait = answer::retry_after(response.headers(), now).unwrap_or(60);
                    return Err(PushError::Later {
                        step: Step::Apns,
                        at: now.saturating_add(wait),
                    });
                }
                _ => {}
            }
            let refused = PushError::Refused {
                step: Step::Apns,
                status,
                code: None,
            };
            // Neither the response body nor arbitrary reason text may reach a log.
            let Ok(body) = response.bytes().await else {
                // A refusal already arrived. Discard the failed connection
                // without replaying a message on an unknown reason.
                session.http = Self::client()?;
                return Err(refused);
            };
            let body: Value = serde_json::from_slice(&body).unwrap_or_default();
            let reason = body["reason"].as_str();
            return match (status, reason) {
                (403, Some("ExpiredProviderToken" | "InvalidProviderToken")) => {
                    session.token = None;
                    session.http = Self::client()?;
                    if renewed || now < session.renew_allowed {
                        return Err(PushError::BadKey);
                    }
                    renewed = true;
                    continue;
                }
                // Apple asks for fifteen minutes before retrying any 5xx.
                // Reconnect for the next message without replaying this one.
                (503, Some("Shutdown")) => {
                    session.http = Self::client()?;
                    Err(refused)
                }
                (410, Some("Unregistered" | "ExpiredToken")) => {
                    // APNs gives milliseconds. A later registration of the
                    // same address supersedes the invalidation.
                    if body["timestamp"]
                        .as_u64()
                        .is_some_and(|at| at / 1000 < refreshed)
                    {
                        return Err(PushError::InvalidArgument);
                    }
                    Err(PushError::Unregistered)
                }
                (400, Some("BadDeviceToken" | "DeviceTokenNotForTopic")) => {
                    if session.mismatch_alarm(address, refreshed, now) {
                        Err(refused)
                    } else {
                        Err(PushError::InvalidArgument)
                    }
                }
                _ => Err(refused),
            };
        }
    }
}

#[cfg(test)]
mod tests;
