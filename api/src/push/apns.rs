//! One connection pool and one provider token per APNs environment.
//! Only the sender reads the signing material. The cache holds the signed
//! token, so rotation takes effect on renewal.

use std::collections::HashMap;
use std::sync::Arc;

use aws_sdk_secretsmanager::Client;
use chord_account_wire::{APNS_DEVICE_TOKEN, Id, PushEnvironment, PushProvider, PushSender};
use jsonwebtoken::{Algorithm, EncodingKey, Header, encode};
use reqwest::header::{AUTHORIZATION, HeaderValue};
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::sync::Mutex;

use super::{CALL_TIMEOUT, PushError, Step, answer};
use crate::Clock;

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
    let claims = json!({"iss": key.team_id, "iat": now});
    let key = EncodingKey::from_ec_pem(key.p8.as_bytes()).map_err(|_| PushError::BadKey)?;
    let jwt = encode(&header, &claims, &key).map_err(|_| PushError::BadKey)?;
    let mut authorization =
        HeaderValue::from_str(&format!("bearer {jwt}")).map_err(|_| PushError::BadKey)?;
    authorization.set_sensitive(true);
    Ok(Token {
        authorization,
        issued: now,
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
    http: reqwest::Client,
    clock: Clock,
    token: Mutex<Option<Token>>,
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
        let http = reqwest::Client::builder()
            .http2_prior_knowledge()
            .redirect(reqwest::redirect::Policy::none())
            .retry(reqwest::retry::never())
            .timeout(CALL_TIMEOUT)
            .build()
            .map_err(|_| PushError::Unreachable(Step::Apns))?;
        Ok(Self {
            origin: origin.into(),
            topic,
            secret,
            secrets,
            http,
            clock,
            token: Mutex::default(),
        })
    }

    async fn authorization(&self) -> Result<HeaderValue, PushError> {
        let mut cached = self.token.lock().await;
        let now = self.clock.now();
        if let Some(token) = cached.as_ref()
            && now >= token.issued
            && now - token.issued < RENEW_AFTER
        {
            return Ok(token.authorization.clone());
        }
        let value = self
            .secrets
            .get_secret_value()
            .secret_id(&self.secret)
            .send()
            .await
            .map_err(|error| match error.as_service_error() {
                Some(e) if !e.is_internal_service_error() => PushError::BadKey,
                _ => PushError::Unreachable(Step::ApnsKey),
            })?;
        let token = sign(
            value.secret_string().ok_or(PushError::BadKey)?,
            self.clock.now(),
        )?;
        let authorization = token.authorization.clone();
        *cached = Some(token);
        Ok(authorization)
    }

    /// The caller validates the hexadecimal address with the wire contract.
    pub(crate) async fn send(
        &self,
        address: &str,
        refreshed: u64,
        event: Id,
        ends: u64,
    ) -> Result<(), PushError> {
        let authorization = self.authorization().await?;
        let now = self.clock.now();
        if now >= ends {
            return Err(PushError::Later {
                step: Step::Apns,
                at: ends,
            });
        }
        let id = event.to_string();
        let response = self
            .http
            .post(format!("{}/3/device/{address}", self.origin))
            .header(AUTHORIZATION, authorization)
            .header("content-type", "application/json")
            .header("apns-topic", &self.topic)
            .header("apns-push-type", "alert")
            .header("apns-priority", "10")
            .header("apns-expiration", ends)
            .header("apns-collapse-id", &id)
            .body(json!({"aps":{"alert":"A session needs you"},"id":id}).to_string())
            .send()
            .await
            .map_err(|_| PushError::Unreachable(Step::Apns))?;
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
            // Apple asks for fifteen minutes before retrying any 5xx.
            500..=599 => {
                return Err(PushError::Later {
                    step: Step::Apns,
                    at: ends,
                });
            }
            _ => {}
        }
        // Neither the response body nor arbitrary reason text may reach a log.
        let body = response.bytes().await.unwrap_or_default();
        let body: Value = serde_json::from_slice(&body).unwrap_or_default();
        let reason = body["reason"].as_str();
        match (status, reason) {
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
                Err(PushError::InvalidArgument)
            }
            _ => Err(PushError::Refused {
                step: Step::Apns,
                status,
                code: None,
            }),
        }
    }
}

#[cfg(test)]
mod tests;
