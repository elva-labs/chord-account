//! The Google access token messages are sent with. Google's Security Token
//! Service exchanges the signed AWS request for a federated token, which may
//! do nothing but act as the service account, and the IAM Credentials API
//! gives that account's token, for sending through FCM alone.

use aws_credential_types::provider::{ProvideCredentials, SharedCredentialsProvider};
use aws_smithy_types::date_time::{DateTime, Format};
use serde_json::json;

use super::{PushConfig, PushError, Step, answer, subject};
use crate::Clock;

const MESSAGING_SCOPE: &str = "https://www.googleapis.com/auth/firebase.messaging";
/// The scope the IAM Credentials API asks of the federated token.
const FEDERATED_SCOPE: &str = "https://www.googleapis.com/auth/cloud-platform";
/// How long a token is asked for, the most Google gives without a change to
/// the organisation's policy.
const LIFETIME: &str = "3600s";
/// A token is renewed this many seconds before it expires.
const RENEW_BEFORE: u64 = 300;

/// An access token, which no debug output shows.
#[derive(Clone, PartialEq, Eq)]
pub struct AccessToken(String);

impl AccessToken {
    pub(super) fn secret(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Debug for AccessToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("AccessToken(..)")
    }
}

#[derive(Debug)]
struct Cached {
    token: AccessToken,
    expires: u64,
}

/// Gives the access token, kept until it is near its expiry. Callers that
/// find none wait for one exchange between them.
#[derive(Debug)]
pub struct Tokens {
    config: PushConfig,
    credentials: SharedCredentialsProvider,
    http: reqwest::Client,
    clock: Clock,
    cached: tokio::sync::Mutex<Option<Cached>>,
}

impl Tokens {
    pub fn new(
        config: PushConfig,
        credentials: SharedCredentialsProvider,
        http: reqwest::Client,
        clock: Clock,
    ) -> Self {
        Self {
            config,
            credentials,
            http,
            clock,
            cached: tokio::sync::Mutex::default(),
        }
    }

    pub async fn get(&self) -> Result<AccessToken, PushError> {
        let mut cached = self.cached.lock().await;
        if let Some(cached) = cached.as_ref()
            && self.clock.now().saturating_add(RENEW_BEFORE) < cached.expires
        {
            return Ok(cached.token.clone());
        }
        let renewed = self.renew().await?;
        let token = renewed.token.clone();
        *cached = Some(renewed);
        Ok(token)
    }

    /// Forgets `refused`, so that the next call gets another. A token that
    /// has already taken its place is kept.
    pub async fn forget(&self, refused: &AccessToken) {
        let mut cached = self.cached.lock().await;
        if cached.as_ref().is_some_and(|held| held.token == *refused) {
            *cached = None;
        }
    }

    async fn renew(&self) -> Result<Cached, PushError> {
        let credentials = self
            .credentials
            .provide_credentials()
            .await
            .map_err(|_| PushError::Credentials)?;
        let federated = self
            .exchange(subject::token(&self.config, credentials, self.clock.now())?)
            .await?;
        self.impersonate(&federated).await
    }

    async fn exchange(&self, subject: String) -> Result<String, PushError> {
        let body = json!({
            "grantType": "urn:ietf:params:oauth:grant-type:token-exchange",
            "audience": self.config.audience,
            "scope": FEDERATED_SCOPE,
            "requestedTokenType": "urn:ietf:params:oauth:token-type:access_token",
            "subjectTokenType": "urn:ietf:params:aws:token-type:aws4_request",
            "subjectToken": subject,
        });
        let request = self
            .http
            .post(format!("{}/v1/token", self.config.google_sts))
            .header("content-type", "application/json")
            .body(body.to_string());
        let answer = answer::read(Step::Exchange, self.clock.now(), request).await?;
        answer["access_token"]
            .as_str()
            .map(str::to_owned)
            .ok_or(PushError::Unreadable(Step::Exchange))
    }

    async fn impersonate(&self, federated: &str) -> Result<Cached, PushError> {
        let request = self
            .http
            .post(format!(
                "{}/v1/projects/-/serviceAccounts/{}:generateAccessToken",
                self.config.iam_credentials, self.config.service_account
            ))
            .bearer_auth(federated)
            .header("content-type", "application/json")
            .body(json!({ "scope": [MESSAGING_SCOPE], "lifetime": LIFETIME }).to_string());
        let answer = answer::read(Step::Impersonation, self.clock.now(), request).await?;
        let token = answer["accessToken"].as_str();
        let expires = answer["expireTime"]
            .as_str()
            .and_then(|time| DateTime::from_str(time, Format::DateTimeWithOffset).ok())
            .and_then(|time| u64::try_from(time.secs()).ok());
        match (token, expires) {
            (Some(token), Some(expires)) => Ok(Cached {
                token: AccessToken(token.to_owned()),
                expires,
            }),
            _ => Err(PushError::Unreadable(Step::Impersonation)),
        }
    }
}
