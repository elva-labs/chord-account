//! One message through FCM's HTTP v1 API. A message carries an id and
//! nothing else, at high priority and with a time to live when one is given,
//! and no notification for the system to show by itself.

use serde_json::json;

use super::{PushConfig, PushError, Step, Tokens, answer};
use crate::Clock;

/// What FCM addresses an app on a phone by, which no debug output shows.
#[derive(Clone, PartialEq, Eq)]
pub struct RegistrationToken(String);

impl RegistrationToken {
    pub fn new(token: String) -> Self {
        Self(token)
    }
}

impl std::fmt::Debug for RegistrationToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("RegistrationToken(..)")
    }
}

#[derive(Debug)]
pub struct Sender {
    url: String,
    tokens: Tokens,
    http: reqwest::Client,
    clock: Clock,
}

impl Sender {
    pub fn new(config: &PushConfig, tokens: Tokens, http: reqwest::Client, clock: Clock) -> Self {
        Self {
            url: format!(
                "{}/v1/projects/{}/messages:send",
                config.fcm, config.project
            ),
            tokens,
            http,
            clock,
        }
    }

    /// Has FCM check the message without delivering it to any device.
    pub async fn dry_run(&self, to: &RegistrationToken, id: &str) -> Result<(), PushError> {
        self.post(to, id, true, None).await
    }

    /// Sends the message, which FCM keeps for as long as it decides.
    pub async fn send(&self, to: &RegistrationToken, id: &str) -> Result<(), PushError> {
        self.post(to, id, false, None).await
    }

    /// Sends the message, which FCM drops when it has not delivered it within
    /// `ttl` seconds.
    pub async fn send_within(
        &self,
        to: &RegistrationToken,
        id: &str,
        ttl: u64,
    ) -> Result<(), PushError> {
        self.post(to, id, false, Some(ttl)).await
    }

    /// Posts the message, and once more with a new access token when FCM
    /// refuses the one it was given. A 401 can also be about the credentials
    /// of a push service behind FCM, which a new token does not change.
    async fn post(
        &self,
        to: &RegistrationToken,
        id: &str,
        validate_only: bool,
        ttl: Option<u64>,
    ) -> Result<(), PushError> {
        let mut android = json!({ "priority": "HIGH" });
        if let Some(ttl) = ttl {
            android["ttl"] = json!(format!("{ttl}s"));
        }
        let body = json!({
            "validate_only": validate_only,
            "message": {
                "token": to.0,
                "data": { "id": id },
                "android": android,
            },
        })
        .to_string();
        let token = self.tokens.get().await?;
        let mut answer = self.attempt(token.secret(), &body).await;
        if let Err(PushError::Refused {
            status: 401,
            ref code,
            ..
        }) = answer
            && code.as_deref() != Some("THIRD_PARTY_AUTH_ERROR")
        {
            self.tokens.forget(&token).await;
            let renewed = self.tokens.get().await?;
            answer = self.attempt(renewed.secret(), &body).await;
        }
        answer
    }

    async fn attempt(&self, token: &str, body: &str) -> Result<(), PushError> {
        let request = self
            .http
            .post(&self.url)
            .bearer_auth(token)
            .header("content-type", "application/json")
            .body(body.to_owned());
        match answer::read(Step::Send, self.clock.now(), request).await {
            // The answer names the message, which nothing here needs.
            Ok(_) => Ok(()),
            Err(PushError::Refused {
                code: Some(code), ..
            }) if code == "UNREGISTERED" => Err(PushError::Unregistered),
            Err(PushError::Refused {
                code: Some(code), ..
            }) if code == "INVALID_ARGUMENT" => Err(PushError::InvalidArgument),
            Err(error) => Err(error),
        }
    }
}
