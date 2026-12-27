//! The private protocol between the relay and its function URL.
use std::time::{Duration, Instant};

use chord_account_wire::Id;
use futures_util::{StreamExt, stream};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::App;
use crate::admission::{self, Assignment, Failure};

const BODY_LIMIT: usize = 16 * 1024;
const PARALLEL: usize = 10;
const BATCH_LIMIT: usize = 100;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Parameter {
    current: String,
    previous: Option<String>,
}

/// Compare both fixed-size digests, including when there is no overlap.
#[derive(Clone)]
pub struct Secrets([[u8; 32]; 2]);

impl Secrets {
    pub fn parse(parameter: &str) -> Option<Self> {
        let Parameter { current, previous } = serde_json::from_str(parameter).ok()?;
        let previous = previous.as_deref().unwrap_or(&current);
        if current.len() < 32 || previous.len() < 32 {
            return None;
        }
        Some(Self([
            Sha256::digest(current.as_bytes()).into(),
            Sha256::digest(previous.as_bytes()).into(),
        ]))
    }

    fn accepts(&self, header: &str) -> bool {
        let digest: [u8; 32] = Sha256::digest(header.as_bytes()).into();
        (self.0[0].ct_eq(&digest) | self.0[1].ct_eq(&digest)).into()
    }
}

/// A miss on the header never triggers a refresh. Cache failures briefly
/// to bound Parameter Store calls during an outage.
pub(crate) struct SecureParameter<T> {
    parse: fn(&str) -> Option<T>,
    client: aws_sdk_ssm::Client,
    name: String,
    cache: tokio::sync::Mutex<(Instant, Option<T>)>,
}

impl<T: Clone> SecureParameter<T> {
    pub fn new(client: aws_sdk_ssm::Client, name: String, parse: fn(&str) -> Option<T>) -> Self {
        Self {
            parse,
            client,
            name,
            cache: tokio::sync::Mutex::new((Instant::now(), None)),
        }
    }

    async fn read(&self) -> Option<T> {
        let output = self
            .client
            .get_parameter()
            .name(&self.name)
            .with_decryption(true)
            .send()
            .await
            .ok()?;
        let p = output.parameter()?;
        if p.r#type()? != &aws_sdk_ssm::types::ParameterType::SecureString {
            return None;
        }
        (self.parse)(p.value()?)
    }

    pub async fn get(&self) -> Option<T> {
        let mut cache = self.cache.lock().await;
        if Instant::now() >= cache.0 {
            let secrets = tokio::time::timeout(Duration::from_secs(1), self.read())
                .await
                .ok()
                .flatten();
            let seconds = if secrets.is_some() { 60 } else { 5 };
            *cache = (Instant::now() + Duration::from_secs(seconds), secrets);
        }
        cache.1.clone()
    }
}

pub struct Check(SecureParameter<Secrets>);

impl Check {
    pub fn new(client: aws_sdk_ssm::Client, name: String) -> Self {
        Self(SecureParameter::new(client, name, Secrets::parse))
    }

    pub async fn handle(&self, app: &App, event: Value) -> Value {
        if header(&event).is_none() {
            return error(403);
        }
        let Some(secrets) = self.0.get().await else {
            return error(503);
        };
        secrets.handle(app, event).await
    }
}

fn header(event: &Value) -> Option<&str> {
    event["headers"]["x-relay-secret"]
        .as_str()
        .filter(|v| v.len() >= 32)
}

#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "lowercase", deny_unknown_fields)]
enum Request {
    Admit {
        device: Id,
        version: String,
        password: String,
    },
    Recheck {
        entries: Vec<Entry>,
    },
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    account: Id,
    device: Id,
    auth_time: u64,
}

impl Secrets {
    fn request(&self, event: &Value) -> Result<Request, u16> {
        if !header(event).is_some_and(|v| self.accepts(v)) {
            return Err(403);
        }
        if event["requestContext"]["http"]["method"] != "POST" || event["isBase64Encoded"] == true {
            return Err(400);
        }
        let body = event["body"].as_str().ok_or(400u16)?;
        if body.len() > BODY_LIMIT {
            return Err(413);
        }
        let request = serde_json::from_str(body).map_err(|_| 400u16)?;
        if matches!(&request, Request::Recheck {entries} if entries.len() > BATCH_LIMIT) {
            return Err(400);
        }
        Ok(request)
    }

    pub async fn handle(&self, app: &App, event: Value) -> Value {
        let request = self.request(&event);
        drop(event);
        respond(app, request).await
    }
}

fn error(status: u16) -> Value {
    json!({"statusCode":status,"body":""})
}

async fn respond(app: &App, request: Result<Request, u16>) -> Value {
    let request = match request {
        Ok(request) => request,
        Err(status) => return error(status),
    };
    match answer(app, request).await {
        Ok(body) => {
            json!({"statusCode":200,"headers":{"content-type":"application/json","cache-control":"no-store"},"body":body.to_string()})
        }
        Err(_) => error(503),
    }
}

async fn answer(app: &App, request: Request) -> Result<Value, Failure> {
    let (assignment, revision) = Assignment::own(app).await?;
    match request {
        Request::Admit {
            device,
            version,
            password,
        } => {
            if assignment.moved() {
                return Ok(json!({"revision":revision,"grant":null}));
            }
            let result = admission::admit(
                app,
                assignment,
                &password,
                Some(&device.to_string()),
                Some(&version),
            )
            .await;
            drop(password);
            let grant = match result {
                Ok(identity) => Some(
                    json!({"account":identity.account,"auth_time":identity.auth_time,"expiry":identity.exp}),
                ),
                Err(Failure::Refused(_)) => None,
                Err(error) => return Err(error),
            };
            Ok(json!({"revision":revision,"grant":grant}))
        }
        Request::Recheck { entries } => {
            let decisions = recheck(app, assignment, entries).await;
            Ok(
                json!({"revision":revision,"minimum_version":app.config.relay.min_version,"decisions":decisions}),
            )
        }
    }
}

async fn recheck(app: &App, assignment: Assignment, entries: Vec<Entry>) -> Vec<Option<bool>> {
    if assignment.moved() {
        return vec![Some(false); entries.len()];
    }
    let mut decisions = vec![None; entries.len()];
    let now = app.clock.now();
    let mut pending = stream::iter(entries.into_iter().enumerate())
        .map(|(index, entry)| async move {
            let decision = match admission::check_account(
                app,
                assignment,
                entry.account,
                entry.device,
                entry.auth_time,
                now,
            )
            .await
            {
                Ok(()) => Some(true),
                Err(Failure::Refused(_)) => Some(false),
                Err(Failure::Unavailable(_)) => None,
            };
            (index, decision)
        })
        .buffer_unordered(PARALLEL);
    // Keep completed results when a read stalls. The client waits four seconds.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while let Ok(Some((index, decision))) = tokio::time::timeout_at(deadline, pending.next()).await
    {
        decisions[index] = decision;
    }
    decisions
}

#[cfg(test)]
mod tests {
    use super::*;
    use aws_sdk_ssm::config::{Credentials, Region};

    #[test]
    fn authentication_precedes_body_parsing() {
        let current = "a".repeat(32);
        let previous = "b".repeat(32);
        let secrets =
            Secrets::parse(&json!({"current":current,"previous":previous}).to_string()).unwrap();
        let mut event = json!({"requestContext":{"http":{"method":"POST"}},"body":"?"});
        assert!(matches!(secrets.request(&event), Err(403)));
        event["headers"] = json!({"x-relay-secret":"x".repeat(32)});
        assert!(matches!(secrets.request(&event), Err(403)));
        for key in [&current, &previous] {
            event["headers"]["x-relay-secret"] = json!(key);
            assert!(matches!(secrets.request(&event), Err(400)));
        }
        let rotated = Secrets::parse(&json!({"current":current}).to_string()).unwrap();
        assert!(matches!(rotated.request(&event), Err(403)));
        assert!(Secrets::parse(r#"{"current":"short"}"#).is_none());
        event["body"] = json!("x".repeat(BODY_LIMIT + 1));
        assert!(matches!(secrets.request(&event), Err(413)));
        for body in [
            json!({}),
            json!({"op":"other"}),
            json!({"op":"admit","device":"invalid","version":"1","password":"p"}),
            json!({"op":"recheck","entries":[{}]}),
            json!({"op":"recheck","entries":[],"revision":7}),
        ] {
            event["body"] = json!(body.to_string());
            assert!(matches!(secrets.request(&event), Err(400)));
        }
        event["body"] = json!(r#"{"op":"recheck","entries":[]}"#);
        assert!(secrets.request(&event).is_ok());
        event["requestContext"]["http"]["method"] = json!("GET");
        assert!(matches!(secrets.request(&event), Err(400)));
    }

    #[tokio::test]
    async fn only_encrypted_parameters_are_accepted() {
        for kind in ["SecureString", "String"] {
            let parameter = json!({"current":"a".repeat(32)});
            let body = json!({"Parameter":{"Type":kind,"Value":parameter.to_string()}}).to_string();
            let url = crate::testing::endpoint(Some(format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            )));
            let config = aws_sdk_ssm::Config::builder()
                .behavior_version_latest()
                .credentials_provider(Credentials::new("local", "local", None, None, "test"))
                .region(Region::new("eu-north-1"))
                .endpoint_url(url)
                .build();
            let check = Check::new(aws_sdk_ssm::Client::from_conf(config), "check".into());
            assert_eq!(check.0.get().await.is_some(), kind == "SecureString");
        }
    }
}
