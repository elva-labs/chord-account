//! Check service contract. POST JSON to one HTTPS URL with X-Relay-Secret.
//! Requests have an "op" of "admit" or "recheck". Responses are untagged
//! HTTP 200 JSON. Transport errors and all other statuses mean unavailable.
use chord_account_wire::Id;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::time::Duration;

/// Raw CONNECT password, client ID and the value following ?v=.
#[derive(Serialize)]
pub struct Admit<'a> {
    pub device: Id,
    pub version: &'a str,
    pub password: &'a str,
}

/// A denied admission has a null grant. Times are Unix seconds.
#[derive(Deserialize)]
pub struct Admission {
    pub revision: u64,
    #[serde(deserialize_with = "Option::deserialize")]
    pub grant: Option<Identity>,
}
#[derive(Deserialize)]
pub struct Identity {
    pub account: Id,
    pub auth_time: u64,
    pub expiry: u64,
}
#[derive(Clone, Copy, Serialize)]
pub struct Entry {
    pub account: Id,
    pub device: Id,
    pub auth_time: u64,
}
/// Zero to 100 entries. An empty batch tests reachability.
#[derive(Serialize)]
pub struct Recheck<'a> {
    pub entries: &'a [Entry],
}
/// Decisions follow request order. True allows, false denies and null
/// means the service could not determine the answer for that entry.
#[derive(Deserialize)]
pub struct Decisions {
    pub revision: u64,
    pub minimum_version: String,
    pub decisions: Vec<Option<bool>>,
}
#[derive(Serialize)]
#[serde(tag = "op", rename_all = "lowercase")]
enum Request<'a> {
    Admit(Admit<'a>),
    Recheck(Recheck<'a>),
}

pub trait Check: Send + Sync + 'static {
    fn admit(&self, request: Admit<'_>) -> impl Future<Output = Option<Admission>> + Send;
    fn recheck(&self, request: Recheck<'_>) -> impl Future<Output = Option<Decisions>> + Send;
}

pub struct Https {
    admissions: tokio::sync::Semaphore,
    resume: std::sync::Mutex<tokio::time::Instant>,
    client: reqwest::Client,
    url: reqwest::Url,
    secret: reqwest::header::HeaderValue,
}
impl Https {
    pub fn new(url: &str, secret: &str) -> Option<Self> {
        let url = reqwest::Url::parse(url).ok()?;
        if url.scheme() != "https"
            || !url.username().is_empty()
            || url.password().is_some()
            || url.query().is_some()
            || url.fragment().is_some()
            || secret.len() < 32
        {
            return None;
        }
        let mut secret = reqwest::header::HeaderValue::from_str(secret).ok()?;
        secret.set_sensitive(true);
        let client = reqwest::Client::builder()
            .https_only(true)
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(4))
            .build()
            .ok()?;
        Some(Self {
            url,
            admissions: tokio::sync::Semaphore::new(4),
            resume: std::sync::Mutex::new(tokio::time::Instant::now()),
            client,
            secret,
        })
    }
    fn throttled(&self) {
        *self.resume.lock().unwrap() = tokio::time::Instant::now() + Duration::from_secs(1);
    }
    // Leave room for rechecks and the monitor during reconnect bursts.
    fn admission(&self) -> Option<tokio::sync::SemaphorePermit<'_>> {
        if tokio::time::Instant::now() < *self.resume.lock().unwrap() {
            return None;
        }
        self.admissions.try_acquire().ok()
    }
    async fn post<T: DeserializeOwned>(&self, r: Request<'_>) -> Option<T> {
        let mut response = self
            .client
            .post(self.url.clone())
            .header("x-relay-secret", self.secret.clone())
            .json(&r)
            .send()
            .await
            .ok()?;
        if response.status() == 429 {
            self.throttled();
        }
        if response.status() != 200 {
            return None;
        }
        let mut body = Vec::new();
        while let Some(chunk) = response.chunk().await.ok()? {
            if chunk.len() > 16384 - body.len() {
                return None;
            }
            body.extend_from_slice(&chunk)
        }
        serde_json::from_slice(&body).ok()
    }
}
impl Check for Https {
    async fn admit(&self, r: Admit<'_>) -> Option<Admission> {
        let _permit = self.admission()?;
        self.post(Request::Admit(r)).await
    }
    async fn recheck(&self, r: Recheck<'_>) -> Option<Decisions> {
        self.post(Request::Recheck(r)).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};

    #[tokio::test(start_paused = true)]
    async fn admission_pressure_and_throttling_are_temporary() {
        let check = Https::new("https://example.invalid/", &"x".repeat(32)).unwrap();
        let held: Vec<_> = (0..4).map(|_| check.admission().unwrap()).collect();
        assert!(check.admission().is_none());
        drop(held);
        check.throttled();
        assert!(check.admission().is_none());
        tokio::time::advance(Duration::from_secs(1)).await;
        assert!(check.admission().is_some());
    }

    #[test]
    fn check_contract() {
        let cases: Vec<Value> =
            serde_json::from_str(include_str!("../../api/tests/vectors/relay/check.json")).unwrap();
        for case in cases {
            let request = &case["request"];
            let answer = case["answer"].clone();
            let encoded = match request["op"].as_str().unwrap() {
                "admit" => {
                    let response: Admission = serde_json::from_value(answer).unwrap();
                    assert_eq!(
                        response.grant.is_some(),
                        case["answer"]["grant"].is_object()
                    );
                    json!(Request::Admit(Admit {
                        device: serde_json::from_value(request["device"].clone()).unwrap(),
                        version: request["version"].as_str().unwrap(),
                        password: request["password"].as_str().unwrap(),
                    }))
                }
                "recheck" => {
                    let entries: Vec<_> = request["entries"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .map(|entry| Entry {
                            account: serde_json::from_value(entry["account"].clone()).unwrap(),
                            device: serde_json::from_value(entry["device"].clone()).unwrap(),
                            auth_time: entry["auth_time"].as_u64().unwrap(),
                        })
                        .collect();
                    let response: Decisions = serde_json::from_value(answer).unwrap();
                    assert_eq!(response.decisions.len(), entries.len());
                    json!(Request::Recheck(Recheck { entries: &entries }))
                }
                _ => panic!("unknown check"),
            };
            assert_eq!(&encoded, request);
        }
        assert!(serde_json::from_value::<Admission>(json!({"revision":1})).is_err());
        assert!(
            serde_json::from_value::<Admission>(json!({"revision":1,"grant":null}))
                .unwrap()
                .grant
                .is_none()
        );
    }
}
