//! The HTTP API's payload format 2.0, read into a request and written back
//! from a response.

use std::collections::HashMap;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use chord_account_wire::Id;
use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};

use crate::error::{ApiError, Result};

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Event {
    #[serde(default)]
    raw_path: String,
    #[serde(default)]
    headers: HashMap<String, String>,
    #[serde(default)]
    query_string_parameters: Option<HashMap<String, String>>,
    #[serde(default)]
    request_context: Context,
    #[serde(default)]
    body: Option<String>,
    #[serde(default)]
    is_base64_encoded: bool,
}

#[derive(Default, Deserialize)]
struct Context {
    #[serde(default)]
    http: HttpContext,
    #[serde(default)]
    authorizer: Option<Authorizer>,
}

#[derive(Default, Deserialize)]
struct HttpContext {
    #[serde(default)]
    method: String,
}

#[derive(Default, Deserialize)]
struct Authorizer {
    #[serde(default)]
    jwt: Option<Jwt>,
}

#[derive(Default, Deserialize)]
struct Jwt {
    #[serde(default)]
    claims: HashMap<String, Value>,
}

/// The client a token was issued to, which decides what the API refuses it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Client {
    /// `chord-desktop`.
    Desktop,
    /// `chord-remote`, a machine without a browser.
    Remote,
    /// `chord-phone`.
    Phone,
    /// A client the API does not know, or none named.
    Other,
}

impl Client {
    fn from_claim(claim: Option<&Value>) -> Self {
        match claim.and_then(Value::as_str) {
            Some("chord-desktop") => Self::Desktop,
            Some("chord-remote") => Self::Remote,
            Some("chord-phone") => Self::Phone,
            _ => Self::Other,
        }
    }
}

/// The token's claims the API acts on, as the JWT authorizer passed them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Claims {
    /// The account id.
    pub sub: Id,
    /// The device id.
    pub did: Id,
    pub auth_time: u64,
    pub client: Client,
}

pub struct Request {
    pub method: String,
    pub path: String,
    /// Header names in lower case.
    pub headers: HashMap<String, String>,
    pub query: HashMap<String, String>,
    pub body: Vec<u8>,
    claims: HashMap<String, Value>,
}

impl Request {
    /// Reads a request from an HTTP API event.
    pub fn from_event(event: Value) -> std::result::Result<Self, serde_json::Error> {
        let event: Event = serde_json::from_value(event)?;
        let body = match event.body {
            None => Vec::new(),
            Some(body) if event.is_base64_encoded => STANDARD
                .decode(body.as_bytes())
                .map_err(serde::de::Error::custom)?,
            Some(body) => body.into_bytes(),
        };
        Ok(Self {
            method: event.request_context.http.method.to_ascii_uppercase(),
            path: event.raw_path,
            headers: event
                .headers
                .into_iter()
                .map(|(name, value)| (name.to_ascii_lowercase(), value))
                .collect(),
            query: event.query_string_parameters.unwrap_or_default(),
            body,
            claims: event
                .request_context
                .authorizer
                .and_then(|authorizer| authorizer.jwt)
                .map(|jwt| jwt.claims)
                .unwrap_or_default(),
        })
    }

    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.get(name).map(String::as_str)
    }

    /// The claims, or `401 unauthorized` when one is missing or malformed.
    pub fn claims(&self) -> Result<Claims> {
        // Gateway verifies the signature and audience. Relay claims are never API credentials.
        if self
            .claims
            .get("aud")
            .is_some_and(|aud| aud == "chord-relay")
        {
            return Err(ApiError::unauthorized());
        }
        let id = |name: &str| -> Result<Id> {
            match self.claims.get(name) {
                Some(Value::String(text)) => text.parse().map_err(|_| ApiError::unauthorized()),
                _ => Err(ApiError::unauthorized()),
            }
        };
        let auth_time = match self.claims.get("auth_time") {
            Some(Value::String(text)) => text.parse().ok(),
            Some(Value::Number(number)) => number.as_u64(),
            _ => None,
        }
        .ok_or_else(ApiError::unauthorized)?;
        Ok(Claims {
            sub: id("sub")?,
            did: id("did")?,
            auth_time,
            client: Client::from_claim(self.claims.get("client_id")),
        })
    }

    /// The body read as `T`, or `400 bad_request`.
    pub fn json<T: DeserializeOwned>(&self) -> Result<T> {
        serde_json::from_slice(&self.body)
            .map_err(|error| ApiError::bad_request(format!("The body is not valid: {error}")))
    }

    /// The body as JSON, or the type's default when the request has none.
    pub fn json_or_default<T: DeserializeOwned + Default>(&self) -> Result<T> {
        if self.body.iter().all(u8::is_ascii_whitespace) {
            return Ok(T::default());
        }
        self.json()
    }

    pub fn query(&self, name: &str) -> Option<&str> {
        self.query
            .get(name)
            .map(String::as_str)
            .filter(|v| !v.is_empty())
    }

    /// A number in the query, `None` when it is absent, `400` when it is not
    /// a number.
    pub fn query_number(&self, name: &str) -> Result<Option<u64>> {
        self.query(name)
            .map(|value| {
                value
                    .parse()
                    .map_err(|_| ApiError::bad_request(format!("{name} is not a whole number.")))
            })
            .transpose()
    }
}

#[derive(Debug)]
pub struct Response {
    pub status: u16,
    pub body: Option<Value>,
}

impl Response {
    pub fn json(status: u16, body: &impl serde::Serialize) -> Result<Self> {
        let body = serde_json::to_value(body).map_err(ApiError::internal)?;
        Ok(Self {
            status,
            body: Some(body),
        })
    }

    pub fn ok(body: &impl serde::Serialize) -> Result<Self> {
        Self::json(200, body)
    }

    pub fn no_content() -> Self {
        Self {
            status: 204,
            body: None,
        }
    }

    pub fn error(error: &ApiError) -> Self {
        Self {
            status: error.status(),
            body: Some(serde_json::to_value(&error.body).unwrap_or(Value::Null)),
        }
    }

    /// The response as the HTTP API expects it back from the function.
    pub fn into_event(self) -> Value {
        let mut headers = serde_json::Map::new();
        headers.insert("cache-control".into(), "no-store".into());
        let body = match self.body {
            Some(body) => {
                headers.insert("content-type".into(), "application/json".into());
                body.to_string()
            }
            None => String::new(),
        };
        json!({
            "statusCode": self.status,
            "headers": headers,
            "body": body,
            "isBase64Encoded": false,
        })
    }
}

/// Compares two secrets in time that depends on their lengths only.
pub fn same_secret(given: &str, expected: &str) -> bool {
    let (given, expected) = (given.as_bytes(), expected.as_bytes());
    if expected.is_empty() || given.len() != expected.len() {
        return false;
    }
    given
        .iter()
        .zip(expected)
        .fold(0u8, |diff, (a, b)| diff | (a ^ b))
        == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secrets_compare_whole() {
        assert!(same_secret("abc", "abc"));
        assert!(!same_secret("abd", "abc"));
        assert!(!same_secret("ab", "abc"));
        assert!(!same_secret("", ""));
    }

    #[test]
    fn an_event_is_read() {
        let event = json!({
            "rawPath": "/v1/records",
            "headers": {"Chord-Version": "1.0.0"},
            "queryStringParameters": {"kind": "note"},
            "requestContext": {
                "http": {"method": "get"},
                "authorizer": {"jwt": {"claims": {
                    "sub": "AAAAAAAAAAAAAAAAAAAAAA",
                    "did": "AQEBAQEBAQEBAQEBAQEBAQ",
                    "auth_time": "1700000000"
                }}}
            },
            "body": "e30=",
            "isBase64Encoded": true
        });
        let request = Request::from_event(event).unwrap();
        assert_eq!(request.method, "GET");
        assert_eq!(request.header("chord-version"), Some("1.0.0"));
        assert_eq!(request.query("kind"), Some("note"));
        assert_eq!(request.body, b"{}");
        let claims = request.claims().unwrap();
        assert_eq!(claims.auth_time, 1_700_000_000);
        assert_eq!(claims.did, Id::from([1; 16]));
    }

    #[test]
    fn missing_claims_are_unauthorized() {
        let request = Request::from_event(json!({"rawPath": "/v1/account"})).unwrap();
        assert_eq!(request.claims().unwrap_err().status(), 401);
    }
}
