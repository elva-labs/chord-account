//! Relay-only credentials. Neither the issuer nor the brokers have these keys.
use base64::{Engine, engine::general_purpose::STANDARD};
use chord_account_wire::Id;
use jsonwebtoken::{Algorithm, DecodingKey, EncodingKey, Header, Validation};
use serde::{Deserialize, Serialize};

use crate::http::Claims;
use crate::relay_secret::{self, Cache};

const AUDIENCE: &str = "chord-relay";
const LIFE: u64 = 900;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Keys {
    current: String,
    previous: Option<String>,
}

#[derive(Clone)]
struct SigningKeys {
    current: [u8; 32],
    previous: Option<[u8; 32]>,
}

impl SigningKeys {
    fn parse(value: &str) -> Option<Self> {
        let keys: Keys = serde_json::from_str(value).ok()?;
        let key = |s: String| STANDARD.decode(s).ok()?.try_into().ok();
        Some(Self {
            current: key(keys.current)?,
            previous: match keys.previous {
                Some(s) => Some(key(s)?),
                None => None,
            },
        })
    }

    fn verify(&self, password: &str, now: u64) -> Option<Ticket> {
        let mut validation = Validation::new(Algorithm::HS256);
        validation.set_audience(&[AUDIENCE]);
        validation.validate_exp = false;
        validation.leeway = 0;
        for key in std::iter::once(&self.current).chain(&self.previous) {
            if let Ok(data) = jsonwebtoken::decode::<Ticket>(
                password,
                &DecodingKey::from_secret(key).ok()?,
                &validation,
            ) {
                let t = data.claims;
                return (data.header.kid.is_none()
                    && t.aud == AUDIENCE
                    && t.iat <= now.saturating_add(5)
                    && now < t.exp
                    && t.iat.checked_add(LIFE) == Some(t.exp))
                .then_some(t);
            }
        }
        None
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Ticket {
    aud: String,
    pub sub: Id,
    pub did: Id,
    pub auth_time: u64,
    iat: u64,
    pub exp: u64,
}

enum Source {
    Parameter {
        client: aws_sdk_ssm::Client,
        name: String,
        cache: tokio::sync::Mutex<Cache<SigningKeys>>,
    },
    Fixed(SigningKeys),
}

pub struct Tickets {
    source: Source,
    pub required: bool,
}

impl std::fmt::Debug for Tickets {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Tickets")
            .field("required", &self.required)
            .finish_non_exhaustive()
    }
}

impl Tickets {
    pub fn new(client: aws_sdk_ssm::Client, name: String, required: bool) -> Self {
        Self {
            source: Source::Parameter {
                client,
                name,
                cache: tokio::sync::Mutex::new(Cache::new()),
            },
            required,
        }
    }

    pub fn fixed(value: &str, required: bool) -> Option<Self> {
        Some(Self {
            source: Source::Fixed(SigningKeys::parse(value)?),
            required,
        })
    }

    async fn keys(&self) -> Option<SigningKeys> {
        match &self.source {
            Source::Fixed(keys) => Some(keys.clone()),
            Source::Parameter {
                client,
                name,
                cache,
            } => {
                cache
                    .lock()
                    .await
                    .get(relay_secret::read(client, name, SigningKeys::parse))
                    .await
            }
        }
    }

    pub(crate) async fn issue(&self, claims: &Claims, now: u64) -> Option<String> {
        let ticket = Ticket {
            aud: AUDIENCE.into(),
            sub: claims.sub,
            did: claims.did,
            auth_time: claims.auth_time,
            iat: now,
            exp: now.checked_add(LIFE)?,
        };
        jsonwebtoken::encode(
            &Header::new(Algorithm::HS256),
            &ticket,
            &EncodingKey::from_secret(&self.keys().await?.current).ok()?,
        )
        .ok()
    }

    pub(crate) async fn verify(
        &self,
        password: &str,
        now: u64,
    ) -> Result<Option<Ticket>, crate::admission::Failure> {
        // Reject incompatible headers even during a parameter outage. The
        // verifier always uses the stage keys and HS256.
        if !matches!(jsonwebtoken::decode_header(password), Ok(h) if h.alg == Algorithm::HS256 && h.kid.is_none())
        {
            return Ok(None);
        }
        let keys = self
            .keys()
            .await
            .ok_or(crate::admission::Failure::Unavailable(
                "ticket_key_unavailable",
            ))?;
        Ok(keys.verify(password, now))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use serde_json::json;

    #[tokio::test]
    async fn relay_ticket_rotation_signs_only_with_current() {
        let parameter =
            json!({"current":STANDARD.encode([1;32]),"previous":STANDARD.encode([2;32])});
        let tickets = Tickets::fixed(&parameter.to_string(), true).unwrap();
        let claims = Claims {
            sub: Id::from([1; 16]),
            did: Id::from([2; 16]),
            auth_time: 50,
            client: crate::http::Client::Desktop,
        };
        let password = tickets.issue(&claims, 100).await.unwrap();
        for n in [1, 2] {
            let keys = SigningKeys {
                current: [n; 32],
                previous: None,
            };
            assert_eq!(keys.verify(&password, 100).is_some(), n == 1);
        }
    }

    #[test]
    fn only_dedicated_keys_and_exact_lifetimes_verify() {
        let parameter =
            json!({"current":STANDARD.encode([1;32]),"previous":STANDARD.encode([2;32])});
        let keys = SigningKeys::parse(&parameter.to_string()).unwrap();
        for bad in [
            json!({"current":"bad"}),
            json!({"current":STANDARD.encode([1;31])}),
            json!({"current":parameter["current"],"previous":"?"}),
        ] {
            assert!(SigningKeys::parse(&bad.to_string()).is_none());
        }
        let claims = json!({"aud":AUDIENCE,"sub":Id::from([1;16]),"did":Id::from([2;16]),
            "iat":100,"exp":1000,"auth_time":50});
        let sign = |header: &Header, body: &serde_json::Value, secret: &[u8]| {
            jsonwebtoken::encode(header, body, &EncodingKey::from_secret(secret).unwrap()).unwrap()
        };
        let header = Header::new(Algorithm::HS256);
        for n in 1..=3 {
            let password = sign(&header, &claims, &[n; 32]);
            assert_eq!(keys.verify(&password, 100).is_some(), n <= 2);
            assert_eq!(keys.verify(&password, 95).is_some(), n <= 2);
            assert!(keys.verify(&password, 94).is_none());
            assert_eq!(keys.verify(&password, 999).is_some(), n <= 2);
            assert!(keys.verify(&password, 1000).is_none());
        }
        for (field, bad) in [
            ("aud", json!("chord-account-api")),
            ("aud", json!([AUDIENCE, "chord-account-api"])),
            ("exp", json!(1001)),
            ("exp", json!(999)),
            ("did", json!("bad")),
            ("sub", json!("bad")),
            ("auth_time", json!(null)),
        ] {
            let mut body = claims.clone();
            body[field] = bad;
            assert!(
                keys.verify(&sign(&header, &body, &keys.current), 100)
                    .is_none()
            );
        }
        let jwks: serde_json::Value =
            serde_json::from_str(include_str!("../tests/vectors/relay/jwks.json")).unwrap();
        let modulus = URL_SAFE_NO_PAD
            .decode(jwks["keys"][0]["n"].as_str().unwrap())
            .unwrap();
        let rsa = EncodingKey::from_rsa_der(include_bytes!("../tests/vectors/relay/key.der"));
        let mut named = header.clone();
        named.kid = Some("test-key".into());
        for password in [
            sign(&header, &claims, &modulus),
            sign(&named, &claims, &modulus),
            sign(&named, &claims, &keys.current),
            sign(&Header::new(Algorithm::HS384), &claims, &[1; 48]),
            jsonwebtoken::encode(&Header::new(Algorithm::RS256), &claims, &rsa).unwrap(),
            format!(
                "{}.{}.",
                URL_SAFE_NO_PAD.encode(br#"{"alg":"none"}"#),
                URL_SAFE_NO_PAD.encode(claims.to_string())
            ),
        ] {
            assert!(keys.verify(&password, 100).is_none());
        }
    }
}
