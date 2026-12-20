//! Sending through FCM against a local stand-in for Google's services: what
//! each is sent, how long the access token is kept, and what each refusal
//! comes to.

use std::collections::{HashMap, VecDeque};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};

use aws_credential_types::Credentials;
use aws_credential_types::provider::SharedCredentialsProvider;
use chord_account_api::Clock;
use chord_account_api::push::{
    PushConfig, PushError, RegistrationToken, Sender, Step, Tokens, http_client, proof,
};
use percent_encoding::percent_decode_str;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

/// 2026-12-20T12:00:00Z.
const NOW: u64 = 1_797_768_000;
const AUDIENCE: &str = "//iam.googleapis.com/projects/1/locations/global/workloadIdentityPools/pool/providers/aws-lambda";
const EXCHANGE: &str = "/v1/token";
const IMPERSONATE: &str = "/v1/projects/-/serviceAccounts/sender@example.com:generateAccessToken";
const SEND: &str = "/v1/projects/project/messages:send";
const DEVICE: &str = "device-registration-token";

#[derive(Debug, Clone)]
struct Received {
    path: String,
    headers: HashMap<String, String>,
    body: Value,
}

struct Answer {
    status: u16,
    headers: String,
    body: Value,
}

#[derive(Default)]
struct State {
    received: Vec<Received>,
    /// FCM's next answers. With none left it accepts the message.
    sends: VecDeque<Answer>,
    /// The other two services' next refusal, by path.
    refusals: HashMap<&'static str, Answer>,
    /// The access tokens given out.
    issued: u32,
}

/// Google's three services at one address.
#[derive(Clone)]
struct Google {
    state: Arc<Mutex<State>>,
    clock: Clock,
    url: String,
}

impl Google {
    fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("a port");
        let google = Self {
            state: Arc::default(),
            clock: Clock::fixed(NOW),
            url: format!("http://{}", listener.local_addr().expect("an address")),
        };
        let server = google.clone();
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                server.serve(stream);
            }
        });
        google
    }

    fn serve(&self, mut stream: TcpStream) {
        let mut reader = BufReader::new(stream.try_clone().expect("a stream"));
        let mut line = String::new();
        reader.read_line(&mut line).expect("a request line");
        let mut words = line.split(' ');
        assert_eq!(words.next(), Some("POST"));
        let path = words.next().expect("a path").to_owned();
        let mut headers = HashMap::new();
        loop {
            let mut line = String::new();
            reader.read_line(&mut line).expect("a header");
            let Some((name, value)) = line.trim_end().split_once(": ") else {
                break;
            };
            headers.insert(name.to_ascii_lowercase(), value.to_owned());
        }
        let length = headers["content-length"].parse().expect("a length");
        let mut body = vec![0; length];
        reader.read_exact(&mut body).expect("the body");
        let body = serde_json::from_slice(&body).expect("a JSON body");

        let answer = self.answer(Received {
            path,
            headers,
            body,
        });
        let body = answer.body.to_string();
        write!(
            stream,
            "HTTP/1.1 {} Answer\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n{}\r\n{body}",
            answer.status,
            body.len(),
            answer.headers,
        )
        .expect("the answer is written");
    }

    fn answer(&self, request: Received) -> Answer {
        let mut state = self.state.lock().unwrap();
        let path = request.path.clone();
        state.received.push(request);
        if let Some(refusal) = state.refusals.remove(path.as_str()) {
            return refusal;
        }
        match path.as_str() {
            EXCHANGE => answer(
                200,
                json!({ "access_token": "federated", "expires_in": 3600 }),
            ),
            IMPERSONATE => {
                state.issued += 1;
                // An hour after the test's start, for each hour it has run.
                let hour = 13 + (self.clock.now() - NOW) / 3600;
                answer(
                    200,
                    json!({
                        "accessToken": format!("access-{}", state.issued),
                        "expireTime": format!("2026-12-20T{hour}:00:00Z"),
                    }),
                )
            }
            SEND => state.sends.pop_front().unwrap_or_else(|| {
                answer(
                    200,
                    json!({ "name": "projects/project/messages/message-id" }),
                )
            }),
            other => panic!("nothing is at {other}"),
        }
    }

    fn fcm_answers(&self, answers: impl IntoIterator<Item = Answer>) {
        self.state.lock().unwrap().sends.extend(answers);
    }

    fn refuse(&self, path: &'static str, refusal: Answer) {
        self.state.lock().unwrap().refusals.insert(path, refusal);
    }

    fn received(&self, path: &str) -> Vec<Received> {
        let state = self.state.lock().unwrap();
        state
            .received
            .iter()
            .filter(|request| request.path == path)
            .cloned()
            .collect()
    }

    fn config(&self) -> PushConfig {
        PushConfig {
            project: "project".into(),
            audience: AUDIENCE.into(),
            service_account: "sender@example.com".into(),
            region: "eu-north-1".into(),
            aws_sts: "https://sts.eu-north-1.amazonaws.com".into(),
            google_sts: self.url.clone(),
            iam_credentials: self.url.clone(),
            fcm: self.url.clone(),
        }
    }

    fn tokens(&self) -> Tokens {
        let credentials = SharedCredentialsProvider::new(Credentials::new(
            "AKID",
            "aws-secret",
            Some("aws-session".into()),
            None,
            "test",
        ));
        Tokens::new(
            self.config(),
            credentials,
            http_client().expect("a client"),
            self.clock.clone(),
        )
    }

    fn sender(&self) -> Sender {
        Sender::new(
            &self.config(),
            self.tokens(),
            http_client().expect("a client"),
            self.clock.clone(),
        )
    }
}

fn answer(status: u16, body: Value) -> Answer {
    Answer {
        status,
        headers: String::new(),
        body,
    }
}

fn later(status: u16, retry_after: Option<&str>) -> Answer {
    Answer {
        headers: retry_after.map_or_else(String::new, |value| format!("retry-after: {value}\r\n")),
        ..answer(status, json!({}))
    }
}

/// A refusal as FCM writes it, with its own code when it gives one.
fn refusal(status: u16, code: &str, fcm: Option<&str>) -> Answer {
    let details: Vec<Value> = fcm
        .map(|code| {
            json!({
                "@type": "type.googleapis.com/google.firebase.fcm.v1.FcmError",
                "errorCode": code,
            })
        })
        .into_iter()
        .collect();
    answer(
        status,
        json!({ "error": {
            "code": status,
            "message": format!("{DEVICE} is refused"),
            "status": code,
            "details": details,
        } }),
    )
}

fn device() -> RegistrationToken {
    RegistrationToken::new(DEVICE.into())
}

fn hmac(key: &[u8], message: &[u8]) -> Vec<u8> {
    let mut block = [0; 64];
    block[..key.len()].copy_from_slice(key);
    let pad = |with: u8| block.map(|byte| byte ^ with);
    let inner = Sha256::new()
        .chain_update(pad(0x36))
        .chain_update(message)
        .finalize();
    Sha256::new()
        .chain_update(pad(0x5c))
        .chain_update(inner)
        .finalize()
        .to_vec()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

#[tokio::test]
async fn the_subject_token_is_a_signed_request_for_the_roles_identity() {
    let google = Google::start();
    google.sender().dry_run(&device(), "id").await.unwrap();

    let exchange = &google.received(EXCHANGE)[0];
    let encoded = exchange.body["subjectToken"].as_str().unwrap();
    assert!(
        encoded
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'%')
    );
    let token: Value =
        serde_json::from_str(&percent_decode_str(encoded).decode_utf8().unwrap()).unwrap();
    assert_eq!(
        token["url"],
        "https://sts.eu-north-1.amazonaws.com?Action=GetCallerIdentity&Version=2011-06-15"
    );
    assert_eq!(token["method"], "POST");
    let mut headers: Vec<(&str, &str)> = token["headers"]
        .as_array()
        .unwrap()
        .iter()
        .map(|header| {
            (
                header["key"].as_str().unwrap(),
                header["value"].as_str().unwrap(),
            )
        })
        .collect();
    headers.sort_unstable();
    let authorization = headers.remove(0);
    assert_eq!(
        headers,
        [
            ("host", "sts.eu-north-1.amazonaws.com"),
            ("x-amz-date", "20261220T120000Z"),
            ("x-amz-security-token", "aws-session"),
            ("x-goog-cloud-target-resource", AUDIENCE),
        ]
    );

    // The signature, worked out here from AWS's description of it.
    let names = "host;x-amz-date;x-amz-security-token;x-goog-cloud-target-resource";
    let lines: String = headers
        .iter()
        .map(|(name, value)| format!("{name}:{value}\n"))
        .collect();
    let canonical = format!(
        "POST\n/\nAction=GetCallerIdentity&Version=2011-06-15\n{lines}\n{names}\n{}",
        hex(&Sha256::digest(b""))
    );
    let scope = "20261220/eu-north-1/sts/aws4_request";
    let to_sign = format!(
        "AWS4-HMAC-SHA256\n20261220T120000Z\n{scope}\n{}",
        hex(&Sha256::digest(canonical))
    );
    let key = scope
        .split('/')
        .fold(b"AWS4aws-secret".to_vec(), |key, part| {
            hmac(&key, part.as_bytes())
        });
    let signature = hex(&hmac(&key, to_sign.as_bytes()));
    assert_eq!(
        authorization,
        (
            "authorization",
            format!(
                "AWS4-HMAC-SHA256 Credential=AKID/{scope}, SignedHeaders={names}, Signature={signature}"
            )
            .as_str()
        )
    );
}

#[tokio::test]
async fn the_exchange_and_the_impersonation_ask_for_what_they_need() {
    let google = Google::start();
    google.sender().dry_run(&device(), "id").await.unwrap();

    let exchange = &google.received(EXCHANGE)[0];
    assert!(!exchange.headers.contains_key("authorization"));
    let mut body = exchange.body.clone();
    body.as_object_mut().unwrap().remove("subjectToken");
    assert_eq!(
        body,
        json!({
            "grantType": "urn:ietf:params:oauth:grant-type:token-exchange",
            "audience": AUDIENCE,
            "scope": "https://www.googleapis.com/auth/cloud-platform",
            "requestedTokenType": "urn:ietf:params:oauth:token-type:access_token",
            "subjectTokenType": "urn:ietf:params:aws:token-type:aws4_request",
        })
    );

    let impersonation = &google.received(IMPERSONATE)[0];
    assert_eq!(impersonation.headers["authorization"], "Bearer federated");
    assert_eq!(
        impersonation.body,
        json!({
            "scope": ["https://www.googleapis.com/auth/firebase.messaging"],
            "lifetime": "3600s",
        })
    );
}

#[tokio::test]
async fn a_message_is_its_id_at_high_priority() {
    let google = Google::start();
    let sender = google.sender();
    sender.dry_run(&device(), "one").await.unwrap();
    sender.send(&device(), "two").await.unwrap();

    let message = |id: &str, validate_only: bool| {
        json!({
            "validate_only": validate_only,
            "message": {
                "token": DEVICE,
                "data": { "id": id },
                "android": { "priority": "HIGH" },
            },
        })
    };
    let sent = google.received(SEND);
    assert_eq!(sent.len(), 2);
    assert_eq!(sent[0].headers["authorization"], "Bearer access-1");
    assert_eq!(sent[0].body, message("one", true));
    assert_eq!(sent[1].body, message("two", false));
}

#[tokio::test]
async fn the_access_token_is_kept_until_near_its_expiry() {
    let google = Google::start();
    let sender = google.sender();
    let bearer = |index: usize| google.received(SEND)[index].headers["authorization"].clone();

    sender.dry_run(&device(), "id").await.unwrap();
    google.clock.advance(3600 - 301);
    sender.dry_run(&device(), "id").await.unwrap();
    assert_eq!(bearer(1), "Bearer access-1");
    assert_eq!(google.received(EXCHANGE).len(), 1);

    google.clock.advance(1);
    sender.dry_run(&device(), "id").await.unwrap();
    assert_eq!(bearer(2), "Bearer access-2");
    assert_eq!(google.received(EXCHANGE).len(), 2);
    assert_eq!(google.received(IMPERSONATE).len(), 2);
}

#[tokio::test]
async fn sends_at_once_share_one_exchange() {
    let google = Google::start();
    let sender = google.sender();
    let to = device();
    let (a, b, c) = tokio::join!(
        sender.dry_run(&to, "a"),
        sender.dry_run(&to, "b"),
        sender.dry_run(&to, "c")
    );
    assert_eq!((a, b, c), (Ok(()), Ok(()), Ok(())));
    assert_eq!(google.received(EXCHANGE).len(), 1);
}

#[tokio::test]
async fn a_refused_access_token_is_renewed_once() {
    let unauthenticated = || refusal(401, "UNAUTHENTICATED", None);
    let google = Google::start();
    let sender = google.sender();

    google.fcm_answers([unauthenticated()]);
    sender.dry_run(&device(), "id").await.unwrap();
    let sent = google.received(SEND);
    assert_eq!(sent.len(), 2);
    assert_eq!(sent[0].headers["authorization"], "Bearer access-1");
    assert_eq!(sent[1].headers["authorization"], "Bearer access-2");

    google.fcm_answers([unauthenticated(), unauthenticated()]);
    assert_eq!(
        sender.dry_run(&device(), "id").await,
        Err(PushError::Refused {
            step: Step::Send,
            status: 401,
            code: Some("UNAUTHENTICATED".into()),
        })
    );
    assert_eq!(google.received(SEND).len(), 4);
}

#[tokio::test]
async fn a_401_about_another_push_service_keeps_the_access_token() {
    let google = Google::start();
    let sender = google.sender();
    google.fcm_answers([refusal(
        401,
        "UNAUTHENTICATED",
        Some("THIRD_PARTY_AUTH_ERROR"),
    )]);
    assert_eq!(
        sender.dry_run(&device(), "id").await,
        Err(PushError::Refused {
            step: Step::Send,
            status: 401,
            code: Some("THIRD_PARTY_AUTH_ERROR".into()),
        })
    );
    assert_eq!(google.received(SEND).len(), 1);

    sender.dry_run(&device(), "id").await.unwrap();
    assert_eq!(
        google.received(SEND)[1].headers["authorization"],
        "Bearer access-1"
    );
    assert_eq!(google.received(EXCHANGE).len(), 1);
}

#[tokio::test]
async fn forgetting_a_refused_token_keeps_the_one_that_replaced_it() {
    let google = Google::start();
    let tokens = google.tokens();
    let refused = tokens.get().await.unwrap();
    tokens.forget(&refused).await;
    let newer = tokens.get().await.unwrap();
    assert!(newer != refused);

    // A second send that was refused with the same token.
    tokens.forget(&refused).await;
    assert!(tokens.get().await.unwrap() == newer);
    assert_eq!(google.received(EXCHANGE).len(), 2);
}

#[tokio::test]
async fn a_wait_is_the_one_google_asks_for() {
    let google = Google::start();
    let sender = google.sender();
    for (status, retry_after, wait) in [
        (429, Some("120"), 120),
        (503, Some("7"), 7),
        (503, Some("Sun, 20 Dec 2026 12:02:00 GMT"), 120),
        // A date that has passed.
        (503, Some("Sun, 20 Dec 2026 11:00:00 GMT"), 0),
        (429, None, 60),
        (503, None, 10),
        (500, None, 10),
        (500, Some("30"), 30),
        (503, Some("soon"), 10),
    ] {
        let before = google.received(SEND).len();
        google.fcm_answers([later(status, retry_after)]);
        assert_eq!(
            sender.send(&device(), "id").await,
            Err(PushError::Later {
                step: Step::Send,
                at: NOW + wait,
            }),
            "{status} {retry_after:?}"
        );
        assert_eq!(google.received(SEND).len(), before + 1);
    }

    // As FCM writes its own failure.
    google.fcm_answers([refusal(500, "INTERNAL", Some("INTERNAL"))]);
    assert_eq!(
        sender.send(&device(), "id").await,
        Err(PushError::Later {
            step: Step::Send,
            at: NOW + 10,
        })
    );

    let google = Google::start();
    google.refuse(EXCHANGE, later(503, Some("30")));
    assert_eq!(
        google.sender().dry_run(&device(), "id").await,
        Err(PushError::Later {
            step: Step::Exchange,
            at: NOW + 30,
        })
    );
}

#[tokio::test]
async fn an_unregistered_token_is_told_from_an_invalid_message() {
    let google = Google::start();
    let sender = google.sender();
    google.fcm_answers([
        refusal(404, "NOT_FOUND", Some("UNREGISTERED")),
        refusal(400, "INVALID_ARGUMENT", Some("INVALID_ARGUMENT")),
        // A project that is not there, which says nothing of the device.
        refusal(404, "NOT_FOUND", None),
        refusal(403, "PERMISSION_DENIED", Some("SENDER_ID_MISMATCH")),
    ]);
    let refused = |status, code: &str| {
        Err(PushError::Refused {
            step: Step::Send,
            status,
            code: Some(code.to_owned()),
        })
    };
    for expected in [
        Err(PushError::Unregistered),
        Err(PushError::InvalidArgument),
        refused(404, "NOT_FOUND"),
        refused(403, "SENDER_ID_MISMATCH"),
    ] {
        assert_eq!(sender.dry_run(&device(), "id").await, expected);
    }
}

#[tokio::test]
async fn a_refusal_before_fcm_names_its_step() {
    let google = Google::start();
    let sender = google.sender();
    google.refuse(
        EXCHANGE,
        answer(
            400,
            json!({ "error": "unauthorized_client", "error_description": "the condition" }),
        ),
    );
    assert_eq!(
        sender.dry_run(&device(), "id").await,
        Err(PushError::Refused {
            step: Step::Exchange,
            status: 400,
            code: Some("unauthorized_client".into()),
        })
    );
    google.refuse(IMPERSONATE, refusal(403, "PERMISSION_DENIED", None));
    assert_eq!(
        sender.dry_run(&device(), "id").await,
        Err(PushError::Refused {
            step: Step::Impersonation,
            status: 403,
            code: Some("PERMISSION_DENIED".into()),
        })
    );
    assert!(google.received(SEND).is_empty());
}

#[tokio::test]
async fn the_proof_delivers_only_when_asked_and_tells_no_secret() {
    let google = Google::start();
    let sender = google.sender();
    let event = json!({ "registration_token": DEVICE });
    assert_eq!(
        proof::prove(&sender, event.clone()).await,
        json!({ "outcome": "accepted", "dry_run": true })
    );
    assert_eq!(
        proof::prove(
            &sender,
            json!({ "registration_token": DEVICE, "id": "secret-id", "deliver": true })
        )
        .await,
        json!({ "outcome": "accepted", "dry_run": false })
    );
    let sent = google.received(SEND);
    assert_eq!(sent[0].body["validate_only"], true);
    assert_eq!(sent[1].body["validate_only"], false);

    google.fcm_answers([refusal(404, "NOT_FOUND", Some("UNREGISTERED"))]);
    assert_eq!(
        proof::prove(&sender, event).await,
        json!({ "outcome": "unregistered", "dry_run": true })
    );
    for event in [
        json!({}),
        json!({ "registration_token": DEVICE, "delivered": true }),
        json!({ "registration_token": DEVICE, "deliver": DEVICE }),
    ] {
        assert_eq!(
            proof::prove(&sender, event).await,
            json!({ "outcome": "bad_event" })
        );
    }
    let shown = format!("{sender:?} {:?}", device());
    for secret in [DEVICE, "access-1", "aws-secret", "aws-session"] {
        assert!(!shown.contains(secret), "{secret} is shown");
    }
}
