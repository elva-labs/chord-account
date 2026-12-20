//! Google's three services at one local address, standing in for the
//! Security Token Service, the IAM Credentials API and FCM. Each test binary
//! that sends uses part of it.

#![allow(dead_code)]

use std::collections::{HashMap, VecDeque};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};

use aws_credential_types::Credentials;
use aws_credential_types::provider::SharedCredentialsProvider;
use aws_smithy_types::date_time::{DateTime, Format};
use chord_account_api::Clock;
use chord_account_api::push::{PushConfig, RegistrationToken, Sender, Tokens, http_client};
use serde_json::{Value, json};

pub const AUDIENCE: &str = "//iam.googleapis.com/projects/1/locations/global/workloadIdentityPools/pool/providers/aws-lambda";
pub const EXCHANGE: &str = "/v1/token";
pub const IMPERSONATE: &str =
    "/v1/projects/-/serviceAccounts/sender@example.com:generateAccessToken";
pub const SEND: &str = "/v1/projects/project/messages:send";
pub const DEVICE: &str = "device-registration-token";

#[derive(Debug, Clone)]
pub struct Received {
    pub path: String,
    pub headers: HashMap<String, String>,
    pub body: Value,
}

pub struct Answer {
    pub status: u16,
    pub headers: String,
    pub body: Value,
}

#[derive(Default)]
pub struct State {
    pub received: Vec<Received>,
    /// FCM's next answers. With none left it accepts the message.
    pub sends: VecDeque<Answer>,
    /// The other two services' next refusal, by path.
    pub refusals: HashMap<&'static str, Answer>,
    /// The access tokens given out.
    pub issued: u32,
    /// What runs when FCM is next sent a message, before it answers.
    pub before_send: Option<Box<dyn FnOnce() + Send>>,
}

/// Google's three services at one address.
#[derive(Clone)]
pub struct Google {
    pub state: Arc<Mutex<State>>,
    pub clock: Clock,
    pub url: String,
}

impl Google {
    /// The services, on a clock that starts at `now`.
    pub fn start(now: u64) -> Self {
        Self::start_on(Clock::fixed(now))
    }

    /// The services, on `clock`, which whoever else holds it moves too.
    pub fn start_on(clock: Clock) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("a port");
        let google = Self {
            state: Arc::default(),
            clock,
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

        if path == SEND {
            let hook = self.state.lock().unwrap().before_send.take();
            if let Some(hook) = hook {
                hook();
            }
        }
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
                // An hour from now.
                let expires = DateTime::from_secs(i64::try_from(self.clock.now() + 3600).unwrap());
                answer(
                    200,
                    json!({
                        "accessToken": format!("access-{}", state.issued),
                        "expireTime": expires.fmt(Format::DateTime).unwrap(),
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

    pub fn fcm_answers(&self, answers: impl IntoIterator<Item = Answer>) {
        self.state.lock().unwrap().sends.extend(answers);
    }

    /// Runs `hook` when FCM is next sent a message, before it answers.
    pub fn before_send(&self, hook: impl FnOnce() + Send + 'static) {
        self.state.lock().unwrap().before_send = Some(Box::new(hook));
    }

    pub fn refuse(&self, path: &'static str, refusal: Answer) {
        self.state.lock().unwrap().refusals.insert(path, refusal);
    }

    pub fn received(&self, path: &str) -> Vec<Received> {
        let state = self.state.lock().unwrap();
        state
            .received
            .iter()
            .filter(|request| request.path == path)
            .cloned()
            .collect()
    }

    pub fn config(&self) -> PushConfig {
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

    pub fn tokens(&self) -> Tokens {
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

    pub fn sender(&self) -> Sender {
        Sender::new(
            &self.config(),
            self.tokens(),
            http_client().expect("a client"),
            self.clock.clone(),
        )
    }
}

pub fn answer(status: u16, body: Value) -> Answer {
    Answer {
        status,
        headers: String::new(),
        body,
    }
}

pub fn later(status: u16, retry_after: Option<&str>) -> Answer {
    Answer {
        headers: retry_after.map_or_else(String::new, |value| format!("retry-after: {value}\r\n")),
        ..answer(status, json!({}))
    }
}

/// A refusal as FCM writes it, with its own code when it gives one.
pub fn refusal(status: u16, code: &str, fcm: Option<&str>) -> Answer {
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

pub fn device() -> RegistrationToken {
    RegistrationToken::new(DEVICE.into())
}
