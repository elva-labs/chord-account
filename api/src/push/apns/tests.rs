use super::*;
use aws_sdk_secretsmanager::config::{Credentials, Region};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use p256::ecdsa::{Signature, VerifyingKey, signature::Verifier};
use p256::pkcs8::{EncodePrivateKey, LineEnding};
use std::sync::atomic::{AtomicUsize, Ordering};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

const NOW: u64 = 1_800_000_000;
const DEVICE: &str = "0123456789aBcD";

enum KeyReply {
    Key,
    Error(u16, &'static str),
    Stall,
}

/// A local Secrets Manager that supplies a test-only signing key.
async fn secrets() -> (Client, VerifyingKey, Arc<AtomicUsize>) {
    secrets_with(Vec::new()).await
}

async fn secrets_with(replies: Vec<KeyReply>) -> (Client, VerifyingKey, Arc<AtomicUsize>) {
    let reads = Arc::new(AtomicUsize::new(0));
    let count = reads.clone();
    let key = p256::SecretKey::from_slice(&[7; 32]).unwrap();
    let pem = key.to_pkcs8_pem(LineEnding::LF).unwrap();
    let secret = json!({"key_id":"TESTKEY","team_id":"TESTTEAM","p8":pem.as_str()});
    let body = json!({"SecretString":secret.to_string()}).to_string();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let config = aws_sdk_secretsmanager::Config::builder()
        .behavior_version_latest()
        .retry_config(aws_sdk_secretsmanager::config::retry::RetryConfig::disabled())
        .region(Region::new("eu-north-1"))
        .credentials_provider(Credentials::new("local", "local", None, None, "test"))
        .endpoint_url(format!("http://{}", listener.local_addr().unwrap()))
        .build();
    tokio::spawn(async move {
        let mut recovering = true;
        let mut replies = replies.into_iter();
        let mut stalled = Vec::new();
        while let Ok((mut socket, _)) = listener.accept().await {
            let mut request = vec![];
            while !request.ends_with(b"}") {
                if socket.read_buf(&mut request).await.unwrap() == 0 {
                    return;
                }
            }
            let metadata;
            let mut status = 200;
            let body = if request
                .windows(b"DescribeSecret".len())
                .any(|w| w == b"DescribeSecret")
            {
                metadata = if request.ends_with(br#""recover"}"#) && std::mem::take(&mut recovering)
                {
                    status = 400;
                    json!({"__type":"ResourceNotFoundException"}).to_string()
                } else if request.ends_with(br#""empty"}"#) {
                    "{}".to_owned()
                } else {
                    json!({"VersionIdsToStages":{"version":["AWSCURRENT"]}}).to_string()
                };
                &metadata
            } else {
                count.fetch_add(1, Ordering::SeqCst);
                match replies.next().unwrap_or(KeyReply::Key) {
                    KeyReply::Key => &body,
                    KeyReply::Error(http_status, code) => {
                        status = http_status;
                        metadata = json!({"__type":code}).to_string();
                        &metadata
                    }
                    KeyReply::Stall => {
                        stalled.push(socket);
                        continue;
                    }
                }
            };
            let answer = format!(
                "HTTP/1.1 {status} Test\r\nContent-Type: application/x-amz-json-1.1\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            socket.write_all(answer.as_bytes()).await.unwrap();
        }
    });
    (
        Client::from_conf(config),
        VerifyingKey::from(key.public_key()),
        reads,
    )
}

fn check_token(header: &HeaderValue, key: &VerifyingKey, issued: u64) {
    let jwt = header.to_str().unwrap().strip_prefix("bearer ").unwrap();
    let (signed, sig) = jwt.rsplit_once('.').unwrap();
    let signature = Signature::from_slice(&URL_SAFE_NO_PAD.decode(sig).unwrap()).unwrap();
    key.verify(signed.as_bytes(), &signature).unwrap();
    let (header, claims) = signed.split_once('.').unwrap();
    let decode =
        |part| serde_json::from_slice::<Value>(&URL_SAFE_NO_PAD.decode(part).unwrap()).unwrap();
    assert!(decode(header) == json!({"alg":"ES256","kid":"TESTKEY"}));
    assert!(decode(claims) == json!({"iss":"TESTTEAM","iat":issued}));
}

#[tokio::test]
async fn the_issue_time_is_shared_and_the_token_renews_at_age_fifty_minutes() {
    let (client, key, _) = secrets().await;
    let clock = Clock::fixed(NOW);
    let sender = Sender::new(
        PushEnvironment::Production,
        "example.app".into(),
        "secret".into(),
        client,
        clock.clone(),
    )
    .unwrap();
    assert_eq!(sender.origin, "https://api.push.apple.com");
    let mut session = sender.session.lock().await;
    let first = sender.authorization(&mut session).await.unwrap();
    assert!(first.is_sensitive());
    check_token(&first, &key, NOW);
    clock.advance(1199);
    let sibling = sender.read_token().await.unwrap();
    check_token(&sibling.authorization, &key, NOW);
    clock.advance(1800);
    assert!(first == sender.authorization(&mut session).await.unwrap());
    clock.advance(1);
    check_token(
        &sender.authorization(&mut session).await.unwrap(),
        &key,
        NOW + 2400,
    );
    assert_eq!(format!("{sender:?}"), "apns::Sender(..)");
    for bad in [
        "",
        "not-json",
        r#"{"p8":"sensitive","key_id":"K","team_id":"T"}"#,
    ] {
        assert!(matches!(sign(bad, NOW), Err(PushError::BadKey)));
    }
}

#[tokio::test]
async fn http2_alert_and_answers() {
    let (client, key, _) = secrets().await;
    let mut sender = Sender::new(
        PushEnvironment::Sandbox,
        "example.app".into(),
        "secret".into(),
        client,
        Clock::fixed(NOW),
    )
    .unwrap();
    assert_eq!(sender.origin, "https://api.sandbox.push.apple.com");
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    sender.origin = format!("http://{}", listener.local_addr().unwrap());
    let refused = |status| {
        Err(PushError::Refused {
            step: Step::Apns,
            status,
            code: None,
        })
    };
    let later = |wait| {
        Err(PushError::Later {
            step: Step::Apns,
            at: NOW + wait,
        })
    };
    let cases = [
        (200, "", Ok(())),
        (400, "BadDeviceToken", refused(400)),
        (400, "DeviceTokenNotForTopic", refused(400)),
        (400, "BadTopic", refused(400)),
        (403, "Forbidden", refused(403)),
        (403, DEVICE, refused(403)),
        (410, "ExpiredToken", Err(PushError::Unregistered)),
        (410, "Unregistered", Err(PushError::Unregistered)),
        (410, "old", Err(PushError::InvalidArgument)),
        (413, "PayloadTooLarge", refused(413)),
        (429, "TooManyRequests", later(120)),
        (429, "TooManyProviderTokenUpdates", later(60)),
        (500, "InternalServerError", refused(500)),
        (503, "ServiceUnavailable", refused(503)),
        (307, "redirect", refused(307)),
    ];
    let replies = cases.clone();
    let server = tokio::spawn(async move {
        let (socket, _) = listener.accept().await.unwrap();
        let mut connection = h2::server::handshake(socket).await.unwrap();
        let mut tasks = tokio::task::JoinSet::new();
        for (status, reason, _) in replies {
            let (request, mut respond) = connection.accept().await.unwrap().unwrap();
            tasks.spawn(async move {
                assert_eq!(request.version(), http::Version::HTTP_2);
                assert_eq!(request.method(), "POST");
                assert!(request.uri().path() == format!("/3/device/{DEVICE}"));
                let headers = request.headers();
                check_token(&headers[AUTHORIZATION], &key, NOW);
                assert_eq!(headers["content-type"], "application/json");
                assert_eq!(headers["apns-topic"], "example.app");
                assert_eq!(headers["apns-push-type"], "alert");
                assert_eq!(headers["apns-priority"], "10");
                assert_eq!(headers["apns-expiration"], "1800000900");
                assert_eq!(headers["apns-collapse-id"], "AQEBAQEBAQEBAQEBAQEBAQ");
                assert!(headers.keys().all(|h| matches!(
                    h.as_str(),
                    "authorization"
                        | "content-type"
                        | "content-length"
                        | "accept"
                        | "apns-topic"
                        | "apns-push-type"
                        | "apns-priority"
                        | "apns-expiration"
                        | "apns-collapse-id"
                )));
                let mut stream = request.into_body();
                let mut body = Vec::new();
                while let Some(chunk) = stream.data().await {
                    body.extend_from_slice(&chunk.unwrap());
                }
                assert_eq!(
                    body,
                    br#"{"aps":{"alert":"A session needs you","sound":"default"},"id":"AQEBAQEBAQEBAQEBAQEBAQ"}"#
                );
                let mut response = http::Response::builder().status(status);
                if reason == "TooManyRequests" {
                    response = response.header("retry-after", "120");
                }
                let mut stream = respond
                    .send_response(response.body(()).unwrap(), status == 200)
                    .unwrap();
                if status != 200 {
                    let body = if reason == "old" {
                        json!({"reason":"Unregistered","timestamp":(NOW-1)*1000})
                    } else {
                        json!({"reason":reason})
                    };
                    stream.send_data(body.to_string().into(), true).unwrap();
                }
            });
        }
        while let Some(request) = connection.accept().await {
            assert!(request.is_err());
        }
        tasks.join_all().await;
    });
    for (_, _, expected) in cases {
        let result = sender.send(DEVICE, NOW, Id::from([1; 16]), NOW + 900).await;
        assert_eq!(result, expected);
    }
    drop(sender);
    server.await.unwrap();
}

#[tokio::test]
async fn the_api_only_offers_environments_with_a_current_secret() {
    let (client, _, _) = secrets().await;
    for mask in 0..8 {
        let mut offered = Vec::new();
        if mask & 1 != 0 {
            offered.push(PushSender {
                provider: PushProvider::Fcm,
                environment: PushEnvironment::Dev,
                address_versions: vec![1],
            });
        }
        let lookup = |name: &str| match name {
            "CHORD_APNS_SANDBOX_SECRET_ARN" if mask & 2 != 0 => Some("sandbox".into()),
            "CHORD_APNS_PRODUCTION_SECRET_ARN" => {
                Some(if mask & 4 != 0 { "production" } else { "empty" }.into())
            }
            _ => None,
        };
        let (senders, _) = configure(&mut offered, lookup, || client.clone(), Clock::fixed(NOW))
            .await
            .unwrap();
        assert!(senders.is_empty());
        assert_eq!(offered.len(), (mask as u32).count_ones() as usize);
        for (bit, env) in [
            (2, PushEnvironment::Sandbox),
            (4, PushEnvironment::Production),
        ] {
            assert_eq!(
                offered.iter().any(|s| s.provider == PushProvider::Apns
                    && s.environment == env
                    && s.address_versions == [1]),
                mask & bit != 0
            );
        }
    }
}

#[tokio::test]
async fn failed_metadata_check_recovers_once_after_a_minute() {
    let (client, _, _) = secrets().await;
    let mut offered = Vec::new();
    let (_, mut pending) = configure(
        &mut offered,
        |name| match name {
            "CHORD_APNS_SANDBOX_SECRET_ARN" => Some("recover".into()),
            "CHORD_APNS_PRODUCTION_SECRET_ARN" => Some("production".into()),
            _ => None,
        },
        || client.clone(),
        Clock::fixed(NOW),
    )
    .await
    .unwrap();
    pending.refresh(&mut offered, NOW + 59).await;
    assert_eq!(offered, [capability(PushEnvironment::Production)]);
    pending.refresh(&mut offered, NOW + 60).await;
    assert_eq!(
        offered,
        [
            capability(PushEnvironment::Production),
            capability(PushEnvironment::Sandbox)
        ]
    );
    assert!(!pending.due(NOW + 3600));
}

struct Attempt {
    connection: usize,
    expiry: u64,
    topic: String,
}

type Attempts = tokio::sync::mpsc::UnboundedReceiver<Attempt>;

/// Each reply consumes one request, including requests on reused connections.
/// A zero status holds the stream open without replying.
async fn apple(replies: Vec<(u16, &'static str)>) -> (String, Attempts) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
    let max_connections = replies.len();
    let replies = Arc::new(Mutex::new(replies.into_iter()));
    tokio::spawn(async move {
        for connection in 1..=max_connections {
            let (socket, _) = listener.accept().await.unwrap();
            let tx = tx.clone();
            let replies = replies.clone();
            tokio::spawn(async move {
                let mut h2 = h2::server::handshake(socket).await.unwrap();
                let mut stalled = Vec::new();
                while let Some(Ok((request, mut respond))) = h2.accept().await {
                    let headers = request.headers();
                    tx.send(Attempt {
                        connection,
                        expiry: headers["apns-expiration"]
                            .to_str()
                            .unwrap()
                            .parse()
                            .unwrap(),
                        topic: headers["apns-topic"].to_str().unwrap().to_owned(),
                    })
                    .unwrap();
                    let (status, reason) = replies.lock().await.next().unwrap();
                    if reason == "disconnect" {
                        return;
                    }
                    if status == 0 {
                        stalled.push(respond);
                        continue;
                    }
                    let response = http::Response::builder().status(status).body(()).unwrap();
                    let mut stream = respond.send_response(response, false).unwrap();
                    let body = json!({"reason":reason, "timestamp":(NOW-1)*1000});
                    stream.send_data(body.to_string().into(), true).unwrap();
                }
            });
        }
    });
    (origin, rx)
}

async fn scripted(replies: Vec<(u16, &'static str)>) -> (Sender, Attempts, Arc<AtomicUsize>) {
    scripted_with_keys(replies, Vec::new()).await
}

async fn scripted_with_keys(
    replies: Vec<(u16, &'static str)>,
    keys: Vec<KeyReply>,
) -> (Sender, Attempts, Arc<AtomicUsize>) {
    let (client, _, reads) = secrets_with(keys).await;
    let mut sender = Sender::new(
        PushEnvironment::Production,
        "example.app".into(),
        "secret".into(),
        client,
        Clock::fixed(NOW),
    )
    .unwrap();
    let (origin, attempts) = apple(replies).await;
    sender.origin = origin;
    (sender, attempts, reads)
}

#[tokio::test]
async fn age_renewal_replaces_the_pool_even_on_a_recently_used_connection() {
    let (sender, mut attempts, reads) = scripted(vec![(200, ""); 3]).await;
    for (advance, connection) in [(0, 1), (2999, 1), (1, 2)] {
        sender.clock.advance(advance);
        sender
            .send(DEVICE, NOW, Id::from([1; 16]), sender.clock.now() + 900)
            .await
            .unwrap();
        assert_eq!(attempts.try_recv().unwrap().connection, connection);
    }
    assert_eq!(reads.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn temporary_key_read_errors_leave_the_next_attempt_free_to_retry() {
    for (status, code) in [
        (400, "ThrottlingException"),
        (429, "Throttling"),
        (503, "ServiceUnavailable"),
        (500, "InternalFailure"),
        (500, "InternalServiceError"),
        (400, "ExpiredTokenException"),
        (403, "ExpiredToken"),
        (400, "RequestExpired"),
    ] {
        let (sender, mut attempts, reads) =
            scripted_with_keys(vec![(200, "")], vec![KeyReply::Error(status, code)]).await;
        let send = || sender.send(DEVICE, NOW, Id::from([1; 16]), NOW + 900);
        assert_eq!(
            send().await,
            Err(PushError::Unreachable(Step::ApnsKey)),
            "{code}"
        );
        assert!(attempts.try_recv().is_err());
        send().await.unwrap();
        assert_eq!(reads.load(Ordering::SeqCst), 2);
    }
}

#[tokio::test]
async fn denied_or_unusable_secrets_pause_key_reads_for_twenty_minutes() {
    for code in [
        "AccessDeniedException",
        "ResourceNotFoundException",
        "DecryptionFailure",
        "InvalidRequestException",
    ] {
        let (sender, _attempts, reads) =
            scripted_with_keys(vec![(200, "")], vec![KeyReply::Error(400, code)]).await;
        let send = || sender.send(DEVICE, NOW, Id::from([1; 16]), sender.clock.now() + 900);
        assert_eq!(send().await, Err(PushError::BadKey), "{code}");
        sender.clock.advance(1199);
        assert_eq!(send().await, Err(PushError::BadKey));
        assert_eq!(reads.load(Ordering::SeqCst), 1);
        sender.clock.advance(1);
        send().await.unwrap();
        assert_eq!(reads.load(Ordering::SeqCst), 2);
    }
}

#[tokio::test]
async fn both_initial_and_forced_key_reads_time_out_without_pausing_the_sender() {
    async fn check(after_rejection: bool) {
        let mut keys = Vec::new();
        let mut replies = Vec::new();
        if after_rejection {
            keys.push(KeyReply::Key);
            replies.push((403, "ExpiredProviderToken"));
        }
        keys.push(KeyReply::Stall);
        replies.push((200, ""));
        let (sender, _attempts, reads) = scripted_with_keys(replies, keys).await;
        let send = || sender.send(DEVICE, NOW, Id::from([1; 16]), NOW + 900);
        let start = tokio::time::Instant::now();
        let result = tokio::time::timeout(Duration::from_secs(8), send())
            .await
            .unwrap();
        assert_eq!(result, Err(PushError::Unreachable(Step::ApnsKey)));
        assert!(start.elapsed() >= Duration::from_secs(5));
        send().await.unwrap();
        assert_eq!(
            reads.load(Ordering::SeqCst),
            2 + usize::from(after_rejection)
        );
    }
    tokio::join!(check(false), check(true));
}

#[tokio::test]
async fn rejected_tokens_force_one_key_read_on_a_new_connection_then_back_off() {
    for reason in ["ExpiredProviderToken", "InvalidProviderToken"] {
        let (sender, mut attempts, reads) = scripted(vec![
            (200, ""),
            (403, reason),
            (200, ""),
            (403, reason),
            (200, ""),
        ])
        .await;
        let send = || sender.send(DEVICE, NOW, Id::from([1; 16]), sender.clock.now() + 900);
        send().await.unwrap();
        send().await.unwrap();
        assert_eq!(attempts.try_recv().unwrap().connection, 1);
        assert_eq!(attempts.try_recv().unwrap().connection, 1);
        assert_eq!(attempts.try_recv().unwrap().connection, 2);
        assert_eq!(send().await, Err(PushError::BadKey));
        assert_eq!(send().await, Err(PushError::BadKey));
        assert_eq!(reads.load(Ordering::SeqCst), 2);
        sender.clock.advance(1200);
        send().await.unwrap();
        assert_eq!(reads.load(Ordering::SeqCst), 3);
    }
}

#[tokio::test]
async fn shutdown_replaces_the_pool_without_replaying_the_payload() {
    let (sender, mut attempts, _) = scripted(vec![(503, "Shutdown"), (200, "")]).await;
    assert!(matches!(
        sender.send(DEVICE, NOW, Id::from([1; 16]), NOW + 900).await,
        Err(PushError::Refused { status: 503, .. })
    ));
    assert_eq!(attempts.try_recv().unwrap().connection, 1);
    assert!(attempts.try_recv().is_err());
    sender
        .send(DEVICE, NOW, Id::from([2; 16]), NOW + 900)
        .await
        .unwrap();
    assert_eq!(attempts.try_recv().unwrap().connection, 2);
}

#[tokio::test]
async fn stalled_http2_pool_is_discarded_once_per_message() {
    let (sender, mut attempts, reads) =
        scripted(vec![(200, ""), (0, ""), (0, ""), (200, "")]).await;
    let send = || sender.send(DEVICE, NOW, Id::from([1; 16]), NOW + 1);
    send().await.unwrap();
    assert_eq!(send().await, Err(PushError::Unreachable(Step::Apns)));
    send().await.unwrap();
    for connection in [1, 1, 2, 3] {
        assert_eq!(attempts.try_recv().unwrap().connection, connection);
    }
    assert_eq!(reads.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn a_single_stale_address_does_not_keep_raising_the_alarm() {
    let (sender, _, _) = scripted(vec![]).await;
    let mut session = sender.session.lock().await;
    assert!(session.mismatch_alarm(DEVICE, NOW, NOW));
    assert!(!session.mismatch_alarm(&DEVICE.to_uppercase(), NOW, NOW + 300));
    assert!(session.mismatch_alarm("aa", NOW, NOW + 301));
    assert!(!session.mismatch_alarm("bb", NOW, NOW + 1201));
}

#[tokio::test]
async fn a_timeout_at_expiry_does_not_replay_the_alert() {
    let (sender, mut attempts, _) = scripted(vec![(0, ""), (200, "")]).await;
    let (result, _) = tokio::join!(
        sender.send(DEVICE, NOW, Id::from([1; 16]), NOW + 1),
        async {
            attempts.recv().await.unwrap();
            sender.clock.advance(1);
        }
    );
    assert_eq!(
        result,
        Err(PushError::Later {
            step: Step::Apns,
            at: NOW + 1
        })
    );
    assert!(attempts.try_recv().is_err());
}

#[tokio::test]
async fn a_disconnect_retries_once_on_a_new_connection() {
    let (sender, mut attempts, reads) = scripted(vec![(0, "disconnect"), (200, "")]).await;
    sender
        .send(DEVICE, NOW, Id::from([1; 16]), NOW + 900)
        .await
        .unwrap();
    for connection in [1, 2] {
        assert_eq!(attempts.try_recv().unwrap().connection, connection);
    }
    assert_eq!(reads.load(Ordering::SeqCst), 1);
}

mod delivery;
