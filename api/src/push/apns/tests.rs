use super::*;
use aws_sdk_secretsmanager::config::{Credentials, Region};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use p256::ecdsa::{Signature, VerifyingKey, signature::Verifier};
use p256::pkcs8::{EncodePrivateKey, LineEnding};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

const NOW: u64 = 1_800_000_000;
const DEVICE: &str = "0123456789aBcD";

/// A local Secrets Manager that supplies a test-only signing key.
async fn secrets() -> (Client, VerifyingKey) {
    let key = p256::SecretKey::from_slice(&[7; 32]).unwrap();
    let pem = key.to_pkcs8_pem(LineEnding::LF).unwrap();
    let secret = json!({"key_id":"TESTKEY","team_id":"TESTTEAM","p8":pem.as_str()});
    let body = json!({"SecretString":secret.to_string()}).to_string();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let config = aws_sdk_secretsmanager::Config::builder()
        .behavior_version_latest()
        .region(Region::new("eu-north-1"))
        .credentials_provider(Credentials::new("local", "local", None, None, "test"))
        .endpoint_url(format!("http://{}", listener.local_addr().unwrap()))
        .build();
    tokio::spawn(async move {
        let mut recovering = true;
        while let Ok((mut socket, _)) = listener.accept().await {
            let mut request = vec![];
            while !request.ends_with(b"}") {
                if socket.read_buf(&mut request).await.unwrap() == 0 {
                    return;
                }
            }
            let metadata;
            let body = if request
                .windows(b"DescribeSecret".len())
                .any(|w| w == b"DescribeSecret")
            {
                metadata = if request.ends_with(br#""empty"}"#)
                    || (request.ends_with(br#""recover"}"#) && std::mem::take(&mut recovering))
                {
                    "{}".to_owned()
                } else {
                    json!({"VersionIdsToStages":{"version":["AWSCURRENT"]}}).to_string()
                };
                &metadata
            } else {
                &body
            };
            let answer = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/x-amz-json-1.1\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            socket.write_all(answer.as_bytes()).await.unwrap();
        }
    });
    (
        Client::from_conf(config),
        VerifyingKey::from(key.public_key()),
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
async fn the_token_is_shared_for_fifty_minutes() {
    let (client, key) = secrets().await;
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
    let first = sender.authorization().await.unwrap();
    assert!(first.is_sensitive());
    check_token(&first, &key, NOW);
    clock.advance(2999);
    assert!(first == sender.authorization().await.unwrap());
    clock.advance(1);
    check_token(&sender.authorization().await.unwrap(), &key, NOW + 3000);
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
    let (client, key) = secrets().await;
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
        (400, "BadDeviceToken", Err(PushError::InvalidArgument)),
        (
            400,
            "DeviceTokenNotForTopic",
            Err(PushError::InvalidArgument),
        ),
        (400, "BadTopic", refused(400)),
        (403, "InvalidProviderToken", refused(403)),
        (403, "ExpiredProviderToken", refused(403)),
        (403, DEVICE, refused(403)),
        (410, "ExpiredToken", Err(PushError::Unregistered)),
        (410, "Unregistered", Err(PushError::Unregistered)),
        (410, "old", Err(PushError::InvalidArgument)),
        (413, "PayloadTooLarge", refused(413)),
        (429, "TooManyRequests", later(120)),
        (429, "TooManyProviderTokenUpdates", later(60)),
        (500, "InternalServerError", later(900)),
        (503, "Shutdown", later(900)),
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
                    br#"{"aps":{"alert":"A session needs you"},"id":"AQEBAQEBAQEBAQEBAQEBAQ"}"#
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
    let (client, _) = secrets().await;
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
async fn missing_metadata_recovers_once_after_a_minute() {
    let (client, _) = secrets().await;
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
