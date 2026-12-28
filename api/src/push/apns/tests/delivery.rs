//! Exercise the queue handler with both configured environments and the
//! responses to its two DynamoDB batch reads.
use super::*;
use crate::{App, Config, Keys, Queue, Relay, Storage, queue::Message};
use chord_account_wire::PushEnvironment::{Production, Sandbox};

async fn database(message: Message, environment: &'static str) -> aws_sdk_dynamodb::Client {
    let host = Id::from([3; 16]);
    let event = json!({"Responses":{"inbox":[{
        "pk":{"S":"account"}, "sk":{"S":format!("EVENT#{}",message.event)},
        "state":{"S":"waiting"}, "host":{"S":host.to_string()}, "gen":{"N":"0"},
        "created":{"N":(NOW-120).to_string()}, "expires":{"N":(NOW+86400).to_string()}
    }]}});
    let account = json!({"Responses":{"accounts":[
        {"sk":{"S":"META"}},
        {"sk":{"S":format!("DEVICE#{host}")}},
        {"sk":{"S":format!("DEVICE#{}",message.phone)}, "push":{"M":{
            "address":{"S":DEVICE}, "provider":{"S":"apns"}, "environment":{"S":environment},
            "address_version":{"N":"1"}, "refreshed":{"N":NOW.to_string()}
        }}}
    ]}});
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let config = aws_sdk_dynamodb::Config::builder()
        .behavior_version_latest()
        .region(Region::new("eu-north-1"))
        .credentials_provider(Credentials::new("local", "local", None, None, "test"))
        .endpoint_url(format!("http://{}", listener.local_addr().unwrap()))
        .build();
    tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            let mut request = vec![];
            while !request.ends_with(b"}") {
                if socket.read_buf(&mut request).await.unwrap() == 0 {
                    return;
                }
            }
            let request = String::from_utf8(request).unwrap();
            let body = if request.contains("UpdateItem") {
                "{}".to_owned()
            } else if request.contains("\"inbox\"") {
                event.to_string()
            } else {
                account.to_string()
            };
            let answer = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/x-amz-json-1.0\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            socket.write_all(answer.as_bytes()).await.unwrap();
        }
    });
    aws_sdk_dynamodb::Client::from_conf(config)
}

#[derive(Clone, Default)]
struct Log(Arc<std::sync::Mutex<Vec<u8>>>);

impl std::io::Write for Log {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[tokio::test]
async fn queue_routes_each_environment_preserves_refresh_and_expiry_and_reports_alarms() {
    let mut config = Config::from_lookup(|name| match name {
        "CHORD_ACCOUNT_TABLE" => Some("accounts".into()),
        "CHORD_NOTIFICATIONS_TABLE" => Some("inbox".into()),
        _ => None,
    })
    .unwrap();
    let clock = Clock::fixed(NOW);
    let (client, _, reads) = secrets().await;
    let (mut apns, _) = configure(
        &mut config.notifications.senders,
        |name| match name {
            "CHORD_APNS_SANDBOX_SECRET_ARN" => Some("dev-key".into()),
            "CHORD_APNS_SANDBOX_TOPIC" => Some("example.dev".into()),
            "CHORD_APNS_PRODUCTION_SECRET_ARN" => Some("release-key".into()),
            "CHORD_APNS_PRODUCTION_TOPIC" => Some("example.release".into()),
            _ => None,
        },
        || client.clone(),
        clock.clone(),
    )
    .await
    .unwrap();
    assert_eq!(apns[&Sandbox].origin, "https://api.sandbox.push.apple.com");
    assert_eq!(apns[&Production].origin, "https://api.push.apple.com");
    assert_eq!(apns[&Sandbox].secret, "dev-key");
    assert_eq!(apns[&Production].secret, "release-key");
    let (origin, mut attempts) = apple(vec![
        (410, "Unregistered"),
        (500, "InternalServerError"),
        (400, "DeviceTokenNotForTopic"),
        (400, "BadDeviceToken"),
        (503, "Shutdown"),
        (403, "InvalidProviderToken"),
        (403, "InvalidProviderToken"),
    ])
    .await;
    for sender in apns.values_mut() {
        Arc::get_mut(sender).unwrap().origin = origin.clone();
    }
    let message = Message {
        account: Id::from([1; 16]),
        phone: Id::from([2; 16]),
        event: Id::from([4; 16]),
    };
    let mut app = App {
        db: database(message, "production").await,
        config,
        clock,
        apns,
        fcm: None,
        storage: Storage::Memory(Default::default()),
        relay: Relay::NONE,
        tickets: None,
        keys: Keys::default(),
        queue: Queue::None,
    };
    let batch = json!({"Records":[{"eventSource":"aws:sqs","body":serde_json::to_string(&message).unwrap()}]});
    crate::testing::want_every_line();
    let log = Log::default();
    let writer = log.clone();
    let _guard = tracing::subscriber::set_default(
        tracing_subscriber::fmt()
            .with_env_filter("warn,chord_account_api=trace")
            .with_writer(move || writer.clone())
            .with_ansi(false)
            .finish(),
    );
    for (environment, expected) in [
        ("production", "invalid_argument"),
        ("sandbox", "chord_push_apns_server_error"),
        ("production", "chord_push_refused"),
        ("sandbox", "chord_push_refused"),
        ("production", "chord_push_apns_server_error"),
        ("sandbox", "chord_push_credentials"),
    ] {
        app.db = database(message, environment).await;
        log.0.lock().unwrap().clear();
        assert_eq!(
            crate::handle(&app, batch.clone()).await,
            json!({"batchItemFailures":[]})
        );
        let logged = String::from_utf8(log.0.lock().unwrap().clone()).unwrap();
        assert!(logged.contains(expected), "missing {expected}");
        for sensitive in [
            DEVICE,
            "TESTKEY",
            "TESTTEAM",
            "PRIVATE KEY",
            "bearer ey",
            "expired",
        ] {
            assert!(!logged.contains(sensitive));
        }
        let count = if expected == "chord_push_credentials" {
            2
        } else {
            1
        };
        for _ in 0..count {
            let attempt = attempts.try_recv().unwrap();
            assert_eq!(attempt.expiry, NOW + 780);
            assert_eq!(
                attempt.topic,
                if environment == "production" {
                    "example.release"
                } else {
                    "example.dev"
                }
            );
        }
    }
    assert_eq!(reads.load(Ordering::SeqCst), 3);
}
