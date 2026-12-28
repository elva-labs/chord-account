//! Function URL events against the same table and signing keys as IoT.
use super::*;
use chord_account_api::check::Secrets;

pub(super) async fn select(app: &App, destination: &str) {
    app.db
        .put_item()
        .table_name(&app.config.table)
        .item("pk", AttributeValue::S("RELAY".into()))
        .item("sk", AttributeValue::S("SWITCH".into()))
        .item("destination", AttributeValue::S(destination.into()))
        .item("revision", AttributeValue::N("7".into()))
        .send()
        .await
        .unwrap();
}

async fn post(app: &App, body: &Value, status: u16) -> Value {
    let secret = "s".repeat(32);
    let keys = Secrets::parse(&json!({"current":secret}).to_string()).unwrap();
    let event = json!({"requestContext":{"http":{"method":"POST"}},"headers":{"x-relay-secret":secret},"body":body.to_string(),"isBase64Encoded":false});
    let (log, guard) = Captured::start();
    let response = keys.handle(app, event).await;
    drop(guard);
    let log = log.text();
    for field in [
        Some(secret.as_str()),
        body["password"].as_str(),
        body["device"].as_str(),
        Some(&Id::from([0xa0; 16]).to_string()),
        Some("auth_time"),
    ]
    .into_iter()
    .flatten()
    .filter(|v| !v.is_empty())
    {
        assert!(!log.contains(field), "sensitive check log");
    }
    assert_eq!(response["statusCode"], status);
    if status != 200 {
        assert_eq!(response["body"], "");
        return Value::Null;
    }
    assert_eq!(response["headers"]["cache-control"], "no-store");
    serde_json::from_str(response["body"].as_str().unwrap()).unwrap()
}

pub(super) async fn admission(
    app: &App,
    device: &str,
    version: &str,
    password: &str,
    expected: Option<bool>,
) {
    let body = json!({"op":"admit","device":device,"version":version,"password":password});
    let answer = post(app, &body, if expected.is_none() { 503 } else { 200 }).await;
    if let Some(allowed) = expected {
        assert_eq!(answer["revision"], 7);
        assert_eq!(!answer.get("grant").unwrap().is_null(), allowed);
    }
}

#[tokio::test]
async fn relay_check_contract() {
    let Some(account) =
        relay_account(&[("CHORD_RELAY_OWN_HOST", "link-1.account.example.com")]).await
    else {
        return;
    };
    account.first_machine(device(1)).await;
    let seen = Arc::new(Mutex::new(Vec::new()));
    let intercepted = |fail| {
        let reads = RelayReads {
            seen: seen.clone(),
            fail,
        };
        let db = account.app.db.config().to_builder().interceptor(reads);
        App {
            db: aws_sdk_dynamodb::Client::from_conf(db.build()),
            ..account.app.clone()
        }
    };
    let vectors: Vec<Value> =
        serde_json::from_str(include_str!("../vectors/relay/check.json")).unwrap();
    let admit = &vectors[0]["request"];
    let mixed = &vectors[2]["request"];
    let empty = &vectors[3]["request"];
    let app = intercepted(Some(format!("DEVICE#{}", device(3))));
    let reads = || std::mem::take(&mut *seen.lock().unwrap());
    assert_eq!(post(&app, empty, 200).await["revision"], 0);
    assert_eq!(reads(), ["SWITCH"]);
    select(&account.app, "iot").await;
    assert_eq!(post(&app, admit, 200).await, vectors[1]["answer"]);
    assert_eq!(
        post(&app, mixed, 200).await["decisions"],
        json!([false, false, false])
    );
    assert_eq!(reads(), ["SWITCH", "SWITCH"]);
    select(&account.app, "own").await;
    for (vector, count) in vectors.iter().zip([4, 1, 10, 1]) {
        let start = std::time::Instant::now();
        let response = post(&app, &vector["request"], 200).await;
        eprintln!("check with {count} reads took {:?}", start.elapsed());
        assert_eq!(response, vector["answer"]);
        assert_eq!(reads().len(), count);
    }
    let mut escaped = admit.clone();
    escaped["password"] = json!("\x01".repeat(3000));
    assert_eq!(post(&app, &escaped, 200).await, vectors[1]["answer"]);
    assert_eq!(reads(), ["SWITCH"]);
    let failed = intercepted(Some("SWITCH".into()));
    for request in [admit, mixed, empty] {
        post(&failed, request, 503).await;
        assert_eq!(reads(), ["SWITCH"]);
    }
    post(&intercepted(Some("META".into())), admit, 503).await;
    assert_eq!(reads().len(), 4);
    let revocation = async |ttl: u64| {
        account
            .app
            .db
            .put_item()
            .table_name(&account.app.config.table)
            .item("pk", AttributeValue::S(account.pk()))
            .item("sk", AttributeValue::S(format!("REVOKED#{}", device(1))))
            .item("ttl", AttributeValue::N(ttl.to_string()))
            .send()
            .await
            .unwrap();
    };
    let failed_meta = intercepted(Some("META".into()));
    revocation(NOW + 1).await;
    assert_eq!(
        post(&failed_meta, mixed, 200).await["decisions"],
        json!([false, false, false])
    );
    revocation(NOW - 1).await;
    assert_eq!(
        post(&failed_meta, mixed, 200).await["decisions"],
        json!([null, false, false])
    );
    reads();
    let entries: Vec<_> = (1..=100)
        .map(|n| {
            json!({
                "account":account.id, "device":device(n), "auth_time":NOW-3600
            })
        })
        .collect();
    let mut batch = json!({"op":"recheck","entries":entries});
    let start = std::time::Instant::now();
    let response = post(&app, &batch, 200).await;
    eprintln!("100 entries took {:?}", start.elapsed());
    let mut expected = vec![Some(false); 100];
    expected[0] = Some(true);
    expected[2] = None;
    assert_eq!(response["decisions"], json!(expected));
    let calls = reads();
    assert_eq!(calls.len(), 301);
    assert_eq!(calls.iter().filter(|s| *s == "SWITCH").count(), 1);
    batch["entries"]
        .as_array_mut()
        .unwrap()
        .push(mixed["entries"][0].clone());
    post(&app, &batch, 400).await;
    assert!(reads().is_empty());
    for (name, value) in [("signed_out_at", NOW), ("relay_blocked", 1)] {
        account
            .app
            .db
            .put_item()
            .table_name(&account.app.config.table)
            .item("pk", AttributeValue::S(account.pk()))
            .item("sk", AttributeValue::S("META".into()))
            .item(name, AttributeValue::N(value.to_string()))
            .send()
            .await
            .unwrap();
        for sk in ["DEVICE", "REVOKED"] {
            let failed = intercepted(Some(format!("{sk}#{}", device(1))));
            assert_eq!(
                post(&failed, mixed, 200).await["decisions"],
                json!([false, false, false])
            );
            assert_eq!(post(&failed, admit, 200).await, vectors[1]["answer"]);
        }
    }
    account
        .app
        .db
        .delete_item()
        .table_name(&account.app.config.table)
        .key("pk", AttributeValue::S(account.pk()))
        .key("sk", AttributeValue::S("META".into()))
        .send()
        .await
        .unwrap();
    assert_eq!(post(&app, admit, 200).await, vectors[1]["answer"]);
    assert_eq!(
        post(&app, mixed, 200).await["decisions"],
        json!([false, false, false])
    );
}

pub(super) fn tickets(required: bool) -> Option<Arc<chord_account_api::relay_ticket::Tickets>> {
    let current = base64::engine::general_purpose::STANDARD.encode([7; 32]);
    Some(Arc::new(
        chord_account_api::relay_ticket::Tickets::fixed(
            &json!({"current":current}).to_string(),
            required,
        )
        .unwrap(),
    ))
}

#[tokio::test]
async fn required_tickets_keep_the_own_host_out_of_old_clients_discovery() {
    let own = "link-1.account.example.com";
    let Some(mut account) = relay_account(&[("CHORD_RELAY_OWN_HOST", own)]).await else {
        return;
    };
    account.app.tickets = tickets(true);
    let a = device(1);
    account.first_machine(a).await;
    select(&account.app, "own").await;
    let old = relay(&account, a, "1.2.9").await;
    assert!(!old.body.to_string().contains(own));
    let config: RelayConfig = old.ok(200);
    assert_eq!(config.state, RelayState::UpgradeRequired);
    assert_eq!(config.host, "relay.account.example.com");
    assert_eq!(config.min_chord_version, "1.3.0");
    assert!(config.ticket.is_none());
    let current: RelayConfig = relay(&account, a, "1.3.0").await.ok(200);
    assert_eq!(current.host, own);
    assert!(current.ticket.is_some());
}

#[tokio::test]
async fn relay_tickets_at_both_brokers_and_the_api() {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let Some(mut account) =
        relay_account(&[("CHORD_RELAY_OWN_HOST", "link-1.account.example.com")]).await
    else {
        return;
    };
    let a = device(1);
    account.first_machine(a).await;
    assert!(
        relay(&account, a, VERSION)
            .await
            .body
            .get("ticket")
            .is_none()
    );
    account.app.tickets = tickets(false);
    assert_eq!(relay(&account, device(2), VERSION).await.status, 403);
    assert!(
        relay(&account, a, "1.2.9")
            .await
            .body
            .get("ticket")
            .is_none()
    );
    let mut request = account.event(a, "GET", "/v1/relay", None);
    request["requestContext"]["authorizer"]["jwt"]["claims"]["auth_time"] =
        json!((NOW - 600).to_string());
    let (log, guard) = Captured::start();
    let response = handle(&account.app, request.clone()).await;
    drop(guard);
    assert_eq!(response["headers"]["cache-control"], "no-store");
    let config: RelayConfig = serde_json::from_str(response["body"].as_str().unwrap()).unwrap();
    let ticket = config.ticket.unwrap();
    assert!(!log.text().contains(&ticket));
    let payload = URL_SAFE_NO_PAD
        .decode(ticket.split('.').nth(1).unwrap())
        .unwrap();
    let claims: Value = serde_json::from_slice(&payload).unwrap();
    assert_eq!(
        claims,
        json!({"aud":"chord-relay","sub":account.id,"did":a,"auth_time":NOW-600,"iat":NOW,"exp":NOW+900})
    );
    let mut misuse = request;
    misuse["headers"]["authorization"] = json!(format!("Bearer {ticket}"));
    misuse["requestContext"]["authorizer"]["jwt"]["claims"] = claims;
    assert_eq!(handle(&account.app, misuse).await["statusCode"], 401);
    let access = access_token(account.id, a, |_| {});
    let wrong = access_token(account.id, a, |c| c["aud"] = json!("chord-relay"));
    let event = |password: &str| connect(&a.to_string(), "?v=99.0.0", password);
    for required in [false, true] {
        account.app.tickets = tickets(required);
        for (password, allowed) in [(&ticket, true), (&access, !required), (&wrong, false)] {
            select(&account.app, "iot").await;
            assert_eq!(
                handle(&account.app, event(password)).await["isAuthenticated"],
                allowed
            );
            select(&account.app, "own").await;
            admission(
                &account.app,
                &a.to_string(),
                "99.0.0",
                password,
                Some(allowed),
            )
            .await;
        }
    }
    // Both devices are registered. Only the CONNECT id differs from the grant.
    let other = device(2);
    account.register(other).await;
    admission(
        &account.app,
        &other.to_string(),
        VERSION,
        &ticket,
        Some(false),
    )
    .await;
    select(&account.app, "iot").await;
    assert_eq!(
        handle(
            &account.app,
            connect(&other.to_string(), "?v=1.4.0", &ticket)
        )
        .await["isAuthenticated"],
        false
    );
    select(&account.app, "own").await;
    account.app.keys = Keys::default();
    let admit = json!({"op":"admit","device":a,"version":VERSION,"password":ticket});
    assert_eq!(
        post(&account.app, &admit, 200).await["grant"],
        json!({"account":account.id,"auth_time":NOW-600,"expiry":NOW+900})
    );
    select(&account.app, "iot").await;
    for (advance, left) in [
        (0, Some(900)),
        (300, Some(600)),
        (300, Some(300)),
        (299, Some(300)),
        (1, None),
    ] {
        account.app.clock.advance(advance);
        assert_iot_answer(
            handle(&account.app, event(&ticket)).await,
            account.id,
            a,
            left,
            "original ticket",
        );
    }
    select(&account.app, "own").await;
    assert!(post(&account.app, &admit, 200).await["grant"].is_null());
}

#[tokio::test]
async fn ticket_admission_and_recheck_see_removal_and_sign_out() {
    for removal in [true, false] {
        let Some(mut account) =
            relay_account(&[("CHORD_RELAY_OWN_HOST", "link-1.account.example.com")]).await
        else {
            return;
        };
        let a = device(1);
        account.first_machine(a).await;
        account.app.tickets = tickets(true);
        select(&account.app, "own").await;
        let config: RelayConfig = relay(&account, a, VERSION).await.ok(200);
        let password = config.ticket.unwrap();
        let body =
            json!({"op":"recheck","entries":[{"account":account.id,"device":a,"auth_time":NOW}]});
        for allowed in [true, false] {
            admission(
                &account.app,
                &a.to_string(),
                VERSION,
                &password,
                Some(allowed),
            )
            .await;
            assert_eq!(
                post(&account.app, &body, 200).await["decisions"],
                json!([allowed])
            );
            if allowed {
                let (sk, attr) = if removal {
                    (format!("REVOKED#{a}"), "ttl")
                } else {
                    ("META".into(), "signed_out_at")
                };
                account
                    .app
                    .db
                    .put_item()
                    .table_name(&account.app.config.table)
                    .item("pk", AttributeValue::S(account.pk()))
                    .item("sk", AttributeValue::S(sk))
                    .item(attr, AttributeValue::N((NOW + 1).to_string()))
                    .send()
                    .await
                    .unwrap();
            }
        }
        select(&account.app, "iot").await;
        assert_eq!(
            handle(&account.app, connect(&a.to_string(), "?v=1.4.0", &password)).await["isAuthenticated"],
            false
        );
    }
}

#[tokio::test]
async fn relay_discovery_retries_an_unusable_ticket_parameter() {
    use aws_sdk_ssm::config::{Credentials, Region};
    use chord_account_api::relay_ticket::Tickets;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::time::{Duration, sleep};

    let Some(mut account) =
        relay_account(&[("CHORD_RELAY_OWN_HOST", "link-1.account.example.com")]).await
    else {
        return;
    };
    let a = device(1);
    account.first_machine(a).await;
    select(&account.app, "own").await;
    let access = access_token(account.id, a, |_| {});
    let request = account.event(a, "GET", "/v1/relay", None);
    account.app.tickets = tickets(true);
    let issued: RelayConfig = relay(&account, a, VERSION).await.ok(200);
    let password = issued.ticket.unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let config = aws_sdk_ssm::Config::builder()
        .behavior_version_latest()
        .credentials_provider(Credentials::new("local", "local", None, None, "test"))
        .region(Region::new("eu-north-1"))
        .endpoint_url(format!("http://{}", listener.local_addr().unwrap()))
        .build();
    let client = aws_sdk_ssm::Client::from_conf(config);
    let server = tokio::spawn(async move {
        for kind in ["String", "String", "SecureString"] {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut buf = [0; 4096];
            let mut used = 0;
            while !buf[..used].ends_with(b"}") {
                let n = stream.read(&mut buf[used..]).await.unwrap();
                assert_ne!(n, 0);
                used += n;
            }
            assert!(String::from_utf8_lossy(&buf[..used]).contains(r#""WithDecryption":true"#));
            let value =
                json!({"current": base64::engine::general_purpose::STANDARD.encode([7;32])});
            let body = json!({"Parameter":{"Type":kind,"Value":value.to_string()}}).to_string();
            let reply = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            stream.write_all(reply.as_bytes()).await.unwrap();
        }
    });
    for required in [false, true] {
        account.app.tickets = Some(Arc::new(Tickets::new(
            client.clone(),
            "ticket".into(),
            required,
        )));
        let (log, guard) = Captured::start();
        let response = handle(&account.app, request.clone()).await;
        drop(guard);
        assert_eq!(
            log.text().contains("chord_relay_ticket_fallback"),
            !required
        );
        admission(&account.app, &a.to_string(), VERSION, &password, None).await;
        assert_eq!(response["headers"]["cache-control"], "no-store");
        let body: Value = serde_json::from_str(response["body"].as_str().unwrap()).unwrap();
        assert!(body.get("ticket").is_none());
        if required {
            assert_eq!(response["statusCode"], 503);
            assert_eq!(body["error"], "relay_unavailable");
            assert_eq!(body["retry_after"], 2);
            assert!(body.get("host").is_none());
            assert_eq!(
                handle(&account.app, request.clone()).await["statusCode"],
                503
            );
        } else {
            assert_eq!(response["statusCode"], 200);
            assert_eq!(body["state"], "on");
        }
        admission(
            &account.app,
            &a.to_string(),
            VERSION,
            &access,
            Some(!required),
        )
        .await;
    }
    sleep(Duration::from_secs(2)).await;
    let config: RelayConfig = relay(&account, a, VERSION).await.ok(200);
    server.await.unwrap();
    admission(
        &account.app,
        &a.to_string(),
        VERSION,
        &config.ticket.unwrap(),
        Some(true),
    )
    .await;
}

#[path = "../../../relay/tests/support/mod.rs"]
mod lab;

mod live;

#[tokio::test]
async fn enrolment_and_ticket_rollback_apply_to_discovery_both_admissions_and_recheck() {
    use sha2::{Digest, Sha256};
    let own = "link-1.account.example.com";
    let Some(mut account) = relay_account(&[
        ("CHORD_RELAY_OWN_HOST", own),
        ("CHORD_RELAY_FIRST_TICKET_VERSION", "1.3.0"),
    ])
    .await
    else {
        return;
    };
    let a = device(1);
    account.first_machine(a).await;
    select(&account.app, "own").await;
    let digest = |id: Id| {
        Sha256::digest(id.to_string().as_bytes())
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
    };
    for (owner, required, on_own) in [
        (account.id, true, true),
        (Id::from([0xb0; 16]), true, false),
        (account.id, false, false),
    ] {
        account.app.tickets = tickets(required);
        account
            .app
            .db
            .update_item()
            .table_name(&account.app.config.table)
            .key("pk", AttributeValue::S("RELAY".into()))
            .key("sk", AttributeValue::S("SWITCH".into()))
            .update_expression("SET enrolment = :list")
            .expression_attribute_values(":list", AttributeValue::S(digest(owner)))
            .send()
            .await
            .unwrap();
        let config: RelayConfig = relay(&account, a, VERSION).await.ok(200);
        assert_eq!(config.host == own, on_own);
        let password = config.ticket.unwrap();
        let event = connect(&a.to_string(), "?v=1.4.0", &password);
        iot(
            &account.app,
            event,
            on_own.then_some("the account is assigned to the other relay"),
            "partial rollout",
        )
        .await;
        admission(
            &account.app,
            &a.to_string(),
            VERSION,
            &password,
            Some(on_own),
        )
        .await;
        let batch =
            json!({"op":"recheck","entries":[{"account":account.id,"device":a,"auth_time":NOW}]});
        assert_eq!(
            post(&account.app, &batch, 200).await["decisions"],
            json!([on_own])
        );
        if !on_own {
            let item = account
                .app
                .db
                .get_item()
                .table_name(&account.app.config.table)
                .key("pk", AttributeValue::S(format!("IOT#{}", NOW / 3600)))
                .key("sk", AttributeValue::S(a.to_string()))
                .consistent_read(true)
                .send()
                .await
                .unwrap()
                .item
                .unwrap();
            assert!(item["ownerHash"] == AttributeValue::S(digest(account.id)));
            assert_eq!(item["ttl"], AttributeValue::N((NOW + 1200).to_string()));
        }
    }
}
