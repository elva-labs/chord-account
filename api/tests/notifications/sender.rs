//! The sender against DynamoDB and a local stand-in for Google: what it
//! drops, what it sends, what it does with each answer, and that nothing it
//! logs or queues holds an id, an address or a token.

use super::*;
use crate::fake_google::{self, EXCHANGE, Google, SEND, later, refusal};

/// The address the phone registered, which only FCM's messages may hold.
const ADDRESS: &str = "phone-registration-token";

/// An account whose phone `PHONE` has registered, with a sender that sends
/// to the stand-in, both on the account's clock.
async fn sending() -> Option<(Account, Google)> {
    let mut account = inbox(&[]).await?;
    let google = Google::start_on(account.app.clock.clone());
    account.app.push = Some(Arc::new(google.sender()));
    account
        .push(PHONE, &address(ADDRESS))
        .await
        .ok::<Value>(200);
    Some((account, google))
}

/// The SQS event of one message, received for the `tries`th time.
fn delivery(body: &str, tries: u64) -> Value {
    json!({ "Records": [{
        "messageId": "message",
        "receiptHandle": "receipt",
        "body": body,
        "attributes": { "ApproximateReceiveCount": tries.to_string() },
        "eventSource": "aws:sqs",
    }] })
}

impl Account {
    /// Creates an event and takes the messages it queued.
    async fn created(&self, id: Id) -> Vec<String> {
        self.create(HOST, id).await.ok::<Notification>(201);
        self.queue.take()
    }

    /// Hands `body` to the sender, and says whether it is to be received
    /// again.
    async fn deliver(&self, body: &str, tries: u64) -> bool {
        let answer = handle(&self.app, delivery(body, tries)).await;
        let failures = answer["batchItemFailures"].as_array().unwrap();
        match failures.as_slice() {
            [] => false,
            [failure] => {
                assert_eq!(failure["itemIdentifier"], "message");
                true
            }
            more => panic!("{more:?}"),
        }
    }

    async fn put_in_table(&self, item: Item) {
        let put = self.app.db.put_item().table_name(&self.app.config.table);
        put.set_item(Some(item)).send().await.unwrap();
    }

    async fn delete_in_table(&self, sk: &str) {
        let key = HashMap::from([
            ("pk".to_owned(), AttributeValue::S(self.pk())),
            ("sk".to_owned(), AttributeValue::S(sk.to_owned())),
        ]);
        let delete = self.app.db.delete_item().table_name(&self.app.config.table);
        delete.set_key(Some(key)).send().await.unwrap();
    }

    /// Sets an attribute of the phone's registration.
    async fn set_push(&self, name: &str, value: AttributeValue) {
        let mut item = self
            .item(&self.pk(), &format!("DEVICE#{}", device(PHONE)))
            .await
            .unwrap();
        let mut push = item["push"].as_m().unwrap().clone();
        push.insert(name.to_owned(), value);
        item.insert("push".to_owned(), AttributeValue::M(push));
        self.put_in_table(item).await;
    }
}

#[tokio::test]
async fn a_message_is_the_events_id_for_the_rest_of_its_time() {
    let Some((account, google)) = sending().await else {
        return;
    };
    let id = event_id(1);
    // One message, for the one phone that registered.
    let queued = account.created(id).await;
    assert_eq!(queued, [account.message(id, PHONE)]);
    assert_eq!(account.inbox_item(&outbox(id)).await, None);

    account.app.clock.advance(MINUTE);
    assert!(!account.deliver(&queued[0], 1).await);
    let sent = google.received(SEND);
    assert_eq!(sent.len(), 1);
    assert_eq!(
        sent[0].body,
        json!({
            "validate_only": false,
            "message": {
                "token": ADDRESS,
                "data": { "id": id.to_string() },
                "android": { "priority": "HIGH", "ttl": "840s" },
            },
        })
    );
    // The event is still the phone's to read.
    assert_eq!(account.state(id).await, NotificationState::Waiting);
}

#[tokio::test]
async fn what_no_longer_stands_is_dropped() {
    let Some((account, google)) = sending().await else {
        return;
    };
    let phone_device = format!("DEVICE#{}", device(PHONE));
    // Seen, resolved, or past its 15 minutes.
    let id = event_id(1);
    let queued = account.created(id).await;
    account.phone_sees(OTHER_PHONE, id).await.ok::<Value>(204);
    assert!(!account.deliver(&queued[0], 1).await);
    let id = event_id(2);
    let queued = account.created(id).await;
    account.resolve(HOST, id).await.ok::<Value>(204);
    assert!(!account.deliver(&queued[0], 1).await);
    let id = event_id(3);
    let queued = account.created(id).await;
    account.app.clock.advance(15 * MINUTE);
    assert!(!account.deliver(&queued[0], 1).await);
    assert!(google.received(SEND).is_empty());

    // The stop switch, whatever its value but 0.
    let id = event_id(4);
    let queued = account.created(id).await;
    account.stop(Some(store_n(2))).await;
    assert!(!account.deliver(&queued[0], 1).await);
    account.stop(None).await;

    // The phone's registration is gone, or is for another Firebase project.
    let id = event_id(5);
    let queued = account.created(id).await;
    account
        .phone(PHONE, "DELETE", REGISTRATION, None)
        .await
        .ok::<Value>(204);
    assert!(!account.deliver(&queued[0], 1).await);
    account
        .push(PHONE, &address(ADDRESS))
        .await
        .ok::<Value>(200);
    let id = event_id(6);
    let queued = account.created(id).await;
    account
        .set_push("environment", AttributeValue::S("production".into()))
        .await;
    assert!(!account.deliver(&queued[0], 1).await);
    account
        .set_push("environment", AttributeValue::S("dev".into()))
        .await;

    // Either device was removed.
    let id = event_id(7);
    let queued = account.created(id).await;
    let mut revoked = HashMap::from([
        ("pk".to_owned(), AttributeValue::S(account.pk())),
        (
            "sk".to_owned(),
            AttributeValue::S(format!("REVOKED#{}", device(PHONE))),
        ),
    ]);
    let now = account.app.clock.now();
    revoked.insert("removed_at".into(), store_n(now));
    revoked.insert("ttl".into(), store_n(now + 31 * DAY));
    account.put_in_table(revoked).await;
    assert!(!account.deliver(&queued[0], 1).await);
    account
        .delete_in_table(&format!("REVOKED#{}", device(PHONE)))
        .await;
    let id = event_id(8);
    let queued = account.created(id).await;
    let host = account
        .item(&account.pk(), &format!("DEVICE#{}", device(HOST)))
        .await
        .unwrap();
    account
        .delete_in_table(&format!("DEVICE#{}", device(HOST)))
        .await;
    assert!(!account.deliver(&queued[0], 1).await);
    account.put_in_table(host).await;

    // The account is gone.
    let id = event_id(9);
    let queued = account.created(id).await;
    let meta = account.item(&account.pk(), "META").await.unwrap();
    account.delete_in_table("META").await;
    assert!(!account.deliver(&queued[0], 1).await);
    account.put_in_table(meta).await;

    assert!(google.received(SEND).is_empty());
    assert!(account.held_push(PHONE).await.is_some());
    assert!(account.item(&account.pk(), &phone_device).await.is_some());

    // What stands is sent.
    let id = event_id(10);
    let queued = account.created(id).await;
    assert!(!account.deliver(&queued[0], 1).await);
    assert_eq!(google.received(SEND).len(), 1);
}

#[tokio::test]
async fn a_registration_not_refreshed_for_270_days_is_removed() {
    let Some((account, google)) = sending().await else {
        return;
    };
    let now = account.app.clock.now();
    account
        .set_push("refreshed", store_n(now - 270 * DAY + 1))
        .await;
    let queued = account.created(event_id(1)).await;
    assert!(!account.deliver(&queued[0], 1).await);
    assert_eq!(google.received(SEND).len(), 1);

    account
        .set_push("refreshed", store_n(now - 270 * DAY))
        .await;
    let queued = account.created(event_id(2)).await;
    assert!(!account.deliver(&queued[0], 1).await);
    assert_eq!(google.received(SEND).len(), 1);
    assert_eq!(account.held_push(PHONE).await, None);
}

#[tokio::test]
async fn what_fcm_answers() {
    let Some((account, google)) = sending().await else {
        return;
    };
    let queued = account.created(event_id(1)).await;
    let body = &queued[0];

    // Tried again no sooner than Retry-After says, with a random part of up
    // to half of the wait added.
    google.fcm_answers([later(429, Some("120"))]);
    assert!(account.deliver(body, 1).await);
    let (receipt, wait) = account.queue.delays().pop().unwrap();
    assert_eq!(receipt, "receipt");
    assert!((120..=180).contains(&wait), "{wait}");
    // Without one, after 10 seconds for a 503, longer each time.
    google.fcm_answers([later(503, None)]);
    assert!(account.deliver(body, 3).await);
    let wait = account.queue.delays().pop().unwrap().1;
    assert!((40..=60).contains(&wait), "{wait}");
    // No answer is tried again in the same way.
    google.fcm_answers([later(500, None)]);
    assert!(account.deliver(body, 1).await);
    let delays = account.queue.delays().len();

    // The fifth try that fails is left for the dead-letter queue.
    google.fcm_answers([later(503, None)]);
    assert!(account.deliver(body, 5).await);
    assert_eq!(account.queue.delays().len(), delays);

    // A wait that would go past the event's 15 minutes drops it.
    account.app.clock.advance(14 * MINUTE);
    google.fcm_answers([later(429, Some("60"))]);
    assert!(!account.deliver(body, 1).await);
    assert_eq!(account.queue.delays().len(), delays);

    // Any other refusal is done, and leaves the registration.
    let queued = account.created(event_id(2)).await;
    for answer in [
        refusal(400, "INVALID_ARGUMENT", Some("INVALID_ARGUMENT")),
        refusal(403, "PERMISSION_DENIED", Some("SENDER_ID_MISMATCH")),
        refusal(404, "NOT_FOUND", None),
    ] {
        google.fcm_answers([answer]);
        assert!(!account.deliver(&queued[0], 1).await);
        assert!(account.held_push(PHONE).await.is_some());
    }

    // An address FCM no longer knows is removed.
    google.fcm_answers([refusal(404, "NOT_FOUND", Some("UNREGISTERED"))]);
    assert!(!account.deliver(&queued[0], 1).await);
    assert_eq!(account.held_push(PHONE).await, None);
}

#[tokio::test]
async fn a_new_address_is_kept_when_the_old_one_is_unregistered() {
    let Some((account, google)) = sending().await else {
        return;
    };
    let queued = account.created(event_id(1)).await;
    // The phone registers another address while the message to the old one
    // is with FCM, which then answers that the old one is not registered.
    let (table, pk) = (account.app.config.table.clone(), account.pk());
    let sk = format!("DEVICE#{}", device(PHONE));
    google.before_send(move || {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            let sdk = aws_config::load_defaults(aws_config::BehaviorVersion::latest()).await;
            aws_sdk_dynamodb::Client::new(&sdk)
                .update_item()
                .table_name(table)
                .key("pk", AttributeValue::S(pk))
                .key("sk", AttributeValue::S(sk))
                .update_expression("SET push.address = :address")
                .expression_attribute_values(":address", AttributeValue::S("another".into()))
                .send()
                .await
                .unwrap();
        });
    });
    google.fcm_answers([refusal(404, "NOT_FOUND", Some("UNREGISTERED"))]);
    assert!(!account.deliver(&queued[0], 1).await);
    let sent = google.received(SEND);
    assert_eq!(sent[0].body["message"]["token"], ADDRESS);
    let held = account.held_push(PHONE).await.unwrap();
    assert_eq!(held["address"], AttributeValue::S("another".into()));
}

/// What the sender's log lines hold, at the level its function logs at.
#[derive(Clone, Default)]
struct Captured(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for Captured {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[tokio::test]
async fn nothing_logged_or_queued_holds_an_id_an_address_or_a_token() {
    let Some((account, google)) = sending().await else {
        return;
    };
    let captured = Captured::default();
    let writer = captured.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::new(
            "warn,chord_account_api=trace",
        ))
        .with_writer(move || writer.clone())
        .with_ansi(false)
        .finish();
    let _guard = tracing::subscriber::set_default(subscriber);

    let (first, second) = (event_id(1), event_id(2));
    let mut queued = account.created(first).await;
    // Every answer, with Google's messages quoting the address.
    google.fcm_answers([
        later(429, None),
        refusal(400, "INVALID_ARGUMENT", Some("INVALID_ARGUMENT")),
        refusal(403, "PERMISSION_DENIED", Some("SENDER_ID_MISMATCH")),
        refusal(401, "UNAUTHENTICATED", Some("THIRD_PARTY_AUTH_ERROR")),
        fake_google::answer(500, json!({ "error": { "message": ADDRESS } })),
    ]);
    for tries in 1..=5 {
        account.deliver(&queued[0], tries).await;
    }
    // A new access token is refused, then given.
    google.clock.advance(3600);
    google.refuse(EXCHANGE, refusal(400, "invalid_grant", None));
    account.deliver(&queued[0], 1).await;
    account.deliver(&queued[0], 1).await;
    google.fcm_answers([refusal(404, "NOT_FOUND", Some("UNREGISTERED"))]);
    account.deliver(&queued[0], 1).await;
    account.deliver("not a message", 1).await;
    // The API and the worker when the queue is down.
    account
        .push(PHONE, &address(ADDRESS))
        .await
        .ok::<Value>(200);
    account.queue.fail(true);
    account.create(HOST, second).await.ok::<Notification>(201);
    account.app.clock.advance(MINUTE);
    chord_account_api::inbox(&account.app, 10).await;
    account.queue.fail(false);
    account.work().await;
    queued.extend(account.queue.take());
    drop(_guard);

    let logged = String::from_utf8(captured.0.lock().unwrap().clone()).unwrap();
    assert!(logged.contains("chord_push"), "{logged}");
    // A refusal of the service itself has the line the alarm counts.
    assert!(logged.contains("chord_push_refused"), "{logged}");
    let secrets = [
        ADDRESS.to_owned(),
        "access-".to_owned(),
        "federated".to_owned(),
        "aws-secret".to_owned(),
        "aws-session".to_owned(),
        account.id.to_string(),
        first.to_string(),
        second.to_string(),
        device(PHONE).to_string(),
        device(HOST).to_string(),
    ];
    for secret in &secrets {
        assert!(!logged.contains(secret.as_str()), "{secret} is in {logged}");
    }
    // A message holds the three ids and nothing else, so a dead letter does
    // too.
    for body in &queued {
        let message: Value = serde_json::from_str(body).unwrap();
        let mut fields: Vec<&String> = message.as_object().unwrap().keys().collect();
        fields.sort_unstable();
        assert_eq!(fields, ["account", "event", "phone"]);
        assert!(!body.contains(ADDRESS) && !body.contains("access-"));
    }
}

fn store_n(value: u64) -> AttributeValue {
    AttributeValue::N(value.to_string())
}
