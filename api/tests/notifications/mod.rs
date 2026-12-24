//! Push registrations, the inbox and its worker. Each test has an
//! `Account` with a notifications table beside the account table, and a
//! clock that moves only when the test moves it.

use chord_account_wire::{
    CreateNotification, FCM_INSTALLATION_ID, FCM_REGISTRATION_TOKEN, NOTIFICATION_ENVELOPE_BYTES,
    Notification, NotificationPage, NotificationState, NotificationsState, PUSH_ADDRESS_BYTES,
    PushEnvironment, PushProvider, PushRegistered, PushRegistration,
};

use super::*;

mod sender;

const MINUTE: u64 = 60;
const EVENTS: &str = "/v1/notifications";
const REGISTRATION: &str = "/v1/push/registration";
/// Two computers, two phones and the pairings the phones joined in.
const HOST: u8 = 1;
const OTHER_HOST: u8 = 2;
const PHONE: u8 = 3;
const OTHER_PHONE: u8 = 4;

type Item = HashMap<String, AttributeValue>;

/// An account with notifications on, two computers and two phones.
async fn inbox(limits: &[(&str, &str)]) -> Option<Account> {
    let table = format!(
        "chord-api-test-notifications-{}-{}",
        std::process::id(),
        TABLES.fetch_add(1, Ordering::SeqCst)
    );
    let mut vars = vec![
        ("CHORD_NOTIFICATIONS_TABLE", table.as_str()),
        ("CHORD_NOTIFICATIONS_ACCOUNTS", "*"),
        ("CHORD_NOTIFICATIONS_ENVIRONMENT", "dev"),
    ];
    vars.extend_from_slice(limits);
    let account = account(&vars).await?;
    create_table(&account.app.db, &table, "due", ["due_pk", "due"]).await;
    account.first_machine(device(HOST)).await;
    account.register(device(OTHER_HOST)).await;
    for phone in [PHONE, OTHER_PHONE] {
        account
            .pair_phone(device(HOST), device(100 + phone), device(phone))
            .await;
    }
    Some(account)
}

fn event_id(n: u8) -> Id {
    Id::from([n; 16])
}

/// An envelope of the right size and version, told apart by `n`.
fn envelope(n: u8) -> Bytes {
    let mut sealed = vec![n; NOTIFICATION_ENVELOPE_BYTES];
    sealed[0] = 1;
    Bytes::from(sealed)
}

fn creation(id: Id, sealed: Bytes) -> Option<Value> {
    Some(serde_json::to_value(CreateNotification { id, sealed }).unwrap())
}

fn address(address: &str) -> PushRegistration {
    PushRegistration {
        provider: PushProvider::Fcm,
        environment: PushEnvironment::Dev,
        address_version: FCM_REGISTRATION_TOKEN,
        address: address.into(),
    }
}

impl Account {
    /// The same table seen through another app or as another account.
    pub(super) fn seen_as(&self, app: App, id: Id) -> Account {
        Account {
            app,
            bucket: self.bucket.clone(),
            relay: self.relay.clone(),
            queue: self.queue.clone(),
            id,
            aspk: HybridKey::from_seeds([7; 32], [0x17; 32]),
        }
    }

    pub(super) fn with_app(&self, app: App) -> Account {
        self.seen_as(app, self.id)
    }

    /// The event of a computer's request.
    fn host_event(&self, host: u8, path: &str, body: Option<Value>) -> Value {
        self.event(device(host), "POST", path, body)
    }

    async fn create(&self, host: u8, id: Id) -> Answer {
        self.create_with(host, id, envelope(id.as_bytes()[0])).await
    }

    async fn create_with(&self, host: u8, id: Id, sealed: Bytes) -> Answer {
        self.answer(self.host_event(host, EVENTS, creation(id, sealed)))
            .await
    }

    async fn resolve(&self, host: u8, id: Id) -> Answer {
        let path = format!("{EVENTS}/{id}/resolve");
        self.call(device(host), "POST", &path, None).await
    }

    async fn host_sees(&self, host: u8, id: Id) -> Answer {
        let path = format!("{EVENTS}/{id}/seen");
        self.call(device(host), "POST", &path, None).await
    }

    async fn phone(&self, phone: u8, method: &str, path: &str, body: Option<Value>) -> Answer {
        self.call_as("chord-phone", device(phone), method, path, body)
            .await
    }

    async fn phone_sees(&self, phone: u8, id: Id) -> Answer {
        self.phone(phone, "POST", &format!("{EVENTS}/{id}/seen"), None)
            .await
    }

    async fn read(&self, id: Id) -> Answer {
        self.phone(PHONE, "GET", &format!("{EVENTS}/{id}"), None)
            .await
    }

    async fn state(&self, id: Id) -> NotificationState {
        self.read(id).await.ok::<Notification>(200).state
    }

    async fn listed(&self) -> Vec<Id> {
        let page: NotificationPage = self.phone(PHONE, "GET", EVENTS, None).await.ok(200);
        assert_eq!(page.next, None);
        page.notifications.iter().map(|event| event.id).collect()
    }

    async fn push(&self, phone: u8, registration: &PushRegistration) -> Answer {
        let body = serde_json::to_value(registration).unwrap();
        self.phone(phone, "PUT", REGISTRATION, Some(body)).await
    }

    /// The registration in the phone's device item.
    async fn held_push(&self, phone: u8) -> Option<Item> {
        let sk = format!("DEVICE#{}", device(phone));
        let item = self.item(&self.pk(), &sk).await.expect("a device item");
        item.get("push").map(|push| push.as_m().unwrap().clone())
    }

    fn inbox_table(&self) -> &str {
        self.app.config.notifications.table.as_deref().unwrap()
    }

    /// Every item of the account in the notifications table.
    async fn inbox_items(&self) -> Vec<Item> {
        self.app
            .db
            .query()
            .table_name(self.inbox_table())
            .key_condition_expression("pk = :pk")
            .expression_attribute_values(":pk", AttributeValue::S(self.pk()))
            .consistent_read(true)
            .send()
            .await
            .expect("the inbox is read")
            .items
            .unwrap_or_default()
    }

    async fn inbox_keys(&self) -> Vec<String> {
        self.inbox_items()
            .await
            .iter()
            .map(|item| item["sk"].as_s().unwrap().clone())
            .collect()
    }

    async fn inbox_item(&self, sk: &str) -> Option<Item> {
        self.inbox_items()
            .await
            .into_iter()
            .find(|item| item["sk"].as_s().unwrap() == sk)
    }

    /// How many events count towards the day.
    async fn events_counted(&self) -> u64 {
        let count = self.inbox_item("COUNT").await;
        count.map_or(0, |count| number(&count, "day_count").unwrap())
    }

    /// Sets the stop switch, or clears it.
    async fn stop(&self, stopped: Option<AttributeValue>) {
        let key = [("pk", "SENDER"), ("sk", "STOP")]
            .map(|(name, value)| (name.to_owned(), AttributeValue::S(value.into())));
        let (db, table) = (&self.app.db, self.inbox_table());
        match stopped {
            Some(stopped) => {
                let mut item = HashMap::from(key);
                item.insert("stopped".into(), stopped);
                let put = db.put_item().table_name(table).set_item(Some(item));
                put.send().await.expect("the switch is set");
            }
            None => {
                let delete = db.delete_item().table_name(table);
                let delete = delete.set_key(Some(HashMap::from(key)));
                delete.send().await.expect("the switch is cleared");
            }
        }
    }

    /// A run of the inbox worker, as its schedule calls it.
    pub(super) async fn work(&self) -> Value {
        let worked = handle(&self.app, json!({"source": "chord.inbox"})).await;
        assert_eq!(worked["failed"], 0, "{worked}");
        worked
    }

    async fn notifications_state(&self) -> Option<NotificationsState> {
        let account: chord_account_wire::Account =
            self.get(device(HOST), "/v1/account").await.ok(200);
        account.notifications.map(|capability| capability.state)
    }
}

impl Account {
    /// A message's body, as it is queued.
    fn message(&self, event: Id, phone: u8) -> String {
        json!({
            "account": self.id.to_string(),
            "event": event.to_string(),
            "phone": device(phone).to_string(),
        })
        .to_string()
    }
}

fn outbox(id: Id) -> String {
    format!("OUTBOX#{id}")
}

fn stored(id: Id) -> String {
    format!("EVENT#{id}")
}

#[tokio::test]
async fn an_event_from_created_to_resolved() {
    let Some(account) = inbox(&[]).await else {
        return;
    };
    let id = event_id(9);
    account.push(PHONE, &address("a")).await.ok::<Value>(200);
    // With the queue down, the intent to send stays for the inbox worker.
    account.queue.fail(true);
    let created: Notification = account.create(HOST, id).await.ok(201);
    account.queue.fail(false);
    let expected = Notification {
        id,
        host: device(HOST),
        state: NotificationState::Waiting,
        created: NOW,
        expires: NOW + DAY,
        sealed: None,
    };
    assert_eq!(created, expected);
    // The event, its count and the intent to send were written together.
    assert_eq!(
        account.inbox_keys().await,
        ["COUNT".to_owned(), stored(id), outbox(id)]
    );
    let intent = account.inbox_item(&outbox(id)).await.unwrap();
    assert_eq!(number(&intent, "due"), Some(NOW + MINUTE));
    let item = account.inbox_item(&stored(id)).await.unwrap();
    assert_eq!(number(&item, "due"), Some(NOW + DAY));
    // Nothing of it is in the account table, so it is in no feed or history.
    for item in account.items().await {
        assert!(!format!("{item:?}").contains(&id.to_string()), "{item:?}");
    }

    // A phone reads it with its envelope, alone and in the listing.
    let with_envelope = Notification {
        sealed: Some(envelope(9)),
        ..expected.clone()
    };
    assert_eq!(
        account.read(id).await.ok::<Notification>(200),
        with_envelope
    );
    let page: NotificationPage = account.phone(PHONE, "GET", EVENTS, None).await.ok(200);
    assert_eq!(page.notifications, [with_envelope]);

    // Seen on one phone, it has no envelope for any.
    account.phone_sees(PHONE, id).await.ok::<Value>(204);
    let seen = Notification {
        state: NotificationState::Seen,
        ..expected.clone()
    };
    assert_eq!(account.read(id).await.ok::<Notification>(200), seen);
    let item = account.inbox_item(&stored(id)).await.unwrap();
    assert!(!item.contains_key("sealed"));
    account.phone_sees(OTHER_PHONE, id).await.ok::<Value>(204);

    // Resolved by its host, it goes back for nobody.
    account.resolve(HOST, id).await.ok::<Value>(204);
    for _ in 0..2 {
        account.phone_sees(PHONE, id).await.ok::<Value>(204);
        account.host_sees(HOST, id).await.ok::<Value>(204);
        account.resolve(HOST, id).await.ok::<Value>(204);
        assert_eq!(account.state(id).await, NotificationState::Resolved);
    }
}

#[tokio::test]
async fn an_event_created_again() {
    let Some(account) = inbox(&[]).await else {
        return;
    };
    let id = event_id(9);
    let first: Notification = account.create(HOST, id).await.ok(201);
    account.app.clock.advance(5 * MINUTE);

    // The same request again is answered with what is there.
    let again: Notification = account.create(HOST, id).await.ok(201);
    assert_eq!(again, first);
    assert_eq!(account.events_counted().await, 1);
    // Another envelope or host under the id is refused.
    account
        .create_with(HOST, id, envelope(8))
        .await
        .error(400, ErrorCode::BadRequest);
    account
        .create(OTHER_HOST, id)
        .await
        .error(400, ErrorCode::BadRequest);

    // Once it was seen the id and the host decide, and nobody is woken.
    account.host_sees(HOST, id).await.ok::<Value>(204);
    account.work().await;
    assert_eq!(account.inbox_keys().await, ["COUNT".to_owned(), stored(id)]);
    let again: Notification = account.create(HOST, id).await.ok(201);
    assert_eq!(again.state, NotificationState::Seen);
    assert_eq!(again.created, NOW);
    account
        .create(OTHER_HOST, id)
        .await
        .error(400, ErrorCode::BadRequest);
    assert_eq!(account.inbox_keys().await, ["COUNT".to_owned(), stored(id)]);
    assert_eq!(account.events_counted().await, 1);
}

#[tokio::test]
async fn envelopes_of_the_wrong_form() {
    let Some(account) = inbox(&[]).await else {
        return;
    };
    let long = |bytes: usize| {
        let mut sealed = vec![1; bytes];
        sealed[0] = 1;
        sealed
    };
    let mut version = envelope(9).0;
    version[0] = 2;
    for sealed in [
        Vec::new(),
        long(NOTIFICATION_ENVELOPE_BYTES - 1),
        long(NOTIFICATION_ENVELOPE_BYTES + 1),
        version,
    ] {
        account
            .create_with(HOST, event_id(9), Bytes::from(sealed))
            .await
            .error(400, ErrorCode::BadRequest);
    }
    assert!(account.inbox_items().await.is_empty());
}

#[tokio::test]
async fn an_id_resolved_before_it_is_created() {
    let Some(account) = inbox(&[]).await else {
        return;
    };
    let id = event_id(9);
    account.resolve(HOST, id).await.ok::<Value>(204);
    account.resolve(HOST, id).await.ok::<Value>(204);
    // It counts as one event, and there is nothing to send.
    assert_eq!(account.inbox_keys().await, ["COUNT".to_owned(), stored(id)]);
    assert_eq!(account.events_counted().await, 1);

    let late: Notification = account.create(HOST, id).await.ok(201);
    assert_eq!(late.state, NotificationState::Resolved);
    assert_eq!(account.inbox_keys().await, ["COUNT".to_owned(), stored(id)]);
    assert_eq!(
        account.read(id).await.ok::<Notification>(200),
        Notification {
            id,
            host: device(HOST),
            state: NotificationState::Resolved,
            created: NOW,
            expires: NOW + DAY,
            sealed: None,
        }
    );
    // The other ends need an event the account holds.
    for answer in [
        account.phone_sees(PHONE, event_id(8)).await,
        account.host_sees(HOST, event_id(8)).await,
        account.read(event_id(8)).await,
    ] {
        answer.error(404, ErrorCode::NotFound);
    }
}

#[tokio::test]
async fn who_may_call_what() {
    let Some(account) = inbox(&[]).await else {
        return;
    };
    let id = event_id(9);
    let one = format!("{EVENTS}/{id}");
    let (seen, resolve) = (format!("{one}/seen"), format!("{one}/resolve"));
    let computers = ["chord-desktop", "chord-remote"];
    let refused: [(&str, &str, &[&str]); 7] = [
        ("PUT", REGISTRATION, &computers),
        ("DELETE", REGISTRATION, &computers),
        ("GET", EVENTS, &computers),
        ("GET", &one, &computers),
        ("POST", EVENTS, &["chord-phone"]),
        ("POST", &resolve, &["chord-phone"]),
        ("POST", &seen, &[]),
    ];
    for (method, path, clients) in refused {
        for client in clients.iter().chain(&["chord-web", ""]) {
            account
                .call_as(client, device(HOST), method, path, None)
                .await
                .error(403, ErrorCode::ClientNotAllowed);
        }
    }
    assert!(account.inbox_items().await.is_empty());

    // A machine without a screen creates and ends events as a desktop does.
    let remote = device(OTHER_HOST);
    let body = creation(id, envelope(9));
    let created = account.call_as("chord-remote", remote, "POST", EVENTS, body);
    let created: Notification = created.await.ok(201);
    assert_eq!(created.host, remote);
    // Another computer ends nothing of it, whatever its state.
    for _ in 0..2 {
        for answer in [
            account.host_sees(HOST, id).await,
            account.resolve(HOST, id).await,
        ] {
            answer.error(404, ErrorCode::NotFound);
        }
        account
            .call_as("chord-remote", remote, "POST", &seen, None)
            .await
            .ok::<Value>(204);
    }
    assert_eq!(account.state(id).await, NotificationState::Seen);
    account
        .call_as("chord-remote", remote, "POST", &resolve, None)
        .await
        .ok::<Value>(204);
    assert_eq!(account.state(id).await, NotificationState::Resolved);
}

#[tokio::test]
async fn another_accounts_events() {
    let Some(account) = inbox(&[]).await else {
        return;
    };
    let other = account.seen_as(account.app.clone(), Id::from([0xB0; 16]));
    put_meta(&other.app.db, &other.app.config.table, other.id).await;
    // Its devices even have the ids of the first account's.
    other.first_machine(device(HOST)).await;
    other
        .pair_phone(device(HOST), device(120), device(PHONE))
        .await;
    let id = event_id(9);
    account.create(HOST, id).await.ok::<Notification>(201);
    let before = account.inbox_items().await;

    assert!(other.listed().await.is_empty());
    for answer in [
        other.read(id).await,
        other.phone_sees(PHONE, id).await,
        other.host_sees(HOST, id).await,
    ] {
        answer.error(404, ErrorCode::NotFound);
    }
    // Resolving the id, or creating under it, is about its own event alone.
    other.resolve(HOST, id).await.ok::<Value>(204);
    assert_eq!(other.state(id).await, NotificationState::Resolved);
    let late: Notification = other.create_with(HOST, id, envelope(7)).await.ok(201);
    assert_eq!(late.state, NotificationState::Resolved);
    assert_eq!(account.inbox_items().await, before);
    assert_eq!(account.state(id).await, NotificationState::Waiting);

    // So is a registration, and deleting the account.
    other.push(PHONE, &address("theirs")).await.ok::<Value>(200);
    assert_eq!(account.held_push(PHONE).await, None);
    let deleted = other
        .call(device(HOST), "DELETE", "/v1/account", None)
        .await;
    assert_eq!(deleted.status, 204, "{}", deleted.body);
    account.app.clock.advance(URL_DEAD);
    account.sweep().await;
    assert!(other.inbox_items().await.is_empty());
    assert_eq!(account.inbox_items().await, before);
}

#[tokio::test]
async fn the_listing_in_pages() {
    let Some(mut account) = inbox(&[
        ("CHORD_LIMIT_NOTIFICATIONS_PER_MINUTE", "1000"),
        ("CHORD_LIMIT_NOTIFICATIONS_PER_DAY", "1000"),
    ])
    .await
    else {
        return;
    };
    let mut ids: Vec<Id> = (0..203_u8).map(event_id).collect();
    for id in &ids {
        account.create(HOST, *id).await.ok::<Notification>(201);
    }
    ids.sort_by_key(Id::to_string);

    let first: NotificationPage = account.phone(PHONE, "GET", EVENTS, None).await.ok(200);
    let listed: Vec<Id> = first.notifications.iter().map(|event| event.id).collect();
    assert_eq!(listed, ids[..200]);
    assert_eq!(first.next, Some(ids[199]));
    let path = format!("{EVENTS}?after={}", ids[199]);
    let last: NotificationPage = account.phone(PHONE, "GET", &path, None).await.ok(200);
    let listed: Vec<Id> = last.notifications.iter().map(|event| event.id).collect();
    assert_eq!(listed, ids[200..]);
    assert_eq!(last.next, None);

    // A page that meets only events the account no longer holds still leads
    // on, and the event `after` names need not be one it holds.
    account.app.clock.advance(DAY);
    let late = ids[202];
    account.create(HOST, late).await.ok::<Notification>(201);
    account.app.config.read_items = 150;
    let empty: NotificationPage = account.phone(PHONE, "GET", EVENTS, None).await.ok(200);
    assert!(empty.notifications.is_empty());
    let path = format!("{EVENTS}?after={}", empty.next.expect("a next page"));
    let page: NotificationPage = account.phone(PHONE, "GET", &path, None).await.ok(200);
    assert_eq!(page.notifications.len(), 1);
    assert_eq!((page.notifications[0].id, page.next), (late, None));

    account
        .phone(PHONE, "GET", &format!("{EVENTS}?after=no-id"), None)
        .await
        .error(400, ErrorCode::BadRequest);
}

#[tokio::test]
async fn the_limits_on_events() {
    let Some(account) = inbox(&[
        ("CHORD_LIMIT_NOTIFICATIONS_PER_MINUTE", "2"),
        ("CHORD_LIMIT_NOTIFICATIONS_PER_DAY", "3"),
    ])
    .await
    else {
        return;
    };
    let retry_after = |answer: Answer| answer.error(429, ErrorCode::RateLimited).retry_after;
    account.app.clock.advance(10);
    account
        .create(HOST, event_id(1))
        .await
        .ok::<Notification>(201);
    // An ended event put by a resolve counts as a created one, and the count
    // is the account's, whichever machine creates.
    account
        .resolve(OTHER_HOST, event_id(2))
        .await
        .ok::<Value>(204);
    let before = account.inbox_items().await;
    for answer in [
        account.create(OTHER_HOST, event_id(3)).await,
        account.resolve(HOST, event_id(3)).await,
    ] {
        assert_eq!(retry_after(answer), Some(50));
    }
    // What was refused wrote nothing, its count included.
    assert_eq!(account.inbox_items().await, before);

    // An event the account holds is answered and ended past the limit.
    account
        .create(HOST, event_id(1))
        .await
        .ok::<Notification>(201);
    account
        .phone_sees(PHONE, event_id(1))
        .await
        .ok::<Value>(204);
    account.resolve(HOST, event_id(1)).await.ok::<Value>(204);

    // The next minute has room, until the day is full.
    account.app.clock.advance(50);
    account
        .create(HOST, event_id(3))
        .await
        .ok::<Notification>(201);
    let day_ends = (NOW / DAY + 1) * DAY;
    let left = day_ends - account.app.clock.now();
    assert_eq!(
        retry_after(account.create(HOST, event_id(4)).await),
        Some(left)
    );
    account.app.clock.advance(left);
    account
        .create(HOST, event_id(4))
        .await
        .ok::<Notification>(201);
    assert_eq!(account.events_counted().await, 1);
}

#[tokio::test]
async fn an_event_at_its_expiry() {
    let Some(account) = inbox(&[]).await else {
        return;
    };
    let (id, seen) = (event_id(9), event_id(8));
    for id in [id, seen] {
        account.create(HOST, id).await.ok::<Notification>(201);
    }
    account.phone_sees(PHONE, seen).await.ok::<Value>(204);
    account.app.clock.advance(DAY - 1);
    assert_eq!(account.listed().await.len(), 2);

    // It is absent from that second, before anything deletes it.
    account.app.clock.advance(1);
    assert!(account.inbox_item(&stored(id)).await.is_some());
    assert!(account.listed().await.is_empty());
    for answer in [
        account.read(id).await,
        account.phone_sees(PHONE, id).await,
        account.host_sees(HOST, id).await,
    ] {
        answer.error(404, ErrorCode::NotFound);
    }
    // Its id is free again, for either machine.
    let again: Notification = account.create(OTHER_HOST, id).await.ok(201);
    assert_eq!(
        (again.host, again.created, again.state),
        (device(OTHER_HOST), NOW + DAY, NotificationState::Waiting)
    );

    // The worker deletes the event past its expiry and keeps the new one,
    // with its count.
    account.work().await;
    assert_eq!(account.inbox_keys().await, ["COUNT".to_owned(), stored(id)]);
    assert_eq!(account.listed().await, [id]);
}

#[tokio::test]
async fn the_worker_and_what_is_due() {
    let Some(account) = inbox(&[]).await else {
        return;
    };
    let ids = [1, 2, 3, 4].map(event_id);
    account.push(PHONE, &address("a")).await.ok::<Value>(200);
    // The queue is down while they are created, so their intents stay.
    account.queue.fail(true);
    for id in ids {
        account.create(HOST, id).await.ok::<Notification>(201);
    }
    account.queue.fail(false);
    let [waiting, seen, resolved, gone] = ids;
    account.phone_sees(PHONE, seen).await.ok::<Value>(204);
    account.resolve(HOST, resolved).await.ok::<Value>(204);
    let mut key = account.inbox_item(&stored(gone)).await.unwrap();
    key.retain(|name, _| name == "pk" || name == "sk");
    let delete = account.app.db.delete_item();
    let delete = delete.table_name(account.inbox_table());
    delete.set_key(Some(key)).send().await.unwrap();

    // Nothing is due within the minute.
    account.app.clock.advance(MINUTE - 1);
    assert_eq!(account.work().await["visited"], 0);
    // Then the intents of events that ended are dropped, and the one of the
    // event that waits has its messages queued and goes too, so nothing that
    // waits is visited again.
    account.app.clock.advance(1);
    let worked = account.work().await;
    assert_eq!(
        (worked["deleted"].clone(), worked["left"].clone()),
        (json!(4), json!(0)),
        "{worked}"
    );
    let intents = async || {
        let mut keys = account.inbox_keys().await;
        keys.retain(|sk| sk.starts_with("OUTBOX#"));
        keys
    };
    assert!(intents().await.is_empty());
    assert_eq!(account.queue.take(), [account.message(waiting, PHONE)]);
    // The event itself still waits.
    assert_eq!(account.state(waiting).await, NotificationState::Waiting);

    // The count goes when its day has ended, and the events at their expiry.
    let now = account.app.clock.now();
    account.app.clock.advance((NOW / DAY + 1) * DAY - now);
    account.work().await;
    assert_eq!(
        account.inbox_keys().await,
        [waiting, seen, resolved].map(stored)
    );
    let now = account.app.clock.now();
    account.app.clock.advance(NOW + DAY - now);

    // A run stops at its bound and the next goes on.
    let worked = chord_account_api::inbox(&account.app, 2).await;
    assert_eq!(
        (worked["deleted"].clone(), worked["out_of_budget"].clone()),
        (json!(2), json!(true)),
        "{worked}"
    );
    assert_eq!(account.inbox_items().await.len(), 1);
    assert_eq!(account.work().await["deleted"], 1);
    assert!(account.inbox_items().await.is_empty());
    assert_eq!(account.work().await["visited"], 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn one_event_created_many_times_at_once() {
    let Some(account) = inbox(&[]).await else {
        return;
    };
    account.push(PHONE, &address("a")).await.ok::<Value>(200);
    for n in 1..=5 {
        // The same request from one machine makes one event, and every
        // answer is that event, whose messages are queued once.
        let id = event_id(n);
        let same = || account.create(HOST, id);
        let (a, b, c, d) = tokio::join!(same(), same(), same(), same());
        let answers = [a, b, c, d].map(|answer| answer.ok::<Notification>(201));
        assert!(answers.iter().all(|answer| *answer == answers[0]));
        assert_eq!(account.events_counted().await, u64::from(n));
        assert_eq!(account.queue.take(), [account.message(id, PHONE)]);
    }
    // The count and the events stay; the intents went once queued.
    let keys = account.inbox_keys().await;
    assert_eq!(keys.len(), 1 + 5, "{keys:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn two_machines_that_take_one_id_at_once() {
    let Some(account) = inbox(&[]).await else {
        return;
    };
    for n in 1..=8 {
        let id = event_id(n);
        let (a, b) = tokio::join!(account.create(HOST, id), account.create(OTHER_HOST, id));
        let (won, lost, host) = if a.status == 201 {
            (a, b, HOST)
        } else {
            (b, a, OTHER_HOST)
        };
        assert_eq!(won.ok::<Notification>(201).host, device(host));
        lost.error(400, ErrorCode::BadRequest);
        let held: Notification = account.read(id).await.ok(200);
        assert_eq!(held.host, device(host));
        assert_eq!(account.events_counted().await, u64::from(n));
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn two_events_at_once_at_the_limit() {
    let Some(account) = inbox(&[("CHORD_LIMIT_NOTIFICATIONS_PER_MINUTE", "1")]).await else {
        return;
    };
    for n in 0..8 {
        let (one, two) = (event_id(2 * n + 1), event_id(2 * n + 2));
        let (a, b) = tokio::join!(account.create(HOST, one), account.create(OTHER_HOST, two));
        // Neither is left out of the count, so one has the minute's place.
        let mut statuses = [a.status, b.status];
        statuses.sort_unstable();
        assert_eq!(statuses, [201, 429]);
        assert_eq!(account.events_counted().await, u64::from(n) + 1);
        account.app.clock.advance(MINUTE);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_create_and_a_resolve_that_meet() {
    let Some(account) = inbox(&[]).await else {
        return;
    };
    // The resolve lands between the create's read and its write. The create
    // is answered by what is there and wakes nobody.
    let id = event_id(1);
    let resolve = account.host_event(HOST, &format!("{EVENTS}/{id}/resolve"), None);
    let (app, status) = account.with_between(resolve);
    let created: Notification = account.with_app(app).create(HOST, id).await.ok(201);
    assert_eq!(status.load(Ordering::SeqCst), 204);
    assert_eq!(created.state, NotificationState::Resolved);
    assert!(account.inbox_item(&outbox(id)).await.is_none());
    assert_eq!(account.events_counted().await, 1);

    // The create lands between the resolve's read and its write. The
    // resolve then ends the event.
    let id = event_id(2);
    let create = account.host_event(HOST, EVENTS, creation(id, envelope(2)));
    let (app, status) = account.with_between(create);
    account
        .with_app(app)
        .resolve(HOST, id)
        .await
        .ok::<Value>(204);
    assert_eq!(status.load(Ordering::SeqCst), 201);
    assert_eq!(account.state(id).await, NotificationState::Resolved);
    assert_eq!(account.events_counted().await, 2);
}

#[tokio::test(flavor = "multi_thread")]
async fn ends_that_meet() {
    let Some(account) = inbox(&[]).await else {
        return;
    };
    // A phone has read the event as waiting when its host resolves it. The
    // phone's write does not bring it back to seen.
    let id = event_id(1);
    account.create(HOST, id).await.ok::<Notification>(201);
    let resolve = account.host_event(HOST, &format!("{EVENTS}/{id}/resolve"), None);
    let (app, status) = account.with_between(resolve);
    account
        .with_app(app)
        .phone_sees(PHONE, id)
        .await
        .ok::<Value>(204);
    assert_eq!(status.load(Ordering::SeqCst), 204);
    assert_eq!(account.state(id).await, NotificationState::Resolved);

    for n in 2..=8 {
        let id = event_id(n);
        account.create(HOST, id).await.ok::<Notification>(201);
        let (a, b, c) = tokio::join!(
            account.phone_sees(PHONE, id),
            account.phone_sees(OTHER_PHONE, id),
            account.resolve(HOST, id),
        );
        for answer in [a, b, c] {
            answer.ok::<Value>(204);
        }
        assert_eq!(account.state(id).await, NotificationState::Resolved);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_host_removed_while_it_creates() {
    let Some(account) = inbox(&[]).await else {
        return;
    };
    let remove = account.event(
        device(HOST),
        "DELETE",
        &format!("/v1/devices/{}", device(OTHER_HOST)),
        None,
    );
    let (app, status) = account.with_between(remove);
    let refused = account.with_app(app).create(OTHER_HOST, event_id(9)).await;
    assert_eq!(status.load(Ordering::SeqCst), 204);
    refused.error(401, ErrorCode::DeviceRevoked);
    // The check of the host's device failed the whole transaction: there is
    // no event, no count and no intent to send.
    assert!(account.inbox_items().await.is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_phone_removed_while_it_marks_an_event_seen() {
    let Some(account) = inbox(&[]).await else {
        return;
    };
    let id = event_id(9);
    account.create(HOST, id).await.ok::<Notification>(201);
    let remove = account.event(
        device(HOST),
        "DELETE",
        &format!("/v1/devices/{}", device(OTHER_PHONE)),
        None,
    );
    let (app, status) = account.with_between(remove);
    let refused = account.with_app(app).phone_sees(OTHER_PHONE, id).await;
    assert_eq!(status.load(Ordering::SeqCst), 204);
    refused.error(401, ErrorCode::DeviceRevoked);
    assert_eq!(account.state(id).await, NotificationState::Waiting);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_reset_while_an_event_is_created() {
    let Some(account) = inbox(&[]).await else {
        return;
    };
    let reset = account.event(device(HOST), "POST", "/v1/account/reset", None);
    let (app, status) = account.with_between(reset);
    let refused = account.with_app(app).create(HOST, event_id(9)).await;
    assert_eq!(status.load(Ordering::SeqCst), 204);
    assert!(
        (401..=403).contains(&refused.status),
        "{} {}",
        refused.status,
        refused.body
    );
    assert!(account.inbox_items().await.is_empty());
}

#[tokio::test]
async fn a_removed_hosts_events() {
    let Some(account) = inbox(&[]).await else {
        return;
    };
    let (kept, gone, ended) = (event_id(1), event_id(2), event_id(3));
    account.create(HOST, kept).await.ok::<Notification>(201);
    for id in [gone, ended] {
        account.create(OTHER_HOST, id).await.ok::<Notification>(201);
    }
    let path = format!("/v1/devices/{}", device(OTHER_HOST));
    account
        .call(device(HOST), "DELETE", &path, None)
        .await
        .ok::<Value>(204);

    // Its events are absent at once, and it can create and end nothing.
    assert_eq!(account.listed().await, [kept]);
    for answer in [
        account.read(gone).await,
        account.phone_sees(PHONE, gone).await,
        account.host_sees(HOST, gone).await,
    ] {
        answer.error(404, ErrorCode::NotFound);
    }
    for answer in [
        account.create(OTHER_HOST, event_id(4)).await,
        account.resolve(OTHER_HOST, gone).await,
    ] {
        answer.error(401, ErrorCode::DeviceRevoked);
    }
    // To another machine the id is one the account does not hold.
    account.resolve(HOST, ended).await.ok::<Value>(204);
    let held: Notification = account.read(ended).await.ok(200);
    assert_eq!(
        (held.host, held.state),
        (device(HOST), NotificationState::Resolved)
    );
    // What is left of them goes at their expiry.
    account.app.clock.advance(DAY);
    account.work().await;
    assert!(account.inbox_items().await.is_empty());
}

#[tokio::test]
async fn a_reset_and_the_events_before_it() {
    let Some(account) = inbox(&[]).await else {
        return;
    };
    let id = event_id(9);
    account.create(HOST, id).await.ok::<Notification>(201);
    account.push(PHONE, &address("a")).await.ok::<Value>(200);
    let reset = account.call(device(HOST), "POST", "/v1/account/reset", None);
    reset.await.ok::<Value>(204);
    for item in account.items().await {
        assert!(!item.contains_key("push"), "{item:?}");
    }

    // The machine that reset begins again with the same device id. Its
    // event from before is absent all the same.
    account.first_machine(device(HOST)).await;
    let phone = 5;
    account
        .pair_phone(device(HOST), device(110), device(phone))
        .await;
    let read = format!("{EVENTS}/{id}");
    let page: NotificationPage = account.phone(phone, "GET", EVENTS, None).await.ok(200);
    assert!(page.notifications.is_empty());
    account
        .phone(phone, "GET", &read, None)
        .await
        .error(404, ErrorCode::NotFound);
    let again: Notification = account.create_with(HOST, id, envelope(8)).await.ok(201);
    assert_eq!(again.state, NotificationState::Waiting);
    let held: Notification = account.phone(phone, "GET", &read, None).await.ok(200);
    assert_eq!(held.sealed, Some(envelope(8)));
}

#[tokio::test]
async fn a_deleted_accounts_events() {
    let Some(account) = inbox(&[]).await else {
        return;
    };
    for n in 1..=5 {
        account
            .create(HOST, event_id(n))
            .await
            .ok::<Notification>(201);
    }
    let deleted = account.call(device(HOST), "DELETE", "/v1/account", None);
    deleted.await.ok::<Value>(204);
    account
        .create(HOST, event_id(6))
        .await
        .error(401, ErrorCode::Unauthorized);
    account
        .read(event_id(1))
        .await
        .error(401, ErrorCode::Unauthorized);

    // The sweep deletes both tables' items, some a visit, and the PURGE item
    // once nothing is left in either.
    account.app.clock.advance(URL_DEAD + PUT_SECONDS);
    let purge_pk = format!("PURGE#{}", account.id);
    let mut visits = 0;
    while account.item(&purge_pk, "PURGE").await.is_some() {
        visits += 1;
        assert!(visits < 20);
        let left = account.items().await.len() + account.inbox_items().await.len();
        let swept = account.sweep_items(4).await;
        assert_eq!(swept["failed"], 0, "{swept}");
        assert_eq!(swept["done"], u64::from(left == 0), "{swept}");
    }
    assert!(visits > 3, "{visits}");
    assert!(account.items().await.is_empty());
    assert!(account.inbox_items().await.is_empty());
}

#[tokio::test]
async fn a_push_registration() {
    let Some(account) = inbox(&[]).await else {
        return;
    };
    const MONTH: u64 = 30 * DAY;
    let before: DeviceList = account.get(device(HOST), "/v1/devices").await.ok(200);
    let before_feed: Changes = account
        .get(device(HOST), "/v1/changes?since=0")
        .await
        .ok(200);
    let registered: PushRegistered = account.push(PHONE, &address("a")).await.ok(200);
    let expected = PushRegistered {
        registered: NOW,
        refresh_by: NOW + MONTH,
    };
    assert_eq!(registered, expected);
    let held = account.held_push(PHONE).await.expect("a registration");
    assert_eq!(held["address"], AttributeValue::S("a".into()));
    assert_eq!(held["provider"], AttributeValue::S("fcm".into()));
    assert_eq!(held["environment"], AttributeValue::S("dev".into()));
    assert_eq!(number(&held, "address_version"), Some(1));
    // It is the calling phone's alone.
    assert_eq!(account.held_push(OTHER_PHONE).await, None);

    // Neither the devices nor the feed show it.
    let after: DeviceList = account.get(device(HOST), "/v1/devices").await.ok(200);
    assert_eq!(after, before);
    let after_feed: Changes = account
        .get(device(HOST), "/v1/changes?since=0")
        .await
        .ok(200);
    assert_eq!(after_feed, before_feed);

    // The same within a day changes nothing. After it, it is refreshed.
    account.app.clock.advance(DAY - 1);
    let same: PushRegistered = account.push(PHONE, &address("a")).await.ok(200);
    assert_eq!(same, expected);
    account.app.clock.advance(1);
    let refreshed: PushRegistered = account.push(PHONE, &address("a")).await.ok(200);
    assert_eq!(
        refreshed,
        PushRegistered {
            registered: NOW,
            refresh_by: NOW + DAY + MONTH,
        }
    );
    // Another address replaces it at once.
    account.app.clock.advance(5);
    let replaced: PushRegistered = account.push(PHONE, &address("b")).await.ok(200);
    assert_eq!(replaced.registered, NOW + DAY + 5);
    let held = account.held_push(PHONE).await.unwrap();
    assert_eq!(held["address"], AttributeValue::S("b".into()));

    for _ in 0..2 {
        account
            .phone(OTHER_PHONE, "DELETE", REGISTRATION, None)
            .await
            .ok::<Value>(204);
        assert!(account.held_push(PHONE).await.is_some());
    }
    for _ in 0..2 {
        account
            .phone(PHONE, "DELETE", REGISTRATION, None)
            .await
            .ok::<Value>(204);
        assert_eq!(account.held_push(PHONE).await, None);
    }
}

#[tokio::test]
async fn the_apple_environments_are_independent_of_firebase() {
    let Some(mut account) = inbox(&[]).await else {
        return;
    };
    let mut apple = PushRegistration {
        provider: PushProvider::Apns,
        environment: PushEnvironment::Sandbox,
        address_version: chord_account_wire::APNS_DEVICE_TOKEN,
        address: "01Ab".into(),
    };
    account
        .push(PHONE, &apple)
        .await
        .error(400, ErrorCode::BadRequest);
    for environment in [PushEnvironment::Sandbox, PushEnvironment::Production] {
        let sender = chord_account_wire::PushSender {
            provider: PushProvider::Apns,
            environment,
            address_versions: vec![1],
        };
        account.app.config.notifications.senders = vec![sender.clone()];
        let response: chord_account_wire::Account =
            account.get(device(HOST), "/v1/account").await.ok(200);
        assert_eq!(response.notifications.unwrap().senders, [sender]);
        apple.environment = environment;
        account.push(PHONE, &apple).await.ok::<Value>(200);
        let mut wrong = apple.clone();
        wrong.environment = if environment == PushEnvironment::Sandbox {
            PushEnvironment::Production
        } else {
            PushEnvironment::Sandbox
        };
        account
            .push(PHONE, &wrong)
            .await
            .error(400, ErrorCode::BadRequest);
        for address in ["0", "zz", "00/0"] {
            let bad = PushRegistration {
                address: address.into(),
                ..apple.clone()
            };
            account
                .push(PHONE, &bad)
                .await
                .error(400, ErrorCode::BadRequest);
        }
        account
            .push(PHONE, &address("01Ab"))
            .await
            .error(400, ErrorCode::BadRequest);
    }
    account.app.config.notifications.senders.clear();
    assert_eq!(
        account.notifications_state().await,
        Some(NotificationsState::Off)
    );
    account
        .push(PHONE, &apple)
        .await
        .error(404, ErrorCode::NotFound);
}

#[tokio::test]
async fn registrations_the_service_has_no_sender_for() {
    let Some(account) = inbox(&[]).await else {
        return;
    };
    account.push(PHONE, &address("a")).await.ok::<Value>(200);
    let with = |change: fn(&mut Value)| {
        let mut body = serde_json::to_value(address("b")).unwrap();
        change(&mut body);
        body
    };
    for body in [
        with(|body| body["provider"] = json!("apns")),
        with(|body| body["environment"] = json!("production")),
        with(|body| body["environment"] = json!("staging")),
        with(|body| body["address_version"] = json!(FCM_INSTALLATION_ID)),
        with(|body| body["address"] = json!("")),
    ] {
        account
            .phone(PHONE, "PUT", REGISTRATION, Some(body))
            .await
            .error(400, ErrorCode::BadRequest);
    }
    let malformed = with(|body| body["address_version"] = json!("deadbeef"));
    let error = account
        .phone(PHONE, "PUT", REGISTRATION, Some(malformed))
        .await
        .error(400, ErrorCode::BadRequest);
    assert!(!error.message.contains("deadbeef"));
    let long = "x".repeat(PUSH_ADDRESS_BYTES + 1);
    account
        .push(PHONE, &address(&long))
        .await
        .error(413, ErrorCode::TooLarge);
    // The one it had stays.
    let held = account.held_push(PHONE).await.unwrap();
    assert_eq!(held["address"], AttributeValue::S("a".into()));
    account
        .push(PHONE, &address(&long[1..]))
        .await
        .ok::<Value>(200);
}

#[tokio::test]
async fn registrations_are_counted_by_the_hour() {
    let Some(account) = inbox(&[("CHORD_LIMIT_PUSH_REGISTRATIONS_PER_HOUR", "2")]).await else {
        return;
    };
    for address in [address("a"), address("a"), address("b")] {
        account.push(PHONE, &address).await.ok::<Value>(200);
    }
    let refused = account
        .push(PHONE, &address("c"))
        .await
        .error(429, ErrorCode::RateLimited);
    assert_eq!(refused.retry_after, Some(3600));
    let held = account.held_push(PHONE).await.unwrap();
    assert_eq!(held["address"], AttributeValue::S("b".into()));
    // What it holds is answered, another phone has a count of its own, and
    // removing is never refused.
    account.push(PHONE, &address("b")).await.ok::<Value>(200);
    account
        .push(OTHER_PHONE, &address("c"))
        .await
        .ok::<Value>(200);
    account
        .phone(PHONE, "DELETE", REGISTRATION, None)
        .await
        .ok::<Value>(204);
    account.app.clock.advance(3600);
    account.push(PHONE, &address("c")).await.ok::<Value>(200);
}

#[tokio::test]
async fn a_removed_phones_registration() {
    let Some(account) = inbox(&[]).await else {
        return;
    };
    account.create(HOST, event_id(9)).await.ok::<Value>(201);
    for phone in [PHONE, OTHER_PHONE] {
        account.push(phone, &address("a")).await.ok::<Value>(200);
    }
    // One is removed by a computer and one signs out.
    let path = format!("/v1/devices/{}", device(PHONE));
    account
        .call(device(HOST), "DELETE", &path, None)
        .await
        .ok::<Value>(204);
    account
        .phone(OTHER_PHONE, "DELETE", "/v1/devices/me", None)
        .await
        .ok::<Value>(204);
    for phone in [PHONE, OTHER_PHONE] {
        assert!(!account.registered(device(phone)).await);
        for answer in [
            account.push(phone, &address("a")).await,
            account.phone(phone, "DELETE", REGISTRATION, None).await,
            account.phone(phone, "GET", EVENTS, None).await,
            account.phone_sees(phone, event_id(9)).await,
        ] {
            answer.error(401, ErrorCode::DeviceRevoked);
        }
        assert!(!account.registered(device(phone)).await);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_phone_removed_while_it_registers() {
    let Some(account) = inbox(&[]).await else {
        return;
    };
    for n in 10..18 {
        let phone = device(n);
        account
            .pair_phone(device(HOST), device(100 + n), phone)
            .await;
        let path = format!("/v1/devices/{phone}");
        let registration = address("a");
        let (pushed, removed) = tokio::join!(
            account.push(n, &registration),
            account.call(device(HOST), "DELETE", &path, None),
        );
        removed.ok::<Value>(204);
        assert!([200, 401].contains(&pushed.status), "{}", pushed.body);
        // Whichever came first, no device item is left to hold an address.
        assert!(!account.registered(phone).await);
    }
}

#[tokio::test]
async fn the_stop_switch() {
    let Some(account) = inbox(&[]).await else {
        return;
    };
    assert_eq!(
        account.notifications_state().await,
        Some(NotificationsState::On)
    );
    for (n, stopped) in [
        (1, AttributeValue::N("1".into())),
        (2, AttributeValue::S("0".into())),
    ] {
        account.stop(Some(stopped)).await;
        assert_eq!(
            account.notifications_state().await,
            Some(NotificationsState::Paused)
        );
        // Events are created, read and ended as before, with no intent to
        // send, and a phone registers.
        let id = event_id(n);
        account.create(HOST, id).await.ok::<Notification>(201);
        assert_eq!(account.inbox_item(&outbox(id)).await, None);
        assert_eq!(account.state(id).await, NotificationState::Waiting);
        account.phone_sees(PHONE, id).await.ok::<Value>(204);
        account.push(PHONE, &address("a")).await.ok::<Value>(200);
    }
    assert!(account.queue.sent().is_empty());
    // Clearing it sends nothing for the events made meanwhile.
    for (n, cleared) in [(3, Some(AttributeValue::N("0".into()))), (4, None)] {
        account.stop(cleared).await;
        assert_eq!(
            account.notifications_state().await,
            Some(NotificationsState::On)
        );
        account.create(HOST, event_id(1)).await.ok::<Value>(201);
        assert!(account.queue.take().is_empty());
        let id = event_id(n);
        account.create(HOST, id).await.ok::<Notification>(201);
        assert_eq!(account.queue.take(), [account.message(id, PHONE)]);
        assert_eq!(account.inbox_item(&outbox(id)).await, None);
    }
}

#[tokio::test]
async fn notifications_that_are_off() {
    let Some(mut account) = inbox(&[]).await else {
        return;
    };
    let (seen, resolved) = (event_id(1), event_id(2));
    for id in [seen, resolved] {
        account.create(HOST, id).await.ok::<Notification>(201);
    }
    account.push(PHONE, &address("a")).await.ok::<Value>(200);

    // Off for this account, with another listed.
    let vars = HashMap::from([
        ("CHORD_ACCOUNT_TABLE", "t".to_owned()),
        ("CHORD_NOTIFICATIONS_ACCOUNTS", device(1).to_string()),
    ]);
    let off = Config::from_lookup(|name| vars.get(name).cloned()).unwrap();
    account.app.config.notifications.accounts = off.notifications.accounts;
    assert_eq!(
        account.notifications_state().await,
        Some(NotificationsState::Off)
    );
    for answer in [
        account.create(HOST, event_id(3)).await,
        account.resolve(HOST, event_id(3)).await,
        account.push(PHONE, &address("b")).await,
    ] {
        answer.error(404, ErrorCode::NotFound);
    }
    // What was there can still be read and ended.
    assert_eq!(account.listed().await.len(), 2);
    account.phone_sees(PHONE, seen).await.ok::<Value>(204);
    account.resolve(HOST, resolved).await.ok::<Value>(204);
    assert_eq!(account.state(resolved).await, NotificationState::Resolved);
    account
        .phone(PHONE, "DELETE", REGISTRATION, None)
        .await
        .ok::<Value>(204);
    assert_eq!(account.held_push(PHONE).await, None);

    // A service without the table says nothing of notifications.
    account.app.config.notifications.table = None;
    let body = account.get(device(HOST), "/v1/account").await.body;
    assert_eq!(body.get("notifications"), None);
    for answer in [
        account.create(HOST, event_id(3)).await,
        account.resolve(HOST, resolved).await,
        account.read(seen).await,
        account.phone(PHONE, "GET", EVENTS, None).await,
        account.push(PHONE, &address("b")).await,
    ] {
        answer.error(404, ErrorCode::NotFound);
    }
}
