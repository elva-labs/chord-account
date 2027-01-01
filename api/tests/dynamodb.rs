//! The API against DynamoDB Local, driven with HTTP API events. Each test
//! makes a table of its own. Without `AWS_ENDPOINT_URL_DYNAMODB` the tests
//! do nothing, and fail where `CI` is set.

mod check;
mod fake_google;
mod messages;
mod notifications;
mod support;

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicU16, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};

use aws_sdk_dynamodb::config::interceptors::BeforeSerializationInterceptorContextRef;
use aws_sdk_dynamodb::config::{ConfigBag, Intercept};
use aws_sdk_dynamodb::error::BoxError;
use aws_sdk_dynamodb::operation::transact_write_items::TransactWriteItemsInput;
use aws_sdk_dynamodb::types::{
    AttributeDefinition, AttributeValue, BillingMode, GlobalSecondaryIndex, KeySchemaElement,
    KeyType, Projection, ProjectionType, ScalarAttributeType,
};
use base64::Engine as _;
use chord_account_api::admission::Broker;
use chord_account_api::admission::Failure::{Refused, Unavailable};
use chord_account_api::queue::Messages;
use chord_account_api::relay::Connections;
use chord_account_api::storage::{Memory, Object};
use chord_account_api::{
    App, Budget, Clock, Config, Keys, Queue, Relay, Storage, handle, signing, sweep,
};
use chord_account_wire::{
    AccountKeys, AccountSettings, AnswerPairing, AnswerPhonePairing, Asset, AssetList, BeginAsset,
    BeginSegment, Bytes, Change, Changes, CommitResult, CreateKeys, DeclinePairing,
    DeviceCertificate, DeviceList, DeviceTicket, Download, ErrorBody, ErrorCode, EvictResult,
    EvictTranscripts, FinishPairing, Fixed, HistoryList, HistoryReason, HybridSignature, Id,
    JoinPhonePairing, Keyring, OpenPhonePairing, Pairing, PairingList, PairingOutcome,
    PairingState, PhonePairing, PhonePairingOffer, PhonePairingSecret, PhonePairingState,
    PhonePairingStatus, Platform, PutRecord, Record, RecordPage, RegisterDevice, RelayConfig,
    RelayState, RemovalHead, RemovalPage, RemovalStatement, RemoveDevice, RequestDeviceTicket,
    RevealPhonePairing, RotateKeys, RotationDeviceProof, SealedAccountKey, SealedKeyFor, Sha256,
    SignOutEverywhere, StartPairing, Transcript, TranscriptPage, UpdateDevice, Upload, Usage,
    WriteResult,
};
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use sha2::Digest as _;
use support::HybridKey;

const NOW: u64 = 1_800_000_000;
const SECRET: &str = "the-origin-secret";
const VERSION: &str = "1.4.0";

static TABLES: AtomicU32 = AtomicU32::new(0);

/// An account on a table of its own, with the account's signing key.
struct Account {
    app: App,
    /// The bucket the app's storage stands for.
    bucket: Memory,
    /// The relay connections the app ended.
    relay: Connections,
    /// The messages the app queued.
    queue: Messages,
    id: Id,
    aspk: HybridKey,
}

/// A response's status and its JSON body, `null` when it has none.
struct Answer {
    status: u16,
    body: Value,
}

impl Answer {
    fn ok<T: DeserializeOwned>(self, status: u16) -> T {
        assert_eq!(self.status, status, "{}", self.body);
        serde_json::from_value(self.body).expect("the body is the endpoint's type")
    }

    fn error(self, status: u16, code: ErrorCode) -> ErrorBody {
        assert_eq!(self.status, status, "{}", self.body);
        let body: ErrorBody = serde_json::from_value(self.body).expect("an error body");
        assert_eq!(body.error, code, "{}", body.message);
        body
    }
}

/// Has every thread want every log line. Whether a line is wanted is kept
/// for the whole process, and may first be asked on the thread of a test
/// that captures nothing, whose no would hide the line from one that does.
fn want_every_line() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        tracing::subscriber::set_global_default(tracing_subscriber::registry())
            .expect("no other global subscriber");
    });
}

/// What is logged on the test's thread, at the level the functions log at.
#[derive(Clone, Default)]
struct Captured(Arc<Mutex<Vec<u8>>>);

impl Captured {
    /// Captures until the guard is dropped.
    fn start() -> (Self, tracing::subscriber::DefaultGuard) {
        want_every_line();
        let captured = Self::default();
        let writer = captured.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_env_filter(tracing_subscriber::EnvFilter::new(
                "warn,chord_account_api=trace",
            ))
            .with_writer(move || writer.clone())
            .with_ansi(false)
            .finish();
        (captured, tracing::subscriber::set_default(subscriber))
    }

    fn text(&self) -> String {
        String::from_utf8(self.0.lock().unwrap().clone()).unwrap()
    }
}

impl std::io::Write for Captured {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// A new account, or `None` when there is no DynamoDB Local to test against.
async fn account(limits: &[(&str, &str)]) -> Option<Account> {
    if std::env::var_os("AWS_ENDPOINT_URL_DYNAMODB").is_none() {
        assert!(
            std::env::var_os("CI").is_none(),
            "AWS_ENDPOINT_URL_DYNAMODB is unset, so CI would test nothing"
        );
        eprintln!("AWS_ENDPOINT_URL_DYNAMODB is unset; skipping");
        return None;
    }
    let sdk = aws_config::load_defaults(aws_config::BehaviorVersion::latest()).await;
    let db = aws_sdk_dynamodb::Client::new(&sdk);
    let table = format!(
        "chord-api-test-{}-{}",
        std::process::id(),
        TABLES.fetch_add(1, Ordering::SeqCst)
    );
    create_table(&db, &table, "sweep", ["sweep_pk", "sweep_due"]).await;

    let mut env: HashMap<String, String> = limits
        .iter()
        .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
        .collect();
    env.insert("CHORD_ACCOUNT_TABLE".into(), table.clone());
    env.insert("CHORD_ORIGIN_SECRET".into(), SECRET.into());
    env.insert("CHORD_MIN_VERSION".into(), "1.0.0".into());
    let config = Config::from_lookup(|name| env.get(name).cloned()).expect("the config reads");

    let id = Id::from([0xA0; 16]);
    put_meta(&db, &table, id).await;

    let bucket = Memory::default();
    let relay = Connections::default();
    let queue = Messages::default();
    Some(Account {
        app: App {
            db,
            storage: Storage::Memory(bucket.clone()),
            relay: Relay::memory(relay.clone()),
            tickets: None,
            keys: Keys::fixed(include_str!("vectors/relay/jwks.json")),
            queue: Queue::Memory(queue.clone()),
            fcm: None,
            apns: HashMap::new(),
            config,
            clock: Clock::fixed(NOW),
        },
        bucket,
        relay,
        queue,
        id,
        aspk: HybridKey::from_seeds([7; 32], [0x17; 32]),
    })
}

/// Writes the `META` item as the issuer writes it when it creates an account.
async fn put_meta(db: &aws_sdk_dynamodb::Client, table: &str, id: Id) {
    let number = |value: u64| AttributeValue::N(value.to_string());
    db.put_item()
        .table_name(table)
        .item("pk", AttributeValue::S(format!("ACCOUNT#{id}")))
        .item("sk", AttributeValue::S("META".into()))
        .item("created", number(NOW - 3600))
        .item("github_hash", AttributeValue::S("hash".into()))
        .item("signed_out_at", number(0))
        .item("feed", number(0))
        .item("feed_floor", number(0))
        .item("devices_version", number(0))
        .item("records", number(0))
        .item("record_bytes", number(0))
        .item("transcript_bytes", number(0))
        .item("assets", number(0))
        .item("asset_bytes", number(0))
        .item("devices", number(0))
        .item("schemas", AttributeValue::M(HashMap::new()))
        .item("settings", AttributeValue::M(HashMap::new()))
        .item("sweep_pk", AttributeValue::S("SWEEP".into()))
        .item("sweep_due", number(NOW - 3600 + 86_400))
        .send()
        .await
        .expect("the META item is written");
}

/// A table keyed by `pk` and `sk`, with `index` on a text and a number.
async fn create_table(
    db: &aws_sdk_dynamodb::Client,
    table: &str,
    index: &str,
    [index_pk, index_sk]: [&str; 2],
) {
    let attribute = |name: &str, kind| {
        AttributeDefinition::builder()
            .attribute_name(name)
            .attribute_type(kind)
            .build()
            .unwrap()
    };
    let key = |name: &str, kind| {
        KeySchemaElement::builder()
            .attribute_name(name)
            .key_type(kind)
            .build()
            .unwrap()
    };
    db.create_table()
        .table_name(table)
        .billing_mode(BillingMode::PayPerRequest)
        .attribute_definitions(attribute("pk", ScalarAttributeType::S))
        .attribute_definitions(attribute("sk", ScalarAttributeType::S))
        .attribute_definitions(attribute(index_pk, ScalarAttributeType::S))
        .attribute_definitions(attribute(index_sk, ScalarAttributeType::N))
        .key_schema(key("pk", KeyType::Hash))
        .key_schema(key("sk", KeyType::Range))
        .global_secondary_indexes(
            GlobalSecondaryIndex::builder()
                .index_name(index)
                .key_schema(key(index_pk, KeyType::Hash))
                .key_schema(key(index_sk, KeyType::Range))
                .projection(
                    Projection::builder()
                        .projection_type(ProjectionType::KeysOnly)
                        .build(),
                )
                .build()
                .unwrap(),
        )
        .send()
        .await
        .expect("the table is created");
}

impl Account {
    /// Sends a request as `device`. The path may carry a query.
    async fn call(&self, device: Id, method: &str, path: &str, body: Option<Value>) -> Answer {
        self.answer(self.event(device, method, path, body)).await
    }

    /// The event of a request from `device`, signed in when the account was
    /// set up.
    fn event(&self, device: Id, method: &str, path: &str, body: Option<Value>) -> Value {
        let (path, query) = path.split_once('?').unwrap_or((path, ""));
        let query: HashMap<&str, &str> = query
            .split('&')
            .filter_map(|pair| pair.split_once('='))
            .collect();
        json!({
            "version": "2.0",
            "rawPath": path,
            "headers": {
                "x-chord-origin-secret": SECRET,
                "chord-version": VERSION,
                "content-type": "application/json",
            },
            "queryStringParameters": query,
            "requestContext": {
                "http": {"method": method},
                "authorizer": {"jwt": {"claims": {
                    "sub": self.id.to_string(),
                    "did": device.to_string(),
                    "auth_time": NOW.to_string(),
                    "client_id": "chord-desktop",
                }}},
            },
            "body": body.map(|body| body.to_string()),
            "isBase64Encoded": false,
        })
    }

    /// A request from `device` whose sign-in was at `auth_time`.
    async fn call_signed_in(&self, device: Id, auth_time: u64, method: &str, path: &str) -> Answer {
        let mut event = self.event(device, method, path, None);
        event["requestContext"]["authorizer"]["jwt"]["claims"]["auth_time"] =
            json!(auth_time.to_string());
        self.answer(event).await
    }

    /// A request from `device` with a token issued to `client`.
    async fn call_as(
        &self,
        client: &str,
        device: Id,
        method: &str,
        path: &str,
        body: Option<Value>,
    ) -> Answer {
        let mut event = self.event(device, method, path, body);
        event["requestContext"]["authorizer"]["jwt"]["claims"]["client_id"] = json!(client);
        self.answer(event).await
    }

    async fn answer(&self, event: Value) -> Answer {
        let response = handle(&self.app, event).await;
        let status = response["statusCode"].as_u64().expect("a status") as u16;
        let body = response["body"].as_str().expect("a body");
        Answer {
            status,
            body: if body.is_empty() {
                Value::Null
            } else {
                serde_json::from_str(body).expect("the body is JSON")
            },
        }
    }

    async fn get(&self, device: Id, path: &str) -> Answer {
        self.call(device, "GET", path, None).await
    }

    async fn send(
        &self,
        device: Id,
        method: &str,
        path: &str,
        body: impl serde::Serialize,
    ) -> Answer {
        let body = serde_json::to_value(body).unwrap();
        self.call(device, method, path, Some(body)).await
    }

    /// An item of the account as the table holds it.
    async fn item(&self, pk: &str, sk: &str) -> Option<HashMap<String, AttributeValue>> {
        self.app
            .db
            .get_item()
            .table_name(&self.app.config.table)
            .key("pk", AttributeValue::S(pk.to_owned()))
            .key("sk", AttributeValue::S(sk.to_owned()))
            .consistent_read(true)
            .send()
            .await
            .expect("the item is read")
            .item
    }

    fn pk(&self) -> String {
        format!("ACCOUNT#{}", self.id)
    }

    /// A certificate for the device's keys, signed by `signer` as Chord
    /// signs one.
    fn certificate(&self, signer: &HybridKey, device: Id) -> DeviceCertificate {
        let seed = |salt| device_seed(device, salt);
        support::certificate(
            signer,
            self.id,
            device,
            support::device_keys(seed(1), seed(2), seed(3)),
            self.app.clock.now(),
            seed(4),
        )
    }

    fn registration(&self, device: Id) -> RegisterDevice {
        RegisterDevice {
            certificate: self.certificate(&self.aspk, device),
            platform: Platform::Macos,
            chord_version: VERSION.into(),
            label: Bytes::from(b"a sealed label".to_vec()),
            collects_messages: false,
            collects_parts: false,
        }
    }

    /// The first machine sets the account's keys up with its device.
    async fn first_machine(&self, device: Id) {
        let keys = CreateKeys {
            aspk: self.aspk.public(),
            keyring: keyring(1),
            device: self.registration(device),
        };
        self.send(device, "PUT", "/v1/account/keys", keys)
            .await
            .ok::<chord_account_wire::Device>(201);
    }

    async fn register(&self, device: Id) {
        self.send(device, "POST", "/v1/devices", self.registration(device))
            .await
            .ok::<chord_account_wire::Device>(201);
    }

    async fn put_record(&self, device: Id, id: &str, if_version: u64, body: Vec<u8>) -> Answer {
        let record = PutRecord {
            if_version,
            schema: 1,
            body: Bytes::from(body),
            deleted: false,
        };
        self.send(device, "PUT", &format!("/v1/records/note/{id}"), record)
            .await
    }

    /// Deletes the note `id` at `if_version` with a tombstone.
    async fn delete_record(&self, device: Id, id: &str, if_version: u64) -> Answer {
        let tombstone = PutRecord {
            if_version,
            schema: 1,
            body: Bytes::from(b"tomb".to_vec()),
            deleted: true,
        };
        self.send(device, "PUT", &format!("/v1/records/note/{id}"), tombstone)
            .await
    }

    async fn start_pairing(&self, joiner: Id, pairing: Id) -> Answer {
        let start = StartPairing {
            pairing_id: pairing,
            msg_a: Bytes::from(b"msg a".to_vec()),
            xwing: Fixed::from([5; 1216]),
            platform: Platform::Linux,
            chord_version: VERSION.into(),
        };
        self.send(joiner, "POST", "/v1/pairings", start).await
    }

    async fn answer_pairing(&self, approver: Id, pairing: Id) -> Answer {
        let answer = AnswerPairing {
            msg_b: Bytes::from(b"msg b".to_vec()),
            enc: Fixed::from([6; 1120]),
            sealed: Fixed::from([7; 56]),
        };
        self.send(
            approver,
            "POST",
            &format!("/v1/pairings/{pairing}/answer"),
            answer,
        )
        .await
    }

    async fn finish_pairing(&self, joiner: Id, pairing: Id, outcome: PairingOutcome) -> Answer {
        self.send(
            joiner,
            "POST",
            &format!("/v1/pairings/{pairing}/finish"),
            FinishPairing { outcome },
        )
        .await
    }
}

/// A seed of the device's own, one for each `salt`.
fn device_seed(device: Id, salt: u8) -> [u8; 32] {
    let mut seed = [salt; 32];
    seed[..16].copy_from_slice(device.as_bytes());
    seed
}

fn keyring(epoch: u32) -> Keyring {
    Keyring {
        latest: epoch,
        wrapped: Bytes::from(vec![epoch as u8; 48]),
        older: Vec::new(),
    }
}

fn own_ends(account: &Account) -> Vec<Id> {
    let mut ids = Vec::new();
    for command in account.relay.commands() {
        assert_eq!(command["account"], json!(account.id));
        if command["op"] == "end" {
            ids.extend(serde_json::from_value::<Vec<Id>>(command["devices"].clone()).unwrap());
        }
    }
    ids
}

/// Both relays receive exactly the same devices, once each.
fn ended(account: &Account) -> HashSet<Id> {
    let devices: Vec<Id> = account
        .relay
        .ended()
        .iter()
        .map(|id| id.parse().unwrap())
        .collect();
    assert_eq!(own_ends(account), devices);
    devices.into_iter().collect()
}

fn device(n: u8) -> Id {
    Id::from([n; 16])
}

#[tokio::test]
async fn conflicts() {
    let Some(account) = account(&[]).await else {
        return;
    };
    let a = device(1);
    account.first_machine(a).await;

    let written: WriteResult = account.put_record(a, "x", 0, b"one".to_vec()).await.ok(200);
    assert_eq!(written.version, 1);
    let conflict = account
        .put_record(a, "x", 0, b"two".to_vec())
        .await
        .error(409, ErrorCode::VersionConflict);
    let current = conflict.current.expect("the conflict carries the record");
    assert_eq!(current.version, 1);
    assert_eq!(current.body, Some(Bytes::from(b"one".to_vec())));

    account
        .delete_record(a, "x", 5)
        .await
        .error(409, ErrorCode::VersionConflict);
    let deleted: WriteResult = account.delete_record(a, "x", 1).await.ok(200);
    assert_eq!(deleted.version, 2);

    let newer = PutRecord {
        if_version: 0,
        schema: 2,
        body: Bytes::from(b"v2".to_vec()),
        deleted: false,
    };
    account
        .send(a, "PUT", "/v1/records/note/y", newer)
        .await
        .ok::<WriteResult>(200);
    let older = PutRecord {
        if_version: 1,
        schema: 1,
        body: Bytes::from(b"v1".to_vec()),
        deleted: false,
    };
    account
        .send(a, "PUT", "/v1/records/note/y", older)
        .await
        .error(409, ErrorCode::SchemaNewer);

    let again = CreateKeys {
        aspk: account.aspk.public(),
        keyring: keyring(1),
        device: account.registration(a),
    };
    account
        .send(a, "PUT", "/v1/account/keys", again)
        .await
        .error(409, ErrorCode::KeysExist);

    let pairing = device(50);
    account
        .start_pairing(device(9), pairing)
        .await
        .ok::<Pairing>(201);
    account
        .start_pairing(device(9), pairing)
        .await
        .error(409, ErrorCode::PairingClosed);
}

#[tokio::test]
async fn sealed_tombstones() {
    let Some(account) = account(&[]).await else {
        return;
    };
    let a = device(1);
    account.first_machine(a).await;
    let sealed = |if_version: u64, schema: u32, body: Vec<u8>| PutRecord {
        if_version,
        schema,
        body: Bytes::from(body),
        deleted: true,
    };
    let tombstone = |if_version: u64, body: Vec<u8>| sealed(if_version, 1, body);

    // There is nothing to delete before the record is written.
    account
        .send(
            a,
            "PUT",
            "/v1/records/note/x",
            tombstone(0, b"tomb".to_vec()),
        )
        .await
        .error(404, ErrorCode::NotFound);

    account
        .put_record(a, "x", 0, b"one".to_vec())
        .await
        .ok::<WriteResult>(200);
    account
        .send(
            a,
            "PUT",
            "/v1/records/note/x",
            tombstone(0, b"tomb".to_vec()),
        )
        .await
        .error(409, ErrorCode::VersionConflict);
    account
        .send(a, "PUT", "/v1/records/note/x", tombstone(1, vec![1; 1025]))
        .await
        .error(413, ErrorCode::TooLarge);
    account
        .send(a, "PUT", "/v1/records/note/x", tombstone(1, Vec::new()))
        .await
        .error(400, ErrorCode::BadRequest);

    // A tombstone of exactly the largest size is taken.
    let deleted: WriteResult = account
        .send(a, "PUT", "/v1/records/note/x", tombstone(1, vec![7; 1024]))
        .await
        .ok(200);
    assert_eq!(deleted.version, 2);

    // The record keeps the tombstone as its body, and its size is 0.
    let record: Record = account
        .call(a, "GET", "/v1/records/note/x", None)
        .await
        .ok(200);
    assert!(record.deleted);
    assert_eq!(record.version, 2);
    assert_eq!(record.size, 0);
    assert_eq!(record.body, Some(Bytes::from(vec![7; 1024])));

    // History keeps the replaced live version, with its body.
    let history: HistoryList = account.get(a, "/v1/history?kind=note&id=x").await.ok(200);
    assert_eq!(history.entries.len(), 1);
    assert_eq!(history.entries[0].version, 1);
    assert_eq!(history.entries[0].reason, HistoryReason::Deleted);
    let kept: Record = account.get(a, "/v1/history/note/x/1").await.ok(200);
    assert_eq!(kept.body, Some(Bytes::from(b"one".to_vec())));
    let page: RecordPage = account
        .call(a, "GET", "/v1/records?kind=note", None)
        .await
        .ok(200);
    assert_eq!(page.records, vec![record.clone()]);
    let changes: Changes = account
        .call(a, "GET", "/v1/changes?since=0", None)
        .await
        .ok(200);
    assert!(changes.changes.iter().any(
        |change| matches!(change, Change::Record { record: listed, .. } if *listed == record)
    ));
    let usage: chord_account_wire::Account =
        account.call(a, "GET", "/v1/account", None).await.ok(200);
    assert_eq!(usage.usage.record_bytes, 0);
    assert_eq!(usage.usage.records, 1);

    // Deleting it again at its version changes nothing.
    let again: WriteResult = account
        .send(
            a,
            "PUT",
            "/v1/records/note/x",
            tombstone(2, b"more".to_vec()),
        )
        .await
        .ok(200);
    assert_eq!(again.version, 2);

    // A write over the tombstone makes the record live again.
    let live: WriteResult = account.put_record(a, "x", 2, b"two".to_vec()).await.ok(200);
    assert_eq!(live.version, 3);

    // There is no deletion without a tombstone, and the record stays live.
    account
        .call(a, "DELETE", "/v1/records/note/x?if_version=3", None)
        .await
        .error(404, ErrorCode::NotFound);
    let record: Record = account
        .call(a, "GET", "/v1/records/note/x", None)
        .await
        .ok(200);
    assert_eq!(record.version, 3);
    assert!(!record.deleted);

    // The tombstone keeps the schema it was sent with, not the record's.
    let newer = PutRecord {
        if_version: 0,
        schema: 2,
        body: Bytes::from(b"newer".to_vec()),
        deleted: false,
    };
    account
        .send(a, "PUT", "/v1/records/theme/y", newer)
        .await
        .ok::<WriteResult>(200);
    account
        .send(
            a,
            "PUT",
            "/v1/records/theme/y",
            sealed(1, 1, b"tomb".to_vec()),
        )
        .await
        .ok::<WriteResult>(200);
    let record: Record = account.get(a, "/v1/records/theme/y").await.ok(200);
    assert!(record.deleted);
    assert_eq!(record.schema, 1);
}

#[tokio::test]
async fn the_quota_at_its_edge() {
    let limits = [
        ("CHORD_LIMIT_RECORDS", "2"),
        ("CHORD_LIMIT_RECORD_BYTES", "100"),
        ("CHORD_LIMIT_TOTAL_RECORD_BYTES", "150"),
    ];
    let Some(account) = account(&limits).await else {
        return;
    };
    let a = device(1);
    account.first_machine(a).await;

    account
        .put_record(a, "a", 0, vec![1; 101])
        .await
        .error(413, ErrorCode::TooLarge);
    account
        .put_record(a, "a", 0, vec![1; 100])
        .await
        .ok::<WriteResult>(200);
    account
        .put_record(a, "b", 0, vec![2; 51])
        .await
        .error(413, ErrorCode::QuotaExceeded);
    account
        .put_record(a, "b", 0, vec![2; 50])
        .await
        .ok::<WriteResult>(200);
    // Two records: one more is refused, however small.
    account
        .put_record(a, "c", 0, Vec::new())
        .await
        .error(413, ErrorCode::QuotaExceeded);

    // Writes to records that exist, and deletes, go on.
    account
        .put_record(a, "a", 1, vec![1; 90])
        .await
        .ok::<WriteResult>(200);
    account
        .put_record(a, "a", 2, vec![1; 100])
        .await
        .ok::<WriteResult>(200);
    account
        .delete_record(a, "b", 1)
        .await
        .ok::<WriteResult>(200);
    // A deleted record counts until the sweep removes it.
    account
        .put_record(a, "c", 0, Vec::new())
        .await
        .error(413, ErrorCode::QuotaExceeded);
    account
        .put_record(a, "b", 2, vec![2; 50])
        .await
        .ok::<WriteResult>(200);
}

#[tokio::test]
async fn a_removed_device() {
    let Some(account) = account(&[]).await else {
        return;
    };
    let (a, b, c) = (device(1), device(2), device(3));
    account.first_machine(a).await;
    account.register(b).await;

    account
        .get(c, "/v1/records")
        .await
        .error(403, ErrorCode::DeviceRequired);

    let devices: DeviceList = account.get(b, "/v1/devices").await.ok(200);
    assert_eq!(devices.devices.len(), 2);
    let since = devices.version;

    let removed = account
        .call(a, "DELETE", &format!("/v1/devices/{b}"), None)
        .await;
    assert_eq!(removed.status, 204, "{}", removed.body);
    assert_eq!(ended(&account), HashSet::from([b]));

    account
        .get(b, "/v1/account")
        .await
        .error(401, ErrorCode::DeviceRevoked);
    account
        .send(b, "POST", "/v1/devices", account.registration(b))
        .await
        .error(401, ErrorCode::DeviceRevoked);

    let devices: DeviceList = account.get(a, "/v1/devices").await.ok(200);
    assert_eq!(devices.devices.len(), 1);
    assert_eq!(devices.devices[0].id, a);
    assert!(devices.version > since);

    let changes: Changes = account.get(a, "/v1/changes?since=0").await.ok(200);
    assert!(changes.changes.iter().any(|change| matches!(
        change,
        Change::Device { device_id, removed: true, .. } if *device_id == b
    )));
}

#[tokio::test]
async fn a_pairing_through_every_state() {
    let Some(account) = account(&[]).await else {
        return;
    };
    let a = device(1);
    account.first_machine(a).await;

    // Pending, answered, joined.
    let (joiner, pairing) = (device(2), device(102));
    let started: Pairing = account.start_pairing(joiner, pairing).await.ok(201);
    assert_eq!(started.state, PairingState::Pending);
    let open: PairingList = account.get(a, "/v1/pairings").await.ok(200);
    assert_eq!(open.pairings.len(), 1);
    let answered: Pairing = account.answer_pairing(a, pairing).await.ok(200);
    assert_eq!(answered.state, PairingState::Answered);
    assert_eq!(
        (answered.msg_b, answered.enc, answered.sealed),
        (None, None, None)
    );
    let listed: PairingList = account.get(a, "/v1/pairings").await.ok(200);
    assert_eq!(listed.pairings[0].xwing, Fixed::from([5; 1216]));
    assert_eq!(
        (
            &listed.pairings[0].msg_b,
            listed.pairings[0].enc,
            listed.pairings[0].sealed
        ),
        (&None, None, None)
    );
    let item = account
        .item(&account.pk(), &format!("PAIRING#{pairing}"))
        .await
        .expect("the pairing's item");
    assert_eq!(item["xwing"].as_b().unwrap().as_ref(), [5; 1216]);
    assert_eq!(item["enc"].as_b().unwrap().as_ref(), [6; 1120]);
    assert_eq!(item["sealed"].as_b().unwrap().as_ref(), [7; 56]);
    let seen: Pairing = account
        .get(joiner, &format!("/v1/pairings/{pairing}"))
        .await
        .ok(200);
    assert_eq!(seen.state, PairingState::Answered);
    assert_eq!(seen.approver_device_id, Some(a));
    assert_eq!(seen.msg_b, Some(Bytes::from(b"msg b".to_vec())));
    assert_eq!(seen.enc, Some(Fixed::from([6; 1120])));
    assert_eq!(seen.sealed, Some(Fixed::from([7; 56])));
    account
        .finish_pairing(joiner, pairing, PairingOutcome::Joined)
        .await
        .error(403, ErrorCode::DeviceRequired);
    account.register(joiner).await;
    let joined: Pairing = account
        .finish_pairing(joiner, pairing, PairingOutcome::Joined)
        .await
        .ok(200);
    assert_eq!(joined.state, PairingState::Joined);
    account
        .finish_pairing(joiner, pairing, PairingOutcome::Joined)
        .await
        .error(409, ErrorCode::PairingClosed);

    // Mismatch.
    let (joiner, pairing) = (device(3), device(103));
    account
        .start_pairing(joiner, pairing)
        .await
        .ok::<Pairing>(201);
    account.answer_pairing(a, pairing).await.ok::<Pairing>(200);
    let mismatch: Pairing = account
        .finish_pairing(joiner, pairing, PairingOutcome::Mismatch)
        .await
        .ok(200);
    assert_eq!(mismatch.state, PairingState::Mismatch);

    // Declined after the joiner registered: it is removed.
    let (joiner, pairing) = (device(4), device(104));
    account
        .start_pairing(joiner, pairing)
        .await
        .ok::<Pairing>(201);
    account.answer_pairing(a, pairing).await.ok::<Pairing>(200);
    account.register(joiner).await;
    let declined: Pairing = account
        .call(a, "POST", &format!("/v1/pairings/{pairing}/decline"), None)
        .await
        .ok(200);
    assert_eq!(declined.state, PairingState::Declined);
    account
        .get(joiner, "/v1/account")
        .await
        .error(401, ErrorCode::DeviceRevoked);
    assert_eq!(ended(&account), HashSet::from([joiner]));

    // Declined before the joiner registered.
    let (joiner, pairing) = (device(5), device(105));
    account
        .start_pairing(joiner, pairing)
        .await
        .ok::<Pairing>(201);
    account
        .call(a, "POST", &format!("/v1/pairings/{pairing}/decline"), None)
        .await
        .ok::<Pairing>(200);
    account
        .get(joiner, &format!("/v1/pairings/{pairing}"))
        .await
        .error(401, ErrorCode::DeviceRevoked);

    let devices: DeviceList = account.get(a, "/v1/devices").await.ok(200);
    let ids: HashSet<Id> = devices.devices.iter().map(|device| device.id).collect();
    assert_eq!(ids, HashSet::from([a, device(2)]));

    // Expired: ten minutes pass with no answer.
    let (joiner, pairing) = (device(6), device(106));
    account
        .start_pairing(joiner, pairing)
        .await
        .ok::<Pairing>(201);
    account.app.clock.advance(11 * 60);
    account
        .answer_pairing(a, pairing)
        .await
        .error(409, ErrorCode::PairingClosed);
    let expired: Pairing = account
        .get(joiner, &format!("/v1/pairings/{pairing}"))
        .await
        .ok(200);
    assert_eq!(expired.state, PairingState::Expired);

    let open: PairingList = account.get(a, "/v1/pairings").await.ok(200);
    assert!(open.pairings.is_empty());
}

#[tokio::test]
async fn rotation_proofs_are_checked_and_kept_with_their_epoch() {
    let Some(account) = account(&[("CHORD_ROTATION_DEVICE_PROOF", "true")]).await else {
        return;
    };
    let (a, b) = (device(1), device(2));
    account.first_machine(a).await;
    account.register(b).await;
    let devices: DeviceList = account.get(a, "/v1/devices").await.ok(200);
    assert_eq!(devices.rotation_device_proof, Some(true));

    let next = HybridKey::from_seeds([8; 32], [0x18; 32]);
    let statement = support::statement(&account.aspk, &next, account.id, 1, NOW, [9; 32]);
    let proof = |id, signer: Id| RotationDeviceProof {
        device_id: id,
        signature: dsk(signer).sign(&statement.device_signing_bytes(&id), [7; 32]),
    };
    let mut request = RotateKeys {
        statement: statement.clone(),
        keyring: keyring(2),
        certificates: vec![account.certificate(&next, a), account.certificate(&next, b)],
        sealed: vec![SealedKeyFor {
            device_id: b,
            key: SealedAccountKey {
                epoch: 2,
                enc: Fixed::from([3; 1120]),
                ciphertext: Fixed::from([4; 32]),
            },
        }],
        devices_version: devices.version,
    };
    let post = async |body: Value| {
        account
            .send(a, "POST", "/v1/account/keys/rotate", body)
            .await
    };
    let valid = proof(a, a);
    request.statement.device_proof = Some(valid.clone());
    let mut ed = valid.clone();
    ed.signature.ed25519.0[0] ^= 1;
    let mut ml = valid.clone();
    ml.signature.ml_dsa_65.0[0] ^= 1;
    for invalid in [
        Value::Null,
        json!({}),
        json!(proof(b, b)),
        json!(proof(b, a)),
        json!(proof(a, b)),
        json!(ed),
        json!(ml),
    ] {
        let mut body = json!(request);
        body["statement"]["device_proof"] = invalid;
        post(body).await.error(400, ErrorCode::BadRequest);
    }
    let mut malformed = json!(request);
    malformed["statement"]["device_proof"]["signature"]["ml_dsa_65"] = json!("AA");
    post(malformed).await.error(400, ErrorCode::BadRequest);
    let mut changed = request.clone();
    changed.statement = support::statement(&account.aspk, &next, account.id, 1, NOW + 1, [9; 32]);
    changed.statement.device_proof = Some(valid);
    post(json!(changed)).await.error(400, ErrorCode::BadRequest);
    let mut swapped = request.clone();
    swapped.certificates[0] = support::certificate(
        &next,
        account.id,
        a,
        support::device_keys([9; 32], [8; 32], [7; 32]),
        NOW,
        [4; 32],
    );
    post(json!(swapped)).await.error(400, ErrorCode::BadRequest);
    let mut omitted = request.clone();
    omitted.certificates.remove(0);
    post(json!(omitted)).await.error(400, ErrorCode::BadRequest);
    assert_eq!(account.counted("rotations").await, 0);

    let signed = request.statement.clone();
    let reply: AccountKeys = post(json!(request)).await.ok(200);
    assert_eq!(reply.rotations, std::slice::from_ref(&signed));
    post(json!(request))
        .await
        .error(409, ErrorCode::DevicesChanged);
    assert_eq!(account.counted("rotations").await, 1);

    // An older client rotates again, leaving out the second device.
    let third = HybridKey::from_seeds([9; 32], [0x19; 32]);
    let legacy = support::statement(&next, &third, account.id, 2, NOW, [6; 32]);
    let body = json!(RotateKeys {
        statement: legacy.clone(),
        keyring: keyring(3),
        certificates: vec![account.certificate(&third, a)],
        sealed: vec![],
        devices_version: devices.version + 1,
    });
    assert!(body["statement"].get("device_proof").is_none());
    let reply: Value = post(body).await.ok(200);
    assert!(reply["rotations"][0].get("device_proof").is_none());
    for (suffix, expected) in [
        ("", vec![signed.clone(), legacy.clone()]),
        ("?after_epoch=1", vec![signed, legacy.clone()]),
        ("?after_epoch=2", vec![legacy]),
        ("?after_epoch=3", vec![]),
    ] {
        let result: AccountKeys = account
            .get(a, &format!("/v1/account/keys{suffix}"))
            .await
            .ok(200);
        assert_eq!(result.rotations, expected);
    }
}

#[tokio::test]
async fn rotation_history_crosses_a_dynamodb_page_with_the_whole_keyring() {
    // The binary statements alone exceed a 1 MiB query page.
    const COUNT: u32 = 128;
    let Some(account) = account(&[
        ("CHORD_LIMIT_ROTATIONS_PER_HOUR", "128"),
        ("CHORD_ROTATION_DEVICE_PROOF", "yes"),
    ])
    .await
    else {
        return;
    };
    let a = device(1);
    account.first_machine(a).await;
    let list: Value = account.get(a, "/v1/devices").await.ok(200);
    assert!(list.get("rotation_device_proof").is_none());
    let version = list["version"].as_u64().unwrap();
    let signer = dsk(a);
    let mut previous = None;
    let mut history = Vec::new();
    let mut ring = Keyring {
        latest: 1,
        wrapped: Bytes(vec![0; 77]),
        older: vec![],
    };
    for epoch in 1..=COUNT {
        let next = HybridKey::from_seeds([epoch as u8; 32], [epoch as u8; 32]);
        let old = previous.as_ref().unwrap_or(&account.aspk);
        let mut statement = support::statement(old, &next, account.id, epoch, NOW, [9; 32]);
        statement.device_proof = Some(RotationDeviceProof {
            device_id: a,
            signature: signer.sign(&statement.device_signing_bytes(&a), [7; 32]),
        });
        ring.older.push(chord_account_wire::OlderKey {
            epoch,
            wrapped: Bytes(vec![epoch as u8; 77]),
        });
        ring.latest += 1;
        let request = RotateKeys {
            statement: statement.clone(),
            keyring: ring.clone(),
            certificates: vec![account.certificate(&next, a)],
            sealed: vec![],
            devices_version: version + u64::from(epoch - 1),
        };
        account
            .send(a, "POST", "/v1/account/keys/rotate", request)
            .await
            .ok::<AccountKeys>(200);
        history.push(statement);
        previous = Some(next);
    }
    let full: AccountKeys = account.get(a, "/v1/account/keys").await.ok(200);
    assert_eq!(full.rotations, history);
    assert_eq!(full.keyring, ring);
    assert!(serde_json::to_vec(&full).unwrap().len() > 1 << 20);
    let tail: AccountKeys = account
        .get(a, "/v1/account/keys?after_epoch=101")
        .await
        .ok(200);
    assert_eq!(tail.rotations, history[100..]);
    assert_eq!(tail.keyring, ring);
}

#[tokio::test]
async fn rotations_are_counted_by_the_hour() {
    let Some(account) = account(&[("CHORD_LIMIT_ROTATIONS_PER_HOUR", "1")]).await else {
        return;
    };
    let (a, b) = (device(1), device(2));
    account.first_machine(a).await;
    account.register(b).await;
    let second = HybridKey::from_seeds([8; 32], [0x18; 32]);
    let third = HybridKey::from_seeds([9; 32], [0x19; 32]);
    // A rotation from `epoch` that keeps both devices.
    let rotation = |old: &HybridKey, new: &HybridKey, epoch: u32, devices_version| RotateKeys {
        statement: support::statement(
            old,
            new,
            account.id,
            epoch,
            account.app.clock.now(),
            [9; 32],
        ),
        keyring: keyring(epoch + 1),
        certificates: vec![account.certificate(new, a), account.certificate(new, b)],
        sealed: vec![SealedKeyFor {
            device_id: b,
            key: SealedAccountKey {
                epoch: epoch + 1,
                enc: Fixed::from([3; 1120]),
                ciphertext: Fixed::from([4; 32]),
            },
        }],
        devices_version,
    };
    let rotate = async |request: RotateKeys| {
        account
            .send(a, "POST", "/v1/account/keys/rotate", request)
            .await
    };
    let version = async || {
        account
            .get(a, "/v1/devices")
            .await
            .ok::<DeviceList>(200)
            .version
    };

    // Refused each time a device is renamed after the list was read, and
    // made with the list read again: a refusal uses none of the limit.
    for label in [b"one", b"two"] {
        let read = version().await;
        account
            .rename(b, b, label)
            .await
            .ok::<chord_account_wire::Device>(200);
        rotate(rotation(&account.aspk, &second, 1, read))
            .await
            .error(409, ErrorCode::DevicesChanged);
    }
    assert_eq!(account.counted("rotations").await, 0);
    rotate(rotation(&account.aspk, &second, 1, version().await))
        .await
        .ok::<AccountKeys>(200);
    assert_eq!(account.counted("rotations").await, 1);

    rotate(rotation(&second, &third, 2, version().await))
        .await
        .error(429, ErrorCode::RateLimited);
    let keys: AccountKeys = account.get(a, "/v1/account/keys").await.ok(200);
    assert_eq!(keys.keyring.latest, 2);
    account.app.clock.advance(3600);
    rotate(rotation(&second, &third, 2, version().await))
        .await
        .ok::<AccountKeys>(200);
}

#[tokio::test]
async fn a_rotation_with_a_stale_devices_version() {
    let Some(account) = account(&[("CHORD_LIMIT_ROTATIONS_PER_HOUR", "20")]).await else {
        return;
    };
    let (a, b, c) = (device(1), device(2), device(3));
    account.first_machine(a).await;
    account.register(b).await;
    let read: DeviceList = account.get(a, "/v1/devices").await.ok(200);
    assert_eq!(read.rotation_device_proof, None);
    // A device registers after the rotating one read the list.
    account.register(c).await;

    let new_aspk = HybridKey::from_seeds([8; 32], [0x18; 32]);
    let rotation = |devices_version| {
        let statement = support::statement(
            &account.aspk,
            &new_aspk,
            account.id,
            1,
            account.app.clock.now(),
            [9; 32],
        );
        RotateKeys {
            statement,
            keyring: keyring(2),
            certificates: vec![
                account.certificate(&new_aspk, a),
                account.certificate(&new_aspk, b),
            ],
            sealed: vec![SealedKeyFor {
                device_id: b,
                key: SealedAccountKey {
                    epoch: 2,
                    enc: Fixed::from([3; 1120]),
                    ciphertext: Fixed::from([4; 32]),
                },
            }],
            devices_version,
        }
    };

    account
        .send(a, "POST", "/v1/account/keys/rotate", rotation(read.version))
        .await
        .error(409, ErrorCode::DevicesChanged);
    let keys: AccountKeys = account.get(a, "/v1/account/keys").await.ok(200);
    assert_eq!(keys.keyring.latest, 1);

    // With the list read again, the rotation keeps a and b and drops c.
    let read: DeviceList = account.get(a, "/v1/devices").await.ok(200);
    assert_eq!(read.devices.len(), 3);

    // More certificates than the account has devices are refused.
    let mut too_many = rotation(read.version);
    too_many.certificates.extend([
        account.certificate(&new_aspk, c),
        account.certificate(&new_aspk, device(4)),
    ]);
    account
        .send(a, "POST", "/v1/account/keys/rotate", too_many)
        .await
        .error(409, ErrorCode::DevicesChanged);

    // A key sealed to the device left out, or two to one device, is refused.
    let mut left_out = rotation(read.version);
    left_out.sealed[0].device_id = c;
    account
        .send(a, "POST", "/v1/account/keys/rotate", left_out)
        .await
        .error(400, ErrorCode::BadRequest);
    let mut twice = rotation(read.version);
    twice.sealed.push(twice.sealed[0].clone());
    account
        .send(a, "POST", "/v1/account/keys/rotate", twice)
        .await
        .error(400, ErrorCode::BadRequest);
    // A sealed key of any other length does not parse.
    for (part, length) in [("enc", 1119), ("enc", 1121), ("ciphertext", 48)] {
        let mut wrong = serde_json::to_value(rotation(read.version)).unwrap();
        wrong["sealed"][0]["key"][part] = json!(Bytes::from(vec![3; length]));
        account
            .send(a, "POST", "/v1/account/keys/rotate", wrong)
            .await
            .error(400, ErrorCode::BadRequest);
    }
    // A statement or a certificate with either half of its signature wrong
    // is refused.
    let mut statement_ml_dsa = rotation(read.version);
    statement_ml_dsa.statement.signature.ml_dsa_65.0[0] ^= 1;
    let mut statement_ed25519 = rotation(read.version);
    statement_ed25519.statement.signature.ed25519.0[0] ^= 1;
    let mut certificate_ml_dsa = rotation(read.version);
    certificate_ml_dsa.certificates[1].signature.ml_dsa_65.0[0] ^= 1;
    let mut certificate_ed25519 = rotation(read.version);
    certificate_ed25519.certificates[1].signature.ed25519.0[0] ^= 1;
    for refused in [
        statement_ml_dsa,
        statement_ed25519,
        certificate_ml_dsa,
        certificate_ed25519,
    ] {
        account
            .send(a, "POST", "/v1/account/keys/rotate", refused)
            .await
            .error(400, ErrorCode::BadRequest);
    }
    account
        .send(a, "POST", "/v1/account/keys/rotate", rotation(read.version))
        .await
        .ok::<AccountKeys>(200);

    let keys: AccountKeys = account
        .get(b, "/v1/account/keys?after_epoch=1")
        .await
        .ok(200);
    assert_eq!(keys.keyring.latest, 2);
    assert_eq!(keys.aspk, new_aspk.public());
    assert_eq!(keys.rotations, vec![rotation(read.version).statement]);
    assert!(signing::statement_verifies(
        &keys.rotations[0],
        &account.aspk.public()
    ));

    let pk = account.pk();
    let stored = account.item(&pk, "KEYS").await.expect("the keys");
    assert_eq!(stored["aspk"].as_b().unwrap().as_ref().len(), 32);
    assert_eq!(stored["aspk_ml_dsa"].as_b().unwrap().as_ref().len(), 1952);
    let stored = account
        .item(&pk, "ROTATION#00000000000000000002")
        .await
        .expect("the rotation");
    assert_eq!(stored["aspk_ml_dsa"].as_b().unwrap().as_ref().len(), 1952);
    assert_eq!(stored["signature"].as_b().unwrap().as_ref().len(), 64);
    assert_eq!(
        stored["signature_ml_dsa"].as_b().unwrap().as_ref().len(),
        3309
    );
    let stored = account
        .item(&pk, &format!("DEVICE#{b}"))
        .await
        .expect("the device");
    for (name, length) in [
        ("dsk", 32),
        ("dsk_ml_dsa", 1952),
        ("dxk", 1216),
        ("signature", 64),
        ("signature_ml_dsa", 3309),
    ] {
        assert_eq!(
            stored[name].as_b().unwrap().as_ref().len(),
            length,
            "{name}"
        );
    }
    let sealed = stored["sealed"].as_m().unwrap();
    assert_eq!(sealed["enc"].as_b().unwrap().as_ref().len(), 1120);
    assert_eq!(sealed["key"].as_b().unwrap().as_ref().len(), 32);

    let sealed: SealedAccountKey = account.get(b, "/v1/devices/me/sealed-key").await.ok(200);
    assert_eq!(sealed.epoch, 2);
    assert_eq!(sealed.enc, Fixed::from([3; 1120]));
    assert_eq!(sealed.ciphertext, Fixed::from([4; 32]));
    account
        .get(c, "/v1/account")
        .await
        .error(401, ErrorCode::DeviceRevoked);

    let devices: DeviceList = account.get(a, "/v1/devices").await.ok(200);
    assert_eq!(devices.devices.len(), 2);
    for device in &devices.devices {
        assert!(
            signing::certificate_verifies(&device.certificate, &new_aspk.public()),
            "each device kept holds a certificate from the new key"
        );
    }

    let changes: Changes = account.get(a, "/v1/changes?since=0").await.ok(200);
    assert!(
        changes
            .changes
            .iter()
            .any(|change| matches!(change, Change::Keys { epoch: 2, .. }))
    );
    assert!(changes.changes.iter().any(|change| matches!(
        change,
        Change::Device { device_id, removed: true, .. } if *device_id == c
    )));
    assert_eq!(ended(&account), HashSet::from([c]));
}

#[tokio::test]
async fn a_feed_page_cut_by_bytes() {
    let Some(account) = account(&[]).await else {
        return;
    };
    let a = device(1);
    account.first_machine(a).await;

    const RECORDS: usize = 20;
    const BODY: usize = 256 * 1024;
    for n in 0..RECORDS {
        account
            .put_record(a, &format!("r{n:02}"), 0, vec![n as u8; BODY])
            .await
            .ok::<WriteResult>(200);
    }
    // r00 changes twice more, so the feed holds it three times.
    account
        .put_record(a, "r00", 1, vec![0; 16])
        .await
        .ok::<WriteResult>(200);
    account
        .put_record(a, "r00", 2, vec![0; 8])
        .await
        .ok::<WriteResult>(200);

    let mut since = 0;
    let mut pages = 0;
    let mut seen = Vec::new();
    loop {
        let changes: Changes = account
            .get(a, &format!("/v1/changes?since={since}"))
            .await
            .ok(200);
        pages += 1;
        assert!(
            changes.changes.len() < RECORDS,
            "a page holds at most 4 MiB"
        );
        for change in changes.changes {
            if let Change::Record { record, .. } = change {
                seen.push((record.id.clone(), record.version));
            }
        }
        assert!(changes.next_since > since);
        since = changes.next_since;
        if !changes.more {
            break;
        }
    }
    assert!(pages >= 2);
    let ids: HashSet<&str> = seen.iter().map(|(id, _)| id.as_str()).collect();
    assert_eq!(seen.len(), RECORDS, "each record once");
    assert_eq!(ids.len(), RECORDS);
    assert!(seen.contains(&("r00".to_owned(), 3)));

    // The listing pages by bytes too, and keeps the feed it began at.
    let mut after: Option<String> = None;
    let mut listed = 0;
    let mut feeds = HashSet::new();
    let mut pages = 0;
    loop {
        let path = match &after {
            Some(cursor) => format!("/v1/records?after={cursor}"),
            None => "/v1/records".to_owned(),
        };
        let page: RecordPage = account.get(a, &path).await.ok(200);
        pages += 1;
        listed += page.records.len();
        feeds.insert(page.feed);
        match page.next {
            Some(next) => {
                // A cursor of this listing is none of another kind's.
                account
                    .get(a, &format!("/v1/records?kind=other&after={next}"))
                    .await
                    .error(400, ErrorCode::BadRequest);
                after = Some(next);
            }
            None => break,
        }
    }
    assert!(pages >= 2);
    assert_eq!(listed, RECORDS);
    assert_eq!(feeds.len(), 1);

    // History holds r00's two replaced versions, one to a page.
    let first: HistoryList = account
        .get(a, "/v1/history?kind=note&id=r00&limit=1")
        .await
        .ok(200);
    assert_eq!(first.entries.len(), 1);
    let cursor = first.next.expect("a second page");
    let second: HistoryList = account
        .get(
            a,
            &format!("/v1/history?kind=note&id=r00&limit=1&cursor={cursor}"),
        )
        .await
        .ok(200);
    assert_eq!(second.entries.len(), 1);
    assert!(second.next.is_none());

    // A version kept for thirty days is gone from the listing after them.
    account.app.clock.advance(31 * 86_400);
    let late: HistoryList = account
        .call_signed_in(
            a,
            account.app.clock.now(),
            "GET",
            "/v1/history?kind=note&id=r00",
        )
        .await
        .ok(200);
    assert!(late.entries.is_empty());
}

#[tokio::test]
async fn a_removal_that_does_not_end_the_relay_connection() {
    let Some(account) = account(&[]).await else {
        return;
    };
    let (a, b) = (device(1), device(2));
    account.first_machine(a).await;
    account.register(b).await;
    account.relay.fail(true);

    let (captured, guard) = Captured::start();
    let removed = account
        .call(a, "DELETE", &format!("/v1/devices/{b}"), None)
        .await;
    drop(guard);
    assert_eq!(removed.status, 204, "{}", removed.body);
    assert!(account.relay.ended().is_empty());
    assert_eq!(own_ends(&account), [b]);
    let logged = captured.text();
    assert!(logged.contains("was not ended"), "{logged}");
    for id in [account.id, a, b] {
        assert!(!logged.contains(&id.to_string()), "{id} is in {logged}");
    }
    account
        .get(b, "/v1/account")
        .await
        .error(401, ErrorCode::DeviceRevoked);
}

#[tokio::test]
async fn every_removal_with_the_relay_failing() {
    let Some(account) = account(&[
        ("CHORD_RELAY_HOST", "relay.example.com"),
        ("CHORD_RELAY_ACCOUNTS", "*"),
    ])
    .await
    else {
        return;
    };
    let (a, b, c) = (device(1), device(2), device(3));
    account.first_machine(a).await;
    account.register(b).await;
    account.relay.fail(true);

    // A declined pairing of a registered joiner.
    let pairing = device(100);
    account.start_pairing(c, pairing).await.ok::<Pairing>(201);
    account.answer_pairing(a, pairing).await.ok::<Pairing>(200);
    account.register(c).await;
    let declined = account
        .call(a, "POST", &format!("/v1/pairings/{pairing}/decline"), None)
        .await;
    assert_eq!(declined.status, 200, "{}", declined.body);
    assert!(!account.registered(c).await);
    relay(&account, c, VERSION)
        .await
        .error(401, ErrorCode::DeviceRevoked);

    // Signing out everywhere.
    let signed_out = account
        .call(a, "POST", "/v1/account/sign-out-everywhere", None)
        .await;
    assert_eq!(signed_out.status, 204, "{}", signed_out.body);
    assert!(!account.registered(a).await);
    assert!(!account.registered(b).await);
    let mut event = account.event(b, "GET", "/v1/relay", None);
    event["requestContext"]["authorizer"]["jwt"]["claims"]["auth_time"] =
        json!((NOW - 1).to_string());
    account.answer(event).await.error(401, ErrorCode::SignedOut);
    relay(&account, b, VERSION)
        .await
        .error(401, ErrorCode::DeviceRevoked);

    // A reset, from a machine that signed in again in the same second and
    // registered under the keys that stay.
    let d = device(4);
    account.register(d).await;
    let reset = account.call(d, "POST", "/v1/account/reset", None).await;
    assert_eq!(reset.status, 204, "{}", reset.body);
    assert!(!account.registered(d).await);
    relay(&account, d, VERSION)
        .await
        .error(403, ErrorCode::DeviceRequired);

    // Deleting the account.
    account.first_machine(d).await;
    let deleted = account.call(d, "DELETE", "/v1/account", None).await;
    assert_eq!(deleted.status, 204, "{}", deleted.body);
    relay(&account, d, VERSION)
        .await
        .error(401, ErrorCode::Unauthorized);

    assert!(account.relay.ended().is_empty());
    assert_eq!(own_ends(&account), [c, a, b, d, d]);
}

impl Account {
    /// The feed positions of the nudges published since the last `seen`.
    fn nudges(&self, seen: &mut usize) -> Vec<u64> {
        let frames = self.relay.published().split_off(*seen);
        *seen += frames.len();
        let topic = format!("chord/v1/{}/all/server", self.id);
        frames
            .iter()
            .map(|(to, frame)| {
                assert_eq!(*to, topic);
                assert_eq!(frame[..18], [&[1, 7][..], &[0; 16]].concat());
                u64::from_be_bytes(frame[18..].try_into().expect("the header alone"))
            })
            .collect()
    }

    async fn feed(&self, device: Id) -> u64 {
        let account: chord_account_wire::Account = self.get(device, "/v1/account").await.ok(200);
        account.feed
    }
}

#[tokio::test]
async fn nudges_of_the_feed() {
    let Some(account) = account(&[
        ("CHORD_RELAY_HOST", "relay.example.com"),
        ("CHORD_RELAY_ACCOUNTS", "*"),
    ])
    .await
    else {
        return;
    };
    let (a, b, c) = (device(1), device(2), device(3));
    let mut seen = 0;
    // The keys and the first device are two changes of one write, and one
    // nudge with the position after both.
    account.first_machine(a).await;
    assert_eq!(account.nudges(&mut seen), [account.feed(a).await]);
    account.register(b).await;
    assert_eq!(account.nudges(&mut seen), [account.feed(a).await]);

    let pairing = device(100);
    account.start_pairing(c, pairing).await.ok::<Pairing>(201);
    assert_eq!(account.nudges(&mut seen), [account.feed(a).await]);
    account.answer_pairing(a, pairing).await.ok::<Pairing>(200);
    assert_eq!(account.nudges(&mut seen), [account.feed(a).await]);

    account.rename(a, b, b"label").await.ok::<Value>(200);
    assert_eq!(account.nudges(&mut seen), [account.feed(a).await]);
    let path = format!("/v1/devices/{b}");
    let removed = account.call(a, "DELETE", &path, None).await;
    assert_eq!(removed.status, 204, "{}", removed.body);
    assert_eq!(account.nudges(&mut seen), [account.feed(a).await]);

    // A change of another type moves the feed and nudges no one.
    let position = account.feed(a).await;
    account
        .put_record(a, &Id::from([7; 16]).to_string(), 0, vec![1; 64])
        .await
        .ok::<WriteResult>(200);
    account
        .send(a, "PUT", "/v1/account/settings", AccountSettings::default())
        .await
        .ok::<AccountSettings>(200);
    assert_eq!(account.feed(a).await, position + 2);
    assert_eq!(account.nudges(&mut seen), [0; 0]);

    // A write that is refused changes nothing.
    let refused = account.call(a, "DELETE", &path, None).await;
    refused.error(404, ErrorCode::NotFound);
    assert_eq!(account.nudges(&mut seen), [0; 0]);

    // An account cut off from the relay gets none, and neither does one the
    // relay is not on for. A relay that fails changes nothing.
    account.set_number("META", "relay_blocked", 1).await;
    account.rename(a, a, b"one").await.ok::<Value>(200);
    account.set_number("META", "relay_blocked", 0).await;
    let mut app = account.app.clone();
    app.config.relay.accounts = chord_account_api::config::Accounts::Listed(HashSet::new());
    let off = account.with_app(app);
    off.rename(a, a, b"two").await.ok::<Value>(200);
    account.relay.fail(true);
    account.rename(a, a, b"three").await.ok::<Value>(200);
    account.relay.fail(false);
    assert_eq!(account.nudges(&mut seen), [0; 0]);
    account.rename(a, a, b"four").await.ok::<Value>(200);
    assert_eq!(account.nudges(&mut seen), [account.feed(a).await]);
}

const ISSUER: &str = "https://account.example.com/";
const IOT_ARN: &str = "arn:aws:iot:eu-north-1:123456789012";

/// An access token for `device` of `account`, signed with the tests' key,
/// with `change` applied to its claims.
fn access_token(account: Id, device: Id, change: impl FnOnce(&mut Value)) -> String {
    let mut claims = json!({
        "iss": ISSUER,
        "aud": "chord-account-api",
        "sub": account.to_string(),
        "did": device.to_string(),
        "scope": "openid offline_access chord.sync",
        "iat": NOW - 60,
        "exp": NOW + 840,
        "auth_time": NOW - 3600,
        "client_id": "chord",
    });
    change(&mut claims);
    let mut header = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::RS256);
    header.kid = Some("test-key".into());
    header.typ = Some("at+jwt".into());
    let key = jsonwebtoken::EncodingKey::from_rsa_der(include_bytes!("vectors/relay/key.der"));
    jsonwebtoken::encode(&header, &claims, &key).expect("the token is signed")
}

/// IoT's call to the authorizer for a connect with `client_id`,
/// `username` and `token`.
fn connect(client_id: &str, username: &str, token: &str) -> Value {
    json!({
        "token": null,
        "signatureVerified": false,
        "protocols": ["tls", "mqtt"],
        "protocolData": {
            "tls": { "serverName": "relay.account.example.com" },
            "mqtt": {
                "username": username,
                "password": base64::engine::general_purpose::STANDARD.encode(token),
                "clientId": client_id,
            },
        },
        "connectionMetadata": { "id": "e5a2c3f1-0000-4000-8000-000000000000" },
    })
}

/// The relay set up for the tests' account, and anything in `more`.
async fn relay_account(more: &[(&str, &str)]) -> Option<Account> {
    let listed = Id::from([0xA0; 16]).to_string();
    let mut env = vec![
        ("CHORD_RELAY_HOST", "relay.account.example.com"),
        ("CHORD_RELAY_ACCOUNTS", listed.as_str()),
        ("CHORD_RELAY_MIN_VERSION", "1.3.0"),
        ("CHORD_ISSUER", ISSUER),
        ("CHORD_RELAY_IOT_ARN", IOT_ARN),
    ];
    env.retain(|(name, _)| !more.iter().any(|(other, _)| other == name));
    env.extend_from_slice(more);
    account(&env).await
}

/// Capture just this invocation. Never include the event or log in a failure.
async fn iot(app: &App, event: Value, refusal: Option<&str>, label: &str) -> Value {
    let (captured, guard) = Captured::start();
    let answer = handle(app, event.clone()).await;
    drop(guard);
    let log = captured.text();
    let mqtt = &event["protocolData"]["mqtt"];
    for field in ["clientId", "password"] {
        if let Some(value) = mqtt[field].as_str().filter(|v| !v.is_empty()) {
            assert!(!log.contains(value), "{label}: logged MQTT field");
        }
    }
    for id in [
        Id::from([0xA0; 16]),
        Id::from([0xB0; 16]),
        device(1),
        device(2),
        device(3),
    ] {
        assert!(!log.contains(&id.to_string()), "{label}: logged id");
    }
    let mut lines = log
        .lines()
        .filter(|line| line.contains("a relay connection is refused"));
    if let Some(reason) = refusal {
        assert!(
            answer == json!({"isAuthenticated": false}),
            "{label}: expected refusal"
        );
        let line = lines
            .next()
            .unwrap_or_else(|| panic!("{label}: missing refusal log"));
        assert!(
            line.contains(" INFO ")
                && line.ends_with(&format!("a relay connection is refused reason={reason:?}")),
            "{label}: expected refusal reason {reason}"
        );
        if reason == "the account table was not read" {
            assert!(
                log.lines()
                    .any(|line| line.contains(" ERROR ") && line.contains(reason)),
                "{label}: missing read error"
            );
        }
    }
    assert!(lines.next().is_none(), "{label}: unexpected refusal log");
    answer
}

/// Compare the complete IoT answer, including the policy string as sent.
fn assert_iot_answer(answer: Value, account: Id, device: Id, disconnect: Option<u64>, label: &str) {
    let Some(seconds) = disconnect else {
        assert!(
            answer == json!({"isAuthenticated": false}),
            "{label}: expected an IoT refusal"
        );
        return;
    };
    let hex = |id: Id| -> String { id.as_bytes().iter().map(|b| format!("{b:02x}")).collect() };
    let policy = format!(
        concat!(
            r#"{{"Statement":["#,
            r#"{{"Action":"iot:Connect","Effect":"Allow","Resource":"{arn}:client/{d}"}},"#,
            r#"{{"Action":"iot:Publish","Effect":"Allow","Resource":"{arn}:topic/chord/v1/{a}/*/{d}"}},"#,
            r#"{{"Action":"iot:Subscribe","Effect":"Allow","Resource":["#,
            r#""{arn}:topicfilter/chord/v1/{a}/{d}/+","{arn}:topicfilter/chord/v1/{a}/all/+"]}},"#,
            r#"{{"Action":"iot:Receive","Effect":"Allow","Resource":["#,
            r#""{arn}:topic/chord/v1/{a}/{d}/*","{arn}:topic/chord/v1/{a}/all/*"]}}"#,
            r#"],"Version":"2012-10-17"}}"#,
        ),
        arn = IOT_ARN,
        a = account,
        d = device,
    );
    assert!(
        answer
            == json!({
                "isAuthenticated": true,
                "principalId": format!("{}{}", hex(account), hex(device)),
                "refreshAfterInSeconds": 300,
                "disconnectAfterInSeconds": seconds,
                "policyDocuments": [policy],
            }),
        "{label}: unexpected IoT allow response"
    );
}

#[tokio::test]
async fn the_relay_authorizer_allows_a_registered_device() {
    let Some(account) = relay_account(&[]).await else {
        return;
    };
    let a = device(1);
    account.first_machine(a).await;

    let token = access_token(account.id, a, |_| {});
    let answer = handle(&account.app, connect(&a.to_string(), "?v=1.4.0", &token)).await;
    assert_iot_answer(answer, account.id, a, Some(840), "registered");

    // A token about to expire still gets IoT's least disconnect time, and
    // a refresh brings the same token as the connect did.
    let late = access_token(account.id, a, |claims| claims["exp"] = json!(NOW + 30));
    let answer = handle(&account.app, connect(&a.to_string(), "?v=1.4.0&x=y", &late)).await;
    assert_iot_answer(answer, account.id, a, Some(300), "near expiry");

    // A scope given as a list, and on for every account.
    let Some(every) = relay_account(&[("CHORD_RELAY_ACCOUNTS", "*")]).await else {
        return;
    };
    every.first_machine(a).await;
    let listed = access_token(every.id, a, |claims| {
        claims["scope"] = json!(["chord.sync", "offline_access"]);
    });
    let answer = handle(&every.app, connect(&a.to_string(), "?v=1.3.0", &listed)).await;
    assert_iot_answer(answer, every.id, a, Some(840), "scope list");
}

#[tokio::test]
async fn the_relay_authorizer_refuses() {
    let Some(account) = relay_account(&[]).await else {
        return;
    };
    let (a, b, c) = (device(1), device(2), device(3));
    account.first_machine(a).await;
    account.register(b).await;
    check::select(&account.app, "own").await;
    let good = access_token(account.id, a, |_| {});
    let id = a.to_string();
    let ask = async |client: &str, username: &str, token: &str, reason: &str, label: &str| {
        check::admission(
            &account.app,
            client,
            username.strip_prefix("?v=").unwrap_or(""),
            token,
            Some(false),
        )
        .await;
        iot(
            &account.app,
            connect(client, username, token),
            Some(reason),
            label,
        )
        .await;
    };
    let mismatch = "the client id is not the token's did";
    let no_version = "the user name carries no Chord version";
    let old = "the Chord version is below the relay's minimum";
    let verify = "the token does not verify";
    let scope = "the token lacks the scope";
    let auth = "the token has no auth_time";
    for (field, value, reason) in [
        ("password", json!("!!"), "no token"),
        ("password", json!("/w=="), "no token"),
        ("password", Value::Null, "no token"),
        ("clientId", Value::Null, mismatch),
        ("username", json!(42), no_version),
    ] {
        let mut event = connect(&id, "?v=1.4.0", &good);
        event["protocolData"]["mqtt"][field] = value;
        iot(&account.app, event, Some(reason), field).await;
    }
    ask(&id, "?v=1.4.0", "", "no token", "empty password").await;
    ask(
        &id,
        "?v=1.4.0",
        "not.a.token",
        "the token does not read",
        "bad token",
    )
    .await;
    let mut forged = good.clone();
    forged.truncate(forged.len() - 4);
    forged.push_str("AAAA");
    ask(&id, "?v=1.4.0", &forged, verify, "broken signature").await;
    for (what, reason, change) in [
        (
            "another issuer",
            verify,
            ("iss", json!("https://elsewhere.example.com/")),
        ),
        ("another audience", verify, ("aud", json!("someone-else"))),
        ("expired", "the token has expired", ("exp", json!(NOW))),
        ("no scope", scope, ("scope", json!("openid offline_access"))),
        (
            "sub not an id",
            "sub is not an id",
            ("sub", json!("account")),
        ),
        (
            "did not an id",
            "did is not an id",
            ("did", json!("device")),
        ),
        ("no did", "the token has no did", ("did", Value::Null)),
        ("negative auth_time", auth, ("auth_time", json!(-1))),
        ("fractional auth_time", auth, ("auth_time", json!(1.5))),
        ("invalid auth_time", auth, ("auth_time", json!("later"))),
        ("missing scope", scope, ("scope", Value::Null)),
        ("missing issuer", verify, ("iss", Value::Null)),
        ("missing audience", verify, ("aud", Value::Null)),
        ("missing expiry", verify, ("exp", Value::Null)),
        ("no auth_time", auth, ("auth_time", Value::Null)),
    ] {
        let token = access_token(account.id, a, |claims| {
            if change.1.is_null() {
                claims.as_object_mut().unwrap().remove(change.0);
            } else {
                claims[change.0] = change.1.clone();
            }
        });
        ask(&id, "?v=1.4.0", &token, reason, what).await;
    }
    ask(
        &b.to_string(),
        "?v=1.4.0",
        &good,
        mismatch,
        "another client",
    )
    .await;
    for (username, reason) in [
        ("", no_version),
        ("?v=", no_version),
        ("?v=soon", old),
        ("?v=1.2.9", old),
    ] {
        ask(&id, username, &good, reason, username).await;
    }
    ask(
        &c.to_string(),
        "?v=1.4.0",
        &access_token(account.id, c, |_| {}),
        "the device is not registered",
        "unregistered",
    )
    .await;
    let b_token = access_token(account.id, b, |_| {});
    assert_iot_answer(
        handle(&account.app, connect(&b.to_string(), "?v=1.4.0", &b_token)).await,
        account.id,
        b,
        Some(840),
        "before removal",
    );
    let removed = account
        .call(a, "DELETE", &format!("/v1/devices/{b}"), None)
        .await;
    assert_eq!(removed.status, 204, "{}", removed.body);
    ask(
        &b.to_string(),
        "?v=1.4.0",
        &b_token,
        "the device was removed",
        "removed",
    )
    .await;

    // A sign-out everywhere after the sign-in.
    let earlier = access_token(account.id, a, |claims| {
        claims["auth_time"] = json!(NOW - 7200)
    });
    account
        .app
        .db
        .update_item()
        .table_name(&account.app.config.table)
        .key("pk", AttributeValue::S(account.pk()))
        .key("sk", AttributeValue::S("META".into()))
        .update_expression("SET signed_out_at = :t")
        .expression_attribute_values(":t", AttributeValue::N((NOW - 5000).to_string()))
        .send()
        .await
        .expect("signed_out_at is written");
    ask(
        &id,
        "?v=1.4.0",
        &earlier,
        "the account was signed out everywhere after the sign-in",
        "signed out",
    )
    .await;
    assert_iot_answer(
        handle(&account.app, connect(&id, "?v=1.4.0", &good)).await,
        account.id,
        a,
        Some(840),
        "after sign-in",
    );

    let other = Id::from([0xB0; 16]);
    ask(
        &id,
        "?v=1.4.0",
        &access_token(other, a, |_| {}),
        "the relay is off for the account",
        "not listed",
    )
    .await;
    for unset in [
        "CHORD_RELAY_ACCOUNTS",
        "CHORD_ISSUER",
        "CHORD_RELAY_IOT_ARN",
    ] {
        let Some(unconfigured) = relay_account(&[(unset, "")]).await else {
            return;
        };
        unconfigured.first_machine(a).await;
        let reason = if unset == "CHORD_RELAY_ACCOUNTS" {
            "the relay is off for the account"
        } else {
            "the authorizer is not configured"
        };
        iot(
            &unconfigured.app,
            connect(&id, "?v=1.4.0", &good),
            Some(reason),
            unset,
        )
        .await;
    }
}

#[tokio::test]
async fn a_relay_block_refuses_the_relay_and_nothing_else() {
    let Some(mut account) = relay_account(&[]).await else {
        return;
    };
    let a = device(1);
    account.first_machine(a).await;
    check::select(&account.app, "own").await;
    let token = access_token(account.id, a, |_| {});
    account.app.tickets = check::tickets(false);
    let block = |value: AttributeValue| {
        account
            .app
            .db
            .update_item()
            .table_name(&account.app.config.table)
            .key("pk", AttributeValue::S(account.pk()))
            .key("sk", AttributeValue::S("META".into()))
            .update_expression("SET relay_blocked = :v")
            .expression_attribute_values(":v", value)
            .send()
    };
    let answer =
        || async { handle(&account.app, connect(&a.to_string(), "?v=1.4.0", &token)).await };
    assert_iot_answer(answer().await, account.id, a, Some(840), "no block");

    for (value, blocked) in [
        (AttributeValue::N("1".into()), true),
        (AttributeValue::N("0".into()), false),
        (AttributeValue::N("2".into()), true),
        (AttributeValue::S("1".into()), true),
        (AttributeValue::S("no".into()), true),
        (AttributeValue::Bool(false), true),
    ] {
        block(value.clone())
            .await
            .expect("relay_blocked is written");
        let label = format!("block {value:?}");
        check::admission(
            &account.app,
            &a.to_string(),
            VERSION,
            &token,
            Some(!blocked),
        )
        .await;
        let answer = iot(
            &account.app,
            connect(&a.to_string(), "?v=1.4.0", &token),
            blocked.then_some("the account is blocked from the relay"),
            &label,
        )
        .await;
        assert_iot_answer(answer, account.id, a, (!blocked).then_some(840), &label);
        let config: RelayConfig = relay(&account, a, VERSION).await.ok(200);
        let state = if blocked {
            RelayState::Blocked
        } else {
            RelayState::On
        };
        assert_eq!(config.state, state, "{value:?}");
        assert_eq!(config.ticket.is_some(), !blocked);
        // The account's other requests go on.
        let devices = account.get(a, "/v1/devices").await;
        assert_eq!(devices.status, 200, "{value:?}: {}", devices.body);
    }
}

#[tokio::test]
async fn the_relay_authorizer_fails_closed() {
    let Some(account) = relay_account(&[]).await else {
        return;
    };
    let a = device(1);
    account.first_machine(a).await;
    check::select(&account.app, "own").await;
    let id = a.to_string();
    let token = access_token(account.id, a, |_| {});
    let check = async |app: &App, token: &str, reason: Option<&str>, label: &str| {
        let expected = match label {
            "unreadable key set" | "no table" => None,
            _ => Some(reason.is_none()),
        };
        check::admission(app, &id, VERSION, token, expected).await;
        let answer = iot(app, connect(&id, "?v=1.4.0", token), reason, label).await;
        assert_iot_answer(
            answer,
            account.id,
            a,
            reason.is_none().then_some(840),
            label,
        );
    };
    check(&account.app, &token, None, "registered").await;

    // A token signed another way, or with a key the issuer does not publish.
    let claims: Value = {
        let payload = token.split('.').nth(1).expect("a payload");
        serde_json::from_slice(
            &base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(payload)
                .expect("base64url"),
        )
        .expect("JSON")
    };
    let mut header = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::HS256);
    header.kid = Some("test-key".into());
    let hmac = jsonwebtoken::encode(
        &header,
        &claims,
        &jsonwebtoken::EncodingKey::from_secret(include_bytes!("vectors/relay/jwks.json"))
            .expect("an HMAC key"),
    )
    .expect("the token is signed");
    check(&account.app, &hmac, Some("the token is not RS256"), "HS256").await;
    let mut header = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::RS256);
    header.kid = Some("another-key".into());
    let unknown = jsonwebtoken::encode(
        &header,
        &claims,
        &jsonwebtoken::EncodingKey::from_rsa_der(include_bytes!("vectors/relay/key.der")),
    )
    .expect("the token is signed");
    check(
        &account.app,
        &unknown,
        Some("the token's key is unknown"),
        "unknown kid",
    )
    .await;

    // The signing key and the different key named in the header are both published.
    let mut jwks: Value = serde_json::from_str(include_str!("vectors/relay/jwks.json")).unwrap();
    let mut second = jwks["keys"][0].clone();
    second["kid"] = json!("another-key");
    second["e"] = json!("Aw");
    jwks["keys"].as_array_mut().unwrap().push(second);
    let mut two = account.app.clone();
    two.keys = Keys::fixed(&jwks.to_string());
    check(
        &two,
        &unknown,
        Some("the token does not verify"),
        "signed by a different known key",
    )
    .await;

    let mut broken = account.app.clone();
    broken.keys = Keys::fixed("invalid");
    let reason = "the token's key is unknown";
    check(&broken, &token, Some(reason), "unreadable key set").await;
    for (app, expected) in [
        (&broken, Unavailable(reason)),
        (&account.app, Refused(reason)),
    ] {
        let result = chord_account_api::admission::admit(
            app,
            Broker::Iot,
            &unknown,
            Some(&id),
            Some("1.4.0"),
        )
        .await;
        assert_eq!(result.err(), Some(expected));
    }

    header.kid = None;
    let unnamed = jsonwebtoken::encode(
        &header,
        &claims,
        &jsonwebtoken::EncodingKey::from_rsa_der(include_bytes!("vectors/relay/key.der")),
    )
    .unwrap();
    check(
        &account.app,
        &unnamed,
        Some("the token names no key"),
        "no kid",
    )
    .await;

    // A table that cannot be read.
    let mut unreadable = account.app.clone();
    unreadable.config.table = "chord-account-missing".into();
    check(
        &unreadable,
        &token,
        Some("the account table was not read"),
        "no table",
    )
    .await;

    let put = |sk: String, attribute: Option<(&str, AttributeValue)>| {
        let mut request = account
            .app
            .db
            .put_item()
            .table_name(&account.app.config.table)
            .item("pk", AttributeValue::S(account.pk()))
            .item("sk", AttributeValue::S(sk));
        if let Some((name, value)) = attribute {
            request = request.item(name, value);
        }
        request.send()
    };

    // A REVOKED item whose ttl has passed no longer counts, and one whose
    // ttl does not read counts as a removal.
    let revoked = format!("REVOKED#{a}");
    for (ttl, removed) in [
        (Some(AttributeValue::N((NOW - 1).to_string())), false),
        (Some(AttributeValue::N(NOW.to_string())), false),
        (Some(AttributeValue::N((NOW + 1).to_string())), true),
        (None, true),
        (Some(AttributeValue::S("later".into())), true),
    ] {
        put(revoked.clone(), ttl.clone().map(|ttl| ("ttl", ttl)))
            .await
            .expect("REVOKED is written");
        check(
            &account.app,
            &token,
            removed.then_some("the device was removed"),
            &format!("ttl {ttl:?}"),
        )
        .await;
    }
    account
        .app
        .db
        .delete_item()
        .table_name(&account.app.config.table)
        .key("pk", AttributeValue::S(account.pk()))
        .key("sk", AttributeValue::S(revoked))
        .send()
        .await
        .expect("REVOKED is deleted");
    check(&account.app, &token, None, "revocation cleared").await;

    put(
        "META".into(),
        Some(("signed_out_at", AttributeValue::N((NOW - 3600).to_string()))),
    )
    .await
    .unwrap();
    let equal = access_token(account.id, a, |claims| {
        claims["auth_time"] = json!((NOW - 3600).to_string())
    });
    check(&account.app, &equal, None, "equal sign-out").await;

    // A signed_out_at that does not read.
    account
        .app
        .db
        .update_item()
        .table_name(&account.app.config.table)
        .key("pk", AttributeValue::S(account.pk()))
        .key("sk", AttributeValue::S("META".into()))
        .update_expression("SET signed_out_at = :t")
        .expression_attribute_values(":t", AttributeValue::S("0".into()))
        .send()
        .await
        .expect("signed_out_at is written");
    check(
        &account.app,
        &token,
        Some("the account's signed_out_at is malformed"),
        "malformed signed_out_at",
    )
    .await;
}

#[tokio::test]
async fn relay_admission_and_account_checks_are_independent_of_iot() {
    use chord_account_api::admission::{admit, check_account};

    let Some(account) = relay_account(&[("CHORD_RELAY_IOT_ARN", "")]).await else {
        return;
    };
    let a = device(1);
    account.first_machine(a).await;
    let token = access_token(account.id, a, |_| {});
    let allowed = admit(
        &account.app,
        Broker::Iot,
        &token,
        Some(&a.to_string()),
        Some("1.3.0"),
    )
    .await
    .expect("a registered device");
    assert!(allowed.account == account.id && allowed.device == a);
    assert!(allowed.auth_time == NOW - 3600 && allowed.exp == NOW + 840);
    assert!(allowed.settings == &account.app.config.relay);

    let mut app = account.app.clone();
    app.keys = Keys::default();
    app.config.relay.issuer = None;
    app.config.relay.min_version = "2.0.0".into();
    let check = async |app: &App| {
        check_account(
            app,
            Broker::Iot,
            allowed.account,
            allowed.device,
            allowed.auth_time,
            NOW,
        )
        .await
    };
    assert_eq!(check(&app).await, Ok(()));
    assert_eq!(
        check_account(
            &app,
            Broker::Iot,
            account.id,
            device(2),
            allowed.auth_time,
            NOW
        )
        .await,
        Err(Refused("the device is not registered"))
    );

    let put = async |sk: &str, name: &str, value: u64| {
        app.db
            .put_item()
            .table_name(&app.config.table)
            .item("pk", AttributeValue::S(account.pk()))
            .item("sk", AttributeValue::S(sk.into()))
            .item(name, AttributeValue::N(value.to_string()))
            .send()
            .await
            .unwrap();
    };
    let delete = async |sk: &str| {
        app.db
            .delete_item()
            .table_name(&app.config.table)
            .key("pk", AttributeValue::S(account.pk()))
            .key("sk", AttributeValue::S(sk.into()))
            .send()
            .await
            .unwrap();
    };
    let revoked = format!("REVOKED#{a}");
    put(&revoked, "ttl", NOW + 1).await;
    assert_eq!(check(&app).await, Err(Refused("the device was removed")));
    delete(&revoked).await;
    put("META", "signed_out_at", allowed.auth_time + 1).await;
    assert_eq!(
        check(&app).await,
        Err(Refused(
            "the account was signed out everywhere after the sign-in"
        ))
    );
    put("META", "relay_blocked", 1).await;
    assert_eq!(
        check(&app).await,
        Err(Refused("the account is blocked from the relay"))
    );
    delete("META").await;
    assert_eq!(
        check(&app).await,
        Err(Refused("the account does not exist"))
    );

    app.config.relay.host.clear();
    assert_eq!(
        check(&app).await,
        Err(Refused("the relay is off for the account"))
    );
}

/// Inspect the relay reads and fail one in isolation.
#[derive(Debug)]
struct RelayReads {
    seen: Arc<Mutex<Vec<String>>>,
    fail: Option<String>,
}

impl Intercept for RelayReads {
    fn name(&self) -> &'static str {
        "RelayReads"
    }

    fn read_before_execution(
        &self,
        context: &BeforeSerializationInterceptorContextRef<'_>,
        _: &mut ConfigBag,
    ) -> Result<(), BoxError> {
        use aws_sdk_dynamodb::operation::batch_get_item::BatchGetItemInput;
        use aws_sdk_dynamodb::operation::get_item::GetItemInput;
        // GET authenticates the caller in a separate batch.
        if context
            .input()
            .downcast_ref::<BatchGetItemInput>()
            .is_some()
        {
            return Ok(());
        }
        let input = context
            .input()
            .downcast_ref::<GetItemInput>()
            .expect("GetItem");
        let sk = input.key().unwrap()["sk"].as_s().unwrap();
        assert_eq!(input.consistent_read(), Some(true));
        let names = input.expression_attribute_names().unwrap();
        let mut attributes: Vec<_> = input
            .projection_expression()
            .unwrap()
            .split(',')
            .map(|name| names[name.trim()].as_str())
            .collect();
        attributes.sort_unstable();
        match sk.split('#').next().unwrap() {
            "META" => assert_eq!(attributes, ["pk", "relay_blocked", "signed_out_at"]),
            "REVOKED" => assert_eq!(attributes, ["pk", "ttl"]),
            "DEVICE" => assert_eq!(attributes, ["pk"]),
            "SWITCH" => {
                assert_eq!(input.key().unwrap()["pk"].as_s().unwrap(), "RELAY");
                assert_eq!(attributes, ["destination", "enrolment", "pk", "revision"]);
            }
            _ => panic!("unexpected relay read"),
        }
        self.seen.lock().unwrap().push(sk.clone());
        if self.fail.as_ref() == Some(sk) {
            return Err("failed relay read".into());
        }
        Ok(())
    }
}

#[tokio::test]
async fn relay_reads_only_after_rollout_and_requires_every_read() {
    use chord_account_api::admission::check_account;
    let Some(account) = relay_account(&[]).await else {
        return;
    };
    let a = device(1);
    account.first_machine(a).await;
    let token = access_token(account.id, a, |_| {});
    let event = || connect(&a.to_string(), "?v=1.4.0", &token);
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
    let app = intercepted(None);
    let other = access_token(Id::from([0xB0; 16]), a, |_| {});
    iot(
        &app,
        connect(&a.to_string(), "?v=1.4.0", &other),
        Some("the relay is off for the account"),
        "unlisted",
    )
    .await;
    assert!(seen.lock().unwrap().is_empty());

    assert_iot_answer(
        handle(&app, event()).await,
        account.id,
        a,
        Some(840),
        "all reads",
    );
    let expected = [format!("DEVICE#{a}"), "META".into(), format!("REVOKED#{a}")];
    let mut reads = std::mem::take(&mut *seen.lock().unwrap());
    reads.sort();
    assert!(reads == expected, "expected exactly three relay reads");

    let reason = "the account table was not read";
    let get = || account.event(a, "GET", "/v1/relay", None);
    let mut enabled = intercepted(Some("SWITCH".into()));
    assert_eq!(handle(&enabled, get()).await["statusCode"], 200);
    assert!(seen.lock().unwrap().is_empty());
    enabled.config.relay.own_host = Some("link-1.account.example.com".into());
    let mut unlisted = enabled.clone();
    unlisted.config.relay.accounts = chord_account_api::config::Accounts::Listed(HashSet::new());
    assert_eq!(handle(&unlisted, get()).await["statusCode"], 200);
    assert!(seen.lock().unwrap().is_empty());
    assert_eq!(handle(&enabled, get()).await["statusCode"], 500);
    assert_eq!(*seen.lock().unwrap(), ["SWITCH"]);
    iot(&enabled, event(), Some(reason), "switch read failed").await;
    assert_eq!(
        check_account(&enabled, Broker::Own, account.id, a, NOW - 3600, NOW).await,
        Err(Unavailable(reason))
    );
    for sk in expected {
        let label = sk.split('#').next().unwrap();
        let failing = intercepted(Some(sk.clone()));
        iot(&failing, event(), Some(reason), label).await;
        assert_eq!(
            check_account(&failing, Broker::Iot, account.id, a, NOW - 3600, NOW).await,
            Err(Unavailable(reason)),
            "{label}"
        );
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
    iot(
        &app,
        event(),
        Some("the account does not exist"),
        "missing META with registered device",
    )
    .await;
}

#[tokio::test]
async fn a_failed_iot_grant_write_refuses_the_connection_and_logs_only_the_code() {
    use aws_sdk_dynamodb::config::{
        RuntimeComponents, interceptors::BeforeSerializationInterceptorContextMut,
    };
    use aws_sdk_dynamodb::operation::put_item::PutItemInput;

    #[derive(Debug)]
    struct MissingGrantTable;

    impl Intercept for MissingGrantTable {
        fn name(&self) -> &'static str {
            "MissingGrantTable"
        }

        fn modify_before_serialization(
            &self,
            context: &mut BeforeSerializationInterceptorContextMut<'_>,
            _: &RuntimeComponents,
            _: &mut ConfigBag,
        ) -> Result<(), BoxError> {
            if let Some(put) = context.input_mut().downcast_mut::<PutItemInput>() {
                put.table_name = Some("missing-grant-table".into());
            }
            Ok(())
        }
    }

    let Some(mut account) =
        relay_account(&[("CHORD_RELAY_OWN_HOST", "link-1.account.example.com")]).await
    else {
        return;
    };
    let a = device(1);
    account.first_machine(a).await;
    let token = access_token(account.id, a, |_| {});
    let event = connect(&a.to_string(), "?v=1.4.0", &token);
    let db = account
        .app
        .db
        .config()
        .to_builder()
        .interceptor(MissingGrantTable);
    account.app.db = aws_sdk_dynamodb::Client::from_conf(db.build());
    let (captured, guard) = Captured::start();
    let answer = handle(&account.app, event).await;
    drop(guard);
    assert!(answer == json!({"isAuthenticated":false}));
    let log = captured.text();
    assert!(log.lines().any(|line| line.contains(" ERROR ")
        && line.contains("grant_write")
        && line.contains("ResourceNotFoundException")));
    for private in [
        "missing-grant-table",
        &token,
        &a.to_string(),
        &account.id.to_string(),
    ] {
        assert!(!log.contains(private));
    }
}

#[tokio::test]
async fn the_stage_alone_selects_the_relay_on_connect_and_refresh() {
    use chord_account_api::admission::check_account;
    let own = "link-1.account.example.com";
    let Some(mut account) = relay_account(&[("CHORD_RELAY_OWN_HOST", own)]).await else {
        return;
    };
    let a = device(1);
    account.first_machine(a).await;
    let token = access_token(account.id, a, |claims| claims["destination"] = json!("iot"));
    let event = || connect(&a.to_string(), "?v=1.4.0&destination=iot", &token);
    let mut request = account.event(
        a,
        "GET",
        "/v1/relay?destination=own",
        Some(json!({"destination":"own"})),
    );
    request["headers"]["destination"] = json!("own");
    request["requestContext"]["authorizer"]["jwt"]["claims"]["destination"] = json!("own");
    let response = handle(&account.app, request).await;
    assert_eq!(response["headers"]["cache-control"], "no-store");
    let mut expected: RelayConfig =
        serde_json::from_str(response["body"].as_str().unwrap()).unwrap();
    assert_eq!(expected.state, RelayState::On);
    assert_eq!(expected.host, "relay.account.example.com");
    iot(&account.app, event(), None, "missing switch").await;

    let put = async |destination: AttributeValue, revision: AttributeValue| {
        account
            .app
            .db
            .put_item()
            .table_name(&account.app.config.table)
            .item("pk", AttributeValue::S("RELAY".into()))
            .item("sk", AttributeValue::S("SWITCH".into()))
            .item("destination", destination)
            .item("revision", revision)
            .send()
            .await
            .unwrap();
    };
    let check =
        async |relay| check_account(&account.app, relay, account.id, a, NOW - 3600, NOW).await;
    let wrong = "the account is assigned to the other relay";
    let string = |v: &str| AttributeValue::S(v.into());
    let number = |v: &str| AttributeValue::N(v.into());
    put(string("own"), number("1")).await;
    expected.host = own.into();
    assert_eq!(
        relay(&account, a, VERSION).await.ok::<RelayConfig>(200),
        expected
    );
    iot(&account.app, event(), Some(wrong), "refresh after switch").await;
    iot(&account.app, event(), Some(wrong), "new connect").await;
    assert_eq!(check(Broker::Own).await, Ok(()));
    let mut unlisted = account.app.clone();
    unlisted.config.relay.accounts =
        chord_account_api::config::Accounts::Listed(Default::default());
    let response = handle(&unlisted, account.event(a, "GET", "/v1/relay", None)).await;
    let off: RelayConfig = serde_json::from_str(response["body"].as_str().unwrap()).unwrap();
    assert_eq!(off.state, RelayState::Off);
    assert_eq!(off.host, "relay.account.example.com");
    assert_eq!(
        check_account(&unlisted, Broker::Own, account.id, a, NOW - 3600, NOW).await,
        Err(Refused("the relay is off for the account"))
    );
    let old: RelayConfig = relay(&account, a, "1.2.9").await.ok(200);
    assert_eq!(old.state, RelayState::UpgradeRequired);
    assert_eq!(old.host, "relay.account.example.com");

    put(string("iot"), number("2")).await;
    expected.host = "relay.account.example.com".into();
    assert_eq!(
        relay(&account, a, VERSION).await.ok::<RelayConfig>(200),
        expected
    );
    assert_eq!(check(Broker::Own).await, Err(Refused(wrong)));
    iot(&account.app, event(), None, "back on IoT").await;
    for (destination, revision) in [
        (string("other"), number("3")),
        (number("1"), number("4")),
        (string("own"), string("5")),
        (string("iot"), number("-1")),
    ] {
        put(destination, revision).await;
        relay(&account, a, VERSION)
            .await
            .error(500, ErrorCode::Internal);
        for relay in [Broker::Iot, Broker::Own] {
            assert!(matches!(check(relay).await, Err(Unavailable(_))));
        }
    }

    account.app.config.relay.own_host = None;
    assert_eq!(
        relay(&account, a, VERSION).await.ok::<RelayConfig>(200),
        expected
    );
    iot(&account.app, event(), None, "disabled").await;
}

/// `GET /v1/relay` from `device`, with `version` as its `Chord-Version`.
async fn relay(account: &Account, device: Id, version: &str) -> Answer {
    let mut event = account.event(device, "GET", "/v1/relay", None);
    event["headers"]["chord-version"] = json!(version);
    account.answer(event).await
}

#[tokio::test]
async fn the_relay_for_a_listed_account() {
    let listed = format!("{},{}", device(9), Id::from([0xA0; 16]));
    let Some(account) = account(&[
        ("CHORD_RELAY_HOST", "relay.example.com"),
        ("CHORD_RELAY_ACCOUNTS", &listed),
        ("CHORD_RELAY_MIN_VERSION", "1.3.0"),
    ])
    .await
    else {
        return;
    };
    let (a, b, c) = (device(1), device(2), device(3));
    account.first_machine(a).await;
    account.register(b).await;

    let config: RelayConfig = relay(&account, a, VERSION).await.ok(200);
    assert_eq!(
        config,
        RelayConfig {
            state: RelayState::On,
            ticket: None,
            host: "relay.example.com".into(),
            port: 443,
            websocket_path: "/mqtt".into(),
            authorizer: None,
            topic_prefix: "chord/v1".into(),
            max_publishes_per_second: 80,
            max_bytes_per_second: 409_600,
            max_frame_bytes: 122_880,
            min_chord_version: "1.3.0".into(),
        }
    );
    // A Chord the API takes and the relay does not.
    let old: RelayConfig = relay(&account, a, "1.2.9").await.ok(200);
    assert_eq!(old.state, RelayState::UpgradeRequired);
    assert_eq!(old.host, "relay.example.com");

    // The block workflow's attribute.
    let block = |value: &str| {
        account
            .app
            .db
            .update_item()
            .table_name(&account.app.config.table)
            .key("pk", AttributeValue::S(account.pk()))
            .key("sk", AttributeValue::S("META".into()))
            .update_expression("SET relay_blocked = :v")
            .expression_attribute_values(":v", AttributeValue::N(value.into()))
            .send()
    };
    block("1").await.expect("the block is written");
    let blocked: RelayConfig = relay(&account, a, VERSION).await.ok(200);
    assert_eq!(blocked.state, RelayState::Blocked);
    assert_eq!(blocked.min_chord_version, "1.3.0");
    let blocked_and_old: RelayConfig = relay(&account, a, "1.2.9").await.ok(200);
    assert_eq!(blocked_and_old.state, RelayState::Blocked);
    block("0").await.expect("the block is cleared");
    let cleared: RelayConfig = relay(&account, a, VERSION).await.ok(200);
    assert_eq!(cleared.state, RelayState::On);

    // A device that is not registered, or was removed, is told nothing.
    relay(&account, c, VERSION)
        .await
        .error(403, ErrorCode::DeviceRequired);
    let removed = account
        .call(a, "DELETE", &format!("/v1/devices/{b}"), None)
        .await;
    assert_eq!(removed.status, 204, "{}", removed.body);
    relay(&account, b, VERSION)
        .await
        .error(401, ErrorCode::DeviceRevoked);
    // The API's own minimum comes first.
    relay(&account, a, "0.9.0")
        .await
        .error(426, ErrorCode::UpgradeRequired);
}

#[tokio::test]
async fn the_relay_off_unless_listed() {
    let a = device(1);

    // No relay is set up.
    let Some(unset) = account(&[("CHORD_RELAY_ACCOUNTS", "*")]).await else {
        return;
    };
    unset.first_machine(a).await;
    let config: RelayConfig = relay(&unset, a, VERSION).await.ok(200);
    assert_eq!(config.state, RelayState::Off);
    assert_eq!(config.host, "");
    assert_eq!(config.min_chord_version, "0.0.0");

    // Set up, and listing other accounts or none.
    for listed in [device(9).to_string(), String::new()] {
        let Some(mut other) = account(&[
            ("CHORD_RELAY_HOST", "relay.example.com"),
            ("CHORD_RELAY_ACCOUNTS", &listed),
            ("CHORD_RELAY_AUTHORIZER", "chord-relay"),
        ])
        .await
        else {
            return;
        };
        other.first_machine(a).await;
        other.app.tickets = check::tickets(false);
        let config: RelayConfig = relay(&other, a, VERSION).await.ok(200);
        assert_eq!(config.state, RelayState::Off, "listing {listed:?}");
        assert!(config.ticket.is_none());
        assert_eq!(config.host, "relay.example.com");
        assert_eq!(config.authorizer.as_deref(), Some("chord-relay"));
    }

    // On for every account.
    let Some(every) = account(&[
        ("CHORD_RELAY_HOST", "relay.example.com"),
        ("CHORD_RELAY_ACCOUNTS", "*"),
    ])
    .await
    else {
        return;
    };
    every.first_machine(a).await;
    let config: RelayConfig = relay(&every, a, VERSION).await.ok(200);
    assert_eq!(config.state, RelayState::On);
}

#[tokio::test]
async fn a_reset() {
    let Some(account) = account(&[]).await else {
        return;
    };
    let (a, b) = (device(1), device(2));
    account.first_machine(a).await;
    account.register(b).await;
    for id in ["x", "y"] {
        account
            .put_record(a, id, 0, b"before".to_vec())
            .await
            .ok::<WriteResult>(200);
    }
    account
        .put_record(a, "x", 1, b"before, again".to_vec())
        .await
        .ok::<WriteResult>(200);
    let pairing = device(100);
    account
        .start_pairing(device(3), pairing)
        .await
        .ok::<Pairing>(201);
    let before: chord_account_wire::Account = account.get(a, "/v1/account").await.ok(200);
    assert_eq!(before.usage.records, 2);

    let reset = account.call(a, "POST", "/v1/account/reset", None).await;
    assert_eq!(reset.status, 204, "{}", reset.body);
    // The resetting machine's device is removed too, and registers again.
    assert_eq!(ended(&account), HashSet::from([a, b]));

    // The account is empty at once: no keys, no devices, nothing counted.
    let after: chord_account_wire::Account = account.get(a, "/v1/account").await.ok(200);
    assert_eq!(after.usage.records, 0);
    assert_eq!(after.usage.record_bytes, 0);
    assert_eq!(after.usage.devices, 0);
    assert_eq!(after.feed, before.feed + 1);
    account
        .get(a, "/v1/account/keys")
        .await
        .error(404, ErrorCode::NoKeys);
    account
        .get(a, "/v1/records")
        .await
        .error(403, ErrorCode::DeviceRequired);
    account
        .get(b, "/v1/account")
        .await
        .error(401, ErrorCode::DeviceRevoked);

    // The request removed nothing else: what the account held stays in the
    // table for the sweep, under a marker that carries the cutoff.
    let pk = account.pk();
    let stale = account.item(&pk, "REC#note#y").await.expect("y stays");
    assert_eq!(stale.get("gen"), Some(&AttributeValue::N("0".into())));
    let marker = account
        .item(&pk, "RESET#00000000000000000001")
        .await
        .expect("the reset's marker");
    assert_eq!(marker.get("gen"), Some(&AttributeValue::N("1".into())));
    assert_eq!(
        marker.get("sweep_pk"),
        Some(&AttributeValue::S("SWEEP".into()))
    );
    assert_eq!(
        marker.get("sweep_due"),
        Some(&AttributeValue::N((NOW + URL_DEAD).to_string()))
    );

    // The machine goes on as the account's first, and what it writes is of
    // the new generation.
    account.first_machine(a).await;
    let listed: RecordPage = account.get(a, "/v1/records").await.ok(200);
    assert!(listed.records.is_empty());
    account
        .get(a, "/v1/records/note/x")
        .await
        .error(404, ErrorCode::NotFound);
    let history: HistoryList = account.get(a, "/v1/history?kind=note&id=x").await.ok(200);
    assert!(history.entries.is_empty());
    let open: PairingList = account.get(a, "/v1/pairings").await.ok(200);
    assert!(open.pairings.is_empty());
    account
        .start_pairing(device(3), pairing)
        .await
        .ok::<Pairing>(201);

    account
        .put_record(a, "x", 3, b"after".to_vec())
        .await
        .error(409, ErrorCode::VersionConflict);
    let written: WriteResult = account
        .put_record(a, "x", 0, b"after".to_vec())
        .await
        .ok(200);
    assert_eq!(written.version, 1);
    let fresh = account.item(&pk, "REC#note#x").await.expect("x is written");
    assert_eq!(fresh.get("gen"), Some(&AttributeValue::N("1".into())));
    let history: HistoryList = account.get(a, "/v1/history?kind=note&id=x").await.ok(200);
    assert!(history.entries.is_empty());
    let listed: RecordPage = account.get(a, "/v1/records").await.ok(200);
    assert_eq!(listed.records.len(), 1);
    let usage: chord_account_wire::Account = account.get(a, "/v1/account").await.ok(200);
    assert_eq!(usage.usage.records, 1);
    assert_eq!(usage.usage.devices, 1);

    // The feed begins again at the reset.
    account
        .get(a, "/v1/changes?since=0")
        .await
        .error(410, ErrorCode::CursorExpired);
    let changes: Changes = account
        .get(a, &format!("/v1/changes?since={}", before.feed))
        .await
        .ok(200);
    assert!(matches!(changes.changes[0], Change::Account { feed } if feed == after.feed));
    assert!(changes.changes.iter().any(|change| matches!(
        change,
        Change::Record { record, .. } if record.id == "x" && record.version == 1
    )));

    // An hour takes two resets.
    let reset = account.call(a, "POST", "/v1/account/reset", None).await;
    assert_eq!(reset.status, 204, "{}", reset.body);
    account.first_machine(a).await;
    account
        .call(a, "POST", "/v1/account/reset", None)
        .await
        .error(429, ErrorCode::RateLimited);
    account.app.clock.advance(3600);
    let reset = account.call(a, "POST", "/v1/account/reset", None).await;
    assert_eq!(reset.status, 204, "{}", reset.body);
}

#[tokio::test]
async fn a_listing_over_what_a_reset_left() {
    const DEAD: usize = 2_000;
    let Some(mut account) = account(&[]).await else {
        return;
    };
    account.app.config.read_items = 100;
    let a = device(1);
    account.first_machine(a).await;
    // Records of the generation the reset ends, as the table holds them
    // until the sweep.
    let pk = account.pk();
    for chunk in (0..DEAD).collect::<Vec<_>>().chunks(25) {
        let mut batch = account.app.db.batch_write_item();
        let requests = chunk
            .iter()
            .map(|n| {
                let put = aws_sdk_dynamodb::types::PutRequest::builder()
                    .item("pk", AttributeValue::S(pk.clone()))
                    .item("sk", AttributeValue::S(format!("REC#note#d{n:04}")))
                    .item("gen", AttributeValue::N("0".into()))
                    .build()
                    .expect("a put");
                aws_sdk_dynamodb::types::WriteRequest::builder()
                    .put_request(put)
                    .build()
            })
            .collect();
        batch = batch.request_items(&account.app.config.table, requests);
        let written = batch.send().await.expect("the batch is written");
        assert!(written.unprocessed_items.is_none_or(|left| left.is_empty()));
    }
    let reset = account.call(a, "POST", "/v1/account/reset", None).await;
    assert_eq!(reset.status, 204, "{}", reset.body);
    account.first_machine(a).await;
    for id in ["a", "z"] {
        account
            .put_record(a, id, 0, b"after".to_vec())
            .await
            .ok::<WriteResult>(200);
    }

    // Each page reads a hundred items and stops, so the listing passes the
    // dead records in pages that hold little or nothing.
    let (mut pages, mut empty, mut listed) = (0, 0, Vec::new());
    let mut after: Option<String> = None;
    loop {
        let path = match &after {
            Some(after) => format!("/v1/records?after={after}"),
            None => "/v1/records".to_owned(),
        };
        let page: RecordPage = account.get(a, &path).await.ok(200);
        pages += 1;
        if page.records.is_empty() {
            assert!(page.next.is_some());
            empty += 1;
        }
        listed.extend(page.records.into_iter().map(|record| record.id));
        match page.next {
            Some(next) => after = Some(next),
            None => break,
        }
    }
    assert_eq!(pages, 21);
    assert_eq!(empty, 19);
    assert_eq!(listed, ["a", "z"]);
}

#[tokio::test]
async fn signed_out_everywhere() {
    let Some(account) = account(&[]).await else {
        return;
    };
    let (a, b, c) = (device(1), device(2), device(3));
    account.first_machine(a).await;
    account.register(b).await;

    let signed_out = account
        .call(a, "POST", "/v1/account/sign-out-everywhere", None)
        .await;
    assert_eq!(signed_out.status, 204, "{}", signed_out.body);
    assert_eq!(ended(&account), HashSet::from([a, b]));

    // A sign-in before that second is refused, whatever the device.
    for device in [a, b, c] {
        account
            .call_signed_in(device, NOW - 1, "GET", "/v1/account")
            .await
            .error(401, ErrorCode::SignedOut);
    }
    // One of that same second survives, as it does at the issuer, unless its
    // device was registered and so removed.
    account
        .get(a, "/v1/account")
        .await
        .error(401, ErrorCode::DeviceRevoked);
    account
        .get(c, "/v1/account")
        .await
        .ok::<chord_account_wire::Account>(200);
    // After a new sign-in the old devices stay removed, and a new one is not
    // registered.
    account
        .call_signed_in(a, NOW + 1, "GET", "/v1/account")
        .await
        .error(401, ErrorCode::DeviceRevoked);
    let seen: chord_account_wire::Account = account
        .call_signed_in(c, NOW + 1, "GET", "/v1/account")
        .await
        .ok(200);
    assert_eq!(seen.usage.devices, 0);
    account
        .call_signed_in(c, NOW + 1, "GET", "/v1/devices")
        .await
        .error(403, ErrorCode::DeviceRequired);
    // The keys stay, so the new device registers under them.
    let keys: AccountKeys = account
        .call_signed_in(c, NOW + 1, "GET", "/v1/account/keys")
        .await
        .ok(200);
    assert_eq!(keys.keyring.latest, 1);
}

#[tokio::test]
async fn what_chord_remote_may_not_do() {
    let Some(account) = account(&[]).await else {
        return;
    };
    let remote = device(1);
    let keys = serde_json::to_value(CreateKeys {
        aspk: account.aspk.public(),
        keyring: keyring(1),
        device: account.registration(remote),
    })
    .unwrap();

    // An account without keys: chord-remote may not make them.
    account
        .call_as(
            "chord-remote",
            remote,
            "PUT",
            "/v1/account/keys",
            Some(keys),
        )
        .await
        .error(403, ErrorCode::ClientNotAllowed);
    account
        .call_as("chord-remote", remote, "GET", "/v1/account/keys", None)
        .await
        .error(404, ErrorCode::NoKeys);

    // Once the account has keys and the machine has registered, it syncs,
    // and still neither resets nor deletes the account.
    let desktop = device(2);
    account.first_machine(desktop).await;
    let registered = account
        .call_as(
            "chord-remote",
            remote,
            "POST",
            "/v1/devices",
            Some(serde_json::to_value(account.registration(remote)).unwrap()),
        )
        .await;
    assert_eq!(registered.status, 201, "{}", registered.body);
    account
        .call_as("chord-remote", remote, "GET", "/v1/devices", None)
        .await
        .ok::<Value>(200);
    account
        .call_as("chord-remote", remote, "POST", "/v1/account/reset", None)
        .await
        .error(403, ErrorCode::ClientNotAllowed);
    account
        .call_as("chord-remote", remote, "DELETE", "/v1/account", None)
        .await
        .error(403, ErrorCode::ClientNotAllowed);
    assert!(account.registered(desktop).await);
    assert!(account.item(&account.pk(), "META").await.is_some());

    // The same requests as chord-desktop pass the client check.
    account
        .call_as("chord-desktop", desktop, "DELETE", "/v1/account", None)
        .await
        .ok::<Value>(204);
}

#[tokio::test]
async fn a_deleted_account() {
    let Some(account) = account(&[]).await else {
        return;
    };
    let a = device(1);
    account.first_machine(a).await;
    account
        .put_record(a, "x", 0, b"one".to_vec())
        .await
        .ok::<WriteResult>(200);
    // The link the issuer wrote for the hash in `META`.
    account
        .app
        .db
        .put_item()
        .table_name(&account.app.config.table)
        .item("pk", AttributeValue::S("GITHUB#hash".into()))
        .item("sk", AttributeValue::S("LINK".into()))
        .item("account", AttributeValue::S(account.id.to_string()))
        .send()
        .await
        .expect("the link is written");

    // The sign-in is older than ten minutes.
    account.app.clock.advance(11 * 60);
    account
        .call(a, "DELETE", "/v1/account", None)
        .await
        .error(403, ErrorCode::SignInRequired);
    let fresh = account.app.clock.now() - 60;
    let deleted = account
        .call_signed_in(a, fresh, "DELETE", "/v1/account")
        .await;
    assert_eq!(deleted.status, 204, "{}", deleted.body);
    assert_eq!(ended(&account), HashSet::from([a]));

    account
        .call_signed_in(a, fresh, "GET", "/v1/account")
        .await
        .error(401, ErrorCode::Unauthorized);
    let pk = account.pk();
    assert!(account.item(&pk, "META").await.is_none());
    assert!(account.item(&pk, "KEYS").await.is_none());
    assert!(account.item("GITHUB#hash", "LINK").await.is_none());
    // What the account held is left to the sweep under the PURGE item.
    assert!(account.item(&pk, "REC#note#x").await.is_some());
    let purge = account
        .item(&format!("PURGE#{}", account.id), "PURGE")
        .await
        .expect("the PURGE item");
    assert_eq!(
        purge.get("sweep_pk"),
        Some(&AttributeValue::S("SWEEP".into()))
    );
}

#[tokio::test]
async fn refused_before_the_account_is_read() {
    let Some(account) = account(&[]).await else {
        return;
    };
    let a = device(1);
    account.first_machine(a).await;

    let mut event = account.event(a, "GET", "/v1/account", None);
    event["headers"]["x-chord-origin-secret"] = json!("another secret");
    account
        .answer(event)
        .await
        .error(401, ErrorCode::Unauthorized);
    let mut event = account.event(a, "GET", "/v1/account", None);
    event["headers"]
        .as_object_mut()
        .unwrap()
        .remove("x-chord-origin-secret");
    account
        .answer(event)
        .await
        .error(401, ErrorCode::Unauthorized);

    let mut event = account.event(a, "GET", "/v1/account", None);
    event["headers"]["chord-version"] = json!("0.9.9");
    account
        .answer(event)
        .await
        .error(426, ErrorCode::UpgradeRequired);
    let mut event = account.event(a, "GET", "/v1/account", None);
    event["headers"]["chord-version"] = json!("soon");
    account
        .answer(event)
        .await
        .error(400, ErrorCode::BadRequest);

    let mut event = account.event(a, "PUT", "/v1/records/note/x", None);
    event["body"] = json!("x".repeat((1 << 20) + 1));
    account.answer(event).await.error(413, ErrorCode::TooLarge);

    account
        .get(a, "/v1/nothing")
        .await
        .error(404, ErrorCode::NotFound);
}

#[tokio::test]
async fn the_feed_and_the_hour() {
    let Some(account) = account(&[("CHORD_LIMIT_WRITES_PER_HOUR", "2")]).await else {
        return;
    };
    let a = device(1);
    account.first_machine(a).await;

    let written: WriteResult = account.put_record(a, "x", 0, b"one".to_vec()).await.ok(200);
    // The record is gone from the table, as after the sweep: its change has
    // nothing to show, and the page still moves past it.
    account
        .app
        .db
        .delete_item()
        .table_name(&account.app.config.table)
        .key("pk", AttributeValue::S(account.pk()))
        .key("sk", AttributeValue::S("REC#note#x".into()))
        .send()
        .await
        .expect("the record is deleted");
    let changes: Changes = account
        .get(a, &format!("/v1/changes?since={}", written.feed - 1))
        .await
        .ok(200);
    assert!(changes.changes.is_empty());
    assert_eq!(changes.next_since, written.feed);
    assert!(!changes.more);
    let changes: Changes = account
        .get(a, &format!("/v1/changes?since={}", written.feed))
        .await
        .ok(200);
    assert!(changes.changes.is_empty());
    account
        .get(a, &format!("/v1/changes?since={}", written.feed + 1))
        .await
        .error(400, ErrorCode::BadRequest);

    account
        .put_record(a, "y", 0, b"two".to_vec())
        .await
        .ok::<WriteResult>(200);
    let limited = account
        .put_record(a, "z", 0, b"three".to_vec())
        .await
        .error(429, ErrorCode::RateLimited);
    assert!(limited.retry_after.is_some_and(|seconds| seconds <= 3600));
    account
        .delete_record(a, "y", 1)
        .await
        .error(429, ErrorCode::RateLimited);
    // The next hour counts from nothing.
    account.app.clock.advance(3600);
    account
        .put_record(a, "z", 0, b"three".to_vec())
        .await
        .ok::<WriteResult>(200);
}

#[tokio::test]
async fn a_device_and_its_sizes() {
    let Some(account) = account(&[("CHORD_LIMIT_DEVICES", "2")]).await else {
        return;
    };
    let (a, b, c) = (device(1), device(2), device(3));
    account.first_machine(a).await;

    let update = UpdateDevice {
        chord_version: Some("1.5.0".into()),
        label: Some(Bytes::from(b"another label".to_vec())),
        collects_messages: None,
        collects_parts: None,
    };
    let updated: chord_account_wire::Device = account
        .send(a, "PATCH", "/v1/devices/me", update)
        .await
        .ok(200);
    assert_eq!(updated.chord_version, "1.5.0");
    assert_eq!(updated.label, Bytes::from(b"another label".to_vec()));
    assert!(updated.current);
    let large = UpdateDevice {
        chord_version: None,
        label: Some(Bytes::from(vec![1; 1025])),
        collects_messages: None,
        collects_parts: None,
    };
    account
        .send(a, "PATCH", "/v1/devices/me", large)
        .await
        .error(413, ErrorCode::TooLarge);
    let mut registration = account.registration(b);
    registration.label = Bytes::from(vec![1; 1025]);
    account
        .send(b, "POST", "/v1/devices", registration)
        .await
        .error(413, ErrorCode::TooLarge);
    let mut registration = account.registration(b);
    registration.chord_version = "1".repeat(65);
    account
        .send(b, "POST", "/v1/devices", registration)
        .await
        .error(413, ErrorCode::TooLarge);

    let settings = AccountSettings {
        transcript_retention_days: Some(30),
    };
    let set: AccountSettings = account
        .send(a, "PUT", "/v1/account/settings", settings.clone())
        .await
        .ok(200);
    assert_eq!(set, settings);

    account.register(b).await;
    account
        .send(c, "POST", "/v1/devices", account.registration(c))
        .await
        .error(413, ErrorCode::QuotaExceeded);
    // A device removes itself, and its token is of no more use.
    let removed = account.call(b, "DELETE", "/v1/devices/me", None).await;
    assert_eq!(removed.status, 204, "{}", removed.body);
    account
        .get(b, "/v1/account")
        .await
        .error(401, ErrorCode::DeviceRevoked);
    account
        .call(a, "DELETE", &format!("/v1/devices/{b}"), None)
        .await
        .error(404, ErrorCode::NotFound);
    account.register(c).await;
}

/// An update that gives a device `label`.
fn named(label: &[u8]) -> UpdateDevice {
    UpdateDevice {
        chord_version: None,
        label: Some(Bytes::from(label.to_vec())),
        collects_messages: None,
        collects_parts: None,
    }
}

impl Account {
    async fn rename(&self, by: Id, device: Id, label: &[u8]) -> Answer {
        self.send(by, "PATCH", &format!("/v1/devices/{device}"), named(label))
            .await
    }

    /// The label the device list gives `device`.
    async fn label(&self, reader: Id, device: Id) -> Bytes {
        let list: DeviceList = self.get(reader, "/v1/devices").await.ok(200);
        let listed = list.devices.into_iter().find(|one| one.id == device);
        listed.expect("the device is listed").label
    }

    /// What `counter` holds this hour.
    async fn counted(&self, counter: &str) -> u64 {
        let hour = self.app.clock.now() / 3600;
        let item = self
            .item(&self.pk(), &format!("RATE#{counter}#{hour:020}"))
            .await;
        item.map_or(0, |item| {
            item["count"].as_n().expect("a number").parse().unwrap()
        })
    }

    /// The devices version and the feed position.
    async fn position(&self) -> (String, String) {
        let meta = self.item(&self.pk(), "META").await.expect("META");
        let number = |name: &str| meta[name].as_n().expect("a number").clone();
        (number("devices_version"), number("feed"))
    }
}

#[tokio::test]
async fn a_device_renames_another() {
    let Some(account) = account(&[]).await else {
        return;
    };
    let (a, b, c) = (device(1), device(2), device(3));
    account.first_machine(a).await;
    account.register(b).await;
    account.register(c).await;
    let before: DeviceList = account.get(c, "/v1/devices").await.ok(200);
    let since = account
        .get(c, "/v1/changes?since=0")
        .await
        .ok::<Changes>(200)
        .next_since;

    let renamed: chord_account_wire::Device = account.rename(a, b, b"studio").await.ok(200);
    assert_eq!(renamed.id, b);
    assert_eq!(renamed.label, Bytes::from(b"studio".to_vec()));
    assert!(!renamed.current);

    // Nothing but the label of the one device changed.
    let after: DeviceList = account.get(c, "/v1/devices").await.ok(200);
    let mut expected = before.clone();
    expected.version += 1;
    for listed in &mut expected.devices {
        if listed.id == b {
            listed.label = Bytes::from(b"studio".to_vec());
        }
    }
    assert_eq!(after, expected);

    // The others learn of it from the feed, once.
    let changes: Changes = account
        .get(c, &format!("/v1/changes?since={since}"))
        .await
        .ok(200);
    assert!(
        matches!(
            &changes.changes[..],
            [Change::Device { device_id, removed: false, .. }] if *device_id == b
        ),
        "{changes:?}"
    );

    // The renamed device is still one of the account's, and a machine
    // signed in with `chord-remote` renames another too.
    account.get(b, "/v1/records").await.ok::<Value>(200);
    account
        .call_as(
            "chord-remote",
            b,
            "PATCH",
            &format!("/v1/devices/{a}"),
            Some(serde_json::to_value(named(b"laptop")).unwrap()),
        )
        .await
        .ok::<chord_account_wire::Device>(200);
    assert_eq!(account.label(c, a).await, Bytes::from(b"laptop".to_vec()));
}

#[tokio::test]
async fn a_device_renames_itself() {
    let Some(account) = account(&[]).await else {
        return;
    };
    let (a, b) = (device(1), device(2));
    account.first_machine(a).await;
    account.register(b).await;
    let (version, feed) = account.position().await;

    // A Chord version alone tells the others nothing.
    let report = UpdateDevice {
        chord_version: Some("1.5.0".into()),
        label: None,
        collects_messages: None,
        collects_parts: None,
    };
    let updated: chord_account_wire::Device = account
        .send(a, "PATCH", "/v1/devices/me", report.clone())
        .await
        .ok(200);
    assert_eq!(updated.chord_version, "1.5.0");
    assert_eq!(account.position().await, (version, feed.clone()));

    // A label does, by `me` and by the device's own id.
    for (path, label) in [
        ("/v1/devices/me".to_owned(), b"one"),
        (format!("/v1/devices/{a}"), b"two"),
    ] {
        let since = account.position().await.1;
        let version = account.position().await.0;
        let updated: chord_account_wire::Device =
            account.send(a, "PATCH", &path, named(label)).await.ok(200);
        assert!(updated.current);
        assert_eq!(updated.label, Bytes::from(label.to_vec()));
        assert_eq!(updated.chord_version, "1.5.0");
        let moved = account.position().await.0;
        assert_eq!(
            moved.parse::<u64>().unwrap(),
            version.parse::<u64>().unwrap() + 1
        );
        let changes: Changes = account
            .get(b, &format!("/v1/changes?since={since}"))
            .await
            .ok(200);
        assert!(
            matches!(
                &changes.changes[..],
                [Change::Device { device_id, removed: false, .. }] if *device_id == a
            ),
            "{changes:?}"
        );
    }
    // The device's own id takes its Chord version too.
    account
        .send(a, "PATCH", &format!("/v1/devices/{a}"), report)
        .await
        .ok::<chord_account_wire::Device>(200);
}

#[tokio::test]
async fn a_mark_cleared_many_times_at_once() {
    let Some(account) = account(&[]).await else {
        return;
    };
    let a = device(1);
    account.first_machine(a).await;
    let report = |version: &str, collects| UpdateDevice {
        chord_version: Some(version.into()),
        label: None,
        collects_messages: Some(collects),
        collects_parts: None,
    };
    let set = report("1.5.0", true);
    let set = account.send(a, "PATCH", "/v1/devices/me", set).await;
    set.ok::<chord_account_wire::Device>(200);
    let before: u64 = account.position().await.1.parse().unwrap();
    // Each finds the mark set as it comes in. One clears it, and the others
    // have nothing to tell the other devices.
    let clear = || account.send(a, "PATCH", "/v1/devices/me", report("1.4.0", false));
    let (one, two, three, four) = tokio::join!(clear(), clear(), clear(), clear());
    for answer in [one, two, three, four] {
        let device: chord_account_wire::Device = answer.ok(200);
        assert!(!device.collects_messages);
        assert_eq!(device.chord_version, "1.4.0");
    }
    let after: u64 = account.position().await.1.parse().unwrap();
    assert_eq!(after, before + 1);
    assert_eq!(account.counted("labels").await, 1);
}

#[tokio::test]
async fn marks_said_differently_at_once() {
    let Some(account) = account(&[]).await else {
        return;
    };
    let a = device(1);
    account.first_machine(a).await;
    let report = |version: &str, messages, parts| UpdateDevice {
        chord_version: Some(version.into()),
        label: None,
        collects_messages: messages,
        collects_parts: parts,
    };
    let send = async |update| {
        account
            .send(a, "PATCH", "/v1/devices/me", update)
            .await
            .ok::<chord_account_wire::Device>(200)
    };
    // Each is read against a computer that collects messages alone. The one
    // that commits last says all of what it is, whatever the other wrote.
    for _ in 0..10 {
        send(report("1.5.0", Some(true), None)).await;
        tokio::join!(
            send(report("1.4.0", None, None)),
            send(report("1.6.0", Some(true), Some(true))),
            send(report("1.5.0", Some(true), None)),
        );
        let list: DeviceList = account.get(a, "/v1/devices").await.ok(200);
        let device = &list.devices[0];
        let marks = (device.collects_messages, device.collects_parts);
        let said = match device.chord_version.as_str() {
            "1.4.0" => (false, false),
            "1.5.0" => (true, false),
            _ => (true, true),
        };
        assert_eq!(marks, said, "{}", device.chord_version);
        account.app.clock.advance(3600);
    }
}

#[tokio::test]
async fn a_computer_that_collects_messages() {
    let Some(account) = account(&[("CHORD_LIMIT_LABELS_PER_HOUR", "4")]).await else {
        return;
    };
    let (a, b, phone) = (device(1), device(2), device(3));
    account.first_machine(a).await;
    account.pair_phone(a, device(100), phone).await;
    let registration = RegisterDevice {
        collects_messages: true,
        ..account.registration(b)
    };
    let registered: chord_account_wire::Device = account
        .send(b, "POST", "/v1/devices", registration)
        .await
        .ok(201);
    assert!(registered.collects_messages);
    let marked = async || {
        let list: DeviceList = account.get(phone, "/v1/devices").await.ok(200);
        let marked = list.devices.iter().filter(|one| one.collects_messages);
        marked.map(|one| one.id).collect::<Vec<_>>()
    };
    assert_eq!(marked().await, [b]);

    let report = |chord_version: Option<&str>, collects_messages| UpdateDevice {
        chord_version: chord_version.map(str::to_owned),
        label: None,
        collects_messages,
        collects_parts: None,
    };
    let send = async |device: Id, update| -> chord_account_wire::Device {
        account
            .send(device, "PATCH", "/v1/devices/me", update)
            .await
            .ok(200)
    };
    // The same said again changes nothing, whichever version says it.
    let position = account.position().await;
    let same = send(b, report(Some("1.5.0"), Some(true))).await;
    assert!(same.collects_messages);
    assert_eq!(same.chord_version, "1.5.0");
    send(b, report(None, Some(true))).await;
    assert_eq!(account.position().await, position);
    assert_eq!(account.counted("labels").await, 0);

    // A Chord that says nothing of messages does not collect them, and the
    // phone hears of it in the feed. The devices version stays, since no
    // name or key has changed.
    let since = account.position().await.1;
    assert!(!send(b, report(Some("1.4.0"), None)).await.collects_messages);
    assert_eq!(marked().await, []);
    let path = format!("/v1/changes?since={since}");
    let changes: Changes = account.get(phone, &path).await.ok(200);
    assert!(
        matches!(
            &changes.changes[..],
            [Change::Device { device_id, removed: false, .. }] if *device_id == b
        ),
        "{changes:?}"
    );
    assert_eq!(account.position().await.0, position.0);
    let back = send(b, report(Some("1.5.0"), Some(true))).await;
    assert!(back.collects_messages);
    assert_eq!(back.chord_version, "1.5.0");
    assert_eq!(marked().await, [b]);

    // A label alone leaves the mark, and so does one with it.
    account.rename(a, b, b"a name").await.ok::<Value>(200);
    assert_eq!(marked().await, [b]);
    // Only the computer itself says it.
    let path = format!("/v1/devices/{b}");
    let both = UpdateDevice {
        collects_messages: Some(false),
        collects_parts: None,
        ..named(b"another")
    };
    for update in [report(None, Some(false)), both] {
        account
            .send(a, "PATCH", &path, update)
            .await
            .error(400, ErrorCode::BadRequest);
    }
    // A phone collects nothing, whatever it says.
    assert!(
        !send(phone, report(None, Some(true)))
            .await
            .collects_messages
    );
    assert_eq!(marked().await, [b]);

    // Each time the mark is set counts with the labels, so that no device
    // moves the feed without end. A version alone is still taken, and so is
    // one that clears the mark, which a computer that no longer collects
    // could otherwise not say.
    assert_eq!(account.counted("labels").await, 2);
    for label in [b"one", b"two"] {
        account.rename(a, b, label).await.ok::<Value>(200);
    }
    let cleared = send(b, report(Some("1.4.0"), None)).await;
    assert!(!cleared.collects_messages);
    assert_eq!(cleared.chord_version, "1.4.0");
    assert_eq!(marked().await, []);
    assert_eq!(account.counted("labels").await, 4);
    account
        .send(b, "PATCH", "/v1/devices/me", report(None, Some(true)))
        .await
        .error(429, ErrorCode::RateLimited);
    send(b, report(Some("1.6.0"), None)).await;
    // Registering again without it, a computer no longer collects.
    account.app.clock.advance(3600);
    send(b, report(None, Some(true))).await;
    // A label counts, whatever is reported with it.
    let both = UpdateDevice {
        collects_messages: Some(false),
        collects_parts: None,
        ..named(b"another")
    };
    send(b, both).await;
    assert_eq!(account.counted("labels").await, 2);
    send(b, report(None, Some(true))).await;
    account.register(b).await;
    assert_eq!(marked().await, []);
}

#[tokio::test]
async fn a_computer_that_collects_parts() {
    let Some(account) = account(&[]).await else {
        return;
    };
    let (a, b, phone) = (device(1), device(2), device(3));
    account.first_machine(a).await;
    account.pair_phone(a, device(100), phone).await;
    let registration = RegisterDevice {
        collects_messages: true,
        collects_parts: true,
        ..account.registration(b)
    };
    let registered: chord_account_wire::Device = account
        .send(b, "POST", "/v1/devices", registration.clone())
        .await
        .ok(201);
    assert!(registered.collects_messages && registered.collects_parts);
    let marks = async |of: Id| {
        let list: DeviceList = account.get(phone, "/v1/devices").await.ok(200);
        let device = list.devices.iter().find(|one| one.id == of).unwrap();
        (device.collects_messages, device.collects_parts)
    };
    assert_eq!(marks(b).await, (true, true));

    let report = |messages, parts| UpdateDevice {
        chord_version: Some("1.6.0".into()),
        label: None,
        collects_messages: messages,
        collects_parts: parts,
    };
    let send = async |device: Id, update| {
        account
            .send(device, "PATCH", "/v1/devices/me", update)
            .await
            .ok::<chord_account_wire::Device>(200)
    };
    // The same said again moves nothing.
    let position = account.position().await;
    send(b, report(Some(true), Some(true))).await;
    assert_eq!(account.position().await, position);
    // A Chord from before parts loses this mark alone, and the phone hears
    // of it.
    send(b, report(Some(true), None)).await;
    assert_eq!(marks(b).await, (true, false));
    assert_ne!(account.position().await.1, position.1);
    assert_eq!(account.counted("labels").await, 0);
    send(b, report(Some(true), Some(true))).await;
    assert_eq!(marks(b).await, (true, true));
    assert_eq!(account.counted("labels").await, 1);
    // One from before messages loses both.
    send(b, report(None, None)).await;
    assert_eq!(marks(b).await, (false, false));

    // Without messages there are no parts to collect.
    send(b, report(None, Some(true))).await;
    assert_eq!(marks(b).await, (false, false));
    let parts_alone = RegisterDevice {
        collects_messages: false,
        ..registration
    };
    let again = account.send(b, "POST", "/v1/devices", parts_alone).await;
    assert!(!again.ok::<chord_account_wire::Device>(201).collects_parts);
    // A phone collects none, and no device says it of another.
    send(phone, report(Some(true), Some(true))).await;
    assert_eq!(marks(phone).await, (false, false));
    let path = format!("/v1/devices/{b}");
    let of_another = UpdateDevice {
        collects_parts: Some(true),
        ..named(b"another")
    };
    account
        .send(a, "PATCH", &path, of_another)
        .await
        .error(400, ErrorCode::BadRequest);
}

#[tokio::test]
async fn renames_that_are_refused() {
    let Some(mut account) = account(&[]).await else {
        return;
    };
    let (a, b, gone, unknown) = (device(1), device(2), device(3), device(4));
    account.first_machine(a).await;
    account.register(b).await;
    account.register(gone).await;
    let removed = account
        .call(a, "DELETE", &format!("/v1/devices/{gone}"), None)
        .await;
    assert_eq!(removed.status, 204, "{}", removed.body);
    let before = account.position().await;
    let label = account.label(a, b).await;

    // A device that was removed, one that never was, and no id at all.
    for id in [gone.to_string(), unknown.to_string(), "x".to_owned()] {
        account
            .send(a, "PATCH", &format!("/v1/devices/{id}"), named(b"a name"))
            .await
            .error(404, ErrorCode::NotFound);
    }
    // By a removed device, and by one that is not registered.
    account
        .rename(gone, b, b"a name")
        .await
        .error(401, ErrorCode::DeviceRevoked);
    account
        .rename(unknown, b, b"a name")
        .await
        .error(403, ErrorCode::DeviceRequired);

    // A label is held to the same checks by either path.
    let path = format!("/v1/devices/{b}");
    for path in ["/v1/devices/me", &path] {
        account
            .send(a, "PATCH", path, named(&[1; 1025]))
            .await
            .error(413, ErrorCode::TooLarge);
        for label in [json!("not base64!"), json!(7)] {
            account
                .send(a, "PATCH", path, json!({ "label": label }))
                .await
                .error(400, ErrorCode::BadRequest);
        }
    }
    // Another device's Chord version is its own to report, and an update
    // of another device without a label changes nothing.
    for update in [
        json!({"chord_version": "9.0.0"}),
        json!({"chord_version": "9.0.0", "label": Bytes::from(b"a name".to_vec())}),
        json!({}),
    ] {
        account
            .send(a, "PATCH", &path, update)
            .await
            .error(400, ErrorCode::BadRequest);
    }
    assert_eq!(account.position().await, before);
    assert_eq!(account.label(a, b).await, label);

    // Another account in the same table, whose device names `b` by its id.
    let (first, other) = (account.id, Id::from([0xB0; 16]));
    put_meta(&account.app.db, &account.app.config.table, other).await;
    account.id = other;
    let stranger = device(5);
    account.first_machine(stranger).await;
    let there = account.position().await;
    account
        .rename(stranger, b, b"stolen")
        .await
        .error(404, ErrorCode::NotFound);
    assert_eq!(account.position().await, there);
    assert!(
        account
            .item(&account.pk(), &format!("DEVICE#{b}"))
            .await
            .is_none()
    );
    account.id = first;
    assert_eq!(account.position().await, before);
    assert_eq!(account.label(a, b).await, label);
}

#[tokio::test]
async fn labels_are_counted_by_the_hour() {
    let Some(account) = account(&[("CHORD_LIMIT_LABELS_PER_HOUR", "2")]).await else {
        return;
    };
    let (a, b) = (device(1), device(2));
    account.first_machine(a).await;
    account.register(b).await;
    // One refused for its size or for its device is not counted.
    account
        .rename(a, b, &[1; 1025])
        .await
        .error(413, ErrorCode::TooLarge);
    for _ in 0..3 {
        account
            .rename(a, device(3), b"a name")
            .await
            .error(404, ErrorCode::NotFound);
    }
    assert_eq!(account.counted("labels").await, 0);
    account
        .rename(a, b, b"one")
        .await
        .ok::<chord_account_wire::Device>(200);
    account
        .send(b, "PATCH", "/v1/devices/me", named(b"two"))
        .await
        .ok::<chord_account_wire::Device>(200);
    // The account's devices share the count, whichever is named.
    for path in ["/v1/devices/me".to_owned(), format!("/v1/devices/{b}")] {
        let limited = account
            .send(a, "PATCH", &path, named(b"three"))
            .await
            .error(429, ErrorCode::RateLimited);
        assert!(limited.retry_after.is_some_and(|seconds| seconds <= 3600));
    }
    // Registering again writes the label too, while a device new to the
    // account is not held up.
    account
        .send(b, "POST", "/v1/devices", account.registration(b))
        .await
        .error(429, ErrorCode::RateLimited);
    account.register(device(4)).await;
    assert_eq!(account.counted("labels").await, 2);
    // A Chord version alone is still taken.
    let report = UpdateDevice {
        chord_version: Some("1.5.0".into()),
        label: None,
        collects_messages: None,
        collects_parts: None,
    };
    account
        .send(a, "PATCH", "/v1/devices/me", report)
        .await
        .ok::<chord_account_wire::Device>(200);
    account.app.clock.advance(3600);
    account
        .rename(a, b, b"three")
        .await
        .ok::<chord_account_wire::Device>(200);
    account.register(b).await;
    assert_eq!(account.counted("labels").await, 2);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_rename_and_other_writes_at_once() {
    let Some(account) = account(&[]).await else {
        return;
    };
    let (a, b, c) = (device(1), device(2), device(3));
    account.first_machine(a).await;
    account.register(b).await;
    account.register(c).await;
    let rename = |device: Id| {
        let body = serde_json::to_value(named(b"renamed")).unwrap();
        account.event(a, "PATCH", &format!("/v1/devices/{device}"), Some(body))
    };
    let gone = async |device: Id| {
        let sk = format!("DEVICE#{device}");
        account.item(&account.pk(), &sk).await.is_none()
    };

    // Another write lands after the rename read the account: the rename is
    // made again, and counts once.
    let settings = serde_json::to_value(AccountSettings {
        transcript_retention_days: Some(30),
    })
    .unwrap();
    let event = account.event(b, "PUT", "/v1/account/settings", Some(settings));
    let (app, status) = account.with_between(event);
    let renamed = handle(&app, rename(b)).await;
    assert_eq!(status.load(Ordering::SeqCst), 200);
    assert_eq!(renamed["statusCode"], 200, "{renamed}");
    assert_eq!(account.counted("labels").await, 1);

    // The device is removed there: the rename is refused and not counted.
    let event = account.event(a, "DELETE", &format!("/v1/devices/{b}"), None);
    let (app, status) = account.with_between(event);
    let refused = handle(&app, rename(b)).await;
    assert_eq!(status.load(Ordering::SeqCst), 204);
    assert_eq!(refused["statusCode"], 404, "{refused}");
    assert!(gone(b).await);

    // The device's item goes with the feed left where it was, so nothing but
    // the rename's own condition on the item refuses it.
    let before = account.position().await;
    let delete = {
        let app = account.app.clone();
        let pk = account.pk();
        async move || {
            app.db
                .delete_item()
                .table_name(&app.config.table)
                .key("pk", AttributeValue::S(pk))
                .key("sk", AttributeValue::S(format!("DEVICE#{c}")))
                .send()
                .await
                .expect("the item is deleted");
        }
    };
    let refused = handle(&account.between(delete), rename(c)).await;
    assert_eq!(refused["statusCode"], 404, "{refused}");
    assert!(gone(c).await);
    assert_eq!(account.position().await, before);
    assert_eq!(account.counted("labels").await, 1);
}

#[tokio::test]
async fn a_pairing_at_its_edges() {
    let Some(account) = account(&[("CHORD_LIMIT_PAIRINGS_PER_HOUR", "2")]).await else {
        return;
    };
    let a = device(1);
    account.first_machine(a).await;
    let (joiner, other, pairing) = (device(2), device(3), device(102));

    let large = StartPairing {
        pairing_id: pairing,
        msg_a: Bytes::from(vec![1; 65]),
        xwing: Fixed::from([5; 1216]),
        platform: Platform::Linux,
        chord_version: VERSION.into(),
    };
    account
        .send(joiner, "POST", "/v1/pairings", large)
        .await
        .error(413, ErrorCode::TooLarge);

    account
        .start_pairing(joiner, pairing)
        .await
        .ok::<Pairing>(201);
    // An X-Wing key, an encapsulation or a seal of any other length does not
    // parse.
    let mut short = serde_json::to_value(StartPairing {
        pairing_id: device(110),
        msg_a: Bytes::from(b"msg a".to_vec()),
        xwing: Fixed::from([5; 1216]),
        platform: Platform::Linux,
        chord_version: VERSION.into(),
    })
    .unwrap();
    short["xwing"] = json!(Bytes::from(vec![5; 1215]));
    account
        .send(joiner, "POST", "/v1/pairings", short)
        .await
        .error(400, ErrorCode::BadRequest);
    let answer = AnswerPairing {
        msg_b: Bytes::from(b"msg b".to_vec()),
        enc: Fixed::from([6; 1120]),
        sealed: Fixed::from([7; 56]),
    };
    for (part, length) in [("enc", 1119), ("sealed", 57), ("sealed", 256)] {
        let mut wrong = serde_json::to_value(&answer).unwrap();
        wrong[part] = json!(Bytes::from(vec![1; length]));
        account
            .send(a, "POST", &format!("/v1/pairings/{pairing}/answer"), wrong)
            .await
            .error(400, ErrorCode::BadRequest);
    }
    account.answer_pairing(a, pairing).await.ok::<Pairing>(200);

    // Only the device that started a pairing sees its answer or finishes it.
    account
        .get(other, &format!("/v1/pairings/{pairing}"))
        .await
        .error(403, ErrorCode::DeviceRequired);
    account
        .finish_pairing(other, pairing, PairingOutcome::Mismatch)
        .await
        .error(409, ErrorCode::PairingClosed);
    account
        .finish_pairing(a, pairing, PairingOutcome::Joined)
        .await
        .error(409, ErrorCode::PairingClosed);

    // A pairing past its ten minutes is kept a day as expired, and its id is
    // free after that.
    account.app.clock.advance(11 * 60);
    account
        .start_pairing(other, pairing)
        .await
        .error(409, ErrorCode::PairingClosed);
    account.app.clock.advance(86_400);
    let again: Pairing = account.start_pairing(other, pairing).await.ok(201);
    assert_eq!(again.state, PairingState::Pending);
    account
        .get(joiner, &format!("/v1/pairings/{pairing}"))
        .await
        .error(403, ErrorCode::DeviceRequired);

    account
        .start_pairing(device(4), device(104))
        .await
        .ok::<Pairing>(201);
    account
        .start_pairing(device(5), device(105))
        .await
        .error(429, ErrorCode::RateLimited);
}

#[tokio::test]
async fn a_registration_needs_both_halves_of_its_signature() {
    let Some(account) = account(&[]).await else {
        return;
    };
    let (a, b) = (device(1), device(2));
    account.first_machine(a).await;

    let mut ml_dsa = account.registration(b);
    ml_dsa.certificate.signature.ml_dsa_65.0[0] ^= 1;
    let mut ed25519 = account.registration(b);
    ed25519.certificate.signature.ed25519.0[0] ^= 1;
    // Signed by a key whose Ed25519 half is the account's and whose ML-DSA
    // half is not.
    let mut mixed = account.registration(b);
    let other = HybridKey::from_seeds([7; 32], [0x27; 32]);
    mixed.certificate = account.certificate(&other, b);
    for refused in [ml_dsa, ed25519, mixed] {
        account
            .send(b, "POST", "/v1/devices", refused)
            .await
            .error(400, ErrorCode::BadRequest);
    }
    account.register(b).await;
}

const DAY: u64 = 86_400;
/// How long after its URL was issued an object may still arrive.
const URL_DEAD: u64 = chord_account_api::storage::URL_SECONDS + 60;
/// How long a PUT begun before that may still take.
const PUT_SECONDS: u64 = chord_account_api::storage::PUT_SECONDS;

impl Account {
    async fn begin_segment(&self, device: Id, session: Id, segment: BeginSegment) -> Answer {
        self.send(
            device,
            "POST",
            &format!("/v1/transcripts/{session}/segments"),
            segment,
        )
        .await
    }

    async fn commit_segment(&self, device: Id, session: Id, seq: u32) -> Answer {
        let path = format!("/v1/transcripts/{session}/segments/{seq}/commit");
        self.call(device, "POST", &path, None).await
    }

    /// Puts an object through the URL of `upload`, as a machine would, and
    /// answers with its key.
    fn upload(&self, upload: &Upload, size: u64, sha256: Option<[u8; 32]>) -> String {
        let key = upload
            .url
            .strip_prefix("memory:put:")
            .expect("a URL of the memory store");
        self.bucket.put(key, Object { size, sha256 });
        key.to_owned()
    }

    /// Begins, uploads and commits segment `seq` of `size` bytes, and
    /// answers with the commit and the object's key.
    async fn segment(
        &self,
        device: Id,
        session: Id,
        seq: u32,
        size: u64,
    ) -> (CommitResult, String) {
        let begun: Upload = self
            .begin_segment(device, session, plain(seq, size))
            .await
            .ok(200);
        let key = self.upload(&begun, size, Some(digest(seq as u8)));
        let committed = self.commit_segment(device, session, seq).await.ok(200);
        (committed, key)
    }

    async fn begin_asset(&self, device: Id, id: Id, size: u64, sha: u8) -> Answer {
        let asset = BeginAsset {
            id,
            size,
            sha256: Bytes::from(digest(sha).to_vec()),
            epoch: 1,
        };
        self.send(device, "POST", "/v1/assets", asset).await
    }

    async fn usage(&self, device: Id) -> Usage {
        let account: chord_account_wire::Account = self.get(device, "/v1/account").await.ok(200);
        account.usage
    }

    /// A whole run of the sweep.
    async fn sweep(&self) -> Value {
        sweep(&self.app, Budget::default()).await
    }

    /// A run of the sweep that stops after `visits` items.
    async fn sweep_some(&self, visits: usize) -> Value {
        let budget = Budget {
            visits,
            ..Budget::default()
        };
        sweep(&self.app, budget).await
    }

    /// A whole run of the sweep whose visits each handle at most `items`.
    async fn sweep_items(&self, items: usize) -> Value {
        let budget = Budget {
            items,
            ..Budget::default()
        };
        sweep(&self.app, budget).await
    }

    /// Puts an object that no item names.
    fn orphan(&self, key: &str) {
        self.bucket.put(
            key,
            Object {
                size: 1,
                sha256: None,
            },
        );
    }

    /// The sort keys under the account that begin with `prefix`.
    async fn sort_keys(&self, prefix: &str) -> Vec<String> {
        self.items()
            .await
            .iter()
            .filter_map(|item| item.get("sk")?.as_s().ok().cloned())
            .filter(|sk| sk.starts_with(prefix))
            .collect()
    }

    /// Every item under the account.
    async fn items(&self) -> Vec<HashMap<String, AttributeValue>> {
        let mut items = Vec::new();
        let mut start = None;
        loop {
            let output = self
                .app
                .db
                .query()
                .table_name(&self.app.config.table)
                .key_condition_expression("pk = :pk")
                .expression_attribute_values(":pk", AttributeValue::S(self.pk()))
                .set_exclusive_start_key(start)
                .consistent_read(true)
                .send()
                .await
                .expect("the account is read");
            items.extend(output.items.unwrap_or_default());
            start = output.last_evaluated_key;
            if start.is_none() {
                return items;
            }
        }
    }

    /// Asserts that an item of the account names every object the bucket
    /// holds, so that none is left where no sweep will find it.
    async fn assert_named(&self) {
        let named: HashSet<String> = self
            .items()
            .await
            .iter()
            .filter_map(|item| item.get("object")?.as_s().ok().cloned())
            .collect();
        for key in self.bucket.keys() {
            assert!(named.contains(&key), "no item names {key}");
        }
    }
}

/// A segment that is not part of a base, whose SHA-256 is that of `seq`.
fn plain(seq: u32, size: u64) -> BeginSegment {
    BeginSegment {
        seq,
        size,
        sha256: Bytes::from(digest(seq as u8).to_vec()),
        epoch: 1,
        base: false,
        more: false,
    }
}

/// A SHA-256 to stand for an object's; the API never hashes the bytes.
fn digest(n: u8) -> [u8; 32] {
    [n; 32]
}

fn number(item: &HashMap<String, AttributeValue>, name: &str) -> Option<u64> {
    item.get(name)?.as_n().ok()?.parse().ok()
}

#[tokio::test]
async fn segments_begun_and_committed() {
    let Some(account) = account(&[("CHORD_LIMIT_SEGMENT_BYTES", "1000")]).await else {
        return;
    };
    let a = device(1);
    account.first_machine(a).await;
    let session = Id::from([0x51; 16]);

    account
        .get(a, &format!("/v1/transcripts/{session}"))
        .await
        .error(404, ErrorCode::NotFound);
    account
        .begin_segment(a, session, plain(0, 10))
        .await
        .error(400, ErrorCode::BadRequest);
    account
        .begin_segment(a, session, plain(2, 10))
        .await
        .error(409, ErrorCode::VersionConflict);
    account
        .begin_segment(a, session, plain(1, 1001))
        .await
        .error(413, ErrorCode::TooLarge);
    account
        .begin_segment(a, session, plain(1, 0))
        .await
        .error(400, ErrorCode::BadRequest);
    let more_without_base = BeginSegment {
        more: true,
        ..plain(1, 10)
    };
    account
        .begin_segment(a, session, more_without_base)
        .await
        .error(400, ErrorCode::BadRequest);

    let begun: Upload = account
        .begin_segment(a, session, plain(1, 100))
        .await
        .ok(200);
    assert_eq!(
        begun.headers.get("content-length").map(String::as_str),
        Some("100")
    );
    // Beginning it again the same way gives the same upload.
    let again: Upload = account
        .begin_segment(a, session, plain(1, 100))
        .await
        .ok(200);
    assert_eq!(again.url, begun.url);

    account
        .commit_segment(a, session, 1)
        .await
        .error(400, ErrorCode::BadRequest);
    account.upload(&begun, 99, Some(digest(1)));
    account
        .commit_segment(a, session, 1)
        .await
        .error(400, ErrorCode::BadRequest);
    account.upload(&begun, 100, Some(digest(9)));
    account
        .commit_segment(a, session, 1)
        .await
        .error(400, ErrorCode::BadRequest);
    account.upload(&begun, 100, None);
    account
        .commit_segment(a, session, 1)
        .await
        .error(400, ErrorCode::BadRequest);
    let key = account.upload(&begun, 100, Some(digest(1)));

    let committed: CommitResult = account.commit_segment(a, session, 1).await.ok(200);
    assert_eq!(committed.transcript.bytes, 100);
    assert_eq!(committed.transcript.segment_count, 1);
    assert_eq!(committed.transcript.last_upload, NOW);
    assert!(committed.evicted.is_empty());
    // A second commit changes nothing and counts nothing again.
    let twice: CommitResult = account.commit_segment(a, session, 1).await.ok(200);
    assert_eq!(twice.transcript, committed.transcript);
    assert_eq!(account.usage(a).await.storage_bytes, 100);
    assert!(account.sort_keys("UPLOAD#").await.is_empty());

    // A committed segment is not begun again.
    account
        .begin_segment(a, session, plain(1, 100))
        .await
        .error(409, ErrorCode::VersionConflict);
    let transcript: Transcript = account
        .get(a, &format!("/v1/transcripts/{session}"))
        .await
        .ok(200);
    assert_eq!(transcript.segments.len(), 1);
    assert_eq!(
        transcript.segments[0].sha256,
        Bytes::from(digest(1).to_vec())
    );
    let download: Download = account
        .get(a, &format!("/v1/transcripts/{session}/segments/1"))
        .await
        .ok(200);
    assert_eq!(download.url, format!("memory:get:{key}"));
    account
        .get(a, &format!("/v1/transcripts/{session}/segments/2"))
        .await
        .error(404, ErrorCode::NotFound);

    // Segment 2 begun one way, then another: the first upload is due once
    // its URL is dead, the second a day on.
    let first: Upload = account
        .begin_segment(a, session, plain(2, 10))
        .await
        .ok(200);
    let second: Upload = account
        .begin_segment(a, session, plain(2, 20))
        .await
        .ok(200);
    assert_ne!(first.url, second.url);
    let mut dues = Vec::new();
    for sk in account.sort_keys("UPLOAD#").await {
        let item = account.item(&account.pk(), &sk).await.unwrap();
        dues.push(number(&item, "sweep_due").unwrap());
    }
    dues.sort();
    assert_eq!(dues, [NOW + URL_DEAD, NOW + DAY]);
    // The first upload's URL no longer commits the segment.
    account.upload(&first, 10, Some(digest(2)));
    account
        .commit_segment(a, session, 2)
        .await
        .error(400, ErrorCode::BadRequest);
    account.upload(&second, 20, Some(digest(2)));
    let committed: CommitResult = account.commit_segment(a, session, 2).await.ok(200);
    assert_eq!(committed.transcript.bytes, 120);
    assert_eq!(committed.transcript.segment_count, 2);
}

#[tokio::test]
async fn transcript_limits_and_counters() {
    let Some(account) = account(&[
        ("CHORD_LIMIT_STORAGE_BYTES", "250"),
        ("CHORD_LIMIT_SEGMENTS_PER_HOUR", "4"),
    ])
    .await
    else {
        return;
    };
    let a = device(1);
    account.first_machine(a).await;
    let (older, newer) = (Id::from([0x51; 16]), Id::from([0x52; 16]));

    account.segment(a, older, 1, 100).await;
    account.segment(a, older, 2, 100).await;
    assert_eq!(account.usage(a).await.storage_bytes, 200);
    account.app.clock.advance(60);
    // The account goes over its limit, and the least recently uploaded
    // other transcript makes room.
    let (committed, _) = account.segment(a, newer, 1, 100).await;
    assert_eq!(committed.evicted, [older]);
    assert_eq!(account.usage(a).await.storage_bytes, 100);

    // One transcript over the limit is refused.
    let begun: Upload = account.begin_segment(a, newer, plain(2, 200)).await.ok(200);
    account.upload(&begun, 200, Some(digest(2)));
    account
        .commit_segment(a, newer, 2)
        .await
        .error(413, ErrorCode::QuotaExceeded);
    assert_eq!(account.usage(a).await.storage_bytes, 100);

    // Each begin counts towards the hour's segments.
    account
        .begin_segment(a, newer, plain(2, 10))
        .await
        .error(429, ErrorCode::RateLimited);
    account.app.clock.advance(3600);
    account
        .begin_segment(a, newer, plain(2, 10))
        .await
        .ok::<Upload>(200);

    let page: TranscriptPage = account.get(a, "/v1/transcripts").await.ok(200);
    assert!(page.next.is_none());
    let listed: Vec<_> = page
        .transcripts
        .iter()
        .map(|t| (t.session_id, t.bytes, t.removed_at.is_some()))
        .collect();
    assert_eq!(listed, [(older, 0, true), (newer, 100, false)]);
    let changes: Changes = account.get(a, "/v1/changes?since=0").await.ok(200);
    assert!(changes.changes.iter().any(|change| matches!(
        change,
        Change::Transcript { session_id, removed: true, .. } if *session_id == older
    )));

    // A removed transcript comes back with its next segment, from 1.
    account
        .begin_segment(a, older, plain(3, 10))
        .await
        .error(409, ErrorCode::VersionConflict);
    let (revived, _) = account.segment(a, older, 1, 50).await;
    assert_eq!(revived.transcript.bytes, 50);
    assert_eq!(revived.transcript.removed_at, None);
    let changes: Changes = account
        .get(a, &format!("/v1/changes?since={}", changes.next_since))
        .await
        .ok(200);
    assert!(changes.changes.iter().any(|change| matches!(
        change,
        Change::Transcript { session_id, removed: false, .. } if *session_id == older
    )));
    assert_eq!(account.usage(a).await.storage_bytes, 150);

    // Eviction by age, then deletion of one.
    let evicted: EvictResult = account
        .send(
            a,
            "POST",
            "/v1/transcripts/evict",
            EvictTranscripts {
                older_than: account.app.clock.now(),
            },
        )
        .await
        .ok(200);
    assert_eq!(evicted.evicted, [newer]);
    assert_eq!(account.usage(a).await.storage_bytes, 50);
    let deleted = account
        .call(a, "DELETE", &format!("/v1/transcripts/{older}"), None)
        .await;
    assert_eq!(deleted.status, 204, "{}", deleted.body);
    assert_eq!(account.usage(a).await.storage_bytes, 0);
    account
        .call(
            a,
            "DELETE",
            "/v1/transcripts/00000000000000000000000000000000",
            None,
        )
        .await
        .error(404, ErrorCode::NotFound);
}

#[tokio::test]
async fn assets_and_their_limits() {
    let Some(account) = account(&[
        ("CHORD_LIMIT_ASSETS", "2"),
        ("CHORD_LIMIT_ASSET_BYTES", "100"),
        ("CHORD_LIMIT_TOTAL_ASSET_BYTES", "150"),
    ])
    .await
    else {
        return;
    };
    let a = device(1);
    account.first_machine(a).await;
    let (one, two, three) = (
        Id::from([0x71; 16]),
        Id::from([0x72; 16]),
        Id::from([0x73; 16]),
    );

    account
        .begin_asset(a, one, 101, 1)
        .await
        .error(413, ErrorCode::TooLarge);
    account
        .begin_asset(a, one, 0, 1)
        .await
        .error(400, ErrorCode::BadRequest);
    let begun: Upload = account.begin_asset(a, one, 100, 1).await.ok(200);
    account
        .call(a, "POST", &format!("/v1/assets/{one}/commit"), None)
        .await
        .error(400, ErrorCode::BadRequest);
    let first_key = account.upload(&begun, 100, Some(digest(1)));
    let committed: Asset = account
        .call(a, "POST", &format!("/v1/assets/{one}/commit"), None)
        .await
        .ok(200);
    assert_eq!(
        (committed.id, committed.size, committed.committed),
        (one, 100, NOW)
    );
    // A second commit counts nothing again.
    account
        .call(a, "POST", &format!("/v1/assets/{one}/commit"), None)
        .await
        .ok::<Asset>(200);
    let usage = account.usage(a).await;
    assert_eq!((usage.assets, usage.asset_bytes), (1, 100));
    account
        .begin_asset(a, one, 100, 1)
        .await
        .error(409, ErrorCode::VersionConflict);

    // Over the bytes of all assets, then a hash that does not match.
    account
        .begin_asset(a, two, 60, 2)
        .await
        .error(413, ErrorCode::QuotaExceeded);
    let begun: Upload = account.begin_asset(a, two, 50, 2).await.ok(200);
    account.upload(&begun, 50, Some(digest(9)));
    account
        .call(a, "POST", &format!("/v1/assets/{two}/commit"), None)
        .await
        .error(400, ErrorCode::BadRequest);
    let second_key = account.upload(&begun, 50, Some(digest(2)));
    account
        .call(a, "POST", &format!("/v1/assets/{two}/commit"), None)
        .await
        .ok::<Asset>(200);
    // Over the number of assets.
    account
        .begin_asset(a, three, 1, 3)
        .await
        .error(413, ErrorCode::QuotaExceeded);
    account
        .call(a, "POST", &format!("/v1/assets/{three}/commit"), None)
        .await
        .error(404, ErrorCode::NotFound);

    let list: AssetList = account.get(a, "/v1/assets").await.ok(200);
    let ids: Vec<_> = list.assets.iter().map(|asset| asset.id).collect();
    assert_eq!(ids, [one, two]);
    let download: Download = account.get(a, &format!("/v1/assets/{one}")).await.ok(200);
    assert_eq!(download.url, format!("memory:get:{first_key}"));

    // A deleted asset gives back its counts at once and its object at the
    // sweep.
    let deleted = account
        .call(a, "DELETE", &format!("/v1/assets/{one}"), None)
        .await;
    assert_eq!(deleted.status, 204, "{}", deleted.body);
    let usage = account.usage(a).await;
    assert_eq!((usage.assets, usage.asset_bytes), (1, 50));
    account
        .get(a, &format!("/v1/assets/{one}"))
        .await
        .error(404, ErrorCode::NotFound);
    assert!(account.bucket.keys().contains(&first_key));
    // Its URL may still put the object, so the sweep waits for it to die.
    account.sweep().await;
    assert!(account.bucket.keys().contains(&first_key));
    account.app.clock.advance(URL_DEAD);
    let late = Object {
        size: 100,
        sha256: Some(digest(1)),
    };
    account.bucket.put(&first_key, late);
    account.sweep().await;
    assert_eq!(account.bucket.keys(), std::slice::from_ref(&second_key));
    assert!(account.sort_keys("UPLOAD#").await.is_empty());

    // A begun asset deleted counts nothing back.
    let begun: Upload = account.begin_asset(a, three, 10, 3).await.ok(200);
    let third_key = account.upload(&begun, 10, Some(digest(3)));
    let deleted = account
        .call(a, "DELETE", &format!("/v1/assets/{three}"), None)
        .await;
    assert_eq!(deleted.status, 204, "{}", deleted.body);
    let usage = account.usage(a).await;
    assert_eq!((usage.assets, usage.asset_bytes), (1, 50));
    // Its URL may still put the object until it is dead, so a PUT through
    // it until then is swept as well.
    account.sweep().await;
    account.app.storage.delete(&third_key).await.unwrap();
    account.app.clock.advance(URL_DEAD - 1);
    account.upload(&begun, 10, Some(digest(3)));
    account.sweep().await;
    assert!(account.bucket.keys().contains(&third_key));
    account.app.clock.advance(1);
    account.sweep().await;
    assert!(!account.bucket.keys().contains(&third_key));
    assert_eq!(account.sort_keys("ASSET#").await.len(), 1);
    account.assert_named().await;
}

#[tokio::test]
async fn transcripts_listed_in_pages() {
    let Some(mut account) = account(&[]).await else {
        return;
    };
    account.app.config.read_items = 2;
    let a = device(1);
    account.first_machine(a).await;
    let mut sessions: Vec<Id> = (0x61..0x66).map(|n| Id::from([n; 16])).collect();
    for session in &sessions {
        account.segment(a, *session, 1, 10).await;
    }
    // In the order of their sort keys, which hold the ids as text.
    sessions.sort_by_key(Id::to_string);

    let mut listed = Vec::new();
    let mut path = "/v1/transcripts".to_owned();
    let mut pages = 0;
    loop {
        let page: TranscriptPage = account.get(a, &path).await.ok(200);
        pages += 1;
        listed.extend(page.transcripts.iter().map(|t| t.session_id));
        match page.next {
            Some(next) => path = format!("/v1/transcripts?after={next}"),
            None => break,
        }
    }
    assert_eq!(listed, sessions);
    assert!(pages >= 3, "{pages} pages");
    account
        .get(a, "/v1/transcripts?after=!!!")
        .await
        .error(400, ErrorCode::BadRequest);
}

#[tokio::test]
async fn uploads_left_to_the_sweep() {
    let Some(account) = account(&[]).await else {
        return;
    };
    let a = device(1);
    account.first_machine(a).await;
    let (stale, replaced) = (Id::from([0x51; 16]), Id::from([0x52; 16]));

    // An upload begun and never committed.
    let begun: Upload = account.begin_segment(a, stale, plain(1, 10)).await.ok(200);
    let stale_key = account.upload(&begun, 10, Some(digest(1)));
    // An upload begun again another way.
    let first: Upload = account
        .begin_segment(a, replaced, plain(1, 10))
        .await
        .ok(200);
    let first_key = account.upload(&first, 10, Some(digest(1)));
    let second: Upload = account
        .begin_segment(a, replaced, plain(1, 20))
        .await
        .ok(200);
    let second_key = account.upload(&second, 20, Some(digest(1)));

    // The replaced upload is due once its URL is dead, so a PUT through
    // it until then is swept.
    account.sweep().await;
    assert_eq!(account.bucket.keys().len(), 3);
    account.app.clock.advance(URL_DEAD - 1);
    account.upload(&first, 10, Some(digest(1)));
    account.sweep().await;
    assert!(account.bucket.keys().contains(&first_key));
    account.app.clock.advance(1);
    account.sweep().await;
    let mut keys = account.bucket.keys();
    keys.sort();
    let mut expected = vec![stale_key.clone(), second_key.clone()];
    expected.sort();
    assert_eq!(keys, expected);
    let committed: CommitResult = account.commit_segment(a, replaced, 1).await.ok(200);
    assert_eq!(committed.transcript.bytes, 20);

    // A day on, the stale upload goes with its segment.
    account.app.clock.advance(DAY + 1);
    let swept = account.sweep().await;
    assert_eq!(swept["failed"], 0, "{swept}");
    assert_eq!(account.bucket.keys(), [second_key]);
    assert!(account.sort_keys("UPLOAD#").await.is_empty());
    assert_eq!(
        account.sort_keys(&format!("SEG#{stale}")).await,
        Vec::<String>::new()
    );
    account
        .commit_segment(a, stale, 1)
        .await
        .error(409, ErrorCode::VersionConflict);
    account.segment(a, stale, 1, 10).await;
    account.assert_named().await;
}

impl Account {
    /// When the `UPLOAD` item that names `object` is due.
    async fn upload_due(&self, object: &str) -> Option<u64> {
        self.items().await.iter().find_map(|item| {
            let upload = item.get("sk")?.as_s().ok()?.starts_with("UPLOAD#");
            let names = item.get("object")?.as_s().ok()? == object;
            (upload && names).then(|| number(item, "sweep_due"))?
        })
    }
}

#[tokio::test]
async fn an_asset_begun_again_another_way() {
    let Some(account) = account(&[]).await else {
        return;
    };
    let a = device(1);
    account.first_machine(a).await;
    let id = Id::from([0x71; 16]);
    let first: Upload = account.begin_asset(a, id, 10, 1).await.ok(200);
    account.app.clock.advance(100);
    let second: Upload = account.begin_asset(a, id, 20, 2).await.ok(200);
    let second_key = account.upload(&second, 20, Some(digest(2)));

    // The replaced upload is due once the URL issued first is dead.
    let first_key = account.upload(&first, 10, Some(digest(1)));
    assert_eq!(account.upload_due(&first_key).await, Some(NOW + URL_DEAD));
    account.app.clock.advance(URL_DEAD - 101);
    account.upload(&first, 10, Some(digest(1)));
    account.sweep().await;
    assert!(account.bucket.keys().contains(&first_key));
    account.app.clock.advance(1);
    let swept = account.sweep().await;
    assert_eq!(swept["failed"], 0, "{swept}");
    assert_eq!(account.bucket.keys(), [second_key]);
    let path = format!("/v1/assets/{id}/commit");
    account.call(a, "POST", &path, None).await.ok::<Asset>(200);
    account.assert_named().await;
}

#[tokio::test]
async fn an_earlier_generations_item_written_over() {
    let Some(account) = account(&[]).await else {
        return;
    };
    let a = device(1);
    account.first_machine(a).await;
    let (session, id) = (Id::from([0x51; 16]), Id::from([0x71; 16]));
    let segment: Upload = account
        .begin_segment(a, session, plain(1, 10))
        .await
        .ok(200);
    let segment_key = account.upload(&segment, 10, Some(digest(1)));
    let asset: Upload = account.begin_asset(a, id, 10, 1).await.ok(200);
    let asset_key = account.upload(&asset, 10, Some(digest(1)));
    // An asset item that does not hold when its URL was issued.
    account
        .app
        .db
        .update_item()
        .table_name(&account.app.config.table)
        .key("pk", AttributeValue::S(account.pk()))
        .key("sk", AttributeValue::S(format!("ASSET#{id}")))
        .update_expression("REMOVE begun")
        .send()
        .await
        .expect("the asset item is written");
    let reset = account.call(a, "POST", "/v1/account/reset", None).await;
    assert_eq!(reset.status, 204, "{}", reset.body);
    account.first_machine(a).await;
    account.app.clock.advance(100);

    // Beginning them again in the new generation writes over the earlier
    // items and makes their uploads due once the URL is dead: the one
    // issued for the segment, and for the asset, without that time, one
    // issued now.
    account
        .begin_segment(a, session, plain(1, 20))
        .await
        .ok::<Upload>(200);
    account.begin_asset(a, id, 20, 2).await.ok::<Upload>(200);
    assert_eq!(account.upload_due(&segment_key).await, Some(NOW + URL_DEAD));
    assert_eq!(
        account.upload_due(&asset_key).await,
        Some(NOW + 100 + URL_DEAD)
    );
    account.app.clock.advance(URL_DEAD);
    let swept = account.sweep().await;
    assert_eq!(swept["failed"], 0, "{swept}");
    assert!(account.bucket.keys().is_empty());
    account.assert_named().await;
}

#[tokio::test]
async fn removed_and_rebased_transcripts_swept() {
    let Some(account) = account(&[]).await else {
        return;
    };
    let a = device(1);
    account.first_machine(a).await;
    let (removed, rebased) = (Id::from([0x51; 16]), Id::from([0x52; 16]));

    account.segment(a, removed, 1, 100).await;
    account.segment(a, removed, 2, 100).await;
    let deleted = account
        .call(a, "DELETE", &format!("/v1/transcripts/{removed}"), None)
        .await;
    assert_eq!(deleted.status, 204, "{}", deleted.body);
    let transcript: Transcript = account
        .get(a, &format!("/v1/transcripts/{removed}"))
        .await
        .ok(200);
    assert_eq!(transcript.removed_at, Some(NOW));
    assert!(transcript.segments.is_empty());
    assert_eq!(account.usage(a).await.storage_bytes, 0);
    assert_eq!(account.bucket.keys().len(), 2);

    // A base of two segments replaces the two before it.
    account.segment(a, rebased, 1, 10).await;
    account.segment(a, rebased, 2, 10).await;
    let base = |seq, size, more| BeginSegment {
        base: true,
        more,
        ..plain(seq, size)
    };
    let begun: Upload = account
        .begin_segment(a, rebased, base(3, 30, true))
        .await
        .ok(200);
    account.upload(&begun, 30, Some(digest(3)));
    let open: CommitResult = account.commit_segment(a, rebased, 3).await.ok(200);
    assert_eq!(open.transcript.bytes, 50);
    let begun: Upload = account
        .begin_segment(a, rebased, base(4, 40, false))
        .await
        .ok(200);
    account.upload(&begun, 40, Some(digest(4)));
    let closed: CommitResult = account.commit_segment(a, rebased, 4).await.ok(200);
    assert_eq!(closed.transcript.bytes, 70);
    assert_eq!(closed.transcript.segment_count, 2);
    assert_eq!(account.usage(a).await.storage_bytes, 70);
    assert_eq!(account.bucket.keys().len(), 6);

    // What was removed stays while a URL to put it may still be alive.
    let swept = account.sweep().await;
    assert_eq!(swept["visited"], 0, "{swept}");
    account.app.clock.advance(URL_DEAD);
    let swept = account.sweep().await;
    assert_eq!(swept["failed"], 0, "{swept}");
    assert!(
        account
            .sort_keys(&format!("SEG#{removed}"))
            .await
            .is_empty()
    );
    assert_eq!(account.sort_keys(&format!("SEG#{rebased}")).await.len(), 2);
    assert_eq!(account.bucket.keys().len(), 2);
    assert!(account.sort_keys("TRIM#").await.is_empty());
    // The removed transcript's item stays, out of the index; the held one is
    // indexed by its last upload.
    let item = account
        .item(&account.pk(), &format!("TRANSCRIPT#{removed}"))
        .await
        .unwrap();
    assert!(!item.contains_key("sweep_pk"));
    let item = account
        .item(&account.pk(), &format!("TRANSCRIPT#{rebased}"))
        .await
        .unwrap();
    assert_eq!(
        item.get("sweep_pk"),
        Some(&AttributeValue::S(format!("HELD#{}#0", account.id)))
    );
    assert_eq!(number(&item, "sweep_due"), Some(NOW));
    let transcript: Transcript = account
        .get(a, &format!("/v1/transcripts/{rebased}"))
        .await
        .ok(200);
    let seqs: Vec<_> = transcript.segments.iter().map(|s| s.seq).collect();
    assert_eq!(seqs, [3, 4]);
    account
        .get(a, &format!("/v1/transcripts/{rebased}/segments/2"))
        .await
        .error(404, ErrorCode::NotFound);
    // A run with nothing due does nothing.
    let swept = account.sweep().await;
    assert_eq!(swept["visited"], 0, "{swept}");
    account.assert_named().await;
}

#[tokio::test]
async fn the_daily_visit() {
    let Some(account) = account(&[]).await else {
        return;
    };
    let a = device(1);
    account.first_machine(a).await;
    let settings = AccountSettings {
        transcript_retention_days: Some(1),
    };
    account
        .send(a, "PUT", "/v1/account/settings", settings)
        .await
        .ok::<AccountSettings>(200);
    let session = Id::from([0x51; 16]);
    account.segment(a, session, 1, 100).await;
    account
        .put_record(a, "x", 0, b"one".to_vec())
        .await
        .ok::<WriteResult>(200);
    account
        .delete_record(a, "x", 1)
        .await
        .ok::<WriteResult>(200);

    // Two days on, the transcript is past its retention.
    account.app.clock.advance(2 * DAY);
    let swept = account.sweep().await;
    assert_eq!(swept["failed"], 0, "{swept}");
    let now = account.app.clock.now();
    let meta = account.item(&account.pk(), "META").await.unwrap();
    assert_eq!(number(&meta, "sweep_due"), Some(now + DAY));
    let transcript: Transcript = account
        .get(a, &format!("/v1/transcripts/{session}"))
        .await
        .ok(200);
    assert_eq!(transcript.removed_at, Some(now));
    let usage = account.usage(a).await;
    assert_eq!((usage.storage_bytes, usage.records), (0, 1));
    assert!(account.item(&account.pk(), "REC#note#x").await.is_some());

    // Past the tombstone's age and the feed's, the record goes with its
    // count and the floor passes every feed item.
    account.app.clock.advance(91 * DAY);
    let swept = account.sweep().await;
    assert_eq!(swept["failed"], 0, "{swept}");
    assert!(account.item(&account.pk(), "REC#note#x").await.is_none());
    assert_eq!(account.usage(a).await.records, 0);
    let meta = account.item(&account.pk(), "META").await.unwrap();
    assert_eq!(
        number(&meta, "feed_floor"),
        number(&meta, "feed").map(|feed| feed + 1)
    );
    assert!(account.bucket.keys().is_empty());
    account.assert_named().await;
}

#[tokio::test]
async fn the_sweep_logs_no_id() {
    let Some(account) = account(&[]).await else {
        return;
    };
    let (a, session) = (device(1), Id::from([0x5E; 16]));
    account.first_machine(a).await;
    // An item whose key does not read, one of a kind the sweep does not know, and
    // one whose key names no account.
    let pk = account.pk();
    for (pk, sk) in [
        (pk.as_str(), format!("TRIM#x{session}")),
        (pk.as_str(), format!("OTHER#{session}")),
        ("ACCOUNT#nobody", "META".to_owned()),
    ] {
        account
            .app
            .db
            .put_item()
            .table_name(&account.app.config.table)
            .item("pk", AttributeValue::S(pk.into()))
            .item("sk", AttributeValue::S(sk))
            .item("sweep_pk", AttributeValue::S("SWEEP".into()))
            .item("sweep_due", AttributeValue::N((NOW - 1).to_string()))
            .send()
            .await
            .expect("the item is written");
    }

    let (captured, guard) = Captured::start();
    let swept = account.sweep().await;
    drop(guard);
    assert_eq!(swept["failed"], 2, "{swept}");
    let logged = captured.text();
    for kind in ["TRIM", "OTHER", "META"] {
        assert!(logged.contains(kind), "{kind} is not in {logged}");
    }
    for id in [account.id.to_string(), session.to_string(), "nobody".into()] {
        assert!(!logged.contains(&id), "{id} is in {logged}");
    }
}

#[tokio::test]
async fn a_put_that_ends_after_its_upload_was_swept() {
    let Some(account) = account(&[]).await else {
        return;
    };
    let a = device(1);
    account.first_machine(a).await;
    let session = Id::from([0x51; 16]);
    let first: Upload = account
        .begin_segment(a, session, plain(1, 10))
        .await
        .ok(200);
    let second: Upload = account
        .begin_segment(a, session, plain(1, 20))
        .await
        .ok(200);
    account.app.clock.advance(URL_DEAD);
    let swept = account.sweep().await;
    assert_eq!(
        (swept["done"].clone(), swept["failed"].clone()),
        (json!(1), json!(0)),
        "{swept}"
    );
    let second_key = account.upload(&second, 20, Some(digest(1)));
    account
        .commit_segment(a, session, 1)
        .await
        .ok::<CommitResult>(200);

    // A PUT through the first URL, begun before it expired, ends after the
    // sweep deleted the upload's item. The account's daily visit finds it.
    let late = account.upload(&first, 10, Some(digest(1)));
    assert!(account.sort_keys("UPLOAD#").await.is_empty());
    account.app.clock.advance(DAY);
    let swept = account.sweep().await;
    assert_eq!(swept["failed"], 0, "{swept}");
    assert!(!account.bucket.keys().contains(&late), "{late}");
    assert_eq!(account.bucket.keys(), [second_key]);
    let meta = account.item(&account.pk(), "META").await.unwrap();
    assert!(!meta.contains_key("orphans_after"));
    account.assert_named().await;
}

#[tokio::test]
async fn the_daily_search_over_several_days() {
    let Some(account) = account(&[]).await else {
        return;
    };
    let a = device(1);
    account.first_machine(a).await;
    let session = Id::from([0x51; 16]);
    for seq in 1..=3 {
        account.segment(a, session, seq, 10).await;
    }
    let orphans = [
        format!("a/{}/orphan", account.id),
        format!("t/{}/{session}/0000000000-0000000002-orphan", account.id),
        format!("t/{}/~orphan", account.id),
    ];
    for orphan in &orphans {
        account.orphan(orphan);
    }

    // Each daily visit lists two objects, keeps where it stopped in META
    // and is next due a day later.
    let mut days = 0;
    loop {
        days += 1;
        assert!(days <= 3, "the search never reached the end");
        account.app.clock.advance(DAY);
        let swept = account.sweep_items(2).await;
        assert_eq!(
            (
                swept["done"].clone(),
                swept["left"].clone(),
                swept["failed"].clone()
            ),
            (json!(1), json!(0), json!(0)),
            "{swept}"
        );
        let meta = account.item(&account.pk(), "META").await.unwrap();
        assert_eq!(
            number(&meta, "sweep_due"),
            Some(account.app.clock.now() + DAY)
        );
        if !meta.contains_key("orphans_after") {
            break;
        }
    }
    assert_eq!(days, 3);
    for orphan in &orphans {
        assert!(!account.bucket.keys().contains(orphan), "{orphan}");
    }
    assert_eq!(account.bucket.keys().len(), 3);
    account.assert_named().await;
}

#[tokio::test]
async fn a_reset_swept() {
    let Some(account) = account(&[]).await else {
        return;
    };
    let a = device(1);
    account.first_machine(a).await;
    let (session, asset) = (Id::from([0x51; 16]), Id::from([0x71; 16]));
    let (_, segment_key) = account.segment(a, session, 1, 100).await;
    account.segment(a, session, 2, 100).await;
    let begun: Upload = account.begin_asset(a, asset, 10, 1).await.ok(200);
    account.upload(&begun, 10, Some(digest(1)));
    account
        .call(a, "POST", &format!("/v1/assets/{asset}/commit"), None)
        .await
        .ok::<Asset>(200);
    account
        .put_record(a, "x", 0, b"one".to_vec())
        .await
        .ok::<WriteResult>(200);
    account
        .put_record(a, "y", 0, b"two".to_vec())
        .await
        .ok::<WriteResult>(200);
    account
        .delete_record(a, "y", 1)
        .await
        .ok::<WriteResult>(200);
    // An object no item names, as a put after its item went leaves.
    let orphan = format!("t/{}/{}/0000000009-orphan", account.id, session);
    account.bucket.put(
        &orphan,
        Object {
            size: 1,
            sha256: None,
        },
    );
    assert_eq!(account.bucket.keys().len(), 4);

    let reset = account.call(a, "POST", "/v1/account/reset", None).await;
    assert_eq!(reset.status, 204, "{}", reset.body);
    // A run that stopped after deleting one of the objects.
    account.app.storage.delete(&segment_key).await.unwrap();

    // The marker waits until every URL issued before the reset is dead.
    let swept = account.sweep().await;
    assert_eq!(swept["done"], 0, "{swept}");
    account.app.clock.advance(URL_DEAD);
    let swept = account.sweep().await;
    assert_eq!(swept["failed"], 0, "{swept}");
    assert!(account.bucket.keys().is_empty());
    for prefix in ["REC#", "SEG#", "TRANSCRIPT#", "ASSET#", "UPLOAD#", "RESET#"] {
        assert!(account.sort_keys(prefix).await.is_empty(), "{prefix}");
    }
    account.first_machine(a).await;
    let usage = account.usage(a).await;
    assert_eq!(
        (usage.records, usage.storage_bytes, usage.assets),
        (0, 0, 0)
    );
    // The account holds what is written after the reset.
    account.segment(a, session, 1, 10).await;
    let swept = account.sweep().await;
    assert_eq!(swept["visited"], 0, "{swept}");
    assert_eq!(account.bucket.keys().len(), 1);
    account.assert_named().await;
}

#[tokio::test]
async fn a_reset_over_more_objects_than_a_visit() {
    let Some(account) = account(&[]).await else {
        return;
    };
    let a = device(1);
    account.first_machine(a).await;
    let reset = account.call(a, "POST", "/v1/account/reset", None).await;
    assert_eq!(reset.status, 204, "{}", reset.body);
    account.first_machine(a).await;
    let session = Id::from([0x51; 16]);
    for seq in 1..=6 {
        account.segment(a, session, seq, 10).await;
    }
    // Orphans before, among and after the objects the account holds.
    let orphans = [
        format!("a/{}/orphan", account.id),
        format!("t/{}/{session}/0000000000-0000000003-orphan", account.id),
        format!("t/{}/~orphan", account.id),
    ];
    for orphan in &orphans {
        account.orphan(orphan);
    }
    account.app.clock.advance(URL_DEAD);

    // Each visit lists four objects and leaves the marker due.
    let mut runs = 0;
    while !account.sort_keys("RESET#").await.is_empty() {
        runs += 1;
        assert!(runs <= 3, "the marker outlived the listing");
        let swept = account.sweep_items(4).await;
        assert_eq!(swept["failed"], 0, "{swept}");
    }
    assert_eq!(runs, 3);
    for orphan in &orphans {
        assert!(!account.bucket.keys().contains(orphan), "{orphan}");
    }
    assert_eq!(account.bucket.keys().len(), 6);
    account.assert_named().await;
}

#[tokio::test]
async fn a_deleted_account_swept() {
    let Some(account) = account(&[]).await else {
        return;
    };
    let a = device(1);
    account.first_machine(a).await;
    let session = Id::from([0x51; 16]);
    account.segment(a, session, 1, 100).await;
    let begun: Upload = account
        .begin_asset(a, Id::from([0x71; 16]), 10, 1)
        .await
        .ok(200);
    account.upload(&begun, 10, Some(digest(1)));
    account
        .put_record(a, "x", 0, b"one".to_vec())
        .await
        .ok::<WriteResult>(200);
    let deleted = account.call(a, "DELETE", "/v1/account", None).await;
    assert_eq!(deleted.status, 204, "{}", deleted.body);
    // The purge waits until every URL issued before the deletion is dead.
    let swept = account.sweep().await;
    assert_eq!(swept["visited"], 0, "{swept}");
    account.app.clock.advance(URL_DEAD);

    // The first visit deletes what the account held, and the PURGE item
    // stays until a visit finds nothing.
    let swept = account.sweep_some(1).await;
    assert_eq!(
        (swept["visited"].clone(), swept["left"].clone()),
        (json!(1), json!(1)),
        "{swept}"
    );
    assert!(account.bucket.keys().is_empty());
    assert!(account.sort_keys("").await.is_empty());
    let purge_pk = format!("PURGE#{}", account.id);
    assert!(account.item(&purge_pk, "PURGE").await.is_some());

    // Nor before a PUT that began just before the deletion has ended.
    let swept = account.sweep().await;
    assert_eq!(swept["done"], 1, "{swept}");
    account.app.clock.advance(PUT_SECONDS - 1);
    let swept = account.sweep().await;
    assert_eq!(swept["visited"], 0, "{swept}");
    account.upload(&begun, 10, Some(digest(1)));
    account.app.clock.advance(1);
    let swept = account.sweep().await;
    assert_eq!(swept["left"], 1, "{swept}");
    assert!(account.bucket.keys().is_empty());
    let swept = account.sweep().await;
    assert_eq!(swept["done"], 1, "{swept}");
    assert!(account.item(&purge_pk, "PURGE").await.is_none());
    let swept = account.sweep().await;
    assert_eq!(swept["visited"], 0, "{swept}");
}

#[tokio::test]
async fn a_purge_over_more_than_a_visit() {
    let Some(account) = account(&[]).await else {
        return;
    };
    let a = device(1);
    account.first_machine(a).await;
    let session = Id::from([0x51; 16]);
    for seq in 1..=3 {
        account.segment(a, session, seq, 10).await;
    }
    let deleted = account.call(a, "DELETE", "/v1/account", None).await;
    assert_eq!(deleted.status, 204, "{}", deleted.body);
    account.app.clock.advance(URL_DEAD);
    let items = account.items().await.len();
    assert!(items > 4, "{items}");
    let purge_pk = format!("PURGE#{}", account.id);

    // Two objects, then the last object and the first item, then two items
    // a visit, with the PURGE item due after each.
    let swept = account.sweep_items(2).await;
    assert_eq!(swept["left"], 1, "{swept}");
    assert_eq!(account.bucket.keys().len(), 1);
    assert_eq!(account.items().await.len(), items);
    let swept = account.sweep_items(2).await;
    assert_eq!(swept["left"], 1, "{swept}");
    assert!(account.bucket.keys().is_empty());
    assert_eq!(account.items().await.len(), items - 1);
    let mut left = items - 1;
    while left > 0 {
        assert!(account.item(&purge_pk, "PURGE").await.is_some());
        let swept = account.sweep_items(2).await;
        assert_eq!(
            (swept["left"].clone(), swept["failed"].clone()),
            (json!(1), json!(0)),
            "{swept}"
        );
        let now = account.items().await.len();
        assert_eq!(now, left.saturating_sub(2));
        left = now;
    }
    assert!(account.item(&purge_pk, "PURGE").await.is_some());
    account.app.clock.advance(PUT_SECONDS);
    let swept = account.sweep_items(2).await;
    assert_eq!(swept["done"], 1, "{swept}");
    assert!(account.item(&purge_pk, "PURGE").await.is_none());
}

#[tokio::test]
async fn a_reset_stopped_and_rerun() {
    let Some(account) = account(&[]).await else {
        return;
    };
    let a = device(1);
    account.first_machine(a).await;
    for id in ["a", "b", "c", "d", "e"] {
        account
            .put_record(a, id, 0, b"old".to_vec())
            .await
            .ok::<WriteResult>(200);
    }
    let reset = account.call(a, "POST", "/v1/account/reset", None).await;
    assert_eq!(reset.status, 204, "{}", reset.body);
    account.first_machine(a).await;
    account
        .put_record(a, "new", 0, b"new".to_vec())
        .await
        .ok::<WriteResult>(200);
    account.app.clock.advance(URL_DEAD);

    // One visit of three items leaves the marker and the rest due.
    let swept = account.sweep_items(3).await;
    assert_eq!(
        (swept["left"].clone(), swept["failed"].clone()),
        (json!(1), json!(0)),
        "{swept}"
    );
    assert_eq!(account.sort_keys("RESET#").await.len(), 1);
    let mut runs = 1;
    while !account.sort_keys("RESET#").await.is_empty() {
        runs += 1;
        assert!(runs <= 20, "the reset never finished");
        let swept = account.sweep_items(3).await;
        assert_eq!(swept["failed"], 0, "{swept}");
    }
    assert_eq!(account.sort_keys("REC#").await, ["REC#note#new"]);
    let record = account.item(&account.pk(), "REC#note#new").await.unwrap();
    assert_eq!(number(&record, "gen"), Some(1));
    account.assert_named().await;
}

#[tokio::test]
async fn a_trim_stopped_and_rerun() {
    let Some(account) = account(&[]).await else {
        return;
    };
    let a = device(1);
    account.first_machine(a).await;
    let session = Id::from([0x51; 16]);
    let mut keys = Vec::new();
    for seq in 1..=4 {
        keys.push(account.segment(a, session, seq, 10).await.1);
    }
    let begun: Upload = account
        .begin_segment(
            a,
            session,
            BeginSegment {
                base: true,
                ..plain(5, 50)
            },
        )
        .await
        .ok(200);
    let base_key = account.upload(&begun, 50, Some(digest(5)));
    account
        .commit_segment(a, session, 5)
        .await
        .ok::<CommitResult>(200);
    account.app.clock.advance(URL_DEAD);
    // A run that stopped after deleting the first two objects.
    for key in &keys[..2] {
        account.app.storage.delete(key).await.unwrap();
    }

    let swept = account.sweep_items(3).await;
    assert_eq!(swept["left"], 1, "{swept}");
    assert_eq!(account.sort_keys(&format!("SEG#{session}")).await.len(), 2);
    assert_eq!(account.sort_keys("TRIM#").await.len(), 1);
    let swept = account.sweep_items(3).await;
    assert_eq!(swept["done"], 1, "{swept}");
    assert!(account.sort_keys("TRIM#").await.is_empty());
    assert_eq!(account.bucket.keys(), [base_key]);
    let transcript: Transcript = account
        .get(a, &format!("/v1/transcripts/{session}"))
        .await
        .ok(200);
    let seqs: Vec<_> = transcript.segments.iter().map(|s| s.seq).collect();
    assert_eq!(seqs, [5]);
    account.assert_named().await;
}

#[tokio::test]
async fn retention_over_several_visits() {
    let Some(account) = account(&[]).await else {
        return;
    };
    let a = device(1);
    account.first_machine(a).await;
    let settings = AccountSettings {
        transcript_retention_days: Some(1),
    };
    account
        .send(a, "PUT", "/v1/account/settings", settings)
        .await
        .ok::<AccountSettings>(200);
    for n in 0..5 {
        account.segment(a, Id::from([0x60 + n; 16]), 1, 10).await;
    }
    account.app.clock.advance(2 * DAY);

    // Each visit removes two, and the account stays due until none is left.
    let mut runs = 0;
    loop {
        runs += 1;
        let swept = account.sweep_items(2).await;
        assert_eq!(swept["failed"], 0, "{swept}");
        if swept["left"] == 0 {
            break;
        }
        let meta = account.item(&account.pk(), "META").await.unwrap();
        assert!(number(&meta, "sweep_due") <= Some(account.app.clock.now()));
    }
    assert_eq!(runs, 3);
    let meta = account.item(&account.pk(), "META").await.unwrap();
    assert_eq!(
        number(&meta, "sweep_due"),
        Some(account.app.clock.now() + DAY)
    );
    assert_eq!(account.usage(a).await.storage_bytes, 0);
    account.app.clock.advance(URL_DEAD);
    account.sweep().await;
    assert!(account.bucket.keys().is_empty());
    account.assert_named().await;
}

#[tokio::test]
async fn deletions_limited_per_github_user() {
    let Some(account) = account(&[
        ("CHORD_LIMIT_DELETIONS_PER_HOUR", "1"),
        ("CHORD_LIMIT_RESETS_PER_HOUR", "9"),
    ])
    .await
    else {
        return;
    };
    let a = device(1);
    account.first_machine(a).await;
    // The account the next sign-in of the same GitHub user creates: its
    // META, a registered device and the link, under a new account id.
    let other = Id::from([0xB0; 16]);
    let other_pk = format!("ACCOUNT#{other}");
    let mut items = Vec::new();
    for sk in ["META".to_owned(), format!("DEVICE#{a}")] {
        let mut item = account.item(&account.pk(), &sk).await.unwrap();
        item.insert("pk".into(), AttributeValue::S(other_pk.clone()));
        items.push(item);
    }
    let link = HashMap::from([
        ("pk".to_owned(), AttributeValue::S("GITHUB#hash".into())),
        ("sk".to_owned(), AttributeValue::S("LINK".into())),
        (
            "account_id".to_owned(),
            AttributeValue::S(other.to_string()),
        ),
        ("created".to_owned(), AttributeValue::N(NOW.to_string())),
    ]);
    items.push(link);
    let delete = |id: Id| {
        let mut event = account.event(a, "DELETE", "/v1/account", None);
        let claims = &mut event["requestContext"]["authorizer"]["jwt"]["claims"];
        claims["sub"] = json!(id.to_string());
        claims["auth_time"] = json!(account.app.clock.now().to_string());
        account.answer(event)
    };

    assert_eq!(delete(account.id).await.status, 204);
    for item in items {
        account
            .app
            .db
            .put_item()
            .table_name(&account.app.config.table)
            .set_item(Some(item))
            .send()
            .await
            .expect("the item is written");
    }
    // The second deletion of the hour is the GitHub user's, not the new
    // account's first, and is held to the deletion limit and not the
    // reset limit.
    delete(other).await.error(429, ErrorCode::RateLimited);
    account.app.clock.advance(3_600);
    assert_eq!(delete(other).await.status, 204);
}

/// Runs a step before a transaction with a condition check or a
/// message expiry. In the sweep it runs between reads of a due upload and the
/// transaction that deletes what the upload was begun for, and in a phone
/// pairing's cancel and a rename of another device, between the read of what
/// each changes and its write.
struct Between(Mutex<Box<dyn FnMut() + Send>>);

impl std::fmt::Debug for Between {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Between")
    }
}

impl Intercept for Between {
    fn name(&self) -> &'static str {
        "Between"
    }

    fn read_before_execution(
        &self,
        context: &BeforeSerializationInterceptorContextRef<'_>,
        _: &mut ConfigBag,
    ) -> Result<(), BoxError> {
        let checks = context
            .input()
            .downcast_ref::<TransactWriteItemsInput>()
            .is_some_and(|input| {
                input.transact_items().iter().any(|item| {
                    item.condition_check().is_some()
                        || item.put().is_some_and(|put| {
                            put.item().get("state") == Some(&AttributeValue::S("expired".into()))
                        })
                })
            });
        if checks {
            self.0.lock().unwrap()();
        }
        Ok(())
    }
}

impl Account {
    /// The app with the request of `event` made between its reads and its
    /// first transaction with a condition check, and the status that request
    /// is answered with. It needs a runtime of several threads.
    fn with_between(&self, event: Value) -> (App, Arc<AtomicU16>) {
        let status = Arc::new(AtomicU16::new(0));
        let app = self.between({
            let app = self.app.clone();
            let status = status.clone();
            async move || {
                let response = handle(&app, event).await;
                let code = response["statusCode"].as_u64().expect("a status");
                status.store(code as u16, Ordering::SeqCst);
            }
        });
        (app, status)
    }

    /// The app with `step` run between its reads and its first transaction
    /// with a condition check. It needs a runtime of several threads.
    fn between(&self, step: impl AsyncFnOnce() + Send + 'static) -> App {
        let mut once = Some(step);
        self.before_each(async move || {
            if let Some(step) = once.take() {
                step().await;
            }
        })
    }

    fn before_each(&self, mut step: impl AsyncFnMut() + Send + 'static) -> App {
        let between = Between(Mutex::new(Box::new(move || {
            tokio::task::block_in_place(|| tokio::runtime::Handle::current().block_on(step()));
        })));
        let db = self.app.db.config().to_builder().interceptor(between);
        App {
            db: aws_sdk_dynamodb::Client::from_conf(db.build()),
            ..self.app.clone()
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_commit_between_the_sweeps_read_and_its_transaction() {
    let Some(account) = account(&[]).await else {
        return;
    };
    let a = device(1);
    account.first_machine(a).await;
    let session = Id::from([0x51; 16]);
    let begun: Upload = account
        .begin_segment(a, session, plain(1, 10))
        .await
        .ok(200);
    let key = account.upload(&begun, 10, Some(digest(1)));
    account.app.clock.advance(DAY);

    // The sweep reads the upload as due and its segment as begun, and the
    // commit lands before the sweep's transaction, which it cancels.
    let commit = account.event(
        a,
        "POST",
        &format!("/v1/transcripts/{session}/segments/1/commit"),
        None,
    );
    let (sweeper, status) = account.with_between(commit);
    let swept = sweep(&sweeper, Budget::default()).await;
    assert_eq!(status.load(Ordering::SeqCst), 200);
    assert_eq!(
        (swept["left"].clone(), swept["failed"].clone()),
        (json!(1), json!(0)),
        "{swept}"
    );

    let swept = account.sweep().await;
    assert_eq!(swept["failed"], 0, "{swept}");
    assert_eq!(account.bucket.keys(), [key]);
    assert!(account.sort_keys("UPLOAD#").await.is_empty());
    let transcript: Transcript = account
        .get(a, &format!("/v1/transcripts/{session}"))
        .await
        .ok(200);
    assert_eq!(transcript.segment_count, 1);
    account.assert_named().await;
}

#[tokio::test]
async fn a_commit_after_the_sweep() {
    let Some(account) = account(&[]).await else {
        return;
    };
    let a = device(1);
    account.first_machine(a).await;
    let session = Id::from([0x51; 16]);
    let begun: Upload = account
        .begin_segment(a, session, plain(1, 10))
        .await
        .ok(200);
    account.upload(&begun, 10, Some(digest(1)));
    account.app.clock.advance(DAY);

    // The sweep takes the segment, its object and the upload, and the
    // commit that comes after finds nothing begun.
    let swept = account.sweep().await;
    assert_eq!(
        (swept["left"].clone(), swept["failed"].clone()),
        (json!(0), json!(0)),
        "{swept}"
    );
    account
        .commit_segment(a, session, 1)
        .await
        .error(409, ErrorCode::VersionConflict);
    assert!(account.bucket.keys().is_empty());
    assert!(account.sort_keys("UPLOAD#").await.is_empty());
    assert!(
        account
            .sort_keys(&format!("SEG#{session}"))
            .await
            .is_empty()
    );
    account.assert_named().await;
}

#[tokio::test]
async fn a_request_and_the_sweep_at_once() {
    let Some(account) = account(&[]).await else {
        return;
    };
    let a = device(1);
    account.first_machine(a).await;
    for n in 0..10 {
        let session = Id::from([0x60 + n; 16]);
        let begun: Upload = account
            .begin_segment(a, session, plain(1, 10))
            .await
            .ok(200);
        let key = account.upload(&begun, 10, Some(digest(1)));
        // The upload is due as the commit arrives.
        account.app.clock.advance(DAY);
        let (swept, commit) = tokio::join!(account.sweep(), account.commit_segment(a, session, 1));
        assert_eq!(swept["failed"], 0, "{swept}");
        // Whichever order they ran in, the segment is committed with its
        // object, or gone with it.
        let segments = account.sort_keys(&format!("SEG#{session}")).await;
        match commit.status {
            200 => {
                assert!(account.bucket.keys().contains(&key), "{key}");
                assert_eq!(segments.len(), 1);
            }
            400 | 409 => {
                assert!(!account.bucket.keys().contains(&key), "{key}");
                assert!(segments.is_empty());
            }
            status => panic!("the commit answered {status}: {}", commit.body),
        }
    }
    let swept = account.sweep().await;
    assert_eq!(swept["failed"], 0, "{swept}");
    assert!(account.sort_keys("UPLOAD#").await.is_empty());
    account.assert_named().await;
}

#[tokio::test]
async fn two_sweeps_at_once() {
    let Some(account) = account(&[]).await else {
        return;
    };
    let a = device(1);
    account.first_machine(a).await;
    for id in ["a", "b", "c"] {
        account
            .put_record(a, id, 0, b"old".to_vec())
            .await
            .ok::<WriteResult>(200);
    }
    account.segment(a, Id::from([0x50; 16]), 1, 10).await;
    let reset = account.call(a, "POST", "/v1/account/reset", None).await;
    assert_eq!(reset.status, 204, "{}", reset.body);
    account.first_machine(a).await;
    let (removed, replaced) = (Id::from([0x51; 16]), Id::from([0x52; 16]));
    account.segment(a, removed, 1, 10).await;
    account.segment(a, removed, 2, 10).await;
    let deleted = account
        .call(a, "DELETE", &format!("/v1/transcripts/{removed}"), None)
        .await;
    assert_eq!(deleted.status, 204, "{}", deleted.body);
    let first: Upload = account
        .begin_segment(a, replaced, plain(1, 10))
        .await
        .ok(200);
    account.upload(&first, 10, Some(digest(1)));
    let second: Upload = account
        .begin_segment(a, replaced, plain(1, 20))
        .await
        .ok(200);
    let second_key = account.upload(&second, 20, Some(digest(1)));
    account.orphan(&format!("t/{}/~orphan", account.id));
    account.app.clock.advance(URL_DEAD);

    for _ in 0..20 {
        let (one, two) = tokio::join!(account.sweep_items(2), account.sweep_items(2));
        assert_eq!(one["failed"], 0, "{one}");
        assert_eq!(two["failed"], 0, "{two}");
        if one["visited"] == 0 && two["visited"] == 0 {
            break;
        }
    }
    let swept = account.sweep().await;
    assert_eq!(swept["visited"], 0, "{swept}");
    assert!(
        account
            .sort_keys(&format!("SEG#{removed}"))
            .await
            .is_empty()
    );
    assert!(account.sort_keys("RESET#").await.is_empty());
    assert!(account.sort_keys("TRIM#").await.is_empty());
    assert_eq!(account.sort_keys("REC#").await.len(), 0);
    assert_eq!(account.bucket.keys(), [second_key]);
    account.assert_named().await;
}

/// The DSK of `device`, from the seeds its certificate's keys come from.
fn dsk(device: Id) -> HybridKey {
    HybridKey::from_seeds(device_seed(device, 1), device_seed(device, 2))
}

/// The head of a log whose last statement is `statement`.
fn head_after(account: &Account, statement: &RemovalStatement) -> RemovalHead {
    RemovalHead {
        seq: statement.seq,
        hash: Fixed::from(support::removal_hash(account.id, statement)),
    }
}

impl Account {
    /// A removal of `removed` by `by`, signed with `signer`'s DSK, after
    /// `head`.
    fn removal_signed_by(
        &self,
        signer: Id,
        by: Id,
        removed: Id,
        head: &RemovalHead,
    ) -> RemovalStatement {
        support::removal(
            &dsk(signer),
            self.id,
            head.seq + 1,
            *head.hash.as_bytes(),
            removed,
            by,
            self.app.clock.now(),
            device_seed(removed, 5),
        )
    }

    /// A removal of `removed` by `by`, as Chord signs one after `head`.
    fn removal(&self, by: Id, removed: Id, head: &RemovalHead) -> RemovalStatement {
        self.removal_signed_by(by, by, removed, head)
    }

    /// The removal log's head as `device` reads it with the device list.
    async fn head(&self, device: Id) -> RemovalHead {
        let devices: DeviceList = self.get(device, "/v1/devices").await.ok(200);
        devices.removals
    }

    async fn remove_device(&self, by: Id, removed: Id, removal: RemovalStatement) -> Answer {
        let path = if by == removed {
            "/v1/devices/me".to_owned()
        } else {
            format!("/v1/devices/{removed}")
        };
        let request = RemoveDevice {
            removal: Some(removal),
        };
        self.send(by, "DELETE", &path, request).await
    }

    async fn removals(&self, device: Id, query: &str) -> RemovalPage {
        self.get(device, &format!("/v1/devices/removals{query}"))
            .await
            .ok(200)
    }

    async fn registered(&self, device: Id) -> bool {
        self.item(&self.pk(), &format!("DEVICE#{device}"))
            .await
            .is_some()
    }
}

#[tokio::test]
async fn signed_removals() {
    let Some(account) = account(&[]).await else {
        return;
    };
    let (a, b, c, d, e) = (device(1), device(2), device(3), device(4), device(5));
    account.first_machine(a).await;
    for device in [b, c, d] {
        account.register(device).await;
    }
    assert_eq!(account.head(a).await, RemovalHead::EMPTY);
    assert_eq!(account.removals(a, "").await, RemovalPage::default());

    let first = account.removal(a, b, &RemovalHead::EMPTY);
    let removed = account.remove_device(a, b, first.clone()).await;
    assert_eq!(removed.status, 204, "{}", removed.body);
    assert_eq!(account.head(a).await, head_after(&account, &first));
    account
        .get(b, "/v1/account")
        .await
        .error(401, ErrorCode::DeviceRevoked);

    // The log carries the removing device's certificate, so the statement
    // verifies after that device is gone.
    let page = account.removals(c, "").await;
    assert_eq!(page.next, None);
    let [listed] = &page.removals[..] else {
        panic!("one statement: {page:?}");
    };
    let certificate = listed.by_certificate.clone().expect("its certificate");
    assert_eq!(certificate, account.certificate(&account.aspk, a));
    assert_eq!(
        &RemovalStatement {
            by_certificate: None,
            ..listed.clone()
        },
        &first
    );
    assert!(signing::removal_verifies(
        listed,
        &account.id,
        &certificate.dsk
    ));

    // A statement signed after a head the log has moved past is refused, and
    // nothing is removed.
    account
        .remove_device(c, d, account.removal(c, d, &RemovalHead::EMPTY))
        .await
        .error(409, ErrorCode::DevicesChanged);
    assert!(account.registered(d).await);
    assert_eq!(account.head(c).await, head_after(&account, &first));

    let second = account.removal(c, d, &head_after(&account, &first));
    let removed = account.remove_device(c, d, second.clone()).await;
    assert_eq!(removed.status, 204, "{}", removed.body);
    let third = account.removal(c, c, &head_after(&account, &second));
    let removed = account.remove_device(c, c, third.clone()).await;
    assert_eq!(removed.status, 204, "{}", removed.body);
    assert!(!account.registered(c).await);

    // A Chord that sends no statement removes a device all the same and adds
    // nothing to the log.
    account.register(e).await;
    let removed = account
        .call(a, "DELETE", &format!("/v1/devices/{e}"), None)
        .await;
    assert_eq!(removed.status, 204, "{}", removed.body);
    assert!(!account.registered(e).await);
    assert_eq!(account.head(a).await, head_after(&account, &third));

    let page = account.removals(a, "?limit=2").await;
    assert_eq!(page.next, Some(2));
    assert_eq!(
        page.removals.iter().map(|r| r.seq).collect::<Vec<_>>(),
        [1, 2]
    );
    assert_eq!(
        page.removals[1].by_certificate.as_ref().unwrap().device_id,
        c
    );
    let page = account.removals(a, "?after=2&limit=2").await;
    assert_eq!(page.next, None);
    assert_eq!(page.removals.len(), 1);
    assert_eq!(page.removals[0].removed, c);
    assert_eq!(
        page.removals[0].previous,
        head_after(&account, &second).hash
    );
    assert_eq!(
        account.removals(a, "?after=3").await,
        RemovalPage::default()
    );
    account
        .get(a, "/v1/devices/removals?limit=0")
        .await
        .error(400, ErrorCode::BadRequest);
}

#[tokio::test]
async fn removals_the_api_refuses() {
    let Some(account) = account(&[]).await else {
        return;
    };
    let (a, b, c) = (device(1), device(2), device(3));
    account.first_machine(a).await;
    account.register(b).await;
    account.register(c).await;
    let empty = RemovalHead::EMPTY;

    // Made by another device than the one that sends it.
    account
        .remove_device(a, c, account.removal(b, c, &empty))
        .await
        .error(400, ErrorCode::BadRequest);
    // Of another device than the one removed.
    account
        .remove_device(a, b, account.removal(a, c, &empty))
        .await
        .error(400, ErrorCode::BadRequest);
    // Naming the sender but signed with another device's key.
    account
        .remove_device(a, b, account.removal_signed_by(c, a, b, &empty))
        .await
        .error(400, ErrorCode::BadRequest);
    // Signed for another account.
    let elsewhere = support::removal(
        &dsk(a),
        Id::from([0x0b; 16]),
        1,
        [0; 32],
        b,
        a,
        account.app.clock.now(),
        [9; 32],
    );
    account
        .remove_device(a, b, elsewhere)
        .await
        .error(400, ErrorCode::BadRequest);
    // Removing another device than the caller's own on `DELETE /me`.
    account
        .send(
            a,
            "DELETE",
            "/v1/devices/me",
            RemoveDevice {
                removal: Some(account.removal(a, b, &empty)),
            },
        )
        .await
        .error(400, ErrorCode::BadRequest);
    // With a half of its signature broken.
    let mut broken = account.removal(a, b, &empty);
    broken.signature.ml_dsa_65.0[0] ^= 1;
    account
        .remove_device(a, b, broken)
        .await
        .error(400, ErrorCode::BadRequest);
    // Not continuing the log: a first statement that names a previous one,
    // and one past the head.
    let mut previous = account.removal(a, b, &empty);
    previous.previous = Fixed::from([1; 32]);
    previous.signature = dsk(a).sign(&previous.signing_bytes(&account.id), [9; 32]);
    account
        .remove_device(a, b, previous)
        .await
        .error(409, ErrorCode::DevicesChanged);
    let ahead = RemovalHead {
        seq: 1,
        hash: Fixed::from([0; 32]),
    };
    account
        .remove_device(a, b, account.removal(a, b, &ahead))
        .await
        .error(409, ErrorCode::DevicesChanged);

    for device in [a, b, c] {
        assert!(account.registered(device).await);
    }
    assert_eq!(account.head(a).await, empty);
    assert!(account.sort_keys("REMOVAL#").await.is_empty());
}

#[tokio::test]
async fn a_declined_pairing_with_its_removal() {
    let Some(account) = account(&[]).await else {
        return;
    };
    let (a, joiner, other) = (device(1), device(2), device(3));
    account.first_machine(a).await;
    let (pairing, second) = (device(100), device(101));
    account
        .start_pairing(joiner, pairing)
        .await
        .ok::<Pairing>(201);
    account
        .start_pairing(other, second)
        .await
        .ok::<Pairing>(201);

    // A statement removing another device than the joining one is refused,
    // and the pairing stays as it was.
    let wrong = DeclinePairing {
        removal: Some(account.removal(a, other, &RemovalHead::EMPTY)),
    };
    account
        .send(a, "POST", &format!("/v1/pairings/{pairing}/decline"), wrong)
        .await
        .error(400, ErrorCode::BadRequest);
    let read: Pairing = account
        .get(joiner, &format!("/v1/pairings/{pairing}"))
        .await
        .ok(200);
    assert_eq!(read.state, PairingState::Pending);

    let removal = account.removal(a, joiner, &RemovalHead::EMPTY);
    let declined: Pairing = account
        .send(
            a,
            "POST",
            &format!("/v1/pairings/{pairing}/decline"),
            DeclinePairing {
                removal: Some(removal.clone()),
            },
        )
        .await
        .ok(200);
    assert_eq!(declined.state, PairingState::Declined);
    assert_eq!(account.head(a).await, head_after(&account, &removal));
    let page = account.removals(a, "").await;
    assert_eq!(page.removals.len(), 1);
    assert_eq!(page.removals[0].removed, joiner);
    account
        .get(joiner, &format!("/v1/pairings/{pairing}"))
        .await
        .error(401, ErrorCode::DeviceRevoked);

    // A decline without a statement adds nothing.
    let declined: Pairing = account
        .call(a, "POST", &format!("/v1/pairings/{second}/decline"), None)
        .await
        .ok(200);
    assert_eq!(declined.state, PairingState::Declined);
    assert_eq!(account.head(a).await, head_after(&account, &removal));
}

#[tokio::test]
async fn signed_out_everywhere_with_removals() {
    let Some(account) = account(&[]).await else {
        return;
    };
    let (a, b, c) = (device(1), device(2), device(3));
    account.first_machine(a).await;
    account.register(b).await;
    account.register(c).await;
    let chain = |devices: &[Id]| {
        let mut head = RemovalHead::EMPTY;
        let mut statements = Vec::new();
        for device in devices {
            let statement = account.removal(a, *device, &head);
            head = head_after(&account, &statement);
            statements.push(statement);
        }
        SignOutEverywhere {
            removals: statements,
        }
    };
    let path = "/v1/account/sign-out-everywhere";

    // One device left out: a device registered since the list was read.
    account
        .send(a, "POST", path, chain(&[b, a]))
        .await
        .error(409, ErrorCode::DevicesChanged);
    account
        .send(a, "POST", path, chain(&[b, b, a]))
        .await
        .error(400, ErrorCode::BadRequest);
    let mut unchained = chain(&[b, c, a]);
    unchained.removals[2] = account.removal(a, a, &RemovalHead::EMPTY);
    unchained.removals[2].seq = 3;
    unchained.removals[2].signature =
        dsk(a).sign(&unchained.removals[2].signing_bytes(&account.id), [9; 32]);
    account
        .send(a, "POST", path, unchained)
        .await
        .error(400, ErrorCode::BadRequest);
    let mut forged = chain(&[b, c, a]);
    forged.removals[1] =
        account.removal_signed_by(b, a, c, &head_after(&account, &forged.removals[0]));
    account
        .send(a, "POST", path, forged)
        .await
        .error(400, ErrorCode::BadRequest);
    for device in [a, b, c] {
        assert!(account.registered(device).await);
    }
    assert_eq!(account.head(a).await, RemovalHead::EMPTY);

    let all = chain(&[b, c, a]);
    let signed_out = account.send(a, "POST", path, all.clone()).await;
    assert_eq!(signed_out.status, 204, "{}", signed_out.body);
    for device in [a, b, c] {
        assert!(!account.registered(device).await);
    }
    let meta = account.item(&account.pk(), "META").await.unwrap();
    assert_eq!(number(&meta, "removals"), Some(3));
    assert_eq!(
        meta.get("removals_head")
            .and_then(|value| value.as_b().ok())
            .unwrap()
            .as_ref(),
        head_after(&account, &all.removals[2]).hash.as_bytes()
    );
    assert_eq!(account.sort_keys("REMOVAL#").await.len(), 3);
}

#[tokio::test]
async fn signed_out_everywhere_at_the_device_limit_with_removals() {
    let Some(account) = account(&[("CHORD_LIMIT_DEVICES", "24")]).await else {
        return;
    };
    let devices: Vec<Id> = (1..=24).map(device).collect();
    account.first_machine(devices[0]).await;
    for device in &devices[1..] {
        account.register(*device).await;
    }
    let mut head = RemovalHead::EMPTY;
    let mut removals = Vec::new();
    for device in &devices {
        let statement = account.removal(devices[0], *device, &head);
        head = head_after(&account, &statement);
        removals.push(statement);
    }
    let signed_out = account
        .send(
            devices[0],
            "POST",
            "/v1/account/sign-out-everywhere",
            SignOutEverywhere { removals },
        )
        .await;
    assert_eq!(signed_out.status, 204, "{}", signed_out.body);
    assert_eq!(account.sort_keys("REMOVAL#").await.len(), 24);
    assert!(account.sort_keys("DEVICE#").await.is_empty());
}

#[tokio::test]
async fn a_reset_empties_the_removal_log() {
    let Some(account) = account(&[]).await else {
        return;
    };
    let (a, b, c) = (device(1), device(2), device(3));
    account.first_machine(a).await;
    account.register(b).await;
    let removed = account
        .remove_device(a, b, account.removal(a, b, &RemovalHead::EMPTY))
        .await;
    assert_eq!(removed.status, 204, "{}", removed.body);

    let reset = account.call(a, "POST", "/v1/account/reset", None).await;
    assert_eq!(reset.status, 204, "{}", reset.body);
    let meta = account.item(&account.pk(), "META").await.unwrap();
    assert_eq!(number(&meta, "removals"), Some(0));
    assert!(!meta.contains_key("removals_head"));

    account.first_machine(a).await;
    account.register(c).await;
    assert_eq!(account.head(a).await, RemovalHead::EMPTY);
    assert_eq!(account.removals(a, "").await, RemovalPage::default());

    // The log starts again from 1, over the statement the reset left.
    let removal = account.removal(a, c, &RemovalHead::EMPTY);
    let removed = account.remove_device(a, c, removal.clone()).await;
    assert_eq!(removed.status, 204, "{}", removed.body);
    let page = account.removals(a, "").await;
    assert_eq!(page.removals.len(), 1);
    assert_eq!(page.removals[0].removed, c);
    assert_eq!(account.head(a).await, head_after(&account, &removal));
}

#[tokio::test]
async fn two_removals_after_the_same_head() {
    let Some(account) = account(&[]).await else {
        return;
    };
    let (a, b, c, d) = (device(1), device(2), device(3), device(4));
    account.first_machine(a).await;
    for device in [b, c, d] {
        account.register(device).await;
    }
    let empty = RemovalHead::EMPTY;
    let (one, two) = (account.removal(a, c, &empty), account.removal(b, d, &empty));
    let (first, second) = tokio::join!(
        account.remove_device(a, c, one.clone()),
        account.remove_device(b, d, two.clone())
    );
    // One joins the log and the other is answered as signed after a head
    // that moved, with nothing removed.
    let (taken, refused, kept) = match (first.status, second.status) {
        (204, 409) => (one, second, d),
        (409, 204) => (two, first, c),
        statuses => panic!("the removals answered {statuses:?}"),
    };
    refused.error(409, ErrorCode::DevicesChanged);
    assert!(account.registered(kept).await);
    assert!(!account.registered(taken.removed).await);
    assert_eq!(account.head(a).await, head_after(&account, &taken));
    let page = account.removals(a, "").await;
    assert_eq!(page.removals.len(), 1);
    assert_eq!(page.removals[0].removed, taken.removed);
}

#[tokio::test]
async fn a_registration_a_declined_pairing_overtakes() {
    let Some(account) = account(&[("CHORD_LIMIT_PAIRINGS_PER_HOUR", "10")]).await else {
        return;
    };
    let a = device(1);
    account.first_machine(a).await;
    for n in 0..10 {
        let (joiner, pairing) = (device(10 + n), device(100 + n));
        account
            .start_pairing(joiner, pairing)
            .await
            .ok::<Pairing>(201);
        let removal = account.removal(a, joiner, &account.head(a).await);
        let decline = DeclinePairing {
            removal: Some(removal.clone()),
        };
        let path = format!("/v1/pairings/{pairing}/decline");
        let (declined, registered) = tokio::join!(
            account.send(a, "POST", &path, decline),
            account.send(joiner, "POST", "/v1/devices", account.registration(joiner))
        );
        assert_eq!(declined.status, 200, "{}", declined.body);
        // Whichever order they ran in, the joining device ends removed.
        match registered.status {
            201 => {}
            401 => {
                registered.error(401, ErrorCode::DeviceRevoked);
            }
            status => panic!("the registration answered {status}: {}", registered.body),
        }
        assert!(!account.registered(joiner).await, "{n}");
        assert_eq!(account.head(a).await, head_after(&account, &removal));
    }
    let devices: DeviceList = account.get(a, "/v1/devices").await.ok(200);
    assert_eq!(devices.devices.len(), 1);
}

/// The phone's poll secret in the phone pairing tests.
const POLL_SECRET: [u8; 32] = [0x77; 32];

fn sha256(bytes: &[u8]) -> Sha256 {
    let digest: [u8; 32] = sha2::Sha256::digest(bytes).into();
    Fixed::from(digest)
}

fn phone_join(secret: [u8; 32]) -> JoinPhonePairing {
    JoinPhonePairing {
        xwing: Fixed::from([21; 1216]),
        enc: Fixed::from([22; 1120]),
        poll_hash: sha256(&secret),
        sealed: Bytes::from(vec![23; 3_500]),
    }
}

fn phone_reveal() -> RevealPhonePairing {
    RevealPhonePairing {
        sealed: Bytes::from(vec![24; 200]),
    }
}

impl Account {
    /// The event of a request on a route that takes no token, which API
    /// Gateway passes without claims.
    fn tokenless_event(&self, method: &str, path: &str, body: Option<Value>) -> Value {
        let mut event = self.event(device(0), method, path, body);
        event["requestContext"]
            .as_object_mut()
            .unwrap()
            .remove("authorizer");
        event
    }

    async fn tokenless(&self, method: &str, path: &str, body: impl serde::Serialize) -> Answer {
        let body = serde_json::to_value(body).unwrap();
        let body = (!body.is_null()).then_some(body);
        self.answer(self.tokenless_event(method, path, body)).await
    }

    async fn open_phone(&self, desktop: Id, pairing: Id) -> Answer {
        let open = OpenPhonePairing {
            pairing_id: pairing,
            commitment: Fixed::from([25; 32]),
            xwing: Fixed::from([26; 1216]),
        };
        self.send(desktop, "POST", "/v1/phone-pairings", open).await
    }

    async fn read_phone(&self, desktop: Id, pairing: Id) -> PhonePairing {
        self.get(desktop, &format!("/v1/phone-pairings/{pairing}"))
            .await
            .ok(200)
    }

    async fn offer_phone(&self, pairing: Id) -> Answer {
        self.tokenless("GET", &format!("/v1/phone-pairings/{pairing}/offer"), ())
            .await
    }

    async fn join_phone(&self, pairing: Id, join: &JoinPhonePairing) -> Answer {
        self.tokenless("POST", &format!("/v1/phone-pairings/{pairing}/join"), join)
            .await
    }

    async fn reveal_phone(&self, desktop: Id, pairing: Id, reveal: &RevealPhonePairing) -> Answer {
        self.send(
            desktop,
            "POST",
            &format!("/v1/phone-pairings/{pairing}/reveal"),
            reveal,
        )
        .await
    }

    fn phone_answer(&self, phone: Id) -> AnswerPhonePairing {
        AnswerPhonePairing {
            enc: Fixed::from([27; 1120]),
            sealed: Bytes::from(vec![28; 300]),
            device: RegisterDevice {
                platform: Platform::Android,
                ..self.registration(phone)
            },
        }
    }

    async fn answer_phone(&self, desktop: Id, pairing: Id, answer: &AnswerPhonePairing) -> Answer {
        self.send(
            desktop,
            "POST",
            &format!("/v1/phone-pairings/{pairing}/answer"),
            answer,
        )
        .await
    }

    async fn cancel_phone(&self, desktop: Id, pairing: Id) -> Answer {
        self.call(
            desktop,
            "POST",
            &format!("/v1/phone-pairings/{pairing}/cancel"),
            None,
        )
        .await
    }

    async fn poll_phone(&self, pairing: Id, secret: [u8; 32]) -> Answer {
        let body = PhonePairingSecret {
            poll_secret: Fixed::from(secret),
        };
        self.tokenless("POST", &format!("/v1/phone-pairings/{pairing}/poll"), body)
            .await
    }

    async fn finish_phone(&self, pairing: Id, secret: [u8; 32]) -> Answer {
        let body = PhonePairingSecret {
            poll_secret: Fixed::from(secret),
        };
        self.tokenless(
            "POST",
            &format!("/v1/phone-pairings/{pairing}/finish"),
            body,
        )
        .await
    }

    /// A pairing the phone has joined and the desktop revealed.
    async fn revealed_phone(&self, desktop: Id, pairing: Id) {
        self.open_phone(desktop, pairing)
            .await
            .ok::<PhonePairing>(201);
        self.join_phone(pairing, &phone_join(POLL_SECRET))
            .await
            .ok::<Value>(204);
        self.reveal_phone(desktop, pairing, &phone_reveal())
            .await
            .ok::<PhonePairing>(200);
    }

    async fn answered_phone(&self, desktop: Id, pairing: Id, phone: Id) {
        self.revealed_phone(desktop, pairing).await;
        self.answer_phone(desktop, pairing, &self.phone_answer(phone))
            .await
            .ok::<PhonePairing>(200);
    }

    async fn pair_phone(&self, desktop: Id, pairing: Id, phone: Id) {
        self.answered_phone(desktop, pairing, phone).await;
        self.finish_phone(pairing, POLL_SECRET)
            .await
            .ok::<chord_account_wire::Device>(201);
    }

    /// The item of a phone pairing as the table holds it.
    async fn phone_item(&self, pairing: Id) -> Option<HashMap<String, AttributeValue>> {
        self.item(&format!("PHONEPAIRING#{pairing}"), "PHONEPAIRING")
            .await
    }

    /// Sets one attribute of an item of the account to a number.
    async fn set_number(&self, sk: &str, name: &str, value: u64) {
        self.app
            .db
            .update_item()
            .table_name(&self.app.config.table)
            .key("pk", AttributeValue::S(self.pk()))
            .key("sk", AttributeValue::S(sk.to_owned()))
            .update_expression("SET #name = :value")
            .expression_attribute_names("#name", name)
            .expression_attribute_values(":value", AttributeValue::N(value.to_string()))
            .send()
            .await
            .expect("the item is updated");
    }

    fn ticket_request(&self, phone: Id, time: u64) -> RequestDeviceTicket {
        let mut request = RequestDeviceTicket {
            account_id: self.id,
            device_id: phone,
            time,
            signature: HybridSignature {
                ed25519: Fixed::from([0; 64]),
                ml_dsa_65: Fixed::from([0; 3309]),
            },
        };
        request.signature = dsk(phone).sign(&request.signing_bytes(), [9; 32]);
        request
    }

    async fn ticket(&self, request: &RequestDeviceTicket) -> Answer {
        self.tokenless("POST", "/v1/device-tickets", request).await
    }
}

#[tokio::test]
async fn a_phone_pairing_from_open_to_finish() {
    let Some(account) = account(&[]).await else {
        return;
    };
    let (a, phone, pairing) = (device(1), device(2), device(60));
    account.first_machine(a).await;
    let feed = number(&account.item(&account.pk(), "META").await.unwrap(), "feed");

    let opened: PhonePairing = account.open_phone(a, pairing).await.ok(201);
    assert_eq!(
        (opened.id, opened.state, opened.created, opened.expires),
        (pairing, PhonePairingState::Open, NOW, NOW + 300)
    );
    assert_eq!(opened.join, None);
    let offer: PhonePairingOffer = account.offer_phone(pairing).await.ok(200);
    assert_eq!(offer.commitment, Fixed::from([25; 32]));
    assert_eq!(offer.xwing, Fixed::from([26; 1216]));
    assert_eq!(offer.expires, NOW + 300);
    // Nobody has joined, so no poll secret reads it.
    account
        .poll_phone(pairing, POLL_SECRET)
        .await
        .error(404, ErrorCode::NotFound);

    account.app.clock.advance(100);
    let join = phone_join(POLL_SECRET);
    account.join_phone(pairing, &join).await.ok::<Value>(204);
    let joined = account.read_phone(a, pairing).await;
    assert_eq!(joined.state, PhonePairingState::Joined);
    assert_eq!(joined.expires, NOW + 400);
    assert_eq!(joined.join, Some(join));
    let status: PhonePairingStatus = account.poll_phone(pairing, POLL_SECRET).await.ok(200);
    assert_eq!(status.state, PhonePairingState::Joined);
    assert_eq!((status.reveal, status.answer), (None, None));

    account.app.clock.advance(100);
    let revealed: PhonePairing = account
        .reveal_phone(a, pairing, &phone_reveal())
        .await
        .ok(200);
    assert_eq!(revealed.state, PhonePairingState::Revealed);
    assert_eq!(revealed.expires, NOW + 400);
    let status: PhonePairingStatus = account.poll_phone(pairing, POLL_SECRET).await.ok(200);
    assert_eq!(status.state, PhonePairingState::Revealed);
    assert_eq!(status.reveal, Some(phone_reveal().sealed));
    assert_eq!(status.answer, None);

    account.app.clock.advance(100);
    let answer = account.phone_answer(phone);
    let answered: PhonePairing = account.answer_phone(a, pairing, &answer).await.ok(200);
    assert_eq!(answered.state, PhonePairingState::Answered);
    assert_eq!(answered.expires, NOW + 900);
    let status: PhonePairingStatus = account.poll_phone(pairing, POLL_SECRET).await.ok(200);
    assert_eq!(status.state, PhonePairingState::Answered);
    assert_eq!(status.reveal, Some(phone_reveal().sealed));
    let read = status.answer.expect("the answer");
    assert_eq!(read.enc, answer.enc);
    assert_eq!(read.sealed, answer.sealed);
    assert_eq!(read.certificate, answer.device.certificate);

    // Until the finish there is no device and nothing on the feed.
    assert!(!account.registered(phone).await);
    let meta = account.item(&account.pk(), "META").await.unwrap();
    assert_eq!(number(&meta, "feed"), feed);
    let item = account.phone_item(pairing).await.expect("the pairing");
    assert_eq!(number(&item, "ttl"), Some(NOW + 900 + 3600));

    account
        .finish_phone(pairing, [1; 32])
        .await
        .error(404, ErrorCode::NotFound);
    let finished: chord_account_wire::Device =
        account.finish_phone(pairing, POLL_SECRET).await.ok(201);
    assert_eq!(finished.id, phone);
    assert_eq!(finished.platform, Platform::Android);
    assert_eq!(finished.added_by, Some(a));
    assert_eq!(finished.certificate, answer.device.certificate);
    assert_eq!(finished.registered, NOW + 300);
    assert!(finished.current);
    let item = account
        .item(&account.pk(), &format!("DEVICE#{phone}"))
        .await
        .unwrap();
    assert_eq!(
        item["added_by"].as_b().unwrap().as_ref(),
        a.as_bytes().as_slice()
    );

    let list: DeviceList = account.get(a, "/v1/devices").await.ok(200);
    assert_eq!(list.devices.len(), 2);
    assert_eq!(list.version, 2);
    let listed = list.devices.iter().find(|d| d.id == phone).unwrap();
    assert_eq!(listed.added_by, Some(a));
    let meta = account.item(&account.pk(), "META").await.unwrap();
    assert_eq!(number(&meta, "devices"), Some(2));
    let since = feed.unwrap();
    let changes: Changes = account
        .get(a, &format!("/v1/changes?since={since}"))
        .await
        .ok(200);
    assert_eq!(changes.changes.len(), 1);
    assert!(matches!(&changes.changes[0], Change::Device { .. }));

    // The finish deleted the pairing, so nothing finds it any more.
    assert!(account.phone_item(pairing).await.is_none());
    for answer in [
        account.finish_phone(pairing, POLL_SECRET).await,
        account.poll_phone(pairing, POLL_SECRET).await,
        account.offer_phone(pairing).await,
        account.cancel_phone(a, pairing).await,
    ] {
        answer.error(404, ErrorCode::NotFound);
    }

    // The phone is a device as any other.
    account
        .call_as("chord-phone", phone, "GET", "/v1/records?kind=note", None)
        .await
        .ok::<RecordPage>(200);
}

#[tokio::test]
async fn a_phone_pairing_takes_one_join() {
    let Some(account) = account(&[]).await else {
        return;
    };
    let (a, pairing) = (device(1), device(60));
    account.first_machine(a).await;
    let join = phone_join(POLL_SECRET);
    account
        .join_phone(pairing, &join)
        .await
        .error(404, ErrorCode::NotFound);
    account.open_phone(a, pairing).await.ok::<PhonePairing>(201);
    account.join_phone(pairing, &join).await.ok::<Value>(204);

    // The same bytes are answered as the first time, and leave its time.
    account.app.clock.advance(10);
    account.join_phone(pairing, &join).await.ok::<Value>(204);
    assert_eq!(account.read_phone(a, pairing).await.expires, NOW + 300);

    // Any other join is refused, whichever part of it differs.
    let others = [
        phone_join([1; 32]),
        JoinPhonePairing {
            xwing: Fixed::from([1; 1216]),
            ..join.clone()
        },
        JoinPhonePairing {
            enc: Fixed::from([1; 1120]),
            ..join.clone()
        },
        JoinPhonePairing {
            sealed: Bytes::from(vec![1; 3_500]),
            ..join.clone()
        },
    ];
    for other in &others {
        account
            .join_phone(pairing, other)
            .await
            .error(409, ErrorCode::PairingClosed);
    }
    account
        .offer_phone(pairing)
        .await
        .error(409, ErrorCode::PairingClosed);
    // The phone whose join was refused cannot read the pairing.
    account
        .poll_phone(pairing, [1; 32])
        .await
        .error(404, ErrorCode::NotFound);
    assert_eq!(
        account.read_phone(a, pairing).await.join,
        Some(join.clone())
    );

    // The same join is answered the same once the pairing has moved on.
    account
        .reveal_phone(a, pairing, &phone_reveal())
        .await
        .ok::<PhonePairing>(200);
    account.join_phone(pairing, &join).await.ok::<Value>(204);
    assert_eq!(
        account.read_phone(a, pairing).await.state,
        PhonePairingState::Revealed
    );

    // Of two phones that join at once, one is taken.
    for n in 0..5 {
        let pairing = device(70 + n);
        account.open_phone(a, pairing).await.ok::<PhonePairing>(201);
        let (one, two) = (phone_join([1; 32]), phone_join([2; 32]));
        let (first, second) = tokio::join!(
            account.join_phone(pairing, &one),
            account.join_phone(pairing, &two)
        );
        let (taken, refused) = match (first.status, second.status) {
            (204, 409) => (one, second),
            (409, 204) => (two, first),
            statuses => panic!("the joins answered {statuses:?}"),
        };
        refused.error(409, ErrorCode::PairingClosed);
        assert_eq!(account.read_phone(a, pairing).await.join, Some(taken));
    }
}

#[tokio::test]
async fn a_phone_pairing_runs_out() {
    let Some(account) = account(&[]).await else {
        return;
    };
    let (a, phone) = (device(1), device(2));
    account.first_machine(a).await;
    let clock = &account.app.clock;
    let join = phone_join(POLL_SECRET);

    // The code works for five minutes from the open.
    let unjoined = device(60);
    account
        .open_phone(a, unjoined)
        .await
        .ok::<PhonePairing>(201);
    clock.advance(299);
    account
        .offer_phone(unjoined)
        .await
        .ok::<PhonePairingOffer>(200);
    clock.advance(1);
    account
        .offer_phone(unjoined)
        .await
        .error(404, ErrorCode::NotFound);
    account
        .join_phone(unjoined, &join)
        .await
        .error(409, ErrorCode::PairingClosed);
    assert_eq!(
        account.read_phone(a, unjoined).await.state,
        PhonePairingState::Expired
    );
    account
        .cancel_phone(a, unjoined)
        .await
        .error(409, ErrorCode::PairingClosed);

    // Its id is in use for an hour more, and free after that.
    clock.advance(3599);
    account
        .open_phone(a, unjoined)
        .await
        .error(409, ErrorCode::PairingClosed);
    clock.advance(1);
    account
        .get(a, &format!("/v1/phone-pairings/{unjoined}"))
        .await
        .error(404, ErrorCode::NotFound);
    let again: PhonePairing = account.open_phone(a, unjoined).await.ok(201);
    assert_eq!(again.created, NOW + 3900);

    // From the join there are five minutes to reveal and to answer.
    clock.advance(290);
    account.join_phone(unjoined, &join).await.ok::<Value>(204);
    clock.advance(299);
    account
        .reveal_phone(a, unjoined, &phone_reveal())
        .await
        .ok::<PhonePairing>(200);
    clock.advance(1);
    account
        .answer_phone(a, unjoined, &account.phone_answer(phone))
        .await
        .error(409, ErrorCode::PairingClosed);
    let status: PhonePairingStatus = account.poll_phone(unjoined, POLL_SECRET).await.ok(200);
    assert_eq!(status.state, PhonePairingState::Expired);
    assert_eq!((status.reveal, status.answer), (None, None));

    let unrevealed = device(61);
    account
        .open_phone(a, unrevealed)
        .await
        .ok::<PhonePairing>(201);
    account.join_phone(unrevealed, &join).await.ok::<Value>(204);
    clock.advance(300);
    account
        .reveal_phone(a, unrevealed, &phone_reveal())
        .await
        .error(409, ErrorCode::PairingClosed);

    // From the answer there are ten minutes to finish.
    let late = device(62);
    account.answered_phone(a, late, phone).await;
    clock.advance(600);
    let status: PhonePairingStatus = account.poll_phone(late, POLL_SECRET).await.ok(200);
    assert_eq!(status.state, PhonePairingState::Expired);
    assert_eq!((status.reveal, status.answer), (None, None));
    account
        .finish_phone(late, POLL_SECRET)
        .await
        .error(409, ErrorCode::PairingClosed);
    assert!(!account.registered(phone).await);

    let in_time = device(63);
    account.answered_phone(a, in_time, phone).await;
    clock.advance(599);
    account
        .finish_phone(in_time, POLL_SECRET)
        .await
        .ok::<chord_account_wire::Device>(201);
}

#[tokio::test]
async fn a_cancelled_phone_pairing() {
    let Some(account) = account(&[]).await else {
        return;
    };
    let (a, phone) = (device(1), device(2));
    account.first_machine(a).await;

    // One no phone has joined is gone for a phone that looks it up.
    let open = device(60);
    account.open_phone(a, open).await.ok::<PhonePairing>(201);
    account.app.clock.advance(20);
    let cancelled: PhonePairing = account.cancel_phone(a, open).await.ok(200);
    assert_eq!(cancelled.state, PhonePairingState::Cancelled);
    assert_eq!(cancelled.expires, NOW + 20);
    account
        .offer_phone(open)
        .await
        .error(404, ErrorCode::NotFound);
    account
        .join_phone(open, &phone_join(POLL_SECRET))
        .await
        .error(409, ErrorCode::PairingClosed);
    account
        .cancel_phone(a, open)
        .await
        .error(409, ErrorCode::PairingClosed);

    // An answered one gives the phone its state alone, and finishes nothing.
    let answered = device(61);
    account.answered_phone(a, answered, phone).await;
    account.app.clock.advance(5);
    account
        .cancel_phone(a, answered)
        .await
        .ok::<PhonePairing>(200);
    let status = account.poll_phone(answered, POLL_SECRET).await;
    assert_eq!(
        status.body,
        json!({"state": "cancelled", "expires": NOW + 25})
    );
    account
        .finish_phone(answered, POLL_SECRET)
        .await
        .error(409, ErrorCode::PairingClosed);
    assert!(!account.registered(phone).await);

    // It reads as cancelled, and not expired, until it is an hour old.
    account.app.clock.advance(3599);
    let status: PhonePairingStatus = account.poll_phone(answered, POLL_SECRET).await.ok(200);
    assert_eq!(status.state, PhonePairingState::Cancelled);
    account.app.clock.advance(1);
    account
        .poll_phone(answered, POLL_SECRET)
        .await
        .error(404, ErrorCode::NotFound);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_join_and_a_cancel_at_once() {
    let Some(account) = account(&[]).await else {
        return;
    };
    let a = device(1);
    account.first_machine(a).await;
    let join = phone_join(POLL_SECRET);

    // The cancel ends the pairing whichever is first, and the phone reads
    // that when its join was taken.
    for n in 0..5 {
        let pairing = device(60 + n);
        account.open_phone(a, pairing).await.ok::<PhonePairing>(201);
        let (joined, cancelled) = tokio::join!(
            account.join_phone(pairing, &join),
            account.cancel_phone(a, pairing)
        );
        let cancelled: PhonePairing = cancelled.ok(200);
        assert_eq!(cancelled.state, PhonePairingState::Cancelled);
        let polled = account.poll_phone(pairing, POLL_SECRET).await;
        if joined.status == 204 {
            let status: PhonePairingStatus = polled.ok(200);
            assert_eq!(status.state, PhonePairingState::Cancelled);
        } else {
            joined.error(409, ErrorCode::PairingClosed);
            polled.error(404, ErrorCode::NotFound);
        }
        let read = account.read_phone(a, pairing).await;
        assert_eq!(read.state, PhonePairingState::Cancelled);
    }

    // A join that lands after the cancel read the pairing as open is kept.
    let pairing = device(70);
    account.open_phone(a, pairing).await.ok::<PhonePairing>(201);
    let event = account.tokenless_event(
        "POST",
        &format!("/v1/phone-pairings/{pairing}/join"),
        Some(serde_json::to_value(&join).unwrap()),
    );
    let (app, joined) = account.with_between(event);
    let cancel = account.event(
        a,
        "POST",
        &format!("/v1/phone-pairings/{pairing}/cancel"),
        None,
    );
    let response = handle(&app, cancel).await;
    assert_eq!(joined.load(Ordering::SeqCst), 204);
    assert_eq!(response["statusCode"], 200, "{response}");
    let read = account.read_phone(a, pairing).await;
    assert_eq!(read.state, PhonePairingState::Cancelled);
    assert_eq!(read.join, Some(join));
    let status: PhonePairingStatus = account.poll_phone(pairing, POLL_SECRET).await.ok(200);
    assert_eq!(status.state, PhonePairingState::Cancelled);
}

#[tokio::test]
async fn the_desktops_messages_sent_again() {
    let Some(account) = account(&[("CHORD_LIMIT_DEVICES", "2")]).await else {
        return;
    };
    let (a, phone, pairing) = (device(1), device(2), device(60));
    account.first_machine(a).await;
    let (reveal, answer) = (phone_reveal(), account.phone_answer(phone));
    let closed = |answer: Answer| answer.error(409, ErrorCode::PairingClosed);

    // Each message is taken only from the state before it.
    account.open_phone(a, pairing).await.ok::<PhonePairing>(201);
    closed(account.reveal_phone(a, pairing, &reveal).await);
    closed(account.answer_phone(a, pairing, &answer).await);
    account
        .join_phone(pairing, &phone_join(POLL_SECRET))
        .await
        .ok::<Value>(204);
    closed(account.answer_phone(a, pairing, &answer).await);
    closed(account.finish_phone(pairing, POLL_SECRET).await);

    account
        .reveal_phone(a, pairing, &reveal)
        .await
        .ok::<PhonePairing>(200);
    closed(account.finish_phone(pairing, POLL_SECRET).await);
    account
        .reveal_phone(a, pairing, &reveal)
        .await
        .ok::<PhonePairing>(200);
    let other = RevealPhonePairing {
        sealed: Bytes::from(vec![1; 200]),
    };
    closed(account.reveal_phone(a, pairing, &other).await);

    account
        .answer_phone(a, pairing, &answer)
        .await
        .ok::<PhonePairing>(200);
    account.app.clock.advance(60);
    // The repeat is answered as the first was and moves no time, even once
    // the account has no room for the device.
    account.register(device(3)).await;
    let again: PhonePairing = account.answer_phone(a, pairing, &answer).await.ok(200);
    assert_eq!(again.state, PhonePairingState::Answered);
    assert_eq!(again.expires, NOW + 600);
    let again: PhonePairing = account.reveal_phone(a, pairing, &reveal).await.ok(200);
    assert_eq!(again.state, PhonePairingState::Answered);
    for other in [
        AnswerPhonePairing {
            enc: Fixed::from([1; 1120]),
            ..answer.clone()
        },
        AnswerPhonePairing {
            sealed: Bytes::from(vec![1; 300]),
            ..answer.clone()
        },
        account.phone_answer(device(4)),
    ] {
        closed(account.answer_phone(a, pairing, &other).await);
    }
    closed(account.reveal_phone(a, pairing, &other).await);
}

#[tokio::test]
async fn a_phone_pairing_is_its_desktops() {
    let Some(account) = account(&[]).await else {
        return;
    };
    let (a, b, pairing) = (device(1), device(2), device(60));
    account.first_machine(a).await;
    account.register(b).await;
    account.open_phone(a, pairing).await.ok::<PhonePairing>(201);
    account
        .join_phone(pairing, &phone_join(POLL_SECRET))
        .await
        .ok::<Value>(204);
    let path = format!("/v1/phone-pairings/{pairing}");
    for (caller, status, code) in [
        (b, 404, ErrorCode::NotFound),
        (device(9), 403, ErrorCode::DeviceRequired),
    ] {
        account.get(caller, &path).await.error(status, code);
        account
            .reveal_phone(caller, pairing, &phone_reveal())
            .await
            .error(status, code);
        account
            .answer_phone(caller, pairing, &account.phone_answer(device(3)))
            .await
            .error(status, code);
        account
            .cancel_phone(caller, pairing)
            .await
            .error(status, code);
    }
    account
        .open_phone(device(9), device(61))
        .await
        .error(403, ErrorCode::DeviceRequired);
    assert_eq!(
        account.read_phone(a, pairing).await.state,
        PhonePairingState::Joined
    );

    // The desktop's side needs a token.
    let event = account.tokenless_event("GET", &path, None);
    account
        .answer(event)
        .await
        .error(401, ErrorCode::Unauthorized);
}

#[tokio::test]
async fn a_phone_pairing_is_its_accounts() {
    let Some(account) = account(&[]).await else {
        return;
    };
    // A second account on the same table, whose desktop has the same device
    // id, so that only the account tells the two apart.
    let other = Account {
        app: account.app.clone(),
        bucket: account.bucket.clone(),
        relay: account.relay.clone(),
        queue: account.queue.clone(),
        id: Id::from([0xB0; 16]),
        aspk: HybridKey::from_seeds([8; 32], [0x18; 32]),
    };
    put_meta(&other.app.db, &other.app.config.table, other.id).await;
    let (a, pairing) = (device(1), device(60));
    account.first_machine(a).await;
    other.first_machine(a).await;
    account.open_phone(a, pairing).await.ok::<PhonePairing>(201);
    account
        .join_phone(pairing, &phone_join(POLL_SECRET))
        .await
        .ok::<Value>(204);

    let before = account.phone_item(pairing).await;
    let refused = |answer: Answer| {
        answer.error(404, ErrorCode::NotFound);
    };
    let path = format!("/v1/phone-pairings/{pairing}");
    refused(other.get(a, &path).await);
    refused(other.reveal_phone(a, pairing, &phone_reveal()).await);
    let answer = other.phone_answer(device(3));
    refused(other.answer_phone(a, pairing, &answer).await);
    refused(other.cancel_phone(a, pairing).await);
    // Nor can it open one over it.
    other
        .open_phone(a, pairing)
        .await
        .error(409, ErrorCode::PairingClosed);
    assert_eq!(account.phone_item(pairing).await, before);

    // The account's own desktop goes on.
    account
        .reveal_phone(a, pairing, &phone_reveal())
        .await
        .ok::<PhonePairing>(200);
}

#[tokio::test]
async fn phone_pairings_are_counted_by_the_hour() {
    let Some(account) = account(&[]).await else {
        return;
    };
    let a = device(1);
    account.first_machine(a).await;
    for n in 0..10 {
        account
            .open_phone(a, device(60 + n))
            .await
            .ok::<PhonePairing>(201);
    }
    let refused = account
        .open_phone(a, device(80))
        .await
        .error(429, ErrorCode::RateLimited);
    assert!(refused.retry_after.is_some());
    // The pairings of machines are counted apart.
    account
        .start_pairing(device(9), device(90))
        .await
        .ok::<Pairing>(201);
    account.app.clock.advance(3600);
    account
        .open_phone(a, device(80))
        .await
        .ok::<PhonePairing>(201);
}

#[tokio::test]
async fn what_a_phone_pairing_refuses() {
    let Some(account) = account(&[("CHORD_LIMIT_DEVICES", "3")]).await else {
        return;
    };
    let (a, b, phone, pairing) = (device(1), device(2), device(3), device(60));
    account.first_machine(a).await;
    account.register(b).await;
    account.open_phone(a, pairing).await.ok::<PhonePairing>(201);

    // The join.
    let join = phone_join(POLL_SECRET);
    let long = JoinPhonePairing {
        sealed: Bytes::from(vec![1; 4097]),
        ..join.clone()
    };
    account
        .join_phone(pairing, &long)
        .await
        .error(413, ErrorCode::TooLarge);
    let join_path = format!("/v1/phone-pairings/{pairing}/join");
    for field in ["xwing", "enc", "poll_hash"] {
        let mut short = serde_json::to_value(&join).unwrap();
        short[field] = json!("AAAA");
        account
            .tokenless("POST", &join_path, short)
            .await
            .error(400, ErrorCode::BadRequest);
    }
    let longest = JoinPhonePairing {
        sealed: Bytes::from(vec![1; 4096]),
        ..join
    };
    account.join_phone(pairing, &longest).await.ok::<Value>(204);

    // The reveal.
    for len in [0, 199, 201] {
        let reveal = RevealPhonePairing {
            sealed: Bytes::from(vec![1; len]),
        };
        account
            .reveal_phone(a, pairing, &reveal)
            .await
            .error(400, ErrorCode::BadRequest);
    }
    account
        .reveal_phone(a, pairing, &phone_reveal())
        .await
        .ok::<PhonePairing>(200);

    // The answer.
    let good = account.phone_answer(phone);
    let too_large = |change: &dyn Fn(&mut AnswerPhonePairing)| {
        let mut answer = good.clone();
        change(&mut answer);
        answer
    };
    for answer in [
        too_large(&|answer| answer.sealed = Bytes::from(vec![1; 2049])),
        too_large(&|answer| answer.device.label = Bytes::from(vec![1; 1025])),
        too_large(&|answer| answer.device.chord_version = "1".repeat(65)),
    ] {
        account
            .answer_phone(a, pairing, &answer)
            .await
            .error(413, ErrorCode::TooLarge);
    }
    let with_device = |device: RegisterDevice| AnswerPhonePairing {
        device,
        ..good.clone()
    };
    let with_certificate = |certificate: DeviceCertificate| {
        with_device(RegisterDevice {
            certificate,
            ..good.device.clone()
        })
    };
    let mut bad = Vec::new();
    for platform in [
        Platform::Macos,
        Platform::Linux,
        Platform::Windows,
        Platform::Unknown,
    ] {
        bad.push(with_device(RegisterDevice {
            platform,
            ..good.device.clone()
        }));
    }
    let stranger = HybridKey::from_seeds([1; 32], [2; 32]);
    let by_stranger = account.certificate(&stranger, phone);
    let signed = &good.device.certificate;
    for half in [
        HybridSignature {
            ed25519: by_stranger.signature.ed25519,
            ml_dsa_65: signed.signature.ml_dsa_65,
        },
        HybridSignature {
            ed25519: signed.signature.ed25519,
            ml_dsa_65: by_stranger.signature.ml_dsa_65,
        },
    ] {
        bad.push(with_certificate(DeviceCertificate {
            signature: half,
            ..signed.clone()
        }));
    }
    bad.push(with_certificate(support::certificate(
        &account.aspk,
        Id::from([0xB0; 16]),
        phone,
        (signed.dsk.clone(), signed.dxk),
        NOW,
        [4; 32],
    )));
    // A device id in use, the desktop's own among them.
    bad.push(account.phone_answer(a));
    bad.push(account.phone_answer(b));
    for answer in &bad {
        account
            .answer_phone(a, pairing, answer)
            .await
            .error(400, ErrorCode::BadRequest);
    }
    // One that was removed.
    account
        .call(a, "DELETE", &format!("/v1/devices/{b}"), None)
        .await
        .ok::<Value>(204);
    account
        .answer_phone(a, pairing, &account.phone_answer(b))
        .await
        .error(400, ErrorCode::BadRequest);
    // A full account.
    account.register(device(4)).await;
    account.register(device(5)).await;
    account
        .answer_phone(a, pairing, &good)
        .await
        .error(413, ErrorCode::QuotaExceeded);
    account
        .call(a, "DELETE", &format!("/v1/devices/{}", device(5)), None)
        .await
        .ok::<Value>(204);
    let longest = AnswerPhonePairing {
        sealed: Bytes::from(vec![1; 2048]),
        device: RegisterDevice {
            platform: Platform::Ios,
            ..good.device.clone()
        },
        ..good.clone()
    };
    account
        .answer_phone(a, pairing, &longest)
        .await
        .ok::<PhonePairing>(200);
    let finished: chord_account_wire::Device =
        account.finish_phone(pairing, POLL_SECRET).await.ok(201);
    assert_eq!(finished.platform, Platform::Ios);
}

#[tokio::test]
async fn a_finish_that_loses_what_the_answer_had() {
    // Each case is an account of its own, with a phone pairing answered.
    enum Lost {
        Desktop,
        SignedOut,
        DeviceId,
        Revoked,
        Epoch,
        Generation,
        Room,
        Account,
    }
    for lost in [
        Lost::Desktop,
        Lost::SignedOut,
        Lost::DeviceId,
        Lost::Revoked,
        Lost::Epoch,
        Lost::Generation,
        Lost::Room,
        Lost::Account,
    ] {
        let Some(account) = account(&[("CHORD_LIMIT_DEVICES", "3")]).await else {
            return;
        };
        let (a, b, phone, pairing) = (device(1), device(2), device(3), device(60));
        account.first_machine(a).await;
        account.register(b).await;
        account.answered_phone(a, pairing, phone).await;
        let (status, code) = match lost {
            Lost::Desktop => {
                account
                    .call(b, "DELETE", &format!("/v1/devices/{a}"), None)
                    .await
                    .ok::<Value>(204);
                (409, ErrorCode::PairingClosed)
            }
            Lost::SignedOut => {
                account
                    .call(b, "POST", "/v1/account/sign-out-everywhere", None)
                    .await
                    .ok::<Value>(204);
                (409, ErrorCode::PairingClosed)
            }
            Lost::DeviceId => {
                account
                    .app
                    .db
                    .put_item()
                    .table_name(&account.app.config.table)
                    .item("pk", AttributeValue::S(account.pk()))
                    .item("sk", AttributeValue::S(format!("DEVICE#{phone}")))
                    .send()
                    .await
                    .unwrap();
                (409, ErrorCode::PairingClosed)
            }
            Lost::Revoked => {
                account
                    .set_number(&format!("REVOKED#{phone}"), "ttl", NOW + 10)
                    .await;
                (409, ErrorCode::PairingClosed)
            }
            Lost::Epoch => {
                account.set_number("KEYS", "epoch", 2).await;
                (409, ErrorCode::PairingClosed)
            }
            // The desktop resets the account and is its first machine again,
            // with keys of the same epoch.
            Lost::Generation => {
                account
                    .call(a, "POST", "/v1/account/reset", None)
                    .await
                    .ok::<Value>(204);
                account.first_machine(a).await;
                (409, ErrorCode::PairingClosed)
            }
            Lost::Room => {
                account.register(device(4)).await;
                (413, ErrorCode::QuotaExceeded)
            }
            Lost::Account => {
                account
                    .call(a, "DELETE", "/v1/account", None)
                    .await
                    .ok::<Value>(204);
                (401, ErrorCode::Unauthorized)
            }
        };
        let before = account.item(&account.pk(), "META").await;
        account
            .finish_phone(pairing, POLL_SECRET)
            .await
            .error(status, code);
        // Nothing of the finish was written.
        assert_eq!(account.item(&account.pk(), "META").await, before);
        assert!(account.phone_item(pairing).await.is_some());
        if !matches!(lost, Lost::DeviceId) {
            assert!(!account.registered(phone).await);
        }
    }
}

#[tokio::test]
async fn phones_that_finish_at_once() {
    let Some(account) = account(&[("CHORD_LIMIT_DEVICES", "3")]).await else {
        return;
    };
    let a = device(1);
    account.first_machine(a).await;

    // The same pairing finished twice makes one device.
    account.answered_phone(a, device(60), device(2)).await;
    let (first, second) = tokio::join!(
        account.finish_phone(device(60), POLL_SECRET),
        account.finish_phone(device(60), POLL_SECRET)
    );
    let mut statuses = [first.status, second.status];
    statuses.sort_unstable();
    assert_eq!(statuses[0], 201);
    assert!(matches!(statuses[1], 404 | 409), "{statuses:?}");

    // Two pairings with room for one device make one.
    account.answered_phone(a, device(61), device(3)).await;
    account.answered_phone(a, device(62), device(4)).await;
    let (first, second) = tokio::join!(
        account.finish_phone(device(61), POLL_SECRET),
        account.finish_phone(device(62), POLL_SECRET)
    );
    let mut statuses = [first.status, second.status];
    statuses.sort_unstable();
    assert_eq!(statuses, [201, 413]);
    let meta = account.item(&account.pk(), "META").await.unwrap();
    assert_eq!(number(&meta, "devices"), Some(3));
    assert_eq!(account.sort_keys("DEVICE#").await.len(), 3);
}

#[tokio::test]
async fn a_device_ticket() {
    let Some(account) = account(&[]).await else {
        return;
    };
    let (a, phone) = (device(1), device(2));
    account.first_machine(a).await;
    account.pair_phone(a, device(60), phone).await;

    let drawn: DeviceTicket = account
        .ticket(&account.ticket_request(phone, NOW))
        .await
        .ok(200);
    assert_eq!(drawn.expires, NOW + 60);
    // The item as the issuer reads it, under the hash and not the ticket.
    let hash = sha256(drawn.ticket.as_bytes());
    let item = account
        .item(&format!("TICKET#{hash}"), "TICKET")
        .await
        .expect("the ticket");
    let number = |value: u64| AttributeValue::N(value.to_string());
    let text = |value: String| AttributeValue::S(value);
    assert_eq!(
        item,
        HashMap::from([
            ("pk".to_owned(), text(format!("TICKET#{hash}"))),
            ("sk".to_owned(), text("TICKET".into())),
            ("account_id".to_owned(), text(account.id.to_string())),
            ("device_id".to_owned(), text(phone.to_string())),
            ("created".to_owned(), number(NOW)),
            ("ttl".to_owned(), number(NOW + 60)),
        ])
    );

    // A second one is another ticket.
    let second: DeviceTicket = account
        .ticket(&account.ticket_request(phone, NOW + 1))
        .await
        .ok(200);
    assert_ne!(second.ticket, drawn.ticket);
}

#[tokio::test]
async fn the_times_a_device_ticket_takes() {
    let Some(account) = account(&[]).await else {
        return;
    };
    let (a, phone) = (device(1), device(2));
    account.first_machine(a).await;
    account.pair_phone(a, device(60), phone).await;
    let sk = format!("DEVICE#{phone}");
    let taken = async || {
        number(
            &account.item(&account.pk(), &sk).await.unwrap(),
            "ticket_time",
        )
    };

    // More than two minutes off either way is answered with the API's time
    // and is not taken.
    for time in [0, NOW - 121, NOW + 121, u64::MAX] {
        let skewed = account
            .ticket(&account.ticket_request(phone, time))
            .await
            .error(400, ErrorCode::ClockSkew);
        assert_eq!(skewed.time, Some(NOW));
    }
    assert_eq!(taken().await, None);

    // Exactly two minutes is not too far, and each time is later than the
    // last.
    let first = account.ticket_request(phone, NOW - 120);
    account.ticket(&first).await.ok::<DeviceTicket>(200);
    account
        .ticket(&first)
        .await
        .error(409, ErrorCode::TimeReused);
    account
        .ticket(&account.ticket_request(phone, NOW + 120))
        .await
        .ok::<DeviceTicket>(200);
    for time in [NOW, NOW + 119, NOW + 120] {
        account
            .ticket(&account.ticket_request(phone, time))
            .await
            .error(409, ErrorCode::TimeReused);
    }
    assert_eq!(taken().await, Some(NOW + 120));

    // A request signed for another time is not the device's, whatever its
    // time, and the time is not told to a stranger.
    let mut moved = account.ticket_request(phone, NOW);
    moved.time = NOW + 500;
    let refused = account
        .ticket(&moved)
        .await
        .error(401, ErrorCode::Unauthorized);
    assert_eq!(refused.time, None);

    // The same request sent twice at once draws one ticket.
    account.app.clock.advance(200);
    let request = account.ticket_request(phone, NOW + 200);
    let (one, two) = tokio::join!(account.ticket(&request), account.ticket(&request));
    let mut statuses = [one.status, two.status];
    statuses.sort_unstable();
    assert_eq!(statuses, [200, 409]);

    // A rename leaves the last time.
    let rename = UpdateDevice {
        chord_version: None,
        label: Some(Bytes::from(b"renamed".to_vec())),
        collects_messages: None,
        collects_parts: None,
    };
    account
        .send(phone, "PATCH", "/v1/devices/me", rename)
        .await
        .ok::<chord_account_wire::Device>(200);
    assert_eq!(taken().await, Some(NOW + 200));
}

#[tokio::test]
async fn who_gets_no_device_ticket() {
    let Some(account) = account(&[]).await else {
        return;
    };
    let (a, phone) = (device(1), device(2));
    account.first_machine(a).await;
    account.pair_phone(a, device(60), phone).await;

    // Both halves of the signature have to be the device's.
    let good = account.ticket_request(phone, NOW);
    let strange = dsk(device(7)).sign(&good.signing_bytes(), [9; 32]);
    for signature in [
        HybridSignature {
            ed25519: strange.ed25519,
            ..good.signature.clone()
        },
        HybridSignature {
            ml_dsa_65: strange.ml_dsa_65,
            ..good.signature.clone()
        },
    ] {
        let request = RequestDeviceTicket {
            signature,
            ..good.clone()
        };
        account
            .ticket(&request)
            .await
            .error(401, ErrorCode::Unauthorized);
    }

    // A machine, a device there never was and an account there is not are
    // answered as a removed phone is.
    let mut elsewhere = account.ticket_request(phone, NOW);
    elsewhere.account_id = Id::from([0xB0; 16]);
    let mut answers = vec![
        account.ticket(&account.ticket_request(a, NOW)).await.body,
        account
            .ticket(&account.ticket_request(device(9), NOW))
            .await
            .body,
        account.ticket(&elsewhere).await.body,
    ];
    account
        .call(a, "DELETE", &format!("/v1/devices/{phone}"), None)
        .await
        .ok::<Value>(204);
    let removed = account.ticket(&good).await;
    answers.push(removed.body.clone());
    removed.error(401, ErrorCode::DeviceRevoked);
    assert!(
        answers.windows(2).all(|pair| pair[0] == pair[1]),
        "{answers:?}"
    );
    // Once the mark of the removal is gone the answer is the same.
    account.app.clock.advance(32 * 86_400);
    account
        .ticket(&good)
        .await
        .error(401, ErrorCode::DeviceRevoked);

    // The mark refuses a device whose item is there.
    let marked = device(3);
    account.pair_phone(a, device(61), marked).await;
    let now = account.app.clock.now();
    account
        .set_number(&format!("REVOKED#{marked}"), "ttl", now + 10)
        .await;
    let request = account.ticket_request(marked, now);
    account
        .ticket(&request)
        .await
        .error(401, ErrorCode::DeviceRevoked);
    account.app.clock.advance(10);
    account.ticket(&request).await.ok::<DeviceTicket>(200);
}

#[tokio::test]
async fn no_device_ticket_once_the_account_is_deleted() {
    let Some(account) = account(&[]).await else {
        return;
    };
    let (a, phone) = (device(1), device(2));
    account.first_machine(a).await;
    account.pair_phone(a, device(60), phone).await;
    account
        .ticket(&account.ticket_request(phone, NOW))
        .await
        .ok::<DeviceTicket>(200);
    account
        .call(a, "DELETE", "/v1/account", None)
        .await
        .ok::<Value>(204);

    // The phone's item is there until the sweep removes it, and no mark is.
    let sk = format!("DEVICE#{phone}");
    let before = account.item(&account.pk(), &sk).await;
    assert!(before.is_some());
    assert!(
        account
            .item(&account.pk(), &format!("REVOKED#{phone}"))
            .await
            .is_none()
    );
    account
        .ticket(&account.ticket_request(phone, NOW + 1))
        .await
        .error(401, ErrorCode::DeviceRevoked);
    assert_eq!(account.item(&account.pk(), &sk).await, before);
}

#[tokio::test]
async fn what_each_client_may_not_do() {
    let Some(account) = account(&[]).await else {
        return;
    };
    let (a, phone) = (device(1), device(2));
    account.first_machine(a).await;
    account.pair_phone(a, device(60), phone).await;
    let pairing = serde_json::to_value(OpenPhonePairing {
        pairing_id: device(61),
        commitment: Fixed::from([1; 32]),
        xwing: Fixed::from([2; 1216]),
    })
    .unwrap();

    for (method, path) in [
        ("POST", "/v1/account/reset"),
        ("DELETE", "/v1/account"),
        ("PUT", "/v1/account/keys"),
        ("POST", "/v1/account/keys/rotate"),
        ("POST", "/v1/devices"),
        ("POST", "/v1/phone-pairings"),
    ] {
        account
            .call_as("chord-phone", phone, method, path, Some(pairing.clone()))
            .await
            .error(403, ErrorCode::ClientNotAllowed);
    }
    // Only chord-desktop opens a phone pairing.
    for client in ["chord-remote", "chord-web", ""] {
        account
            .call_as(
                client,
                a,
                "POST",
                "/v1/phone-pairings",
                Some(pairing.clone()),
            )
            .await
            .error(403, ErrorCode::ClientNotAllowed);
    }
    account
        .call_as(
            "chord-desktop",
            a,
            "POST",
            "/v1/phone-pairings",
            Some(pairing),
        )
        .await
        .ok::<PhonePairing>(201);
    // What the list does not name is the phone's as any device's.
    account
        .call_as("chord-phone", phone, "GET", "/v1/devices", None)
        .await
        .ok::<DeviceList>(200);
    account
        .call_as("chord-phone", phone, "DELETE", "/v1/devices/me", None)
        .await
        .ok::<Value>(204);
}

#[tokio::test]
async fn a_phone_registers_only_through_a_phone_pairing() {
    let Some(account) = account(&[]).await else {
        return;
    };
    let (a, b) = (device(1), device(2));
    let phone = |device: Id, platform: Platform| RegisterDevice {
        platform,
        ..account.registration(device)
    };
    for platform in [Platform::Android, Platform::Ios] {
        let keys = CreateKeys {
            aspk: account.aspk.public(),
            keyring: keyring(1),
            device: phone(a, platform),
        };
        account
            .send(a, "PUT", "/v1/account/keys", keys)
            .await
            .error(400, ErrorCode::BadRequest);
    }
    assert!(account.item(&account.pk(), "KEYS").await.is_none());
    account.first_machine(a).await;
    for platform in [Platform::Android, Platform::Ios] {
        for client in ["chord-desktop", "chord-remote"] {
            let body = serde_json::to_value(phone(b, platform)).unwrap();
            account
                .call_as(client, b, "POST", "/v1/devices", Some(body))
                .await
                .error(400, ErrorCode::BadRequest);
        }
    }
    assert!(!account.registered(b).await);
}

#[tokio::test]
async fn routes_without_a_token() {
    let Some(account) = account(&[]).await else {
        return;
    };
    let (a, pairing) = (device(1), device(60));
    account.first_machine(a).await;
    account.open_phone(a, pairing).await.ok::<PhonePairing>(201);
    let base = format!("/v1/phone-pairings/{pairing}");
    let routes = [
        ("GET", format!("{base}/offer")),
        ("POST", format!("{base}/join")),
        ("POST", format!("{base}/poll")),
        ("POST", format!("{base}/finish")),
        ("POST", "/v1/device-tickets".to_owned()),
        ("POST", "/v1/messages".to_owned()),
        ("POST", format!("/v1/messages/{pairing}/take-back")),
    ];
    for (method, path) in &routes {
        // The body is held to 16 KiB, a message's deposit to 96, and one of
        // exactly that is read.
        let most = if path == "/v1/messages" { 96 } else { 16 } << 10;
        let mut event = account.tokenless_event(method, path, None);
        event["body"] = json!(" ".repeat(most + 1));
        account.answer(event).await.error(413, ErrorCode::TooLarge);
        let mut event = account.tokenless_event(method, path, None);
        event["body"] = json!(" ".repeat(most));
        assert_ne!(account.answer(event).await.status, 413, "{path}");

        // CloudFront's secret and the version are needed as on any route.
        let mut event = account.tokenless_event(method, path, None);
        event["headers"]["x-chord-origin-secret"] = json!("another secret");
        account
            .answer(event)
            .await
            .error(401, ErrorCode::Unauthorized);
        let mut event = account.tokenless_event(method, path, None);
        event["headers"]["chord-version"] = json!("0.9.9");
        account
            .answer(event)
            .await
            .error(426, ErrorCode::UpgradeRequired);
    }
    for (method, path) in &routes[..4] {
        let path = path.replace(&pairing.to_string(), "not-an-id");
        account
            .tokenless(method, &path, ())
            .await
            .error(404, ErrorCode::NotFound);
    }
    // A token is not needed, and not refused.
    account
        .get(device(9), &format!("{base}/offer"))
        .await
        .ok::<PhonePairingOffer>(200);
}

#[tokio::test]
async fn a_kept_removal_of_a_device_already_gone() {
    let Some(account) = account(&[]).await else {
        return;
    };
    let (a, b, c, joiner) = (device(1), device(2), device(3), device(4));
    account.first_machine(a).await;
    account.register(b).await;
    account.register(c).await;
    // `a` signs and keeps a removal of `b`, which goes before the statement
    // reaches the account.
    let kept = account.removal(a, b, &RemovalHead::EMPTY);
    let removed = account
        .call(c, "DELETE", &format!("/v1/devices/{b}"), None)
        .await;
    assert_eq!(removed.status, 204, "{}", removed.body);
    assert_eq!(ended(&account), HashSet::from([b]));
    let before: DeviceList = account.get(a, "/v1/devices").await.ok(200);
    let count = async || -> String {
        let meta = account.item(&account.pk(), "META").await.expect("META");
        meta["devices"].as_n().expect("a count").clone()
    };
    let devices = count().await;
    assert_eq!(devices, "2");
    let since = account
        .get(a, "/v1/changes?since=0")
        .await
        .ok::<Changes>(200)
        .next_since;

    // Without a statement there is nothing to remove.
    account
        .call(a, "DELETE", &format!("/v1/devices/{b}"), None)
        .await
        .error(404, ErrorCode::NotFound);
    // Sent by another device than the one that made it, or signed as that
    // device by another.
    account
        .remove_device(c, b, kept.clone())
        .await
        .error(400, ErrorCode::BadRequest);
    account
        .remove_device(
            c,
            b,
            account.removal_signed_by(c, a, b, &RemovalHead::EMPTY),
        )
        .await
        .error(400, ErrorCode::BadRequest);
    // Sent by the device it names as its remover, but signed by another.
    account
        .remove_device(
            a,
            b,
            account.removal_signed_by(c, a, b, &RemovalHead::EMPTY),
        )
        .await
        .error(400, ErrorCode::BadRequest);
    // Of another device than the one the request names.
    account
        .remove_device(a, joiner, kept.clone())
        .await
        .error(400, ErrorCode::BadRequest);
    // Not continuing the log.
    let ahead = RemovalHead {
        seq: 1,
        hash: Fixed::from([0; 32]),
    };
    account
        .remove_device(a, b, account.removal(a, b, &ahead))
        .await
        .error(409, ErrorCode::DevicesChanged);
    assert_eq!(account.head(a).await, RemovalHead::EMPTY);
    assert!(account.sort_keys("REMOVAL#").await.is_empty());

    // From the device that made it, after the head it was signed after.
    let taken = account.remove_device(a, b, kept.clone()).await;
    assert_eq!(taken.status, 204, "{}", taken.body);
    let after: DeviceList = account.get(a, "/v1/devices").await.ok(200);
    assert_eq!(after.removals, head_after(&account, &kept));
    assert_eq!(after.version, before.version);
    assert_eq!(after.devices, before.devices);
    assert_eq!(count().await, devices);
    // Other machines learn of it from the feed, and no connection to the
    // relay is ended for a device that was not registered.
    let changes: Changes = account
        .get(a, &format!("/v1/changes?since={since}"))
        .await
        .ok(200);
    assert!(
        matches!(
            &changes.changes[..],
            [Change::Device { device_id, removed: true, .. }] if *device_id == b
        ),
        "{changes:?}"
    );
    assert_eq!(ended(&account), HashSet::from([b]));
    let page = account.removals(c, "").await;
    let [listed] = &page.removals[..] else {
        panic!("one statement: {page:?}");
    };
    assert_eq!(listed.removed, b);
    assert_eq!(listed.by, a);
    assert!(
        account
            .item(&account.pk(), &format!("REVOKED#{b}"))
            .await
            .is_some()
    );

    // Sent again, it no longer continues the log.
    account
        .remove_device(a, b, kept.clone())
        .await
        .error(409, ErrorCode::DevicesChanged);
    assert_eq!(account.sort_keys("REMOVAL#").await.len(), 1);
    assert_eq!(account.head(c).await, head_after(&account, &kept));

    // A device that never registered, such as the joining one of a pairing
    // that expired after "Not me", is marked removed with its statement.
    let removal = account.removal(a, joiner, &head_after(&account, &kept));
    let taken = account.remove_device(a, joiner, removal.clone()).await;
    assert_eq!(taken.status, 204, "{}", taken.body);
    assert_eq!(account.head(a).await, head_after(&account, &removal));
    account
        .send(joiner, "POST", "/v1/devices", account.registration(joiner))
        .await
        .error(401, ErrorCode::DeviceRevoked);
    assert!(!account.registered(joiner).await);
    assert_eq!(count().await, devices);
    assert_eq!(ended(&account), HashSet::from([b]));
}

#[tokio::test]
async fn kept_removals_of_unregistered_devices_are_limited_an_hour() {
    let Some(account) = account(&[]).await else {
        return;
    };
    let (a, b) = (device(1), device(2));
    account.first_machine(a).await;
    account.register(b).await;
    let unseen = |n: u8| Id::from([0xE0 + n; 16]);

    // A statement the log refuses does not count.
    let ahead = RemovalHead {
        seq: 1,
        hash: Fixed::from([0; 32]),
    };
    account
        .remove_device(a, unseen(0), account.removal(a, unseen(0), &ahead))
        .await
        .error(409, ErrorCode::DevicesChanged);
    let mut head = RemovalHead::EMPTY;
    for n in 1..=2 {
        let removal = account.removal(a, unseen(n), &head);
        let taken = account.remove_device(a, unseen(n), removal.clone()).await;
        assert_eq!(taken.status, 204, "{}", taken.body);
        head = head_after(&account, &removal);
    }
    account
        .remove_device(a, unseen(3), account.removal(a, unseen(3), &head))
        .await
        .error(429, ErrorCode::RateLimited);
    assert_eq!(account.sort_keys("REMOVAL#").await.len(), 2);
    assert_eq!(account.head(a).await, head);
    assert!(account.relay.ended().is_empty());

    // A removal of a registered device is not held by it.
    let removal = account.removal(a, b, &head);
    let taken = account.remove_device(a, b, removal.clone()).await;
    assert_eq!(taken.status, 204, "{}", taken.body);
    head = head_after(&account, &removal);
    assert_eq!(ended(&account), HashSet::from([b]));

    account.app.clock.advance(3600);
    let removal = account.removal(a, unseen(3), &head);
    let taken = account.remove_device(a, unseen(3), removal).await;
    assert_eq!(taken.status, 204, "{}", taken.body);
    assert_eq!(account.sort_keys("REMOVAL#").await.len(), 4);
}
