//! The serialized form of every type, pinned. A test here changes only in a
//! way the version before can still read. The forms of 0.2.0, pinned before
//! the account's 1.0 launch, are the one exception, which `docs/design.md`
//! records under "Older and newer Chord".

use std::collections::BTreeMap;
use std::fmt::Debug;

use chord_account_wire::*;
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::Value;

const ACCOUNT: &str = "AQEBAQEBAQEBAQEBAQEBAQ";
const DEVICE: &str = "AgICAgICAgICAgICAgICAg";
const OTHER: &str = "AwMDAwMDAwMDAwMDAwMDAw";
const ED_KEY: &str = "BAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQ";
const ED_SIG: &str =
    "BgYGBgYGBgYGBgYGBgYGBgYGBgYGBgYGBgYGBgYGBgYGBgYGBgYGBgYGBgYGBgYGBgYGBgYGBgYGBgYGBgYGBg";
const SEALED_KEY: &str = "CgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgo";

/// The base64url of a run of one byte value: its four characters for every
/// three bytes, then the characters of what is left over. Written out rather
/// than encoded, so the pinned forms do not depend on the encoder they test.
fn run(four: &str, times: usize, rest: &str) -> String {
    format!("{}{rest}", four.repeat(times))
}

/// 1,952 bytes of 7.
fn ml_dsa_key() -> String {
    run("BwcH", 650, "Bwc")
}

/// 3,309 bytes of 8.
fn ml_dsa_sig() -> String {
    run("CAgI", 1103, "")
}

/// 1,216 bytes of 5.
fn dxk() -> String {
    run("BQUF", 405, "BQ")
}

/// 1,120 bytes of 9.
fn enc() -> String {
    run("CQkJ", 373, "CQ")
}

/// 56 bytes of 12.
fn pairing_seal() -> String {
    run("DAwM", 18, "DAw")
}

/// 1,216 bytes of 11.
fn pairing_key() -> String {
    run("CwsL", 405, "Cw")
}

fn id(byte: u8) -> Id {
    Fixed([byte; 16])
}

fn bytes(text: &str) -> Bytes {
    Bytes(text.as_bytes().to_vec())
}

/// Asserts that `value` serializes to exactly `json`, reads back from it, and
/// reads the same with a field it does not know added to every object.
fn pin<T: Serialize + DeserializeOwned + PartialEq + Debug>(value: &T, json: &str) {
    let expected: Value = serde_json::from_str(json).expect("the pinned form is JSON");
    assert_eq!(serde_json::to_value(value).unwrap(), expected);
    assert_eq!(serde_json::to_string(value).unwrap(), json, "field order");
    assert_eq!(&serde_json::from_str::<T>(json).unwrap(), value);
    let mut extended = expected;
    add_unknown_fields(&mut extended);
    assert_eq!(
        &serde_json::from_value::<T>(extended).unwrap(),
        value,
        "unknown fields"
    );
}

/// Adds a field no type has to every object in `value`. The headers of an
/// upload are a map, where a new key is a new header, so they are left alone.
fn add_unknown_fields(value: &mut Value) {
    match value {
        Value::Object(map) => {
            for (key, inner) in map.iter_mut() {
                if key != "headers" {
                    add_unknown_fields(inner);
                }
            }
            map.insert("added_later".into(), serde_json::json!({"x": [1]}));
        }
        Value::Array(items) => items.iter_mut().for_each(add_unknown_fields),
        _ => {}
    }
}

/// Asserts that `json`, which holds only the fields that must be there, reads
/// as `value`.
fn reads<T: DeserializeOwned + PartialEq + Debug>(json: &str, value: &T) {
    assert_eq!(&serde_json::from_str::<T>(json).unwrap(), value, "{json}");
}

fn signing_key() -> SigningPublicKey {
    SigningPublicKey {
        ed25519: Fixed([4; 32]),
        ml_dsa_65: Fixed([7; 1952]),
    }
}

fn signing_key_json() -> String {
    format!(r#"{{"ed25519":"{ED_KEY}","ml_dsa_65":"{}"}}"#, ml_dsa_key())
}

fn signature() -> HybridSignature {
    HybridSignature {
        ed25519: Fixed([6; 64]),
        ml_dsa_65: Fixed([8; 3309]),
    }
}

fn signature_json() -> String {
    format!(r#"{{"ed25519":"{ED_SIG}","ml_dsa_65":"{}"}}"#, ml_dsa_sig())
}

fn certificate() -> DeviceCertificate {
    DeviceCertificate {
        account_id: id(1),
        device_id: id(2),
        dsk: signing_key(),
        dxk: Fixed([5; 1216]),
        created: 1_764_316_800,
        signature: signature(),
    }
}

fn certificate_json() -> String {
    format!(
        r#"{{"account_id":"{ACCOUNT}","device_id":"{DEVICE}","dsk":{},"dxk":"{}","created":1764316800,"signature":{}}}"#,
        signing_key_json(),
        dxk(),
        signature_json()
    )
}

fn sealed_key() -> SealedAccountKey {
    SealedAccountKey {
        epoch: 2,
        enc: Fixed([9; 1120]),
        ciphertext: Fixed([10; 32]),
    }
}

fn sealed_key_json() -> String {
    format!(
        r#"{{"epoch":2,"enc":"{}","ciphertext":"{SEALED_KEY}"}}"#,
        enc()
    )
}

fn record() -> Record {
    Record {
        kind: "theme".into(),
        id: OTHER.into(),
        version: 3,
        schema: 1,
        updated: 1_764_316_800,
        updated_by: id(2),
        chord_version: "1.0.0".into(),
        size: 4,
        deleted: false,
        body: Some(bytes("body")),
    }
}

fn record_json() -> String {
    format!(
        r#"{{"kind":"theme","id":"{OTHER}","version":3,"schema":1,"updated":1764316800,"updated_by":"{DEVICE}","chord_version":"1.0.0","size":4,"deleted":false,"body":"Ym9keQ"}}"#
    )
}

fn keyring() -> Keyring {
    Keyring {
        latest: 2,
        wrapped: bytes("wrapped"),
        older: vec![OlderKey {
            epoch: 1,
            wrapped: bytes("body"),
        }],
    }
}

const KEYRING_JSON: &str =
    r#"{"latest":2,"wrapped":"d3JhcHBlZA","older":[{"epoch":1,"wrapped":"Ym9keQ"}]}"#;

fn register() -> RegisterDevice {
    RegisterDevice {
        certificate: certificate(),
        platform: Platform::Macos,
        chord_version: "1.0.0".into(),
        label: bytes("body"),
        collects_messages: false,
        collects_parts: false,
    }
}

fn register_json() -> String {
    format!(
        r#"{{"certificate":{},"platform":"macos","chord_version":"1.0.0","label":"Ym9keQ"}}"#,
        certificate_json()
    )
}

fn statement() -> RotationStatement {
    RotationStatement {
        account_id: id(1),
        from_epoch: 1,
        to_epoch: 2,
        aspk: signing_key(),
        created: 1_764_316_800,
        device_proof: None,
        signature: signature(),
    }
}

fn statement_json() -> String {
    format!(
        r#"{{"account_id":"{ACCOUNT}","from_epoch":1,"to_epoch":2,"aspk":{},"created":1764316800,"signature":{}}}"#,
        signing_key_json(),
        signature_json()
    )
}

#[test]
fn fixed_bytes_are_unpadded_base64url_of_their_length() {
    assert_eq!(id(1).to_string(), ACCOUNT);
    assert_eq!(ACCOUNT.parse::<Id>().unwrap(), id(1));
    assert_eq!(
        "_-8".parse::<Fixed<2>>().unwrap(),
        Fixed([0xff, 0xef]),
        "the alphabet is the URL-safe one"
    );
    assert!(format!("{ACCOUNT}AQ").parse::<Id>().is_err(), "too long");
    assert!("AQEBAQEBAQEBAQEBAQEBAQ==".parse::<Id>().is_err(), "padded");
    assert!(serde_json::from_str::<Key>(&format!("\"{ACCOUNT}\"")).is_err());
    pin(&Bytes(vec![0xff, 0xef]), r#""_-8""#);
    pin(&Bytes::default(), r#""""#);
}

#[test]
fn error_body() {
    pin(
        &ErrorBody {
            retry_after: Some(30),
            ..ErrorBody::new(ErrorCode::RateLimited, "Slow down.")
        },
        r#"{"error":"rate_limited","message":"Slow down.","retry_after":30}"#,
    );
    let mut conflict = ErrorBody::new(ErrorCode::VersionConflict, "");
    conflict.current = Some(record());
    pin(
        &conflict,
        &format!(
            r#"{{"error":"version_conflict","message":"","current":{}}}"#,
            record_json()
        ),
    );
    let mut upgrade = ErrorBody::new(ErrorCode::UpgradeRequired, "");
    upgrade.min_version = Some("1.2.0".into());
    pin(
        &upgrade,
        r#"{"error":"upgrade_required","message":"","min_version":"1.2.0"}"#,
    );
    let mut skew = ErrorBody::new(ErrorCode::ClockSkew, "");
    skew.time = Some(1_764_316_800);
    pin(
        &skew,
        r#"{"error":"clock_skew","message":"","time":1764316800}"#,
    );
}

#[test]
fn error_codes_and_their_statuses() {
    let codes = [
        (ErrorCode::BadRequest, "bad_request", 400),
        (ErrorCode::Unauthorized, "unauthorized", 401),
        (ErrorCode::SignedOut, "signed_out", 401),
        (ErrorCode::DeviceRevoked, "device_revoked", 401),
        (ErrorCode::DeviceRequired, "device_required", 403),
        (ErrorCode::SignInRequired, "sign_in_required", 403),
        (ErrorCode::ClientNotAllowed, "client_not_allowed", 403),
        (ErrorCode::NotFound, "not_found", 404),
        (ErrorCode::NoKeys, "no_keys", 404),
        (ErrorCode::RecipientGone, "recipient_gone", 404),
        (ErrorCode::VersionConflict, "version_conflict", 409),
        (ErrorCode::KeysExist, "keys_exist", 409),
        (ErrorCode::SchemaNewer, "schema_newer", 409),
        (ErrorCode::PairingClosed, "pairing_closed", 409),
        (ErrorCode::TimeReused, "time_reused", 409),
        (ErrorCode::DevicesChanged, "devices_changed", 409),
        (ErrorCode::CursorExpired, "cursor_expired", 410),
        (ErrorCode::TooLarge, "too_large", 413),
        (ErrorCode::QuotaExceeded, "quota_exceeded", 413),
        (ErrorCode::UpgradeRequired, "upgrade_required", 426),
        (ErrorCode::RateLimited, "rate_limited", 429),
        (ErrorCode::ClockSkew, "clock_skew", 400),
        (ErrorCode::Internal, "internal", 500),
        (ErrorCode::RelayUnavailable, "relay_unavailable", 503),
    ];
    for (code, name, status) in codes {
        pin(&code, &format!("\"{name}\""));
        assert_eq!(code.status(), status, "{name}");
    }
}

#[test]
fn account() {
    pin(
        &Account {
            id: id(1),
            created: 1_764_316_800,
            terms_version: "2026-11".into(),
            terms_accepted: 1_764_316_801,
            usage: Usage {
                records: 12,
                record_bytes: 4096,
                storage_bytes: 1_000_000,
                assets: 1,
                asset_bytes: 4096,
                devices: 2,
            },
            limits: Limits {
                records: 1_000_000,
                record_bytes: 262_144,
                total_record_bytes: 4_294_967_296,
                storage_bytes: 1_000_000_000,
                segment_bytes: 16_777_216,
                assets: 32,
                asset_bytes: 8_388_608,
                devices: 20,
            },
            settings: AccountSettings {
                transcript_retention_days: Some(90),
            },
            feed: 41,
            notifications: None,
            messages: None,
        },
        &format!(
            concat!(
                r#"{{"id":"{}","created":1764316800,"terms_version":"2026-11","terms_accepted":1764316801,"#,
                r#""usage":{{"records":12,"record_bytes":4096,"storage_bytes":1000000,"assets":1,"asset_bytes":4096,"devices":2}},"#,
                r#""limits":{{"records":1000000,"record_bytes":262144,"total_record_bytes":4294967296,"storage_bytes":1000000000,"segment_bytes":16777216,"assets":32,"asset_bytes":8388608,"devices":20}},"#,
                r#""settings":{{"transcript_retention_days":90}},"feed":41}}"#
            ),
            ACCOUNT
        ),
    );
    pin(
        &AccountSettings::default(),
        r#"{"transcript_retention_days":null}"#,
    );
}

#[test]
fn keys() {
    pin(&keyring(), KEYRING_JSON);
    pin(
        &AccountKeys {
            aspk: signing_key(),
            keyring: keyring(),
            rotations: vec![],
        },
        &format!(
            r#"{{"aspk":{},"keyring":{KEYRING_JSON}}}"#,
            signing_key_json()
        ),
    );
    pin(
        &AccountKeys {
            aspk: signing_key(),
            keyring: keyring(),
            rotations: vec![statement()],
        },
        &format!(
            r#"{{"aspk":{},"keyring":{KEYRING_JSON},"rotations":[{}]}}"#,
            signing_key_json(),
            statement_json()
        ),
    );
    pin(
        &CreateKeys {
            aspk: signing_key(),
            keyring: keyring(),
            device: register(),
        },
        &format!(
            r#"{{"aspk":{},"keyring":{KEYRING_JSON},"device":{}}}"#,
            signing_key_json(),
            register_json()
        ),
    );
    pin(&statement(), &statement_json());
    let proof = RotationDeviceProof {
        device_id: id(2),
        signature: signature(),
    };
    let proof_json = format!(
        r#"{{"device_id":"{DEVICE}","signature":{}}}"#,
        signature_json()
    );
    pin(&proof, &proof_json);
    let signed = RotationStatement {
        device_proof: Some(proof),
        ..statement()
    };
    pin(
        &signed,
        &format!(
            r#"{},"device_proof":{proof_json}}}"#,
            statement_json().strip_suffix('}').unwrap()
        ),
    );
    assert_eq!(signed.signing_bytes(), statement().signing_bytes());
    pin(
        &DeviceList {
            rotation_device_proof: Some(true),
            ..DeviceList::default()
        },
        &format!(
            r#"{{"devices":[],"version":0,"removals":{{"seq":0,"hash":"{ZERO_HASH}"}},"rotation_device_proof":true}}"#
        ),
    );
    pin(&sealed_key(), &sealed_key_json());
    pin(
        &RotateKeys {
            statement: statement(),
            keyring: keyring(),
            certificates: vec![certificate()],
            sealed: vec![SealedKeyFor {
                device_id: id(3),
                key: sealed_key(),
            }],
            devices_version: 7,
        },
        &format!(
            r#"{{"statement":{},"keyring":{KEYRING_JSON},"certificates":[{}],"sealed":[{{"device_id":"{OTHER}","key":{}}}],"devices_version":7}}"#,
            statement_json(),
            certificate_json(),
            sealed_key_json()
        ),
    );
}

#[test]
fn devices() {
    pin(&certificate(), &certificate_json());
    pin(&register(), &register_json());
    pin(
        &Device {
            id: id(2),
            certificate: certificate(),
            platform: Platform::Linux,
            chord_version: "1.0.0".into(),
            label: bytes("body"),
            registered: 1_764_316_800,
            last_seen: 1_764_320_400,
            current: true,
            added_by: None,
            collects_messages: false,
            collects_parts: false,
        },
        &format!(
            r#"{{"id":"{DEVICE}","certificate":{},"platform":"linux","chord_version":"1.0.0","label":"Ym9keQ","registered":1764316800,"last_seen":1764320400,"current":true}}"#,
            certificate_json()
        ),
    );
    pin(
        &Device {
            id: id(2),
            certificate: certificate(),
            platform: Platform::Ios,
            chord_version: "1.0.0".into(),
            label: bytes("body"),
            registered: 1_764_316_800,
            last_seen: 1_764_320_400,
            current: false,
            added_by: Some(id(3)),
            collects_messages: false,
            collects_parts: false,
        },
        &format!(
            r#"{{"id":"{DEVICE}","certificate":{},"platform":"ios","chord_version":"1.0.0","label":"Ym9keQ","registered":1764316800,"last_seen":1764320400,"current":false,"added_by":"{OTHER}"}}"#,
            certificate_json()
        ),
    );
    pin(
        &DeviceList::default(),
        &format!(r#"{{"devices":[],"version":0,"removals":{{"seq":0,"hash":"{ZERO_HASH}"}}}}"#),
    );
    pin(
        &RegisterDevice {
            collects_messages: true,
            ..register()
        },
        &register_json().replace(r#""Ym9keQ"}"#, r#""Ym9keQ","collects_messages":true}"#),
    );
    pin(
        &RegisterDevice {
            collects_messages: true,
            collects_parts: true,
            ..register()
        },
        &register_json().replace(
            r#""Ym9keQ"}"#,
            r#""Ym9keQ","collects_messages":true,"collects_parts":true}"#,
        ),
    );
    pin(
        &Device {
            id: id(2),
            certificate: certificate(),
            platform: Platform::Linux,
            chord_version: "1.0.0".into(),
            label: bytes("body"),
            registered: 1,
            last_seen: 2,
            current: false,
            added_by: None,
            collects_messages: true,
            collects_parts: true,
        },
        &format!(
            r#"{{"id":"{DEVICE}","certificate":{},"platform":"linux","chord_version":"1.0.0","label":"Ym9keQ","registered":1,"last_seen":2,"current":false,"collects_messages":true,"collects_parts":true}}"#,
            certificate_json()
        ),
    );
    pin(
        &UpdateDevice {
            collects_messages: Some(true),
            ..UpdateDevice::default()
        },
        r#"{"collects_messages":true}"#,
    );
    pin(
        &UpdateDevice {
            collects_messages: Some(true),
            collects_parts: Some(true),
            ..UpdateDevice::default()
        },
        r#"{"collects_messages":true,"collects_parts":true}"#,
    );
    pin(&UpdateDevice::default(), "{}");
    pin(
        &UpdateDevice {
            chord_version: Some("1.1.0".into()),
            label: None,
            collects_messages: None,
            collects_parts: None,
        },
        r#"{"chord_version":"1.1.0"}"#,
    );
    for (platform, name) in [
        (Platform::Macos, "macos"),
        (Platform::Linux, "linux"),
        (Platform::Windows, "windows"),
        (Platform::Android, "android"),
        (Platform::Ios, "ios"),
    ] {
        pin(&platform, &format!("\"{name}\""));
    }
}

/// 32 zero bytes.
const ZERO_HASH: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
/// 32 bytes of 13.
const HASH: &str = "DQ0NDQ0NDQ0NDQ0NDQ0NDQ0NDQ0NDQ0NDQ0NDQ0NDQ0";

fn removal() -> RemovalStatement {
    RemovalStatement {
        seq: 2,
        previous: Fixed([13; 32]),
        removed: id(3),
        by: id(2),
        created: 1_764_316_800,
        signature: signature(),
        by_certificate: None,
    }
}

fn removal_json() -> String {
    format!(
        r#"{{"seq":2,"previous":"{HASH}","removed":"{OTHER}","by":"{DEVICE}","created":1764316800,"signature":{}}}"#,
        signature_json()
    )
}

#[test]
fn removals() {
    pin(&removal(), &removal_json());
    pin(
        &RemovalStatement {
            by_certificate: Some(certificate()),
            ..removal()
        },
        &format!(
            r#"{{"seq":2,"previous":"{HASH}","removed":"{OTHER}","by":"{DEVICE}","created":1764316800,"signature":{},"by_certificate":{}}}"#,
            signature_json(),
            certificate_json()
        ),
    );
    pin(
        &RemovalHead {
            seq: 2,
            hash: Fixed([13; 32]),
        },
        &format!(r#"{{"seq":2,"hash":"{HASH}"}}"#),
    );
    assert_eq!(RemovalHead::default(), RemovalHead::EMPTY);
    pin(
        &DeviceList {
            devices: vec![],
            version: 4,
            rotation_device_proof: None,
            removals: RemovalHead {
                seq: 2,
                hash: Fixed([13; 32]),
            },
        },
        &format!(r#"{{"devices":[],"version":4,"removals":{{"seq":2,"hash":"{HASH}"}}}}"#),
    );
    pin(&RemoveDevice::default(), "{}");
    pin(
        &RemoveDevice {
            removal: Some(removal()),
        },
        &format!(r#"{{"removal":{}}}"#, removal_json()),
    );
    pin(&DeclinePairing::default(), "{}");
    pin(
        &DeclinePairing {
            removal: Some(removal()),
        },
        &format!(r#"{{"removal":{}}}"#, removal_json()),
    );
    pin(&SignOutEverywhere::default(), "{}");
    pin(
        &SignOutEverywhere {
            removals: vec![removal()],
        },
        &format!(r#"{{"removals":[{}]}}"#, removal_json()),
    );
    pin(&RemovalPage::default(), r#"{"removals":[]}"#);
    pin(
        &RemovalPage {
            removals: vec![removal()],
            next: Some(2),
        },
        &format!(r#"{{"removals":[{}],"next":2}}"#, removal_json()),
    );
}

#[test]
fn a_removal_follows_the_head_it_names() {
    let head = RemovalHead {
        seq: 1,
        hash: Fixed([13; 32]),
    };
    assert!(removal().follows(&head));
    assert!(!removal().follows(&RemovalHead { seq: 2, ..head }));
    assert!(!removal().follows(&RemovalHead { seq: 0, ..head }));
    assert!(!removal().follows(&RemovalHead::EMPTY));
    let first = RemovalStatement {
        seq: 1,
        previous: Fixed([0; 32]),
        ..removal()
    };
    assert!(first.follows(&RemovalHead::EMPTY));
    assert_eq!(first.head(Fixed([13; 32])), head);
    let last = RemovalStatement {
        seq: u32::MAX,
        ..removal()
    };
    assert!(!last.follows(&RemovalHead {
        seq: u32::MAX,
        ..head
    }));
}

#[test]
fn records() {
    pin(&record(), &record_json());
    pin(
        &Record {
            size: 0,
            deleted: true,
            body: None,
            ..record()
        },
        &format!(
            r#"{{"kind":"theme","id":"{OTHER}","version":3,"schema":1,"updated":1764316800,"updated_by":"{DEVICE}","chord_version":"1.0.0","size":0,"deleted":true}}"#
        ),
    );
    pin(
        &Record {
            size: 0,
            deleted: true,
            body: Some(bytes("tomb")),
            ..record()
        },
        &format!(
            r#"{{"kind":"theme","id":"{OTHER}","version":3,"schema":1,"updated":1764316800,"updated_by":"{DEVICE}","chord_version":"1.0.0","size":0,"deleted":true,"body":"dG9tYg"}}"#
        ),
    );
    pin(
        &PutRecord {
            if_version: 0,
            schema: 1,
            body: bytes("body"),
            deleted: false,
        },
        r#"{"if_version":0,"schema":1,"body":"Ym9keQ"}"#,
    );
    pin(
        &PutRecord {
            if_version: 3,
            schema: 1,
            body: bytes("tomb"),
            deleted: true,
        },
        r#"{"if_version":3,"schema":1,"body":"dG9tYg","deleted":true}"#,
    );
    assert_eq!(TOMBSTONE_BYTES, 1024);
    pin(
        &WriteResult {
            version: 4,
            feed: 42,
        },
        r#"{"version":4,"feed":42}"#,
    );
    pin(
        &RecordPage {
            records: vec![record()],
            next: Some("c2".into()),
            feed: 41,
        },
        &format!(r#"{{"records":[{}],"next":"c2","feed":41}}"#, record_json()),
    );
    pin(
        &HistoryList {
            entries: vec![HistoryEntry {
                kind: "look".into(),
                id: SINGLETON_ID.into(),
                version: 7,
                schema: 2,
                updated_by: Some(id(2)),
                reason: HistoryReason::Replaced,
                at: 1_764_316_800,
                expires: 1_766_908_800,
            }],
            next: None,
        },
        &format!(
            r#"{{"entries":[{{"kind":"look","id":"main","version":7,"schema":2,"updated_by":"{DEVICE}","reason":"replaced","at":1764316800,"expires":1766908800}}]}}"#
        ),
    );
    pin(
        &HistoryList {
            entries: vec![],
            next: Some("c3".into()),
        },
        r#"{"entries":[],"next":"c3"}"#,
    );
    for (reason, name) in [
        (HistoryReason::Replaced, "replaced"),
        (HistoryReason::Deleted, "deleted"),
    ] {
        pin(&reason, &format!("\"{name}\""));
    }
}

#[test]
fn kinds_and_record_ids() {
    for kind in ["look", "key-chords", "a", "x".repeat(32).as_str()] {
        assert!(is_valid_kind(kind), "{kind}");
    }
    for kind in [
        "",
        "Look",
        "1look",
        "-look",
        "lo_ok",
        "x".repeat(33).as_str(),
    ] {
        assert!(!is_valid_kind(kind), "{kind}");
    }
    for id in [SINGLETON_ID, ACCOUNT, "a-b_C", "x".repeat(43).as_str()] {
        assert!(is_valid_record_id(id), "{id}");
    }
    for id in ["", "a.b", "a/b", "a b", "x".repeat(44).as_str()] {
        assert!(!is_valid_record_id(id), "{id}");
    }
}

#[test]
fn changes() {
    pin(
        &Changes {
            changes: vec![
                Change::Record {
                    feed: 40,
                    record: record(),
                },
                Change::Device {
                    feed: 41,
                    device_id: id(3),
                    removed: true,
                },
                Change::Keys { feed: 42, epoch: 2 },
                Change::Pairing {
                    feed: 43,
                    pairing_id: id(3),
                },
                Change::Account { feed: 44 },
                Change::Transcript {
                    feed: 45,
                    session_id: id(3),
                    removed: true,
                },
            ],
            next_since: 45,
            more: false,
            mail: false,
        },
        &format!(
            concat!(
                r#"{{"changes":[{{"type":"record","feed":40,"record":{}}},"#,
                r#"{{"type":"device","feed":41,"device_id":"{}","removed":true}},"#,
                r#"{{"type":"keys","feed":42,"epoch":2}},"#,
                r#"{{"type":"pairing","feed":43,"pairing_id":"{}"}},"#,
                r#"{{"type":"account","feed":44}},"#,
                r#"{{"type":"transcript","feed":45,"session_id":"{}","removed":true}}],"next_since":45,"more":false}}"#
            ),
            record_json(),
            OTHER,
            OTHER,
            OTHER
        ),
    );
    pin(
        &Changes {
            changes: vec![],
            next_since: 45,
            more: false,
            mail: true,
        },
        r#"{"changes":[],"next_since":45,"more":false,"mail":true}"#,
    );
}

#[test]
fn pairings() {
    pin(
        &StartPairing {
            pairing_id: id(3),
            msg_a: bytes("body"),
            xwing: Fixed([11; 1216]),
            platform: Platform::Windows,
            chord_version: "1.0.0".into(),
        },
        &format!(
            r#"{{"pairing_id":"{OTHER}","msg_a":"Ym9keQ","xwing":"{}","platform":"windows","chord_version":"1.0.0"}}"#,
            pairing_key()
        ),
    );
    pin(
        &AnswerPairing {
            msg_b: bytes("body"),
            enc: Fixed([9; 1120]),
            sealed: Fixed([12; 56]),
        },
        &format!(
            r#"{{"msg_b":"Ym9keQ","enc":"{}","sealed":"{}"}}"#,
            enc(),
            pairing_seal()
        ),
    );
    pin(
        &FinishPairing {
            outcome: PairingOutcome::Mismatch,
        },
        r#"{"outcome":"mismatch"}"#,
    );
    pin(&PairingOutcome::Joined, r#""joined""#);
    let pending = Pairing {
        id: id(3),
        state: PairingState::Pending,
        joiner_device_id: id(2),
        platform: Platform::Macos,
        chord_version: "1.0.0".into(),
        msg_a: bytes("body"),
        xwing: Fixed([11; 1216]),
        created: 1_764_316_800,
        expires: 1_764_317_400,
        approver_device_id: None,
        msg_b: None,
        enc: None,
        sealed: None,
    };
    let pending_json = format!(
        r#"{{"id":"{OTHER}","state":"pending","joiner_device_id":"{DEVICE}","platform":"macos","chord_version":"1.0.0","msg_a":"Ym9keQ","xwing":"{}","created":1764316800,"expires":1764317400}}"#,
        pairing_key()
    );
    pin(&pending, &pending_json);
    pin(
        &Pairing {
            state: PairingState::Answered,
            approver_device_id: Some(id(1)),
            msg_b: Some(bytes("body")),
            enc: Some(Fixed([9; 1120])),
            sealed: Some(Fixed([12; 56])),
            ..pending.clone()
        },
        &format!(
            r#"{{"id":"{OTHER}","state":"answered","joiner_device_id":"{DEVICE}","platform":"macos","chord_version":"1.0.0","msg_a":"Ym9keQ","xwing":"{}","created":1764316800,"expires":1764317400,"approver_device_id":"{ACCOUNT}","msg_b":"Ym9keQ","enc":"{}","sealed":"{}"}}"#,
            pairing_key(),
            enc(),
            pairing_seal()
        ),
    );
    pin(
        &PairingList {
            pairings: vec![pending],
        },
        &format!(r#"{{"pairings":[{pending_json}]}}"#),
    );
    for (state, name) in [
        (PairingState::Pending, "pending"),
        (PairingState::Answered, "answered"),
        (PairingState::Declined, "declined"),
        (PairingState::Joined, "joined"),
        (PairingState::Mismatch, "mismatch"),
        (PairingState::Expired, "expired"),
    ] {
        pin(&state, &format!("\"{name}\""));
    }
}

/// 32 bytes of 14.
const POLL_SECRET: &str = "Dg4ODg4ODg4ODg4ODg4ODg4ODg4ODg4ODg4ODg4ODg4";

fn join() -> JoinPhonePairing {
    JoinPhonePairing {
        xwing: Fixed([11; 1216]),
        enc: Fixed([9; 1120]),
        poll_hash: Fixed([13; 32]),
        sealed: bytes("join"),
    }
}

fn join_json() -> String {
    format!(
        r#"{{"xwing":"{}","enc":"{}","poll_hash":"{HASH}","sealed":"am9pbg"}}"#,
        pairing_key(),
        enc()
    )
}

#[test]
fn phone_pairings() {
    pin(
        &OpenPhonePairing {
            pairing_id: id(3),
            commitment: Fixed([13; 32]),
            xwing: Fixed([5; 1216]),
        },
        &format!(
            r#"{{"pairing_id":"{OTHER}","commitment":"{HASH}","xwing":"{}"}}"#,
            dxk()
        ),
    );
    pin(
        &PhonePairingOffer {
            commitment: Fixed([13; 32]),
            xwing: Fixed([5; 1216]),
            expires: 1_764_317_100,
        },
        &format!(
            r#"{{"commitment":"{HASH}","xwing":"{}","expires":1764317100}}"#,
            dxk()
        ),
    );
    pin(&join(), &join_json());
    pin(
        &RevealPhonePairing {
            sealed: bytes("body"),
        },
        r#"{"sealed":"Ym9keQ"}"#,
    );
    pin(
        &AnswerPhonePairing {
            enc: Fixed([9; 1120]),
            sealed: bytes("body"),
            device: RegisterDevice {
                platform: Platform::Android,
                ..register()
            },
        },
        &format!(
            r#"{{"enc":"{}","sealed":"Ym9keQ","device":{}}}"#,
            enc(),
            register_json().replace("macos", "android")
        ),
    );
    pin(
        &PhonePairingSecret {
            poll_secret: Fixed([14; 32]),
        },
        &format!(r#"{{"poll_secret":"{POLL_SECRET}"}}"#),
    );
    let open = PhonePairing {
        id: id(3),
        state: PhonePairingState::Open,
        created: 1_764_316_800,
        expires: 1_764_317_100,
        join: None,
    };
    pin(
        &open,
        &format!(r#"{{"id":"{OTHER}","state":"open","created":1764316800,"expires":1764317100}}"#),
    );
    pin(
        &PhonePairing {
            state: PhonePairingState::Joined,
            expires: 1_764_317_160,
            join: Some(join()),
            ..open
        },
        &format!(
            r#"{{"id":"{OTHER}","state":"joined","created":1764316800,"expires":1764317160,"join":{}}}"#,
            join_json()
        ),
    );
    pin(
        &PhonePairingStatus {
            state: PhonePairingState::Joined,
            expires: 1_764_317_160,
            reveal: None,
            answer: None,
        },
        r#"{"state":"joined","expires":1764317160}"#,
    );
    pin(
        &PhonePairingStatus {
            state: PhonePairingState::Answered,
            expires: 1_764_317_760,
            reveal: Some(bytes("body")),
            answer: Some(PhonePairingAnswer {
                enc: Fixed([9; 1120]),
                sealed: bytes("body"),
                certificate: certificate(),
            }),
        },
        &format!(
            r#"{{"state":"answered","expires":1764317760,"reveal":"Ym9keQ","answer":{{"enc":"{}","sealed":"Ym9keQ","certificate":{}}}}}"#,
            enc(),
            certificate_json()
        ),
    );
    for (state, name) in [
        (PhonePairingState::Open, "open"),
        (PhonePairingState::Joined, "joined"),
        (PhonePairingState::Revealed, "revealed"),
        (PhonePairingState::Answered, "answered"),
        (PhonePairingState::Cancelled, "cancelled"),
        (PhonePairingState::Expired, "expired"),
    ] {
        pin(&state, &format!("\"{name}\""));
    }
    assert_eq!(
        format!(
            "{:?}",
            PhonePairingSecret {
                poll_secret: Fixed([14; 32])
            }
        ),
        r#"PhonePairingSecret { poll_secret: ".." }"#
    );
    refused::<PhonePairingSecret>(
        &format!(r#"{{"poll_secret":"{}"}}"#, &POLL_SECRET[..42]),
        "a poll secret one byte short",
    );
    refused::<JoinPhonePairing>(
        &format!(
            r#"{{"xwing":"{}","enc":"{}","poll_hash":"{HASH}","sealed":"am9pbg"}}"#,
            run("CwsL", 405, ""),
            enc()
        ),
        "a join with an X-Wing key one byte short",
    );
}

#[test]
fn device_tickets() {
    let request = RequestDeviceTicket {
        account_id: id(1),
        device_id: id(2),
        time: 1_764_316_800,
        signature: signature(),
    };
    pin(
        &request,
        &format!(
            r#"{{"account_id":"{ACCOUNT}","device_id":"{DEVICE}","time":1764316800,"signature":{}}}"#,
            signature_json()
        ),
    );
    pin(
        &DeviceTicket {
            ticket: Fixed([14; 32]),
            expires: 1_764_316_860,
        },
        &format!(r#"{{"ticket":"{POLL_SECRET}","expires":1764316860}}"#),
    );
    assert_eq!(
        format!(
            "{:?}",
            DeviceTicket {
                ticket: Fixed([14; 32]),
                expires: 1_764_316_860,
            }
        ),
        r#"DeviceTicket { ticket: "..", expires: 1764316860 }"#
    );
}

#[test]
fn sessions() {
    pin(
        &SessionGit {
            branch: Some("storage-meter".into()),
            commit: "9f2c1e7a".repeat(5),
            dirty: true,
            upstream: Some("7d20b55c".repeat(5)),
            worktree: Some(".worktrees/storage-meter".into()),
        },
        r#"{"branch":"storage-meter","commit":"9f2c1e7a9f2c1e7a9f2c1e7a9f2c1e7a9f2c1e7a","dirty":true,"upstream":"7d20b55c7d20b55c7d20b55c7d20b55c7d20b55c","worktree":".worktrees/storage-meter"}"#,
    );
    let bare = SessionGit {
        branch: None,
        commit: "9f2c1e7a".repeat(5),
        dirty: false,
        upstream: None,
        worktree: None,
    };
    pin(
        &bare,
        r#"{"commit":"9f2c1e7a9f2c1e7a9f2c1e7a9f2c1e7a9f2c1e7a","dirty":false}"#,
    );
    reads(
        r#"{"commit":"9f2c1e7a9f2c1e7a9f2c1e7a9f2c1e7a9f2c1e7a"}"#,
        &bare,
    );
}

#[test]
fn transcripts_and_assets() {
    pin(
        &BeginSegment {
            seq: 5,
            size: 2048,
            sha256: bytes("body"),
            epoch: 2,
            base: false,
            more: false,
        },
        r#"{"seq":5,"size":2048,"sha256":"Ym9keQ","epoch":2,"base":false,"more":false}"#,
    );
    reads(
        r#"{"seq":5,"size":2048,"sha256":"Ym9keQ","epoch":2}"#,
        &BeginSegment {
            seq: 5,
            size: 2048,
            sha256: bytes("body"),
            epoch: 2,
            base: false,
            more: false,
        },
    );
    pin(
        &Upload {
            url: "https://s3.example/t".into(),
            headers: BTreeMap::from([(
                "x-amz-checksum-sha256".to_string(),
                "Ym9keQ==".to_string(),
            )]),
            expires: 1_764_317_700,
        },
        r#"{"url":"https://s3.example/t","headers":{"x-amz-checksum-sha256":"Ym9keQ=="},"expires":1764317700}"#,
    );
    pin(
        &Download {
            url: "https://s3.example/t".into(),
            expires: 1_764_317_700,
        },
        r#"{"url":"https://s3.example/t","expires":1764317700}"#,
    );
    let segment = Segment {
        seq: 1,
        size: 2048,
        sha256: bytes("body"),
        epoch: 2,
        base: true,
        more: true,
        committed: 1_764_316_800,
    };
    let segment_json = r#"{"seq":1,"size":2048,"sha256":"Ym9keQ","epoch":2,"base":true,"more":true,"committed":1764316800}"#;
    pin(&segment, segment_json);
    let transcript = Transcript {
        session_id: id(3),
        bytes: 2048,
        segment_count: 1,
        last_upload: 1_764_316_800,
        removed_at: None,
        segments: vec![],
    };
    let transcript_json = format!(
        r#"{{"session_id":"{OTHER}","bytes":2048,"segment_count":1,"last_upload":1764316800}}"#
    );
    pin(&transcript, &transcript_json);
    pin(
        &Transcript {
            segments: vec![segment],
            removed_at: Some(1_764_400_000),
            ..transcript.clone()
        },
        &format!(
            r#"{{"session_id":"{OTHER}","bytes":2048,"segment_count":1,"last_upload":1764316800,"removed_at":1764400000,"segments":[{segment_json}]}}"#
        ),
    );
    pin(
        &TranscriptList {
            transcripts: vec![transcript.clone()],
        },
        &format!(r#"{{"transcripts":[{transcript_json}]}}"#),
    );
    pin(
        &CommitResult {
            transcript,
            evicted: vec![id(1)],
        },
        &format!(r#"{{"transcript":{transcript_json},"evicted":["{ACCOUNT}"]}}"#),
    );
    pin(
        &EvictTranscripts {
            older_than: 1_764_316_800,
        },
        r#"{"older_than":1764316800}"#,
    );
    pin(&EvictResult::default(), r#"{"evicted":[]}"#);
    pin(
        &BeginAsset {
            id: id(3),
            size: 4096,
            sha256: bytes("body"),
            epoch: 1,
        },
        &format!(r#"{{"id":"{OTHER}","size":4096,"sha256":"Ym9keQ","epoch":1}}"#),
    );
    let asset = Asset {
        id: id(3),
        size: 4096,
        sha256: bytes("body"),
        epoch: 1,
        committed: 1_764_316_800,
    };
    pin(
        &AssetList {
            assets: vec![asset],
        },
        &format!(
            r#"{{"assets":[{{"id":"{OTHER}","size":4096,"sha256":"Ym9keQ","epoch":1,"committed":1764316800}}]}}"#
        ),
    );
}

#[test]
fn signing_bytes_follow_the_design() {
    let mut expected = Vec::new();
    expected.extend_from_slice(&15u32.to_be_bytes());
    expected.extend_from_slice(b"chord device v2");
    expected.extend_from_slice(&16u32.to_be_bytes());
    expected.extend_from_slice(&[1; 16]);
    expected.extend_from_slice(&16u32.to_be_bytes());
    expected.extend_from_slice(&[2; 16]);
    expected.extend_from_slice(&[4; 32]);
    expected.extend_from_slice(&[7; 1952]);
    expected.extend_from_slice(&[5; 1216]);
    expected.extend_from_slice(&1_764_316_800u64.to_be_bytes());
    assert_eq!(expected.len(), 3267);
    assert_eq!(certificate().signing_bytes(), expected);

    let mut expected = Vec::new();
    expected.extend_from_slice(&15u32.to_be_bytes());
    expected.extend_from_slice(b"chord rotate v2");
    expected.extend_from_slice(&16u32.to_be_bytes());
    expected.extend_from_slice(&[1; 16]);
    expected.extend_from_slice(&1u32.to_be_bytes());
    expected.extend_from_slice(&2u32.to_be_bytes());
    expected.extend_from_slice(&[4; 32]);
    expected.extend_from_slice(&[7; 1952]);
    expected.extend_from_slice(&1_764_316_800u64.to_be_bytes());
    assert_eq!(expected.len(), 2039);
    assert_eq!(statement().signing_bytes(), expected);
    let mut device = Vec::new();
    device.extend_from_slice(&22u32.to_be_bytes());
    device.extend_from_slice(b"chord rotate device v1");
    device.extend_from_slice(&16u32.to_be_bytes());
    device.extend_from_slice(&[2; 16]);
    device.extend_from_slice(&2039u32.to_be_bytes());
    device.extend_from_slice(&expected);
    assert_eq!(statement().device_signing_bytes(&id(2)), device);

    let mut expected = Vec::new();
    expected.extend_from_slice(&15u32.to_be_bytes());
    expected.extend_from_slice(b"chord remove v1");
    expected.extend_from_slice(&16u32.to_be_bytes());
    expected.extend_from_slice(&[1; 16]);
    expected.extend_from_slice(&2u32.to_be_bytes());
    expected.extend_from_slice(&[13; 32]);
    expected.extend_from_slice(&16u32.to_be_bytes());
    expected.extend_from_slice(&[3; 16]);
    expected.extend_from_slice(&16u32.to_be_bytes());
    expected.extend_from_slice(&[2; 16]);
    expected.extend_from_slice(&1_764_316_800u64.to_be_bytes());
    assert_eq!(expected.len(), 123);
    assert_eq!(removal().signing_bytes(&id(1)), expected);
    // The certificate an answer carries is not signed over.
    let answered = RemovalStatement {
        by_certificate: Some(certificate()),
        ..removal()
    };
    assert_eq!(answered.signing_bytes(&id(1)), expected);

    let mut expected = Vec::new();
    expected.extend_from_slice(&21u32.to_be_bytes());
    expected.extend_from_slice(b"chord device token v1");
    expected.extend_from_slice(&16u32.to_be_bytes());
    expected.extend_from_slice(&[1; 16]);
    expected.extend_from_slice(&16u32.to_be_bytes());
    expected.extend_from_slice(&[2; 16]);
    expected.extend_from_slice(&1_764_316_800u64.to_be_bytes());
    assert_eq!(expected.len(), 73);
    let request = RequestDeviceTicket {
        account_id: id(1),
        device_id: id(2),
        time: 1_764_316_800,
        signature: signature(),
    };
    assert_eq!(request.signing_bytes(), expected);

    let mut expected = Vec::new();
    expected.extend_from_slice(&[11; 1216]);
    expected.extend_from_slice(&[9; 1120]);
    expected.extend_from_slice(&[13; 32]);
    expected.extend_from_slice(&4u32.to_be_bytes());
    expected.extend_from_slice(b"join");
    assert_eq!(expected.len(), 2376);
    assert_eq!(join().join_bytes(), expected);
}

#[test]
fn key_and_signature_lengths_are_the_published_ones() {
    use std::mem::size_of;
    // FIPS 204, ML-DSA-65.
    assert_eq!(size_of::<MlDsa65PublicKey>(), 1952);
    assert_eq!(size_of::<MlDsa65Signature>(), 3309);
    // draft-connolly-cfrg-xwing-kem: ML-KEM-768 (FIPS 203) then X25519.
    assert_eq!(size_of::<ExchangeKey>(), 1184 + 32);
    assert_eq!(size_of::<Encapsulated>(), 1088 + 32);
    // RFC 8032, Ed25519.
    assert_eq!(size_of::<SigningPublicKey>(), 32 + 1952);
    assert_eq!(size_of::<HybridSignature>(), 64 + 3309);
}

#[test]
fn a_key_or_signature_is_read_whole_or_not_at_all() {
    let fails = |json: String, what: &str| {
        assert!(
            serde_json::from_str::<DeviceCertificate>(&json).is_err(),
            "{what}"
        );
    };
    let good = certificate_json();
    assert!(serde_json::from_str::<DeviceCertificate>(&good).is_ok());

    let v1 = format!(
        r#"{{"account_id":"{ACCOUNT}","device_id":"{DEVICE}","dsk":"{ED_KEY}","dxk":"{ED_KEY}","created":1764316800,"signature":"{ED_SIG}"}}"#
    );
    fails(v1, "a v1 certificate");
    let ed25519_only = format!(r#"{{"ed25519":"{ED_SIG}"}}"#);
    fails(
        good.replace(&signature_json(), &ed25519_only),
        "a signature with the Ed25519 half alone",
    );
    let ml_dsa_only = format!(r#"{{"ml_dsa_65":"{}"}}"#, ml_dsa_sig());
    fails(
        good.replace(&signature_json(), &ml_dsa_only),
        "a signature with the ML-DSA-65 half alone",
    );
    let ed25519_key_only = format!(r#"{{"ed25519":"{ED_KEY}"}}"#);
    fails(
        good.replace(&signing_key_json(), &ed25519_key_only),
        "a device signing key with the Ed25519 half alone",
    );
    // Dropping the last four characters takes three bytes off.
    let short_sig = ml_dsa_sig();
    fails(
        good.replace(&short_sig, &short_sig[..short_sig.len() - 4]),
        "an ML-DSA-65 signature too short",
    );
    let short_key = ml_dsa_key();
    fails(
        good.replace(&short_key, &short_key[..short_key.len() - 4]),
        "an ML-DSA-65 key too short",
    );
    fails(good.replace(&dxk(), ED_KEY), "an X25519 exchange key");

    let one_short = format!(
        r#"{{"epoch":2,"enc":"{}","ciphertext":"{SEALED_KEY}"}}"#,
        run("CQkJ", 373, "")
    );
    assert!(
        serde_json::from_str::<SealedAccountKey>(&one_short).is_err(),
        "a sealed key with enc one byte short"
    );
    assert!(
        serde_json::from_str::<StartPairing>(&format!(
            r#"{{"pairing_id":"{OTHER}","msg_a":"Ym9keQ","platform":"windows","chord_version":"1.0.0"}}"#
        ))
        .is_err(),
        "a pairing started without an X-Wing key"
    );
    assert!(
        serde_json::from_str::<AnswerPairing>(&format!(
            r#"{{"msg_b":"Ym9keQ","sealed":"{}"}}"#,
            pairing_seal()
        ))
        .is_err(),
        "a pairing answered without an encapsulation"
    );

    fails(
        good.replace(ED_SIG, &ED_SIG[..ED_SIG.len() - 4]),
        "an Ed25519 signature too short",
    );
    fails(
        good.replace(ED_KEY, &ED_KEY[..ED_KEY.len() - 4]),
        "an Ed25519 key too short",
    );
    let ml_dsa_key_only = format!(r#"{{"ml_dsa_65":"{}"}}"#, ml_dsa_key());
    fails(
        good.replace(&signing_key_json(), &ml_dsa_key_only),
        "a device signing key with the ML-DSA-65 half alone",
    );
}

/// Asserts that `json` does not read as a `T`.
fn refused<T: DeserializeOwned + Debug>(json: &str, what: &str) {
    assert!(serde_json::from_str::<T>(json).is_err(), "{what}");
}

#[test]
fn ciphertexts_and_pairing_keys_are_read_whole_or_not_at_all() {
    let short_enc = run("CQkJ", 373, "");
    for (ciphertext, what) in [
        (run("CgoK", 10, "Cg"), "31 bytes"),
        (run("CgoK", 11, ""), "33 bytes"),
    ] {
        refused::<SealedAccountKey>(
            &format!(
                r#"{{"epoch":2,"enc":"{}","ciphertext":"{ciphertext}"}}"#,
                enc()
            ),
            &format!("a sealed key with a ciphertext of {what}"),
        );
    }
    refused::<AnswerPairing>(
        &format!(
            r#"{{"msg_b":"Ym9keQ","enc":"{short_enc}","sealed":"{}"}}"#,
            pairing_seal()
        ),
        "a pairing answered with enc one byte short",
    );
    refused::<AnswerPairing>(
        &format!(
            r#"{{"msg_b":"Ym9keQ","enc":"{}","sealed":"{}"}}"#,
            enc(),
            run("DAwM", 18, "DA")
        ),
        "a pairing answered with a seal one byte short",
    );
    refused::<StartPairing>(
        &format!(
            r#"{{"pairing_id":"{OTHER}","msg_a":"Ym9keQ","xwing":"{}","platform":"windows","chord_version":"1.0.0"}}"#,
            run("CwsL", 405, "")
        ),
        "a pairing started with an X-Wing key one byte short",
    );
    let pairing = |xwing: &str, enc: &str| {
        format!(
            r#"{{"id":"{OTHER}","state":"answered","joiner_device_id":"{DEVICE}","platform":"macos","chord_version":"1.0.0","msg_a":"Ym9keQ"{xwing},"created":1764316800,"expires":1764317400,"msg_b":"Ym9keQ","enc":"{enc}","sealed":"{}"}}"#,
            pairing_seal()
        )
    };
    let xwing = format!(r#","xwing":"{}""#, pairing_key());
    assert!(serde_json::from_str::<Pairing>(&pairing(&xwing, &enc())).is_ok());
    refused::<Pairing>(&pairing("", &enc()), "a pairing without an X-Wing key");
    refused::<Pairing>(
        &pairing(&xwing, &short_enc),
        "a pairing with enc one byte short",
    );
}

#[test]
fn defaulted_fields_may_be_absent() {
    reads(
        &format!(
            r#"{{"id":"{ACCOUNT}","created":1,"terms_version":"2026-11","terms_accepted":1}}"#
        ),
        &Account {
            id: id(1),
            created: 1,
            terms_version: "2026-11".into(),
            terms_accepted: 1,
            usage: Usage::default(),
            limits: Limits::default(),
            settings: AccountSettings::default(),
            feed: 0,
            notifications: None,
            messages: None,
        },
    );
    reads("{}", &Usage::default());
    reads("{}", &Limits::default());
    reads("{}", &AccountSettings::default());
    reads(
        r#"{"latest":1,"wrapped":"Ym9keQ"}"#,
        &Keyring {
            latest: 1,
            wrapped: bytes("body"),
            older: vec![],
        },
    );
    reads(
        &format!(
            r#"{{"statement":{},"keyring":{KEYRING_JSON},"certificates":[]}}"#,
            statement_json()
        ),
        &RotateKeys {
            statement: statement(),
            keyring: keyring(),
            certificates: vec![],
            sealed: vec![],
            devices_version: 0,
        },
    );
    reads("{}", &DeviceList::default());
    reads(
        r#"{"devices":[],"version":3}"#,
        &DeviceList {
            devices: vec![],
            version: 3,
            rotation_device_proof: None,
            removals: RemovalHead::EMPTY,
        },
    );
    reads("{}", &RemoveDevice::default());
    reads("{}", &DeclinePairing::default());
    reads("{}", &SignOutEverywhere::default());
    reads("{}", &RemovalPage::default());
    reads("{}", &UpdateDevice::default());
    reads(
        &format!(
            r#"{{"id":"{DEVICE}","certificate":{},"platform":"linux","chord_version":"1.0.0","label":"Ym9keQ","registered":1,"last_seen":2}}"#,
            certificate_json()
        ),
        &Device {
            id: id(2),
            certificate: certificate(),
            platform: Platform::Linux,
            chord_version: "1.0.0".into(),
            label: bytes("body"),
            registered: 1,
            last_seen: 2,
            current: false,
            added_by: None,
            collects_messages: false,
            collects_parts: false,
        },
    );
    reads(
        &format!(
            r#"{{"kind":"theme","id":"{OTHER}","version":3,"schema":1,"updated":1764316800,"updated_by":"{DEVICE}"}}"#
        ),
        &Record {
            chord_version: String::new(),
            size: 0,
            body: None,
            ..record()
        },
    );
    reads(
        "{}",
        &RecordPage {
            records: vec![],
            next: None,
            feed: 0,
        },
    );
    reads(
        r#"{"kind":"look","id":"main","version":7,"reason":"deleted","at":1,"expires":2}"#,
        &HistoryEntry {
            kind: "look".into(),
            id: SINGLETON_ID.into(),
            version: 7,
            schema: 0,
            updated_by: None,
            reason: HistoryReason::Deleted,
            at: 1,
            expires: 2,
        },
    );
    reads(
        "{}",
        &HistoryList {
            entries: vec![],
            next: None,
        },
    );
    reads(
        r#"{"next_since":0}"#,
        &Changes {
            changes: vec![],
            next_since: 0,
            more: false,
            mail: false,
        },
    );
    reads(
        &format!(r#"{{"type":"device","feed":1,"device_id":"{OTHER}"}}"#),
        &Change::Device {
            feed: 1,
            device_id: id(3),
            removed: false,
        },
    );
    reads(
        &format!(r#"{{"type":"transcript","feed":1,"session_id":"{OTHER}"}}"#),
        &Change::Transcript {
            feed: 1,
            session_id: id(3),
            removed: false,
        },
    );
    reads("{}", &PairingList { pairings: vec![] });
    reads(
        r#"{"url":"https://s3.example/t","expires":1}"#,
        &Upload {
            url: "https://s3.example/t".into(),
            headers: BTreeMap::new(),
            expires: 1,
        },
    );
    reads(
        &format!(r#"{{"session_id":"{OTHER}","bytes":1,"segment_count":1,"last_upload":1}}"#),
        &Transcript {
            session_id: id(3),
            bytes: 1,
            segment_count: 1,
            last_upload: 1,
            removed_at: None,
            segments: vec![],
        },
    );
    reads(
        "{}",
        &TranscriptList {
            transcripts: vec![],
        },
    );
    reads("{}", &EvictResult::default());
    reads("{}", &AssetList { assets: vec![] });
    reads(
        r#"{"error":"internal"}"#,
        &ErrorBody::new(ErrorCode::Internal, ""),
    );
}

#[test]
fn unknown_values_read_as_unknown() {
    let read = |json: &str| serde_json::from_str::<ErrorCode>(json).unwrap();
    assert_eq!(read(r#""added_later""#), ErrorCode::Unknown);
    assert_eq!(ErrorCode::Unknown.status(), 500);
    assert_eq!(
        serde_json::from_str::<Platform>(r#""plan9""#).unwrap(),
        Platform::Unknown
    );
    assert_eq!(
        serde_json::from_str::<PairingState>(r#""paused""#).unwrap(),
        PairingState::Unknown
    );
    assert_eq!(
        serde_json::from_str::<PhonePairingState>(r#""paused""#).unwrap(),
        PhonePairingState::Unknown
    );
    assert_eq!(
        serde_json::from_str::<PairingOutcome>(r#""later""#).unwrap(),
        PairingOutcome::Unknown
    );
    assert_eq!(
        serde_json::from_str::<HistoryReason>(r#""later""#).unwrap(),
        HistoryReason::Unknown
    );
    let changes: Changes = serde_json::from_str(
        r#"{"changes":[{"type":"relay","feed":9,"peer":"x"},{"type":"keys","feed":10,"epoch":3}],"next_since":10,"more":false}"#,
    )
    .unwrap();
    assert_eq!(
        changes.changes,
        vec![Change::Unknown, Change::Keys { feed: 10, epoch: 3 }]
    );
}

fn relay_config() -> RelayConfig {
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
        min_chord_version: "1.0.0-beta.20".into(),
    }
}

#[test]
fn old_relay_readers_ignore_the_ticket() {
    #[derive(serde::Deserialize, serde::Serialize)]
    struct Released {
        state: RelayState,
        host: String,
        port: u16,
        websocket_path: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        authorizer: Option<String>,
        topic_prefix: String,
        max_publishes_per_second: u32,
        max_bytes_per_second: u32,
        max_frame_bytes: u32,
        min_chord_version: String,
    }
    let json = r#"{"state":"on","host":"relay.example.com","port":443,"websocket_path":"/mqtt","topic_prefix":"chord/v1","max_publishes_per_second":80,"max_bytes_per_second":409600,"max_frame_bytes":122880,"min_chord_version":"1.0.0-beta.20","ticket":"opaque"}"#;
    pin(
        &RelayConfig {
            ticket: Some("opaque".into()),
            ..relay_config()
        },
        json,
    );
    let old: Released = serde_json::from_str(json).unwrap();
    assert_eq!(
        serde_json::to_value(old).unwrap(),
        serde_json::to_value(relay_config()).unwrap()
    );
}

#[test]
fn relay_config_and_state() {
    pin(
        &relay_config(),
        r#"{"state":"on","host":"relay.example.com","port":443,"websocket_path":"/mqtt","topic_prefix":"chord/v1","max_publishes_per_second":80,"max_bytes_per_second":409600,"max_frame_bytes":122880,"min_chord_version":"1.0.0-beta.20"}"#,
    );
    pin(
        &RelayConfig {
            state: RelayState::UpgradeRequired,
            authorizer: Some("chord-relay".into()),
            ..relay_config()
        },
        r#"{"state":"upgrade_required","host":"relay.example.com","port":443,"websocket_path":"/mqtt","authorizer":"chord-relay","topic_prefix":"chord/v1","max_publishes_per_second":80,"max_bytes_per_second":409600,"max_frame_bytes":122880,"min_chord_version":"1.0.0-beta.20"}"#,
    );
    for (state, json) in [
        (RelayState::On, r#""on""#),
        (RelayState::Off, r#""off""#),
        (RelayState::Blocked, r#""blocked""#),
        (RelayState::UpgradeRequired, r#""upgrade_required""#),
    ] {
        pin(&state, json);
    }
    assert_eq!(
        serde_json::from_str::<RelayState>(r#""paused""#).unwrap(),
        RelayState::Unknown
    );
}

#[test]
fn relay_constants_are_the_designs() {
    let config = relay_config();
    assert_eq!(TOPIC_PREFIX, config.topic_prefix);
    assert_eq!(RELAY_PORT, config.port);
    assert_eq!(WEBSOCKET_PATH, config.websocket_path);
    assert_eq!(MAX_PUBLISHES_PER_SECOND, config.max_publishes_per_second);
    assert_eq!(MAX_BYTES_PER_SECOND, config.max_bytes_per_second);
    assert_eq!(MAX_FRAME_BYTES, config.max_frame_bytes as usize);
    assert_eq!(ALPN, "mqtt");
    assert_eq!(KEEP_ALIVE_SECONDS, 60);
    assert_eq!(MAX_FRAME_RECORDS_BYTES, 1_048_576);
    assert_eq!(MAX_RECORD_BYTES, 16_777_216);
}

#[test]
fn topics() {
    let account = id(1);
    let device = id(2);
    let other = id(3);
    let pinned = [
        (
            Topic::Device {
                account,
                to: device,
                from: other,
            },
            format!("chord/v1/{ACCOUNT}/{DEVICE}/{OTHER}"),
        ),
        (
            Topic::All {
                account,
                from: device,
            },
            format!("chord/v1/{ACCOUNT}/all/{DEVICE}"),
        ),
        (
            Topic::Server { account },
            format!("chord/v1/{ACCOUNT}/all/server"),
        ),
        (
            Topic::ServerTo {
                account,
                to: device,
            },
            format!("chord/v1/{ACCOUNT}/{DEVICE}/server"),
        ),
    ];
    for (topic, text) in &pinned {
        assert_eq!(&topic.to_string(), text);
        assert_eq!(Topic::parse(text), Some(*topic), "{text}");
        assert_eq!(topic.account(), account);
    }
    assert_eq!(pinned[0].0.to_string().len(), 77, "the longest topic");
    assert_eq!(pinned[0].0.from(), Some(other));
    assert_eq!(pinned[1].0.from(), Some(device));
    assert_eq!(pinned[2].0.from(), None);
    assert_eq!(pinned[3].0.from(), None);
    assert_eq!(
        device_filter(&account, &device),
        format!("chord/v1/{ACCOUNT}/{DEVICE}/+")
    );
    assert_eq!(all_filter(&account), format!("chord/v1/{ACCOUNT}/all/+"));

    for refused in [
        format!("chord/v2/{ACCOUNT}/all/{DEVICE}"),
        format!("chord/v1/{ACCOUNT}/all"),
        format!("chord/v1/{ACCOUNT}/all/{DEVICE}/x"),
        format!("chord/v1/{ACCOUNT}/server/{DEVICE}"),
        format!("chord/v1/{ACCOUNT}/server/server"),
        format!("chord/v1/{ACCOUNT}/all/+"),
        format!("chord/v1/all/{ACCOUNT}/{DEVICE}"),
        format!("chord/v1/{ACCOUNT}/all/{}", &DEVICE[..21]),
        format!("chord/v1x/{ACCOUNT}/all/{DEVICE}"),
    ] {
        assert_eq!(Topic::parse(&refused), None, "{refused}");
    }
}

#[test]
fn frame_kinds_reasons_and_codes() {
    let kinds = [
        (FrameKind::Here, 1),
        (FrameKind::Open, 2),
        (FrameKind::Accept, 3),
        (FrameKind::Data, 4),
        (FrameKind::Close, 5),
        (FrameKind::Gone, 6),
        (FrameKind::Feed, 7),
        (FrameKind::Mail, 8),
    ];
    for (kind, byte) in kinds {
        assert_eq!(u8::from(kind), byte);
        assert_eq!(FrameKind::from(byte), kind);
    }
    assert_eq!(FrameKind::from(0), FrameKind::Unknown(0));
    assert_eq!(FrameKind::from(9), FrameKind::Unknown(9));
    assert_eq!(u8::from(FrameKind::Unknown(200)), 200);

    let types = [
        (RecordType::Line, 1),
        (RecordType::TerminalOutput, 2),
        (RecordType::Part, 3),
        (RecordType::LastPart, 4),
        (RecordType::Direct, 5),
    ];
    for (kind, byte) in types {
        assert_eq!(u8::from(kind), byte);
        assert_eq!(RecordType::from(byte), kind);
    }
    assert_eq!(RecordType::from(6), RecordType::Unknown(6));

    let reasons = [
        (CloseReason::Done, 1),
        (CloseReason::NotAllowed, 2),
        (CloseReason::HandshakeFailed, 3),
        (CloseReason::Gap, 4),
        (CloseReason::TooLarge, 5),
        (CloseReason::Expired, 6),
        (CloseReason::Quitting, 7),
        (CloseReason::Removed, 8),
        (CloseReason::Unreadable, 9),
    ];
    for (reason, byte) in reasons {
        assert_eq!(u8::from(reason), byte);
        assert_eq!(CloseReason::from(byte), reason);
    }
    for unknown in [0, 10, 255] {
        assert_eq!(CloseReason::from(unknown), CloseReason::Done, "{unknown}");
    }

    assert_eq!(u8::from(Purpose::Session), 1);
    assert_eq!(u8::from(Purpose::Check), 2);
    assert_eq!(Purpose::from(1), Purpose::Session);
    assert_eq!(Purpose::from(2), Purpose::Check);
    assert_eq!(Purpose::from(3), Purpose::Unknown(3));

    assert_eq!(here_flags::OPENABLE, 0b01);
    assert_eq!(here_flags::ANSWER, 0b10);

    assert_eq!(Compression::None.to_byte(), 0);
    assert_eq!(Compression::Zstd.to_byte(), 1);
    assert_eq!(Compression::from_byte(0), Some(Compression::None));
    assert_eq!(Compression::from_byte(1), Some(Compression::Zstd));
    assert_eq!(Compression::from_byte(2), None);
}

#[test]
fn frame_header_bytes() {
    let header = FrameHeader {
        kind: FrameKind::Data,
        session: id(9),
        counter: 0x0102_0304_0506_0708,
    };
    let mut expected = vec![1, 4];
    expected.extend_from_slice(&[9; 16]);
    expected.extend_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]);
    assert_eq!(FRAME_VERSION, 1);
    assert_eq!(FRAME_HEADER_BYTES, 26);
    assert_eq!(header.to_bytes().as_slice(), expected.as_slice());

    let frame = header.frame(b"body").unwrap();
    expected.extend_from_slice(b"body");
    assert_eq!(frame, expected);
    assert_eq!(FrameHeader::parse(&frame), Ok((header, b"body".as_slice())));

    let gone = FrameHeader {
        kind: FrameKind::Gone,
        session: NO_SESSION,
        counter: 1_764_316_800_000,
    };
    let mut expected = vec![1, 6];
    expected.extend_from_slice(&[0; 16]);
    expected.extend_from_slice(&1_764_316_800_000u64.to_be_bytes());
    assert_eq!(gone.frame(&[]).unwrap(), expected);
    assert_eq!(FrameHeader::parse(&expected), Ok((gone, [].as_slice())));
}

#[test]
fn frames_are_bounded_and_versioned() {
    let header = FrameHeader {
        kind: FrameKind::Data,
        session: id(9),
        counter: 1,
    };
    let largest = vec![0; MAX_FRAME_BYTES - FRAME_HEADER_BYTES];
    let frame = header.frame(&largest).unwrap();
    assert_eq!(frame.len(), 122_880);
    assert!(FrameHeader::parse(&frame).is_ok());
    assert_eq!(
        header.frame(&[0; MAX_FRAME_BYTES - FRAME_HEADER_BYTES + 1]),
        Err(FrameError::TooLarge)
    );
    let mut over = frame.clone();
    over.push(0);
    assert_eq!(FrameHeader::parse(&over), Err(FrameError::TooLarge));

    assert_eq!(
        FrameHeader::parse(&frame[..FRAME_HEADER_BYTES - 1]),
        Err(FrameError::TooShort)
    );
    let mut newer = frame[..FRAME_HEADER_BYTES].to_vec();
    newer[0] = 2;
    assert_eq!(
        FrameHeader::parse(&newer),
        Err(FrameError::UnknownVersion(2))
    );

    let mut unknown_kind = frame[..FRAME_HEADER_BYTES].to_vec();
    unknown_kind[1] = 42;
    let (read, body) = FrameHeader::parse(&unknown_kind).unwrap();
    assert_eq!(read.kind, FrameKind::Unknown(42));
    assert!(body.is_empty());
}

#[test]
fn data_records() {
    let mut records = Vec::new();
    write_record(&mut records, RecordType::Line, br#"{"a":1}"#);
    write_record(&mut records, RecordType::Unknown(9), b"");
    write_record(&mut records, RecordType::LastPart, &[0xff; 2]);
    let mut expected = vec![1, 0, 0, 0, 7];
    expected.extend_from_slice(br#"{"a":1}"#);
    expected.extend_from_slice(&[9, 0, 0, 0, 0]);
    expected.extend_from_slice(&[4, 0, 0, 0, 2, 0xff, 0xff]);
    assert_eq!(records, expected);
    assert_eq!(RECORD_HEADER_BYTES, 5);

    let read: Vec<_> = read_records(&records).collect();
    assert_eq!(
        read,
        vec![
            Ok(DataRecord {
                kind: RecordType::Line,
                bytes: br#"{"a":1}"#,
            }),
            Ok(DataRecord {
                kind: RecordType::Unknown(9),
                bytes: &[],
            }),
            Ok(DataRecord {
                kind: RecordType::LastPart,
                bytes: &[0xff; 2],
            }),
        ]
    );
    assert_eq!(read_records(&[]).count(), 0);

    let runs_past = &records[..records.len() - 1];
    let read: Vec<_> = read_records(runs_past).collect();
    assert_eq!(read.len(), 3);
    assert_eq!(read[2], Err(TruncatedRecord));

    let short_header = [1, 0, 0];
    assert_eq!(
        read_records(&short_header).collect::<Vec<_>>(),
        vec![Err(TruncatedRecord)]
    );
}

#[test]
fn relay_config_refuses_a_missing_field_and_reads_a_newer_one() {
    let mut json = serde_json::to_value(relay_config()).unwrap();
    for field in [
        "state",
        "host",
        "port",
        "websocket_path",
        "topic_prefix",
        "max_publishes_per_second",
        "max_bytes_per_second",
        "max_frame_bytes",
        "min_chord_version",
    ] {
        let mut missing = json.clone();
        missing.as_object_mut().unwrap().remove(field);
        assert!(
            serde_json::from_value::<RelayConfig>(missing).is_err(),
            "{field} is required"
        );
    }
    json["state"] = "paused".into();
    json["region"] = "eu-north-1".into();
    let read: RelayConfig = serde_json::from_value(json).unwrap();
    assert_eq!(read.state, RelayState::Unknown);
}

#[test]
fn hostile_frames_and_records_are_refused() {
    let feed = FrameHeader {
        kind: FrameKind::Feed,
        session: NO_SESSION,
        counter: 42,
    };
    let mut expected = vec![1, 7];
    expected.extend_from_slice(&[0; 16]);
    expected.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 42]);
    assert_eq!(feed.to_bytes().as_slice(), expected.as_slice());

    for len in 0..FRAME_HEADER_BYTES {
        assert_eq!(
            FrameHeader::parse(&expected[..len]),
            Err(FrameError::TooShort),
            "{len}"
        );
    }
    assert_eq!(
        FrameHeader::parse(&[0; 26]),
        Err(FrameError::UnknownVersion(0))
    );

    let huge = [1, 0xff, 0xff, 0xff, 0xff, 0, 0, 0];
    assert_eq!(
        read_records(&huge).collect::<Vec<_>>(),
        vec![Err(TruncatedRecord)]
    );
    let mut after_error = read_records(&huge);
    assert!(after_error.next().unwrap().is_err());
    assert_eq!(after_error.next(), None);

    let account = id(1);
    let noncanonical = format!("{}R", &DEVICE[..21]);
    assert!(noncanonical.parse::<Id>().is_err());
    assert_eq!(
        Topic::parse(&format!("chord/v1/{ACCOUNT}/all/{noncanonical}")),
        None
    );
    assert_eq!(
        Topic::parse(&format!("chord/v1/{ACCOUNT}/all/{DEVICE}")),
        Some(Topic::All {
            account,
            from: id(2)
        })
    );
}

fn capability() -> NotificationsCapability {
    NotificationsCapability {
        state: NotificationsState::On,
        senders: vec![PushSender {
            provider: PushProvider::Fcm,
            environment: PushEnvironment::Production,
            address_versions: vec![FCM_REGISTRATION_TOKEN],
        }],
    }
}

const CAPABILITY_JSON: &str = r#"{"state":"on","senders":[{"provider":"fcm","environment":"production","address_versions":[1]}]}"#;
const FCM_JSON: &str = r#"{"provider":"fcm","environment":"production","address_version":1,"address":"dGhl:APA91b-address_1"}"#;
const MIXED_JSON: &str = r#"{"state":"on","senders":[{"provider":"apns","environment":"sandbox","address_versions":[1]},{"provider":"fcm","environment":"production","address_versions":[1]},{"provider":"apns","environment":"production","address_versions":[1]}]}"#;
const APNS_JSON: &str =
    r#"{"provider":"apns","environment":"production","address_version":1,"address":"00aB12ef"}"#;

/// The push types as wire 0.5.0 reads and writes them.
mod wire050 {
    use super::*;
    use serde::Deserialize;

    #[derive(Debug, PartialEq, Serialize, Deserialize)]
    #[serde(rename_all = "snake_case")]
    enum Provider {
        Fcm,
        #[serde(other)]
        Unknown,
    }

    #[derive(Debug, PartialEq, Serialize, Deserialize)]
    #[serde(rename_all = "snake_case")]
    enum Environment {
        Dev,
        Production,
        #[serde(other)]
        Unknown,
    }

    #[derive(Debug, PartialEq, Serialize, Deserialize)]
    struct Sender {
        provider: Provider,
        environment: Environment,
        #[serde(default)]
        address_versions: Vec<u32>,
    }

    #[derive(Debug, PartialEq, Serialize, Deserialize)]
    struct Capability {
        state: NotificationsState,
        #[serde(default)]
        senders: Vec<Sender>,
    }

    #[derive(Serialize, Deserialize)]
    struct Registration {
        provider: Provider,
        environment: Environment,
        address_version: u32,
        address: String,
    }

    #[test]
    fn older_clients_keep_the_fcm_sender_and_the_service_reads_apns_as_unknown() {
        let fcm = Sender {
            provider: Provider::Fcm,
            environment: Environment::Production,
            address_versions: vec![1],
        };
        let mixed: Capability = serde_json::from_str(MIXED_JSON).unwrap();
        assert_eq!(mixed.state, NotificationsState::On);
        assert_eq!(mixed.senders[0].provider, Provider::Unknown);
        assert_eq!(mixed.senders[0].environment, Environment::Unknown);
        assert_eq!(mixed.senders[1], fcm);
        assert_eq!(mixed.senders[2].provider, Provider::Unknown);
        assert_eq!(mixed.senders[2].environment, Environment::Production);
        let apns: Registration = serde_json::from_str(APNS_JSON).unwrap();
        assert_eq!(apns.provider, Provider::Unknown);
        assert_eq!(apns.environment, Environment::Production);

        pin(
            &Capability {
                state: NotificationsState::On,
                senders: vec![fcm],
            },
            CAPABILITY_JSON,
        );
        let old = Registration {
            provider: Provider::Fcm,
            environment: Environment::Production,
            address_version: 1,
            address: registration().address,
        };
        assert_eq!(serde_json::to_string(&old).unwrap(), FCM_JSON);
    }
}

fn registration() -> PushRegistration {
    PushRegistration {
        provider: PushProvider::Fcm,
        environment: PushEnvironment::Production,
        address_version: FCM_REGISTRATION_TOKEN,
        address: "dGhl:APA91b-address_1".into(),
    }
}

fn notification() -> Notification {
    Notification {
        id: id(3),
        host: id(2),
        state: NotificationState::Waiting,
        created: 1_764_316_800,
        expires: 1_764_403_200,
        sealed: Some(bytes("body")),
    }
}

fn notification_json() -> String {
    format!(
        r#"{{"id":"{OTHER}","host":"{DEVICE}","state":"waiting","created":1764316800,"expires":1764403200,"sealed":"Ym9keQ"}}"#
    )
}

fn content() -> NotificationContent {
    NotificationContent {
        version: NOTIFICATION_CONTENT_VERSION,
        kind: NotificationKind::Permission,
        host: id(2),
        project: "0f".repeat(16),
        session: "5d7c1f0e-session".into(),
        conversation: Some("9a41b2c3-starter".into()),
        turn: None,
        request: Some("toolu_01".into()),
        title: "Bound the relay's frame queue".into(),
        text: Some("Wants to run cargo test".into()),
        created: 1_764_316_800,
        expires: 1_764_403_200,
    }
}

const CONTENT_JSON: &str = r#"{"version":1,"kind":"permission","host":"AgICAgICAgICAgICAgICAg","project":"0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f","session":"5d7c1f0e-session","conversation":"9a41b2c3-starter","request":"toolu_01","title":"Bound the relay's frame queue","text":"Wants to run cargo test","created":1764316800,"expires":1764403200}"#;

#[test]
fn notifications_capability() {
    pin(&capability(), CAPABILITY_JSON);
    for (state, json) in [
        (NotificationsState::On, r#""on""#),
        (NotificationsState::Paused, r#""paused""#),
        (NotificationsState::Off, r#""off""#),
    ] {
        pin(&state, json);
    }
    reads(
        r#"{"state":"off"}"#,
        &NotificationsCapability {
            state: NotificationsState::Off,
            senders: vec![],
        },
    );

    assert!(capability().takes(&registration()));
    let in_state = |state| NotificationsCapability {
        state,
        ..capability()
    };
    assert!(in_state(NotificationsState::Paused).takes(&registration()));
    for state in [NotificationsState::Off, NotificationsState::Unknown] {
        assert!(!in_state(state).is_available(), "{state:?}");
        assert!(!in_state(state).takes(&registration()), "{state:?}");
    }
    assert!(!capability().takes(&PushRegistration {
        environment: PushEnvironment::Dev,
        ..registration()
    }));
    assert!(!capability().takes(&PushRegistration {
        address_version: FCM_INSTALLATION_ID,
        ..registration()
    }));

    // Two values this crate does not know are not the same value.
    let newer: NotificationsCapability = serde_json::from_str(
        r#"{"state":"on","senders":[{"provider":"other","environment":"staging","address_versions":[1]}]}"#,
    )
    .unwrap();
    assert!(newer.is_available());
    assert!(!newer.takes(&PushRegistration {
        provider: PushProvider::Unknown,
        environment: PushEnvironment::Unknown,
        ..registration()
    }));
}

#[test]
fn apns_and_fcm_share_the_sender_list() {
    let production = PushSender {
        provider: PushProvider::Apns,
        environment: PushEnvironment::Production,
        address_versions: vec![APNS_DEVICE_TOKEN],
    };
    let sandbox = PushSender {
        environment: PushEnvironment::Sandbox,
        ..production.clone()
    };
    let mut mixed = capability();
    mixed.senders.insert(0, sandbox);
    mixed.senders.push(production);
    pin(&mixed, MIXED_JSON);

    let mut phone = PushRegistration {
        provider: PushProvider::Apns,
        environment: PushEnvironment::Production,
        address_version: APNS_DEVICE_TOKEN,
        address: "00aB12ef".into(),
    };
    pin(&phone, APNS_JSON);
    assert_eq!(
        format!("{phone:?}"),
        r#"PushRegistration { provider: Apns, environment: Production, address_version: 1, address: ".." }"#
    );
    assert!(mixed.takes(&registration()));
    assert!(mixed.takes(&phone));
    assert!(!capability().takes(&phone));

    phone.environment = PushEnvironment::Sandbox;
    pin(
        &phone,
        r#"{"provider":"apns","environment":"sandbox","address_version":1,"address":"00aB12ef"}"#,
    );
    assert!(mixed.takes(&phone));
    mixed.senders.remove(0);
    assert!(!mixed.takes(&phone));
}

#[test]
fn apns_takes_only_hexadecimal_bytes_in_an_apple_environment() {
    let mut sender = NotificationsCapability {
        state: NotificationsState::On,
        senders: vec![PushSender {
            provider: PushProvider::Apns,
            environment: PushEnvironment::Production,
            address_versions: vec![APNS_DEVICE_TOKEN],
        }],
    };
    let mut phone: PushRegistration = serde_json::from_str(APNS_JSON).unwrap();
    for bad in ["", "a", "123", "gg", "0x12", "00 1", "<ab>", "aa\r\n", "é"] {
        phone.address = bad.into();
        assert!(!sender.takes(&phone));
    }
    phone.address = "ab".repeat(PUSH_ADDRESS_BYTES / 2 + 1);
    assert!(!sender.takes(&phone));
    for bytes in [1, 32, 33, PUSH_ADDRESS_BYTES / 2] {
        phone.address = "aB".repeat(bytes);
        assert!(sender.takes(&phone));
    }
    phone.address_version = 2;
    assert!(!sender.takes(&phone));
    phone.address_version = APNS_DEVICE_TOKEN;
    for environment in [PushEnvironment::Dev, PushEnvironment::Unknown] {
        phone.environment = environment;
        sender.senders[0].environment = environment;
        assert!(!sender.takes(&phone));
    }
    let mut fcm = capability();
    fcm.senders[0].environment = PushEnvironment::Sandbox;
    assert!(!fcm.takes(&PushRegistration {
        environment: PushEnvironment::Sandbox,
        ..registration()
    }));
}

#[test]
fn push_registrations() {
    pin(&registration(), FCM_JSON);
    pin(
        &PushRegistration {
            environment: PushEnvironment::Dev,
            address_version: FCM_INSTALLATION_ID,
            ..registration()
        },
        r#"{"provider":"fcm","environment":"dev","address_version":2,"address":"dGhl:APA91b-address_1"}"#,
    );
    pin(
        &PushRegistered {
            registered: 1_764_316_800,
            refresh_by: 1_766_908_800,
        },
        r#"{"registered":1764316800,"refresh_by":1766908800}"#,
    );
    assert_eq!(
        format!("{:?}", registration()),
        r#"PushRegistration { provider: Fcm, environment: Production, address_version: 1, address: ".." }"#
    );
}

#[test]
fn notifications() {
    pin(
        &CreateNotification {
            id: id(3),
            sealed: bytes("body"),
        },
        &format!(r#"{{"id":"{OTHER}","sealed":"Ym9keQ"}}"#),
    );
    pin(&notification(), &notification_json());
    let ended = |state| Notification {
        state,
        sealed: None,
        ..notification()
    };
    for (state, name) in [
        (NotificationState::Waiting, "waiting"),
        (NotificationState::Seen, "seen"),
        (NotificationState::Resolved, "resolved"),
    ] {
        pin(
            &ended(state),
            &format!(
                r#"{{"id":"{OTHER}","host":"{DEVICE}","state":"{name}","created":1764316800,"expires":1764403200}}"#
            ),
        );
    }
    pin(
        &NotificationPage {
            notifications: vec![notification()],
            next: Some(id(3)),
        },
        &format!(
            r#"{{"notifications":[{}],"next":"{OTHER}"}}"#,
            notification_json()
        ),
    );
    pin(&NotificationPage::default(), r#"{"notifications":[]}"#);
    reads("{}", &NotificationPage::default());
    // The cursor is an event's id and nothing else.
    assert!(serde_json::from_str::<NotificationPage>(r#"{"next":"page 2"}"#).is_err());
    // A full page stays far below the 6 MB of a Lambda response.
    let largest = Notification {
        sealed: Some(Bytes(vec![0; NOTIFICATION_ENVELOPE_BYTES])),
        ..notification()
    };
    let bytes = serde_json::to_vec(&largest).unwrap().len() * NOTIFICATION_PAGE_EVENTS;
    assert!(bytes < 1_200_000, "{bytes}");
    assert_eq!(
        NOTIFICATION_SECONDS,
        notification().expires - notification().created
    );
}

#[test]
fn notification_content() {
    pin(&content(), CONTENT_JSON);
    pin(
        &NotificationContentVersion { version: 1 },
        r#"{"version":1}"#,
    );
    // A finished turn is named by its time, and a request by its id.
    let finished = NotificationContent {
        kind: NotificationKind::Finished,
        conversation: None,
        turn: Some(1_764_316_799_250),
        request: None,
        title: String::new(),
        text: None,
        ..content()
    };
    let required = r#"{"version":1,"kind":"finished","host":"AgICAgICAgICAgICAgICAg","project":"0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f","session":"5d7c1f0e-session","turn":1764316799250,"title":"","created":1764316800,"expires":1764403200}"#;
    pin(&finished, required);
    let untitled = required.replace(r#""title":"","#, "");
    assert!(serde_json::from_str::<NotificationContent>(&untitled).is_err());
    let bare = required.replace(r#""turn":1764316799250,"#, "");
    reads(
        &bare,
        &NotificationContent {
            turn: None,
            ..finished.clone()
        },
    );
    for (kind, json) in [
        (NotificationKind::Question, r#""question""#),
        (NotificationKind::Permission, r#""permission""#),
        (NotificationKind::Finished, r#""finished""#),
    ] {
        pin(&kind, json);
    }
    assert_eq!(
        format!("{:?}", content()),
        "NotificationContent { version: 1, created: 1764316800, expires: 1764403200, .. }"
    );
}

/// The envelope is its version byte, the epoch, the nonce, the padded
/// content and the tag. The largest content leaves room for the byte that
/// ends it, also when every character of its texts is escaped in JSON.
#[test]
fn the_largest_notification_content_fits_its_envelope() {
    assert_eq!(
        1 + 4 + 24 + NOTIFICATION_PADDED_BYTES + 16,
        NOTIFICATION_ENVELOPE_BYTES
    );
    let token = || "\"".repeat(NOTIFICATION_TOKEN_BYTES);
    let largest = NotificationContent {
        version: u32::MAX,
        kind: NotificationKind::Permission,
        host: id(255),
        project: "p".repeat(43),
        session: token(),
        conversation: Some(token()),
        turn: Some(u64::MAX),
        request: Some(token()),
        title: "\\".repeat(NOTIFICATION_TITLE_BYTES),
        text: Some("\"".repeat(NOTIFICATION_TEXT_BYTES)),
        created: u64::MAX,
        expires: u64::MAX,
    };
    let json = serde_json::to_vec(&largest).unwrap();
    assert!(json.len() < NOTIFICATION_PADDED_BYTES, "{}", json.len());
}

/// The fixed vector of a sealed notification. This crate has no cryptography,
/// so what is checked here is everything about it but the seal.
#[test]
fn the_notification_vector_has_the_form_the_design_gives() {
    let vector: Value = serde_json::from_str(include_str!("notification-vector.json")).unwrap();
    let hex = |name: &str| -> Vec<u8> {
        let text = vector[name].as_str().unwrap();
        (0..text.len())
            .step_by(2)
            .map(|at| u8::from_str_radix(&text[at..at + 2], 16).unwrap())
            .collect()
    };
    let lp = |bytes: &[u8]| {
        let length = u32::try_from(bytes.len()).unwrap().to_be_bytes();
        [&length[..], bytes].concat()
    };
    let epoch = u32::try_from(vector["epoch"].as_u64().unwrap())
        .unwrap()
        .to_be_bytes();

    let json = hex("content");
    let sealed: NotificationContent = serde_json::from_slice(&json).unwrap();
    assert_eq!(
        sealed,
        NotificationContent {
            host: id(0xd1),
            ..content()
        }
    );
    assert_eq!(serde_json::to_vec(&sealed).unwrap(), json, "field order");
    assert_eq!(hex("host"), [0xd1; 16]);

    let mut padded = [&json[..], &[0x80]].concat();
    padded.resize(NOTIFICATION_PADDED_BYTES, 0);
    assert_eq!(hex("padded"), padded);

    let envelope = hex("envelope");
    assert_eq!(envelope.len(), NOTIFICATION_ENVELOPE_BYTES);
    assert!(envelope.starts_with(&[&[1], &epoch[..], &hex("nonce")].concat()));
    assert_eq!(
        hex("associated_data"),
        [
            vec![1],
            lp(b"chord notification v1"),
            lp(&hex("account")),
            lp(&hex("event")),
            lp(&hex("host")),
            epoch.to_vec(),
        ]
        .concat()
    );
}

/// `Account` as the wire crate 0.4.0 has it.
#[derive(Debug, PartialEq, serde::Serialize, serde::Deserialize)]
struct Account040 {
    id: Id,
    created: u64,
    terms_version: String,
    terms_accepted: u64,
    #[serde(default)]
    usage: Usage,
    #[serde(default)]
    limits: Limits,
    #[serde(default)]
    settings: AccountSettings,
    #[serde(default)]
    feed: u64,
}

#[test]
fn a_chord_and_a_service_from_before_notifications() {
    let older = Account040 {
        id: id(1),
        created: 1,
        terms_version: "2026-11".into(),
        terms_accepted: 1,
        usage: Usage::default(),
        limits: Limits::default(),
        settings: AccountSettings::default(),
        feed: 7,
    };

    // A newer Chord finds no notifications in an older service's account.
    let json = serde_json::to_string(&older).unwrap();
    let mut account: Account = serde_json::from_str(&json).unwrap();
    assert_eq!(account.notifications, None);
    // Until there are any, a newer service answers as the older one does.
    assert_eq!(serde_json::to_string(&account).unwrap(), json);

    // An older Chord reads a newer service's account without them.
    account.notifications = Some(capability());
    let json = serde_json::to_string(&account).unwrap();
    assert!(json.ends_with(&format!(r#","notifications":{CAPABILITY_JSON}}}"#)));
    reads(&json, &older);

    // What an older service answers on the endpoints it does not have.
    let absent: ErrorBody =
        serde_json::from_str(r#"{"error":"not_found","message":"There is no such endpoint."}"#)
            .unwrap();
    assert_eq!(absent.error, ErrorCode::NotFound);

    // An older service takes the record of a phone's choices as any other.
    assert!(is_valid_kind("notifications"));
    assert!(is_valid_record_id(DEVICE));
}

#[test]
fn a_newer_version_s_notifications_are_read_for_what_is_known() {
    assert_eq!(
        serde_json::from_str::<NotificationsCapability>(
            r#"{"state":"waking_up","senders":[{"provider":"other","environment":"staging"}]}"#
        )
        .unwrap(),
        NotificationsCapability {
            state: NotificationsState::Unknown,
            senders: vec![PushSender {
                provider: PushProvider::Unknown,
                environment: PushEnvironment::Unknown,
                address_versions: vec![],
            }],
        }
    );
    assert_eq!(
        serde_json::from_str::<NotificationState>(r#""snoozed""#).unwrap(),
        NotificationState::Unknown
    );
    assert_eq!(
        serde_json::from_str::<NotificationKind>(r#""reminder""#).unwrap(),
        NotificationKind::Unknown
    );
    // A later version of the content may share no field but its version.
    let later = r#"{"version":2,"about":{"session":7}}"#;
    assert_eq!(
        serde_json::from_str::<NotificationContentVersion>(later).unwrap(),
        NotificationContentVersion { version: 2 }
    );
    assert!(serde_json::from_str::<NotificationContent>(later).is_err());
}

fn deposit() -> DepositMessage {
    DepositMessage {
        account_id: id(1),
        id: id(9),
        from: id(3),
        to: id(2),
        written: 1_764_316_800,
        sealed: bytes("body"),
        parts: vec![],
        part_sizes: vec![],
        signature: signature(),
    }
}

const MESSAGE: &str = "CQkJCQkJCQkJCQkJCQkJCQ";
/// 32 bytes of 10.
const PART: &str = SEALED_KEY;

fn message(state: MessageState) -> Message {
    Message {
        id: id(9),
        from: id(3),
        to: id(2),
        state,
        written: 1_764_316_800,
        created: 1_764_316_805,
        expires: 1_766_908_805,
        take_back: false,
        sealed: None,
        signature: None,
        parts: vec![],
        part_sizes: vec![],
        uploads: vec![],
        reason: None,
    }
}

fn message_json(state: &str, rest: &str) -> String {
    format!(
        r#"{{"id":"{MESSAGE}","from":"{OTHER}","to":"{DEVICE}","state":"{state}","written":1764316800,"created":1764316805,"expires":1766908805{rest}}}"#
    )
}

#[test]
fn messages() {
    let deposit_json = |parts: &str| {
        format!(
            r#"{{"account_id":"{ACCOUNT}","id":"{MESSAGE}","from":"{OTHER}","to":"{DEVICE}","written":1764316800,"sealed":"Ym9keQ"{parts},"signature":{}}}"#,
            signature_json()
        )
    };
    pin(&deposit(), &deposit_json(""));
    pin(
        &DepositMessage {
            parts: vec![Fixed([10; 32])],
            part_sizes: vec![1_069],
            ..deposit()
        },
        &deposit_json(&format!(r#","parts":["{PART}"],"part_sizes":[1069]"#)),
    );
    pin(
        &TakeBackMessage {
            account_id: id(1),
            from: id(3),
            to: id(2),
            written: 1_764_316_800,
            signature: signature(),
        },
        &format!(
            r#"{{"account_id":"{ACCOUNT}","from":"{OTHER}","to":"{DEVICE}","written":1764316800,"signature":{}}}"#,
            signature_json()
        ),
    );
    pin(
        &ClaimMessage {
            from: id(3),
            written: 1_764_316_800,
            parts_read: false,
        },
        &format!(r#"{{"from":"{OTHER}","written":1764316800}}"#),
    );
    pin(
        &ClaimMessage {
            from: id(3),
            written: 1_764_316_800,
            parts_read: true,
        },
        &format!(r#"{{"from":"{OTHER}","written":1764316800,"parts_read":true}}"#),
    );
    pin(
        &RefuseMessage {
            reason: bytes("body"),
        },
        r#"{"reason":"Ym9keQ"}"#,
    );

    for (state, name) in [
        (MessageState::Arriving, "arriving"),
        (MessageState::Waiting, "waiting"),
        (MessageState::Taken, "taken"),
        (MessageState::TakenBack, "taken_back"),
        (MessageState::Refused, "refused"),
        (MessageState::Expired, "expired"),
    ] {
        pin(&message(state), &message_json(name, ""));
    }
    let waiting = Message {
        sealed: Some(bytes("body")),
        signature: Some(signature()),
        ..message(MessageState::Waiting)
    };
    let waiting_json = message_json(
        "waiting",
        &format!(r#","sealed":"Ym9keQ","signature":{}"#, signature_json()),
    );
    pin(&waiting, &waiting_json);
    pin(
        &Message {
            take_back: true,
            ..message(MessageState::Taken)
        },
        &message_json("taken", r#","take_back":true"#),
    );
    pin(
        &Message {
            reason: Some(bytes("body")),
            ..message(MessageState::Refused)
        },
        &message_json("refused", r#","reason":"Ym9keQ""#),
    );
    pin(
        &Message {
            parts: vec![Fixed([10; 32])],
            part_sizes: vec![1_069],
            ..waiting.clone()
        },
        &message_json(
            "waiting",
            &format!(
                r#","sealed":"Ym9keQ","signature":{},"parts":["{PART}"],"part_sizes":[1069]"#,
                signature_json()
            ),
        ),
    );
    pin(
        &Message {
            uploads: vec![PartUpload {
                part: 2,
                upload: Upload {
                    url: "https://objects.example/m".into(),
                    headers: BTreeMap::from([("content-length".into(), "1069".into())]),
                    expires: 1_764_317_700,
                },
            }],
            ..message(MessageState::Arriving)
        },
        &message_json(
            "arriving",
            r#","uploads":[{"part":2,"upload":{"url":"https://objects.example/m","headers":{"content-length":"1069"},"expires":1764317700}}]"#,
        ),
    );
    pin(
        &MessagePage {
            messages: vec![waiting],
            next: Some(id(9)),
        },
        &format!(r#"{{"messages":[{waiting_json}],"next":"{MESSAGE}"}}"#),
    );
    pin(&MessagePage::default(), r#"{"messages":[]}"#);
    reads("{}", &MessagePage::default());
    assert_eq!(MESSAGE_SECONDS, 259_200);
    assert_eq!(MESSAGE_RECORD_SECONDS, 2_592_000);
    assert_eq!(MESSAGE_PARTS, 24);
    assert_eq!(MESSAGE_PART_BYTES, 921_600);
    assert_eq!(MESSAGE_PART_CONTENT_BYTES, 917_503);
    assert_eq!(MESSAGE_BYTES, 16_777_216);
}

#[test]
fn a_message_s_signed_bytes_follow_the_design() {
    let lp = |bytes: &[u8]| {
        let length = u32::try_from(bytes.len()).unwrap().to_be_bytes();
        [&length[..], bytes].concat()
    };
    let ids = [lp(&[1; 16]), lp(&[9; 16]), lp(&[3; 16]), lp(&[2; 16])].concat();
    let written = 1_764_316_800_u64.to_be_bytes();
    let envelope = Fixed([0xee; 32]);
    let plain = [
        &lp(b"chord message sent v1"),
        &ids[..],
        &written,
        &[0xee; 32],
        &0_u32.to_be_bytes(),
    ]
    .concat();
    assert_eq!(deposit().signing_bytes(&envelope), plain);
    assert_eq!(
        message(MessageState::Waiting).signing_bytes(&id(1), &envelope),
        plain
    );
    let with_parts = DepositMessage {
        parts: vec![Fixed([10; 32]), Fixed([11; 32])],
        part_sizes: vec![921_600, 1_069],
        ..deposit()
    };
    let expected = [
        &lp(b"chord message sent v2"),
        &ids[..],
        &written,
        &[0xee; 32],
        &2_u32.to_be_bytes(),
        &[10; 32],
        &[11; 32],
        &921_600_u64.to_be_bytes(),
        &1_069_u64.to_be_bytes(),
    ]
    .concat();
    assert_eq!(with_parts.signing_bytes(&envelope), expected);
    // The computer builds the same bytes from what it collected.
    let collected = Message {
        parts: with_parts.parts.clone(),
        part_sizes: with_parts.part_sizes.clone(),
        ..message(MessageState::Waiting)
    };
    assert_eq!(collected.signing_bytes(&id(1), &envelope), expected);

    let take_back = TakeBackMessage {
        account_id: id(1),
        from: id(3),
        to: id(2),
        written: 1_764_316_800,
        signature: signature(),
    };
    assert_eq!(
        take_back.signing_bytes(&id(9)),
        [&lp(b"chord message taken back v1"), &ids[..], &written].concat()
    );
}

#[test]
fn message_content() {
    let content = MessageContent {
        version: MESSAGE_CONTENT_VERSION,
        kind: MessageKind::Message,
        session: "5d7c1f0e-session".into(),
        text: "Run the tests".into(),
        at: "2027-01-15T09:00:00+01:00".into(),
        after: Some(id(3)),
        answer: None,
        images: vec![],
    };
    let first = r#"{"version":1,"kind":"message","session":"5d7c1f0e-session","text":"Run the tests","at":"2027-01-15T09:00:00+01:00"}"#;
    pin(
        &content,
        &first.replace(r#"+01:00"}"#, &format!(r#"+01:00","after":"{OTHER}"}}"#)),
    );
    pin(
        &MessageContent {
            after: None,
            ..content.clone()
        },
        first,
    );
    pin(&MessageContentVersion { version: 1 }, r#"{"version":1}"#);
    pin(&MessageKind::Answer, r#""answer""#);
    assert_eq!(
        format!("{content:?}"),
        "MessageContent { version: 1, .. }",
        "nothing of the content is printed"
    );

    for (reason, name) in [
        (RefusalReason::SessionGone, "session_gone"),
        (RefusalReason::SessionMoved, "session_moved"),
        (RefusalReason::RequestOver, "request_over"),
        (RefusalReason::Unreadable, "unreadable"),
    ] {
        let refusal = RefusalContent {
            version: 1,
            reason,
            moved_to: None,
        };
        pin(&refusal, &format!(r#"{{"version":1,"reason":"{name}"}}"#));
        assert_eq!(format!("{refusal:?}"), "RefusalContent { version: 1, .. }");
        // The machine a session went to belongs to one reason alone.
        let moved_to = format!(r#"{{"version":1,"reason":"{name}","moved_to":"{OTHER}"}}"#);
        if reason != RefusalReason::SessionMoved {
            reads(&moved_to, &refusal);
        }
    }
    let moved = RefusalContent {
        version: 1,
        reason: RefusalReason::SessionMoved,
        moved_to: Some(id(3)),
    };
    let json = format!(r#"{{"version":1,"reason":"session_moved","moved_to":"{OTHER}"}}"#);
    pin(&moved, &json);
    assert_eq!(format!("{moved:?}"), "RefusalContent { version: 1, .. }");
}

fn images_content() -> MessageContent {
    MessageContent {
        version: MESSAGE_IMAGES_VERSION,
        kind: MessageKind::Message,
        session: "5d7c1f0e-session".into(),
        text: "What is wrong here?".into(),
        at: "2027-01-15T09:00:00+01:00".into(),
        after: None,
        answer: None,
        images: vec![MessageImage {
            media_type: "image/png".into(),
            size: 50,
            parts: 2,
        }],
    }
}

const IMAGES_JSON: &str = r#"{"version":2,"kind":"message","session":"5d7c1f0e-session","text":"What is wrong here?","at":"2027-01-15T09:00:00+01:00","images":[{"media_type":"image/png","size":50,"parts":2}]}"#;

#[test]
fn a_message_s_images() {
    let content = images_content();
    pin(&content, IMAGES_JSON);
    assert_eq!(format!("{content:?}"), "MessageContent { version: 2, .. }");
    assert_eq!(format!("{:?}", content.images[0]), "MessageImage { .. }");

    // Images whose reader would lose them, or that no message has.
    for (from, to) in [
        (r#""version":2"#, r#""version":1"#),
        (r#""parts":2"#, r#""parts":0"#),
        (r#""kind":"message""#, r#""kind":"poke""#),
    ] {
        assert!(IMAGES_JSON.contains(from));
        let json = IMAGES_JSON.replace(from, to);
        assert!(
            serde_json::from_str::<MessageContent>(&json).is_err(),
            "{json}"
        );
    }
    let answer = answer_json(r#","choice":"allow""#).replace(
        r#""version":1"#,
        r#""version":2,"images":[{"media_type":"image/png","size":50,"parts":2}]"#,
    );
    assert!(serde_json::from_str::<MessageContent>(&answer).is_err());
}

/// A content of kind `answer`, given `given`.
fn answer_content(given: AnswerGiven) -> MessageContent {
    MessageContent {
        version: MESSAGE_CONTENT_VERSION,
        kind: MessageKind::Answer,
        session: "5d7c1f0e-session".into(),
        text: String::new(),
        at: "2027-01-15T09:00:00+01:00".into(),
        after: None,
        answer: Some(MessageAnswer {
            request: "req-7".into(),
            run: "run-3".into(),
            instance: "instance-1".into(),
            asked: "mark-2".into(),
            given,
        }),
        images: vec![],
    }
}

/// The JSON of [`answer_content`], with `given` as the fields that say what
/// the person gave.
fn answer_json(given: &str) -> String {
    format!(
        r#"{{"version":1,"kind":"answer","session":"5d7c1f0e-session","text":"","at":"2027-01-15T09:00:00+01:00","answer":{{"request":"req-7","run":"run-3","instance":"instance-1","asked":"mark-2"{given}}}}}"#
    )
}

fn permission(choice: PermissionChoice, message: Option<&str>) -> AnswerGiven {
    AnswerGiven::Permission {
        choice,
        message: message.map(Into::into),
    }
}

#[test]
fn an_answer_s_content() {
    for (choice, name) in [
        (PermissionChoice::Allow, "allow"),
        (PermissionChoice::AllowSession, "allowSession"),
        (PermissionChoice::AllowAlways, "allowAlways"),
        (PermissionChoice::Deny, "deny"),
        (PermissionChoice::Cancel, "cancel"),
    ] {
        pin(
            &answer_content(permission(choice, None)),
            &answer_json(&format!(r#","choice":"{name}""#)),
        );
        pin(
            &answer_content(permission(choice, Some("Not on main"))),
            &answer_json(&format!(r#","choice":"{name}","message":"Not on main""#)),
        );
    }
    for (answers, json) in [
        (
            Some(vec![vec!["Blue".into(), "Green".into()], vec![]]),
            r#","answers":[["Blue","Green"],[]]"#,
        ),
        (None, r#","answers":null"#),
    ] {
        pin(
            &answer_content(AnswerGiven::Question { answers }),
            &answer_json(json),
        );
    }

    let content = answer_content(permission(PermissionChoice::Deny, Some("Not on main")));
    assert_eq!(format!("{content:?}"), "MessageContent { version: 1, .. }");
    let answer = content.answer.unwrap();
    assert_eq!(format!("{answer:?}"), "MessageAnswer { .. }");
    assert_eq!(format!("{:?}", answer.given), "AnswerGiven { .. }");
}

#[test]
fn an_answer_that_is_not_one_is_unreadable() {
    let unreadable = |json: &str| {
        serde_json::from_str::<Value>(json).expect("it is JSON");
        assert!(
            serde_json::from_str::<MessageContent>(json).is_err(),
            "{json}"
        );
    };
    for given in [
        // Neither, which is not the `null` that declines.
        "",
        r#","message":"Not on main""#,
        // Both.
        r#","choice":"allow","answers":[["Blue"]]"#,
        r#","choice":"allow","answers":null"#,
        r#","message":"Not on main","answers":null"#,
        // A choice that is not known, and none.
        r#","choice":"allowForever""#,
        r#","choice":"Allow""#,
        r#","choice":"unknown""#,
        r#","choice":"""#,
        r#","choice":null"#,
        r#","choice":null,"answers":null"#,
        r#","choice":"deny","choice":"allow""#,
        // Replies that are not one list for each part.
        r#","answers":["Blue"]"#,
        r#","answers":[null]"#,
    ] {
        unreadable(&answer_json(given));
    }

    let whole = answer_json(r#","choice":"allow""#);
    assert!(serde_json::from_str::<MessageContent>(&whole).is_ok());
    // Each of the marks that say which request it is.
    for mark in [
        r#""request":"req-7","#,
        r#""run":"run-3","#,
        r#""instance":"instance-1","#,
        r#","asked":"mark-2""#,
    ] {
        assert!(whole.contains(mark));
        unreadable(&whole.replace(mark, ""));
    }

    // A kind and a body that do not belong together.
    unreadable(&whole.replace(r#""text":"""#, r#""text":"Yes""#));
    unreadable(&whole.replace(r#""kind":"answer""#, r#""kind":"message""#));
    unreadable(&whole.replace(r#""kind":"answer""#, r#""kind":"poke""#));
    let bare =
        r#"{"version":1,"kind":"answer","session":"s","text":"","at":"2027-01-15T09:00:00+01:00"}"#;
    unreadable(bare);
    unreadable(&bare.replace(r#""text":"""#, r#""text":"Yes""#));
    unreadable(&bare.replace(r#"+01:00""#, r#"+01:00","answer":null"#));
}

#[test]
fn the_message_vector_has_the_form_the_design_gives() {
    let vector: Value = serde_json::from_str(include_str!("message-vector.json")).unwrap();
    let hex = |value: &Value| -> Vec<u8> {
        let text = value.as_str().unwrap();
        (0..text.len())
            .step_by(2)
            .map(|at| u8::from_str_radix(&text[at..at + 2], 16).unwrap())
            .collect()
    };
    let lp = |bytes: &[u8]| {
        let length = u32::try_from(bytes.len()).unwrap().to_be_bytes();
        [&length[..], bytes].concat()
    };
    let epoch = u32::try_from(vector["epoch"].as_u64().unwrap())
        .unwrap()
        .to_be_bytes();
    let bound = |names: &[&str]| -> Vec<u8> {
        names
            .iter()
            .flat_map(|name| lp(&hex(&vector[*name])))
            .collect()
    };
    let checks = |entry: &Value, info: &str, bound: Vec<u8>, padded_len: usize| {
        assert_eq!(entry["info"], info);
        let mut padded = [&hex(&entry["content"])[..], &[0x80]].concat();
        padded.resize(padded_len, 0);
        assert_eq!(hex(&entry["padded"]), padded);
        let associated = [vec![1], lp(info.as_bytes()), bound, epoch.to_vec()].concat();
        assert_eq!(hex(&entry["associated_data"]), associated);
        let envelope = hex(&entry["envelope"]);
        assert_eq!(envelope.len(), 1 + 4 + 24 + padded_len + 16);
        assert!(envelope.starts_with(&[&[1], &epoch[..], &hex(&entry["nonce"])].concat()));
    };

    let sealed = &vector["message"];
    // 166 bytes of JSON and the byte that ends them, at the Padmé length.
    checks(
        sealed,
        "chord message v1",
        bound(&["account", "id", "from", "to"]),
        176,
    );
    let content: MessageContent = serde_json::from_slice(&hex(&sealed["content"])).unwrap();
    assert_eq!(
        serde_json::to_vec(&content).unwrap(),
        hex(&sealed["content"]),
        "field order"
    );
    assert_eq!(content.after, Some(id(0xe0)));

    for (name, given, padded_len) in [
        (
            "answer_permission",
            permission(PermissionChoice::Deny, Some("Not on main")),
            240,
        ),
        (
            "answer_question",
            AnswerGiven::Question {
                answers: Some(vec![vec!["Blue".into(), "Green".into()], vec![]]),
            },
            224,
        ),
        (
            "answer_declined",
            AnswerGiven::Question { answers: None },
            208,
        ),
    ] {
        let answer = &vector[name];
        checks(
            answer,
            "chord message v1",
            bound(&["account", "id", "from", "to"]),
            padded_len,
        );
        let content = answer_content(given);
        let json = hex(&answer["content"]);
        assert_eq!(
            serde_json::from_slice::<MessageContent>(&json).unwrap(),
            content
        );
        assert_eq!(serde_json::to_vec(&content).unwrap(), json, "field order");
    }

    let images = &vector["message_images"];
    checks(
        images,
        "chord message v1",
        bound(&["account", "id", "from", "to"]),
        192,
    );
    let json = hex(&images["content"]);
    assert_eq!(String::from_utf8(json.clone()).unwrap(), IMAGES_JSON);
    assert_eq!(
        serde_json::from_slice::<MessageContent>(&json).unwrap(),
        images_content()
    );
    // Its image is cut into two parts, each bound to its number.
    let parts = [(1_u32, "part_1", 44), (2, "part_2", 12)].map(|(number, name, padded_len)| {
        let part = &vector[name];
        checks(
            part,
            "chord message part v1",
            [
                bound(&["account", "id", "from", "to"]),
                number.to_be_bytes().to_vec(),
            ]
            .concat(),
            padded_len,
        );
        part
    });
    let image: Vec<u8> = parts
        .iter()
        .flat_map(|part| hex(&part["content"]))
        .collect();
    assert_eq!(image.len() as u64, images_content().images[0].size);

    // The size of the envelope does not tell the reasons apart.
    for (name, reason, moved_to) in [
        ("refusal", RefusalReason::SessionGone, None),
        ("refusal_moved", RefusalReason::SessionMoved, Some(id(0x51))),
        ("refusal_over", RefusalReason::RequestOver, None),
    ] {
        let refusal = &vector[name];
        checks(
            refusal,
            "chord message refused v1",
            bound(&["account", "id", "to"]),
            REFUSAL_PADDED_BYTES,
        );
        assert_eq!(hex(&refusal["envelope"]).len(), REFUSAL_ENVELOPE_BYTES);
        let content = RefusalContent {
            version: 1,
            reason,
            moved_to,
        };
        let json = hex(&refusal["content"]);
        assert_eq!(
            serde_json::from_slice::<RefusalContent>(&json).unwrap(),
            content
        );
        assert_eq!(serde_json::to_vec(&content).unwrap(), json, "field order");
    }

    // The deposit is of that envelope, and its signed bytes are the ones
    // the vector gives.
    let deposit: DepositMessage =
        serde_json::from_value(vector["deposit"]["request"].clone()).unwrap();
    assert_eq!(deposit.sealed.0, hex(&sealed["envelope"]));
    let hash: [u8; 32] = hex(&sealed["envelope_sha256"]).try_into().unwrap();
    assert_eq!(
        deposit.signing_bytes(&Fixed(hash)),
        hex(&vector["deposit"]["signing_bytes"])
    );
    let with_parts: DepositMessage =
        serde_json::from_value(vector["deposit_with_parts"]["request"].clone()).unwrap();
    assert_eq!(with_parts.sealed.0, hex(&images["envelope"]));
    let hash = |entry: &Value| Fixed(hex(&entry["envelope_sha256"]).try_into().unwrap());
    assert_eq!(with_parts.parts, parts.map(hash));
    assert_eq!(
        with_parts.part_sizes,
        parts.map(|part| hex(&part["envelope"]).len() as u64)
    );
    assert_eq!(
        with_parts.signing_bytes(&hash(images)),
        hex(&vector["deposit_with_parts"]["signing_bytes"])
    );
    let take_back: TakeBackMessage =
        serde_json::from_value(vector["take_back"]["request"].clone()).unwrap();
    assert_eq!(
        take_back.signing_bytes(&deposit.id),
        hex(&vector["take_back"]["signing_bytes"])
    );
}

#[test]
fn a_chord_and_a_service_from_before_messages() {
    let older = format!(
        r#"{{"id":"{ACCOUNT}","created":1,"terms_version":"2026-11","terms_accepted":1,"usage":{},"limits":{},"settings":{},"feed":7}}"#,
        serde_json::to_string(&Usage::default()).unwrap(),
        serde_json::to_string(&Limits::default()).unwrap(),
        serde_json::to_string(&AccountSettings::default()).unwrap(),
    );
    let mut account: Account = serde_json::from_str(&older).unwrap();
    assert_eq!(account.messages, None);
    assert_eq!(serde_json::to_string(&account).unwrap(), older);

    for (state, name) in [
        (MessagesState::On, "on"),
        (MessagesState::Paused, "paused"),
        (MessagesState::Off, "off"),
    ] {
        account.messages = Some(MessagesCapability {
            state,
            parts: false,
        });
        let json = serde_json::to_string(&account).unwrap();
        assert!(json.ends_with(&format!(r#","messages":{{"state":"{name}"}}}}"#)));
        // An older Chord reads the account without them.
        assert!(serde_json::from_str::<Account040>(&json).is_ok());
        reads(&json, &account);
    }
    pin(
        &MessagesCapability {
            state: MessagesState::On,
            parts: true,
        },
        r#"{"state":"on","parts":true}"#,
    );
}

/// `RefusalContent` as the wire crate 0.7.0 has it.
#[derive(Debug, PartialEq, serde::Deserialize)]
struct RefusalContent070 {
    version: u32,
    reason: RefusalReason070,
}

#[derive(Debug, PartialEq, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
enum RefusalReason070 {
    SessionGone,
    Unreadable,
    #[serde(other)]
    Unknown,
}

#[test]
fn a_phone_from_before_session_moved_reads_an_unknown_reason() {
    let refusal = RefusalContent {
        version: 1,
        reason: RefusalReason::SessionMoved,
        moved_to: Some(id(3)),
    };
    let older = RefusalContent070 {
        version: 1,
        reason: RefusalReason070::Unknown,
    };
    reads(&serde_json::to_string(&refusal).unwrap(), &older);
}

/// `MessageContent` as the wire crate 0.9.0 has it. Its `MessageKind` is
/// the one of today.
#[derive(Debug, PartialEq, serde::Serialize, serde::Deserialize)]
struct MessageContent090 {
    version: u32,
    kind: MessageKind,
    session: String,
    text: String,
    at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    after: Option<Id>,
}

/// `RefusalContent` as the wire crate 0.9.0 has it. It reads
/// `moved_to` for `session_moved` alone.
#[derive(Debug, PartialEq, serde::Serialize, serde::Deserialize)]
struct RefusalContent090 {
    version: u32,
    reason: RefusalReason090,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    moved_to: Option<Id>,
}

#[derive(Debug, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
enum RefusalReason090 {
    SessionGone,
    SessionMoved,
    Unreadable,
    #[serde(other)]
    Unknown,
}

#[test]
fn messages_between_a_chord_from_before_answers_and_this_one() {
    let content090 = |kind, text: &str, after| MessageContent090 {
        version: 1,
        kind,
        session: "5d7c1f0e-session".into(),
        text: text.into(),
        at: "2027-01-15T09:00:00+01:00".into(),
        after,
    };
    // Words are the same bytes in both, so each reads the other's.
    for after in [None, Some(id(3))] {
        let older = content090(MessageKind::Message, "Run the tests", after);
        let newer = MessageContent {
            version: MESSAGE_CONTENT_VERSION,
            kind: MessageKind::Message,
            session: older.session.clone(),
            text: older.text.clone(),
            at: older.at.clone(),
            after,
            answer: None,
            images: vec![],
        };
        let json = serde_json::to_string(&older).unwrap();
        assert_eq!(serde_json::to_string(&newer).unwrap(), json);
        reads(&json, &newer);
        reads(&json, &older);
    }
    // The older type can hold an answer only without what it answers.
    let bare = serde_json::to_string(&content090(MessageKind::Answer, "Yes", None)).unwrap();
    assert!(serde_json::from_str::<MessageContent>(&bare).is_err());

    // An older reader finds an answer of the version it knows, with no
    // words that could go to the agent.
    for given in [
        permission(PermissionChoice::Allow, Some("Go on")),
        AnswerGiven::Question { answers: None },
    ] {
        reads(
            &serde_json::to_string(&answer_content(given)).unwrap(),
            &content090(MessageKind::Answer, "", None),
        );
    }

    for (older, newer, moved_to) in [
        (
            RefusalReason090::SessionGone,
            RefusalReason::SessionGone,
            None,
        ),
        (
            RefusalReason090::SessionMoved,
            RefusalReason::SessionMoved,
            Some(id(3)),
        ),
        (
            RefusalReason090::Unreadable,
            RefusalReason::Unreadable,
            None,
        ),
    ] {
        let older = RefusalContent090 {
            version: 1,
            reason: older,
            moved_to,
        };
        let newer = RefusalContent {
            version: 1,
            reason: newer,
            moved_to,
        };
        let json = serde_json::to_string(&older).unwrap();
        assert_eq!(serde_json::to_string(&newer).unwrap(), json);
        reads(&json, &newer);
        reads(&json, &older);
    }
    let over = RefusalContent {
        version: 1,
        reason: RefusalReason::RequestOver,
        moved_to: None,
    };
    reads(
        &serde_json::to_string(&over).unwrap(),
        &RefusalContent090 {
            version: 1,
            reason: RefusalReason090::Unknown,
            moved_to: None,
        },
    );
}

/// `DepositMessage` as the wire crate 0.11.0 has it.
#[derive(Debug, PartialEq, serde::Serialize, serde::Deserialize)]
struct DepositMessage0110 {
    account_id: Id,
    id: Id,
    from: Id,
    to: Id,
    written: u64,
    sealed: Bytes,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    parts: Vec<Sha256>,
    signature: HybridSignature,
}

/// `Message` as the wire crate 0.11.0 has it.
#[derive(Debug, PartialEq, serde::Serialize, serde::Deserialize)]
struct Message0110 {
    id: Id,
    from: Id,
    to: Id,
    state: MessageState,
    written: u64,
    created: u64,
    expires: u64,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    take_back: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    sealed: Option<Bytes>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    signature: Option<HybridSignature>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    parts: Vec<Sha256>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    reason: Option<Bytes>,
}

/// `ClaimMessage` as the wire crate 0.11.0 has it.
#[derive(Debug, PartialEq, serde::Serialize, serde::Deserialize)]
struct ClaimMessage0110 {
    from: Id,
    written: u64,
}

/// `MessagesCapability` as the wire crate 0.11.0 has it.
#[derive(Debug, PartialEq, serde::Serialize, serde::Deserialize)]
struct MessagesCapability0110 {
    state: MessagesState,
}

#[test]
fn a_chord_or_a_service_from_before_parts_and_this_one() {
    // A phone's deposit without parts is the same bytes in both.
    let older = DepositMessage0110 {
        account_id: id(1),
        id: id(9),
        from: id(3),
        to: id(2),
        written: 1_764_316_800,
        sealed: bytes("body"),
        parts: vec![],
        signature: signature(),
    };
    let json = serde_json::to_string(&older).unwrap();
    assert_eq!(serde_json::to_string(&deposit()).unwrap(), json);
    reads(&json, &deposit());

    // A service from before parts reads the hashes and not the sizes, and
    // refuses the deposit for having any.
    let with_parts = DepositMessage {
        parts: vec![Fixed([10; 32])],
        part_sizes: vec![1_069],
        ..deposit()
    };
    reads(
        &serde_json::to_string(&with_parts).unwrap(),
        &DepositMessage0110 {
            parts: vec![Fixed([10; 32])],
            ..older
        },
    );

    // A computer from before parts that is given a message with them reads
    // it, and builds other bytes than the phone signed.
    let waiting = Message {
        sealed: Some(bytes("body")),
        signature: Some(signature()),
        parts: with_parts.parts.clone(),
        part_sizes: with_parts.part_sizes.clone(),
        ..message(MessageState::Waiting)
    };
    let seen: Message0110 =
        serde_json::from_str(&serde_json::to_string(&waiting).unwrap()).unwrap();
    assert_eq!(seen.parts, waiting.parts);
    let without_sizes = Message {
        part_sizes: vec![],
        ..waiting.clone()
    };
    let envelope = Fixed([0xee; 32]);
    assert_ne!(
        without_sizes.signing_bytes(&id(1), &envelope),
        waiting.signing_bytes(&id(1), &envelope)
    );
    // It finds a content version it does not know.
    reads(IMAGES_JSON, &MessageContentVersion { version: 2 });
    assert_ne!(MESSAGE_IMAGES_VERSION, MESSAGE_CONTENT_VERSION);

    // Its claim does not say that it has the parts.
    let claim = ClaimMessage0110 {
        from: id(3),
        written: 1_764_316_800,
    };
    reads(
        &serde_json::to_string(&claim).unwrap(),
        &ClaimMessage {
            from: id(3),
            written: 1_764_316_800,
            parts_read: false,
        },
    );

    // A phone from before parts reads where its messages stand.
    let arriving = Message {
        uploads: vec![PartUpload {
            part: 1,
            upload: Upload {
                url: "https://objects.example/m".into(),
                headers: BTreeMap::new(),
                expires: 1_764_317_700,
            },
        }],
        ..message(MessageState::Arriving)
    };
    let seen: Message0110 =
        serde_json::from_str(&serde_json::to_string(&arriving).unwrap()).unwrap();
    assert_eq!(seen.state, MessageState::Arriving);

    // A service from before parts says nothing of them, and a phone from
    // before them passes over that this one takes them.
    reads(
        r#"{"state":"on"}"#,
        &MessagesCapability {
            state: MessagesState::On,
            parts: false,
        },
    );
    reads(
        r#"{"state":"on","parts":true}"#,
        &MessagesCapability0110 {
            state: MessagesState::On,
        },
    );
}

#[test]
fn a_newer_version_s_messages_are_read_for_what_is_known() {
    assert_eq!(
        serde_json::from_str::<MessagesCapability>(r#"{"state":"draining"}"#).unwrap(),
        MessagesCapability {
            state: MessagesState::Unknown,
            parts: false,
        }
    );
    assert_eq!(
        serde_json::from_str::<MessageState>(r#""read""#).unwrap(),
        MessageState::Unknown
    );
    assert_eq!(
        serde_json::from_str::<MessageKind>(r#""poke""#).unwrap(),
        MessageKind::Unknown
    );
    assert_eq!(
        serde_json::from_str::<RefusalReason>(r#""tired""#).unwrap(),
        RefusalReason::Unknown
    );
    let later = r#"{"version":3,"about":{"session":7}}"#;
    assert_eq!(
        serde_json::from_str::<MessageContentVersion>(later).unwrap(),
        MessageContentVersion { version: 3 }
    );
    assert!(serde_json::from_str::<MessageContent>(later).is_err());
}

#[test]
fn wire_014_reads_rotations_and_device_lists_with_proofs() {
    #[derive(serde::Deserialize, Serialize)]
    struct OldStatement {
        account_id: Id,
        from_epoch: u32,
        to_epoch: u32,
        aspk: SigningPublicKey,
        created: u64,
        signature: HybridSignature,
    }

    #[derive(serde::Deserialize, Serialize)]
    struct OldList {
        #[serde(default)]
        devices: Vec<Device>,
        #[serde(default)]
        version: u64,
        #[serde(default)]
        removals: RemovalHead,
    }

    let signed = RotationStatement {
        device_proof: Some(RotationDeviceProof {
            device_id: id(2),
            signature: signature(),
        }),
        ..statement()
    };
    let old: OldStatement = serde_json::from_value(serde_json::to_value(signed).unwrap()).unwrap();
    assert_eq!(serde_json::to_string(&old).unwrap(), statement_json());
    let list = DeviceList {
        rotation_device_proof: Some(true),
        ..DeviceList::default()
    };
    let old: OldList = serde_json::from_value(serde_json::to_value(list).unwrap()).unwrap();
    assert_eq!(
        serde_json::to_value(old).unwrap(),
        serde_json::to_value(DeviceList::default()).unwrap()
    );
}

#[test]
fn rotation_sizes_with_device_proofs() {
    let signed = RotationStatement {
        device_proof: Some(RotationDeviceProof {
            device_id: id(2),
            signature: signature(),
        }),
        ..statement()
    };
    let request = RotateKeys {
        statement: signed.clone(),
        keyring: keyring(),
        certificates: (2..=25)
            .map(|n| DeviceCertificate {
                device_id: id(n),
                ..certificate()
            })
            .collect(),
        sealed: (3..=25)
            .map(|n| SealedKeyFor {
                device_id: id(n),
                key: sealed_key(),
            })
            .collect(),
        devices_version: 24,
    };
    assert!(serde_json::to_vec(&request).unwrap().len() < 1 << 20);
    // Each additional statement costs its JSON and one comma. The keyring
    // and the enclosing response also have to fit in the function's 6 MiB.
    let bytes = serde_json::to_vec(&signed).unwrap().len() + 1;
    assert!((11 * 1024..12 * 1024).contains(&bytes));
    assert!(500 * bytes < 6 << 20);
    assert!(540 * bytes > 6 << 20);
}
