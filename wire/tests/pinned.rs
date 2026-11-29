//! The serialized form of every type, pinned. A test here changes only in a
//! way the version before can still read.

use std::collections::BTreeMap;
use std::fmt::Debug;

use chord_account_wire::*;
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::Value;

const ACCOUNT: &str = "AQEBAQEBAQEBAQEBAQEBAQ";
const DEVICE: &str = "AgICAgICAgICAgICAgICAg";
const OTHER: &str = "AwMDAwMDAwMDAwMDAwMDAw";
const DSK: &str = "BAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQ";
const DXK: &str = "BQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQU";
const SIG: &str =
    "BgYGBgYGBgYGBgYGBgYGBgYGBgYGBgYGBgYGBgYGBgYGBgYGBgYGBgYGBgYGBgYGBgYGBgYGBgYGBgYGBgYGBg";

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

fn certificate() -> DeviceCertificate {
    DeviceCertificate {
        account_id: id(1),
        device_id: id(2),
        dsk: Fixed([4; 32]),
        dxk: Fixed([5; 32]),
        created: 1_764_316_800,
        signature: Fixed([6; 64]),
    }
}

fn certificate_json() -> String {
    format!(
        r#"{{"account_id":"{ACCOUNT}","device_id":"{DEVICE}","dsk":"{DSK}","dxk":"{DXK}","created":1764316800,"signature":"{SIG}"}}"#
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
        aspk: Fixed([4; 32]),
        created: 1_764_316_800,
        signature: Fixed([6; 64]),
    }
}

fn statement_json() -> String {
    format!(
        r#"{{"account_id":"{ACCOUNT}","from_epoch":1,"to_epoch":2,"aspk":"{DSK}","created":1764316800,"signature":"{SIG}"}}"#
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
        (ErrorCode::NotFound, "not_found", 404),
        (ErrorCode::NoKeys, "no_keys", 404),
        (ErrorCode::VersionConflict, "version_conflict", 409),
        (ErrorCode::KeysExist, "keys_exist", 409),
        (ErrorCode::SchemaNewer, "schema_newer", 409),
        (ErrorCode::PairingClosed, "pairing_closed", 409),
        (ErrorCode::DevicesChanged, "devices_changed", 409),
        (ErrorCode::CursorExpired, "cursor_expired", 410),
        (ErrorCode::TooLarge, "too_large", 413),
        (ErrorCode::QuotaExceeded, "quota_exceeded", 413),
        (ErrorCode::UpgradeRequired, "upgrade_required", 426),
        (ErrorCode::RateLimited, "rate_limited", 429),
        (ErrorCode::Internal, "internal", 500),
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
            aspk: Fixed([4; 32]),
            keyring: keyring(),
            rotations: vec![],
        },
        &format!(r#"{{"aspk":"{DSK}","keyring":{KEYRING_JSON}}}"#),
    );
    pin(
        &AccountKeys {
            aspk: Fixed([4; 32]),
            keyring: keyring(),
            rotations: vec![statement()],
        },
        &format!(
            r#"{{"aspk":"{DSK}","keyring":{KEYRING_JSON},"rotations":[{}]}}"#,
            statement_json()
        ),
    );
    pin(
        &CreateKeys {
            aspk: Fixed([4; 32]),
            keyring: keyring(),
            device: register(),
        },
        &format!(
            r#"{{"aspk":"{DSK}","keyring":{KEYRING_JSON},"device":{}}}"#,
            register_json()
        ),
    );
    pin(&statement(), &statement_json());
    pin(
        &RotateKeys {
            statement: statement(),
            keyring: keyring(),
            certificates: vec![certificate()],
            sealed: vec![SealedKeyFor {
                device_id: id(3),
                key: SealedAccountKey {
                    epoch: 2,
                    enc: bytes("wrapped"),
                    ciphertext: bytes("body"),
                },
            }],
            devices_version: 7,
        },
        &format!(
            r#"{{"statement":{},"keyring":{KEYRING_JSON},"certificates":[{}],"sealed":[{{"device_id":"{OTHER}","key":{{"epoch":2,"enc":"d3JhcHBlZA","ciphertext":"Ym9keQ"}}}}],"devices_version":7}}"#,
            statement_json(),
            certificate_json()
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
        },
        &format!(
            r#"{{"id":"{DEVICE}","certificate":{},"platform":"linux","chord_version":"1.0.0","label":"Ym9keQ","registered":1764316800,"last_seen":1764320400,"current":true}}"#,
            certificate_json()
        ),
    );
    pin(&DeviceList::default(), r#"{"devices":[],"version":0}"#);
    pin(&UpdateDevice::default(), "{}");
    pin(
        &UpdateDevice {
            chord_version: Some("1.1.0".into()),
            label: None,
        },
        r#"{"chord_version":"1.1.0"}"#,
    );
    for (platform, name) in [
        (Platform::Macos, "macos"),
        (Platform::Linux, "linux"),
        (Platform::Windows, "windows"),
    ] {
        pin(&platform, &format!("\"{name}\""));
    }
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
        &PutRecord {
            if_version: 0,
            schema: 1,
            body: bytes("body"),
        },
        r#"{"if_version":0,"schema":1,"body":"Ym9keQ"}"#,
    );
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
}

#[test]
fn pairings() {
    pin(
        &StartPairing {
            pairing_id: id(3),
            msg_a: bytes("body"),
            platform: Platform::Windows,
            chord_version: "1.0.0".into(),
        },
        &format!(
            r#"{{"pairing_id":"{OTHER}","msg_a":"Ym9keQ","platform":"windows","chord_version":"1.0.0"}}"#
        ),
    );
    pin(
        &AnswerPairing {
            msg_b: bytes("body"),
            sealed: bytes("wrapped"),
        },
        r#"{"msg_b":"Ym9keQ","sealed":"d3JhcHBlZA"}"#,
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
        created: 1_764_316_800,
        expires: 1_764_317_400,
        approver_device_id: None,
        msg_b: None,
        sealed: None,
    };
    let pending_json = format!(
        r#"{{"id":"{OTHER}","state":"pending","joiner_device_id":"{DEVICE}","platform":"macos","chord_version":"1.0.0","msg_a":"Ym9keQ","created":1764316800,"expires":1764317400}}"#
    );
    pin(&pending, &pending_json);
    pin(
        &Pairing {
            state: PairingState::Answered,
            approver_device_id: Some(id(1)),
            msg_b: Some(bytes("body")),
            sealed: Some(bytes("wrapped")),
            ..pending.clone()
        },
        &format!(
            r#"{{"id":"{OTHER}","state":"answered","joiner_device_id":"{DEVICE}","platform":"macos","chord_version":"1.0.0","msg_a":"Ym9keQ","created":1764316800,"expires":1764317400,"approver_device_id":"{ACCOUNT}","msg_b":"Ym9keQ","sealed":"d3JhcHBlZA"}}"#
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
    expected.extend_from_slice(b"chord device v1");
    expected.extend_from_slice(&16u32.to_be_bytes());
    expected.extend_from_slice(&[1; 16]);
    expected.extend_from_slice(&16u32.to_be_bytes());
    expected.extend_from_slice(&[2; 16]);
    expected.extend_from_slice(&[4; 32]);
    expected.extend_from_slice(&[5; 32]);
    expected.extend_from_slice(&1_764_316_800u64.to_be_bytes());
    assert_eq!(certificate().signing_bytes(), expected);

    let mut expected = Vec::new();
    expected.extend_from_slice(&15u32.to_be_bytes());
    expected.extend_from_slice(b"chord rotate v1");
    expected.extend_from_slice(&16u32.to_be_bytes());
    expected.extend_from_slice(&[1; 16]);
    expected.extend_from_slice(&1u32.to_be_bytes());
    expected.extend_from_slice(&2u32.to_be_bytes());
    expected.extend_from_slice(&[4; 32]);
    expected.extend_from_slice(&1_764_316_800u64.to_be_bytes());
    assert_eq!(statement().signing_bytes(), expected);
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
