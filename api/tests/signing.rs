//! The API's signature checks against pinned hybrid certificates, a pinned
//! rotation statement and a pinned removal log of two statements. The vectors in `vectors/hybrid.json` are made
//! from the fixed seeds and `rnd` values below with `ed25519-dalek`,
//! `ml-dsa` and `x-wing` at the versions the design pins, and Chord's own
//! signing gives the same bytes from the same inputs.
//!
//! `CHORD_WRITE_VECTORS=1 cargo test -p chord-account-api --test signing the_vectors_are`
//! writes the file again.
//!
//! The wire crate's message vector is signed here the same way, with the
//! seeds of the second device below, and the same command writes it.

mod support;

use chord_account_api::signing::{
    certificate_verifies, removal_verifies, statement_verifies, verifies,
};
use chord_account_wire::{
    DepositMessage, DeviceCertificate, Fixed, HybridSignature, Id, RemovalStatement,
    RotationStatement, SigningPublicKey, TakeBackMessage,
};
use serde_json::{Value, json};
use sha2::Digest;
use support::{HybridKey, device_keys, hex};

const VECTORS: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/vectors/hybrid.json");

const MESSAGE_VECTOR: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../wire/tests/message-vector.json"
);
const DEPOSIT_RND: [u8; 32] = [0x71; 32];
const DEPOSIT_WITH_PARTS_RND: [u8; 32] = [0x73; 32];
const TAKE_BACK_RND: [u8; 32] = [0x72; 32];

const ACCOUNT: [u8; 16] = [0x0a; 16];
const ASK: ([u8; 32], [u8; 32]) = ([0x11; 32], [0x12; 32]);
const NEW_ASK: ([u8; 32], [u8; 32]) = ([0x21; 32], [0x22; 32]);
const ROTATION_CREATED: u64 = 1_800_000_100;
const ROTATION_RND: [u8; 32] = [0x51; 32];

/// A removal's inputs: which of `DEVICES` makes it, the device it removes,
/// its time, and ML-DSA's `rnd` for its signature. Each follows the one
/// before it in the log.
struct RemovalInputs {
    by: usize,
    removed: [u8; 16],
    created: u64,
    rnd: [u8; 32],
}

const REMOVALS: [RemovalInputs; 2] = [
    RemovalInputs {
        by: 0,
        removed: [0x51; 16],
        created: 1_800_000_200,
        rnd: [0x61; 32],
    },
    RemovalInputs {
        by: 1,
        removed: [0x31; 16],
        created: 1_800_000_300,
        rnd: [0x62; 32],
    },
];

/// A device's inputs: its id, the seeds of its DSK's two halves and of its
/// DXK, the certificate's time, and ML-DSA's `rnd` for its signature.
struct DeviceInputs {
    id: [u8; 16],
    dsk_ed25519: [u8; 32],
    dsk_ml_dsa: [u8; 32],
    dxk: [u8; 32],
    created: u64,
    rnd: [u8; 32],
}

const DEVICES: [DeviceInputs; 2] = [
    DeviceInputs {
        id: [0x31; 16],
        dsk_ed25519: [0x32; 32],
        dsk_ml_dsa: [0x33; 32],
        dxk: [0x34; 32],
        created: 1_800_000_000,
        rnd: [0x35; 32],
    },
    DeviceInputs {
        id: [0x41; 16],
        dsk_ed25519: [0x42; 32],
        dsk_ml_dsa: [0x43; 32],
        dxk: [0x44; 32],
        created: 1_800_000_050,
        rnd: [0x45; 32],
    },
];

fn key_vector((ed25519, ml_dsa): ([u8; 32], [u8; 32])) -> Value {
    json!({
        "ed25519_seed": hex(&ed25519),
        "ml_dsa_seed": hex(&ml_dsa),
        "public": HybridKey::from_seeds(ed25519, ml_dsa).public(),
    })
}

/// The vectors as the inputs give them.
fn generate() -> Value {
    let account = Id::from(ACCOUNT);
    let ask = HybridKey::from_seeds(ASK.0, ASK.1);
    let new_ask = HybridKey::from_seeds(NEW_ASK.0, NEW_ASK.1);
    let certificates: Vec<Value> = DEVICES
        .iter()
        .map(|device| {
            let certificate = support::certificate(
                &ask,
                account,
                Id::from(device.id),
                device_keys(device.dsk_ed25519, device.dsk_ml_dsa, device.dxk),
                device.created,
                device.rnd,
            );
            json!({
                "dsk_ed25519_seed": hex(&device.dsk_ed25519),
                "dsk_ml_dsa_seed": hex(&device.dsk_ml_dsa),
                "dxk_seed": hex(&device.dxk),
                "ml_dsa_rnd": hex(&device.rnd),
                "signing_bytes": hex(&certificate.signing_bytes()),
                "certificate": certificate,
            })
        })
        .collect();
    let statement = support::statement(&ask, &new_ask, account, 1, ROTATION_CREATED, ROTATION_RND);
    let mut previous = [0; 32];
    let removals: Vec<Value> = REMOVALS
        .iter()
        .zip(1..)
        .map(|(removal, seq)| {
            let by = &DEVICES[removal.by];
            let statement = support::removal(
                &HybridKey::from_seeds(by.dsk_ed25519, by.dsk_ml_dsa),
                account,
                seq,
                previous,
                Id::from(removal.removed),
                Id::from(by.id),
                removal.created,
                removal.rnd,
            );
            previous = support::removal_hash(account, &statement);
            json!({
                "by_certificate": removal.by,
                "ml_dsa_rnd": hex(&removal.rnd),
                "signing_bytes": hex(&statement.signing_bytes(&account)),
                "sha256": hex(&previous),
                "statement": statement,
            })
        })
        .collect();
    json!({
        "account_id": hex(&ACCOUNT),
        "ask": key_vector(ASK),
        "new_ask": key_vector(NEW_ASK),
        "certificates": certificates,
        "rotation": {
            "ml_dsa_rnd": hex(&ROTATION_RND),
            "signing_bytes": hex(&statement.signing_bytes()),
            "statement": statement,
        },
        "removals": removals,
    })
}

struct Vectors {
    aspk: SigningPublicKey,
    new_aspk: SigningPublicKey,
    certificates: Vec<DeviceCertificate>,
    statement: RotationStatement,
    removals: Vec<RemovalStatement>,
}

fn vectors() -> Vectors {
    let text = std::fs::read_to_string(VECTORS).expect("the vectors are there");
    let file: Value = serde_json::from_str(&text).expect("the vectors are JSON");
    fn read<T: serde::de::DeserializeOwned>(value: &Value) -> T {
        serde_json::from_value(value.clone()).expect("a wire type")
    }
    Vectors {
        aspk: read(&file["ask"]["public"]),
        new_aspk: read(&file["new_ask"]["public"]),
        certificates: file["certificates"]
            .as_array()
            .expect("a list")
            .iter()
            .map(|entry| read(&entry["certificate"]))
            .collect(),
        statement: read(&file["rotation"]["statement"]),
        removals: file["removals"]
            .as_array()
            .expect("a list")
            .iter()
            .map(|entry| read(&entry["statement"]))
            .collect(),
    }
}

#[test]
fn the_vectors_are_what_the_inputs_give() {
    let generated = generate();
    if std::env::var_os("CHORD_WRITE_VECTORS").is_some() {
        let text = serde_json::to_string_pretty(&generated).expect("JSON") + "\n";
        std::fs::write(VECTORS, text).expect("the vectors are written");
    }
    let text = std::fs::read_to_string(VECTORS).expect("the vectors are there");
    let pinned: Value = serde_json::from_str(&text).expect("the vectors are JSON");
    assert_eq!(pinned, generated);
}

fn unhex(value: &Value) -> Vec<u8> {
    let text = value.as_str().expect("hex");
    (0..text.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&text[at..at + 2], 16).expect("hex"))
        .collect()
}

/// The message vector's signed requests, made from its envelopes: the
/// deposit, the one with parts, and the take-back.
fn signed_message(vector: &Value) -> (DepositMessage, DepositMessage, TakeBackMessage) {
    let phone = &DEVICES[1];
    let dsk = HybridKey::from_seeds(phone.dsk_ed25519, phone.dsk_ml_dsa);
    let id = |name: &str| Id::from(<[u8; 16]>::try_from(unhex(&vector[name])).expect("16 bytes"));
    let unsigned = HybridSignature {
        ed25519: Fixed::from([0; 64]),
        ml_dsa_65: Fixed::from([0; 3309]),
    };
    let written = vector["written"].as_u64().expect("a time");
    let mut deposit = DepositMessage {
        account_id: id("account"),
        id: id("id"),
        from: id("from"),
        to: id("to"),
        written,
        sealed: chord_account_wire::Bytes(unhex(&vector["message"]["envelope"])),
        parts: vec![],
        part_sizes: vec![],
        signature: unsigned.clone(),
    };
    let sha256 = |bytes: &[u8]| Fixed::from(<[u8; 32]>::from(sha2::Sha256::digest(bytes)));
    let parts = ["part_1", "part_2"].map(|part| unhex(&vector[part]["envelope"]));
    let mut with_parts = DepositMessage {
        sealed: chord_account_wire::Bytes(unhex(&vector["message_images"]["envelope"])),
        parts: parts.iter().map(|part| sha256(part)).collect(),
        part_sizes: parts.iter().map(|part| part.len() as u64).collect(),
        ..deposit.clone()
    };
    deposit.signature = dsk.sign(
        &deposit.signing_bytes(&sha256(&deposit.sealed.0)),
        DEPOSIT_RND,
    );
    with_parts.signature = dsk.sign(
        &with_parts.signing_bytes(&sha256(&with_parts.sealed.0)),
        DEPOSIT_WITH_PARTS_RND,
    );
    let mut take_back = TakeBackMessage {
        account_id: deposit.account_id,
        from: deposit.from,
        to: deposit.to,
        written,
        signature: unsigned,
    };
    take_back.signature = dsk.sign(&take_back.signing_bytes(&deposit.id), TAKE_BACK_RND);
    (deposit, with_parts, take_back)
}

#[test]
fn the_vectors_are_right_for_a_message() {
    let read = || -> Value {
        let text = std::fs::read_to_string(MESSAGE_VECTOR).expect("the vector is there");
        serde_json::from_str(&text).expect("the vector is JSON")
    };
    let mut generated = read();
    let (deposit, with_parts, take_back) = signed_message(&generated);
    let hash: [u8; 32] = sha2::Sha256::digest(&deposit.sealed.0).into();
    let hash = Fixed::from(hash);
    let phone = &DEVICES[1];
    let dsk = HybridKey::from_seeds(phone.dsk_ed25519, phone.dsk_ml_dsa).public();
    generated["dsk"] = json!(dsk);
    generated["deposit"] = json!({
        "ml_dsa_rnd": hex(&DEPOSIT_RND),
        "signing_bytes": hex(&deposit.signing_bytes(&hash)),
        "request": deposit,
    });
    let parts_hash: [u8; 32] = sha2::Sha256::digest(&with_parts.sealed.0).into();
    let sent_with_parts = with_parts.signing_bytes(&Fixed::from(parts_hash));
    generated["deposit_with_parts"] = json!({
        "ml_dsa_rnd": hex(&DEPOSIT_WITH_PARTS_RND),
        "signing_bytes": hex(&sent_with_parts),
        "request": with_parts,
    });
    generated["take_back"] = json!({
        "ml_dsa_rnd": hex(&TAKE_BACK_RND),
        "signing_bytes": hex(&take_back.signing_bytes(&deposit.id)),
        "request": take_back,
    });
    if std::env::var_os("CHORD_WRITE_VECTORS").is_some() {
        let text = serde_json::to_string_pretty(&generated).expect("JSON") + "\n";
        std::fs::write(MESSAGE_VECTOR, text).expect("the vector is written");
    }
    assert_eq!(read(), generated);

    let sent = deposit.signing_bytes(&hash);
    let taken_back = take_back.signing_bytes(&deposit.id);
    assert!(verifies(&dsk, &sent, &deposit.signature));
    assert!(verifies(&dsk, &sent_with_parts, &with_parts.signature));
    assert!(verifies(&dsk, &taken_back, &take_back.signature));
    // Neither signature stands for the other request.
    assert!(!verifies(&dsk, &sent, &take_back.signature));
    assert!(!verifies(&dsk, &taken_back, &deposit.signature));
}

#[test]
fn the_vectors_have_the_lengths_the_design_gives() {
    let text = std::fs::read_to_string(VECTORS).expect("the vectors are there");
    let file: Value = serde_json::from_str(&text).expect("the vectors are JSON");
    let bytes = |value: &Value| value.as_str().expect("hex").len() / 2;
    for entry in file["certificates"].as_array().expect("a list") {
        assert_eq!(bytes(&entry["signing_bytes"]), 3_267);
    }
    assert_eq!(bytes(&file["rotation"]["signing_bytes"]), 2_039);
    for entry in file["removals"].as_array().expect("a list") {
        assert_eq!(bytes(&entry["signing_bytes"]), 123);
        assert_eq!(bytes(&entry["sha256"]), 32);
    }
}

#[test]
fn pinned_certificates_and_statement_verify() {
    let v = vectors();
    for certificate in &v.certificates {
        assert!(certificate_verifies(certificate, &v.aspk));
        assert!(!certificate_verifies(certificate, &v.new_aspk));
    }
    assert!(statement_verifies(&v.statement, &v.aspk));
    assert!(!statement_verifies(&v.statement, &v.new_aspk));
    assert_eq!(v.statement.aspk, v.new_aspk);
}

/// Whether one half alone verifies, checked outside the API, so a refusal
/// below is shown to come from the other half.
fn ed25519_alone(key: &SigningPublicKey, message: &[u8], signature: &Fixed<64>) -> bool {
    let key = ed25519_dalek::VerifyingKey::from_bytes(key.ed25519.as_bytes()).expect("a key");
    key.verify_strict(
        message,
        &ed25519_dalek::Signature::from_bytes(signature.as_bytes()),
    )
    .is_ok()
}

fn ml_dsa_alone(key: &SigningPublicKey, message: &[u8], signature: &Fixed<3309>) -> bool {
    use ml_dsa::{EncodedSignature, EncodedVerifyingKey, MlDsa65};
    let key = EncodedVerifyingKey::<MlDsa65>::try_from(&key.ml_dsa_65.as_bytes()[..]).unwrap();
    let signature = EncodedSignature::<MlDsa65>::try_from(&signature.as_bytes()[..]).unwrap();
    ml_dsa::Signature::<MlDsa65>::decode(&signature).is_some_and(|signature| {
        ml_dsa::VerifyingKey::<MlDsa65>::decode(&key).verify_with_context(message, b"", &signature)
    })
}

#[test]
fn a_certificate_with_one_bad_half_is_refused() {
    let v = vectors();
    let good = &v.certificates[0];
    let message = good.signing_bytes();

    let mut ml_dsa_corrupted = good.clone();
    ml_dsa_corrupted.signature.ml_dsa_65.0[0] ^= 1;
    assert!(ed25519_alone(
        &v.aspk,
        &message,
        &ml_dsa_corrupted.signature.ed25519
    ));
    assert!(!certificate_verifies(&ml_dsa_corrupted, &v.aspk));

    let mut ed25519_corrupted = good.clone();
    ed25519_corrupted.signature.ed25519.0[0] ^= 1;
    assert!(ml_dsa_alone(
        &v.aspk,
        &message,
        &ed25519_corrupted.signature.ml_dsa_65
    ));
    assert!(!certificate_verifies(&ed25519_corrupted, &v.aspk));
}

#[test]
fn a_half_taken_from_another_valid_certificate_is_refused() {
    let v = vectors();
    let (first, second) = (&v.certificates[0], &v.certificates[1]);
    assert!(certificate_verifies(second, &v.aspk));

    let mut ml_dsa_swapped = first.clone();
    ml_dsa_swapped.signature.ml_dsa_65 = second.signature.ml_dsa_65;
    assert!(!certificate_verifies(&ml_dsa_swapped, &v.aspk));

    let mut ed25519_swapped = first.clone();
    ed25519_swapped.signature.ed25519 = second.signature.ed25519;
    assert!(!certificate_verifies(&ed25519_swapped, &v.aspk));

    // The statement's halves are valid signatures by the same key, over
    // other bytes.
    let mut from_statement = first.clone();
    from_statement.signature.ml_dsa_65 = v.statement.signature.ml_dsa_65;
    assert!(!certificate_verifies(&from_statement, &v.aspk));
}

#[test]
fn a_key_whose_halves_are_from_two_keys_is_refused() {
    let v = vectors();
    let mixed = SigningPublicKey {
        ed25519: v.aspk.ed25519,
        ml_dsa_65: v.new_aspk.ml_dsa_65,
    };
    assert!(!certificate_verifies(&v.certificates[0], &mixed));
    let mixed = SigningPublicKey {
        ed25519: v.new_aspk.ed25519,
        ml_dsa_65: v.aspk.ml_dsa_65,
    };
    assert!(!certificate_verifies(&v.certificates[0], &mixed));
}

#[test]
fn a_malformed_ml_dsa_hint_is_refused() {
    use ml_dsa::{EncodedSignature, MlDsa65};
    let v = vectors();
    let mut malformed = v.certificates[0].clone();
    // The last byte of an ML-DSA-65 signature is the hint's count for its
    // last row, which is at most ω = 55.
    malformed.signature.ml_dsa_65.0[3308] = 0xff;
    let encoded =
        EncodedSignature::<MlDsa65>::try_from(&malformed.signature.ml_dsa_65.as_bytes()[..])
            .unwrap();
    assert!(ml_dsa::Signature::<MlDsa65>::decode(&encoded).is_none());
    assert!(!certificate_verifies(&malformed, &v.aspk));
}

#[test]
fn a_certificate_changed_after_signing_is_refused() {
    let v = vectors();
    let good = &v.certificates[0];

    let mut later = good.clone();
    later.created += 1;
    assert!(!certificate_verifies(&later, &v.aspk));

    let mut other_dxk = good.clone();
    other_dxk.dxk = v.certificates[1].dxk;
    assert!(!certificate_verifies(&other_dxk, &v.aspk));

    let mut other_dsk = good.clone();
    other_dsk.dsk.ml_dsa_65 = v.certificates[1].dsk.ml_dsa_65;
    assert!(!certificate_verifies(&other_dsk, &v.aspk));
}

#[test]
fn the_same_fields_under_the_v1_label_are_refused() {
    let v = vectors();
    let ask = HybridKey::from_seeds(ASK.0, ASK.1);
    let good = &v.certificates[0];
    let v2 = good.signing_bytes();
    let label = b"chord device v2";
    assert_eq!(&v2[4..4 + label.len()], label);
    let mut v1 = v2.clone();
    v1[4..4 + label.len()].copy_from_slice(b"chord device v1");
    let mut relabelled = good.clone();
    relabelled.signature = ask.sign(&v1, DEVICES[0].rnd);
    assert!(!certificate_verifies(&relabelled, &v.aspk));
}

#[test]
fn a_statement_with_one_bad_half_is_refused() {
    let v = vectors();
    let good = &v.statement;
    let message = good.signing_bytes();

    let mut ml_dsa_corrupted = good.clone();
    ml_dsa_corrupted.signature.ml_dsa_65.0[100] ^= 1;
    assert!(ed25519_alone(
        &v.aspk,
        &message,
        &ml_dsa_corrupted.signature.ed25519
    ));
    assert!(!statement_verifies(&ml_dsa_corrupted, &v.aspk));

    let mut ed25519_corrupted = good.clone();
    ed25519_corrupted.signature.ed25519.0[10] ^= 1;
    assert!(ml_dsa_alone(
        &v.aspk,
        &message,
        &ed25519_corrupted.signature.ml_dsa_65
    ));
    assert!(!statement_verifies(&ed25519_corrupted, &v.aspk));

    let mut from_certificate = good.clone();
    from_certificate.signature.ed25519 = v.certificates[0].signature.ed25519;
    assert!(!statement_verifies(&from_certificate, &v.aspk));

    let mut other_key = good.clone();
    other_key.aspk.ml_dsa_65 = v.aspk.ml_dsa_65;
    assert!(!statement_verifies(&other_key, &v.aspk));
}

#[test]
fn a_pinned_removal_log_verifies_and_chains() {
    let v = vectors();
    let account = Id::from(ACCOUNT);
    let mut previous = [0; 32];
    for (seq, (statement, inputs)) in (1..).zip(v.removals.iter().zip(&REMOVALS)) {
        let by = &v.certificates[inputs.by];
        let other = &v.certificates[1 - inputs.by];
        assert_eq!(statement.seq, seq);
        assert_eq!(statement.by, by.device_id);
        assert_eq!(statement.previous.as_bytes(), &previous);
        assert!(removal_verifies(statement, &account, &by.dsk));
        assert!(!removal_verifies(statement, &account, &other.dsk));
        assert!(!removal_verifies(statement, &account, &v.aspk));
        assert!(!removal_verifies(statement, &Id::from([0x0b; 16]), &by.dsk));
        previous = support::removal_hash(account, statement);
    }
}

#[test]
fn a_removal_with_one_bad_half_or_changed_after_signing_is_refused() {
    let v = vectors();
    let account = Id::from(ACCOUNT);
    let good = &v.removals[0];
    let dsk = &v.certificates[REMOVALS[0].by].dsk;
    let message = good.signing_bytes(&account);

    let mut ml_dsa_corrupted = good.clone();
    ml_dsa_corrupted.signature.ml_dsa_65.0[7] ^= 1;
    assert!(ed25519_alone(
        dsk,
        &message,
        &ml_dsa_corrupted.signature.ed25519
    ));
    assert!(!removal_verifies(&ml_dsa_corrupted, &account, dsk));

    let mut ed25519_corrupted = good.clone();
    ed25519_corrupted.signature.ed25519.0[7] ^= 1;
    assert!(ml_dsa_alone(
        dsk,
        &message,
        &ed25519_corrupted.signature.ml_dsa_65
    ));
    assert!(!removal_verifies(&ed25519_corrupted, &account, dsk));

    let mut from_certificate = good.clone();
    from_certificate.signature.ml_dsa_65 = v.certificates[0].signature.ml_dsa_65;
    assert!(!removal_verifies(&from_certificate, &account, dsk));

    for changed in [
        RemovalStatement {
            seq: 2,
            ..good.clone()
        },
        RemovalStatement {
            previous: Fixed::from([1; 32]),
            ..good.clone()
        },
        RemovalStatement {
            removed: Id::from([0x52; 16]),
            ..good.clone()
        },
        RemovalStatement {
            by: Id::from([0x41; 16]),
            ..good.clone()
        },
        RemovalStatement {
            created: good.created + 1,
            ..good.clone()
        },
    ] {
        assert!(!removal_verifies(&changed, &account, dsk));
    }
}
