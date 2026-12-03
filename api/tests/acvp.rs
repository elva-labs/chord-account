//! NIST ACVP known-answer tests for ML-DSA-65 against the pinned `ml-dsa`
//! crate: key generation from a seed, and signature verification with a
//! context. The vectors are a subset of ACVP-Server's FIPS 204 files.

use ml_dsa::{
    EncodedSignature, EncodedVerifyingKey, ExpandedSigningKey, MlDsa65, Signature, VerifyingKey,
};
use serde_json::Value;

fn vectors() -> Value {
    serde_json::from_str(include_str!("vectors/acvp/ml-dsa-65.json"))
        .expect("the vector file is valid JSON")
}

fn hex(value: &Value) -> Vec<u8> {
    let text = value.as_str().expect("a hex string");
    assert!(text.len().is_multiple_of(2), "odd-length hex");
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).expect("hex digits"))
        .collect()
}

/// The seed expands to exactly ACVP's public key and expanded private key.
#[test]
fn key_generation_matches_acvp() {
    let vectors = vectors();
    let tests = vectors["keyGen"]["tests"].as_array().expect("keyGen tests");
    assert!(!tests.is_empty());
    for case in tests {
        let tc_id = &case["tcId"];
        let seed: [u8; 32] = hex(&case["seed"]).try_into().expect("a 32-byte seed");
        let key = ExpandedSigningKey::<MlDsa65>::from_seed(&seed.into());
        assert_eq!(
            key.verifying_key().encode().as_slice(),
            hex(&case["pk"]).as_slice(),
            "public key, tcId {tc_id}"
        );
        // skEncode is the only encoding of the private key ACVP publishes.
        #[allow(deprecated)]
        let expanded = key.to_expanded();
        assert_eq!(
            expanded.as_slice(),
            hex(&case["sk"]).as_slice(),
            "private key, tcId {tc_id}"
        );
    }
}

/// Verification with the case's context agrees with ACVP's `testPassed`. A
/// signature that does not decode counts as not verifying.
#[test]
fn signature_verification_matches_acvp() {
    let vectors = vectors();
    let tests = vectors["sigVer"]["tests"].as_array().expect("sigVer tests");
    assert!(tests.iter().any(|case| case["testPassed"] == true));
    assert!(tests.iter().any(|case| case["testPassed"] == false));
    for case in tests {
        let tc_id = &case["tcId"];
        let key = EncodedVerifyingKey::<MlDsa65>::try_from(hex(&case["pk"]).as_slice())
            .expect("a 1,952-byte public key");
        let key = VerifyingKey::<MlDsa65>::decode(&key);
        let message = hex(&case["message"]);
        let context = hex(&case["context"]);
        let verifies = EncodedSignature::<MlDsa65>::try_from(hex(&case["signature"]).as_slice())
            .ok()
            .and_then(|signature| Signature::<MlDsa65>::decode(&signature))
            .is_some_and(|signature| key.verify_with_context(&message, &context, &signature));
        assert_eq!(
            verifies,
            case["testPassed"].as_bool().expect("testPassed"),
            "tcId {tc_id}: {}",
            case["reason"]
        );
    }
}
