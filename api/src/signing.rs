//! The signatures the API checks: a device certificate against the ASPK, and
//! a rotation statement against the ASPK it replaces. Each carries an Ed25519
//! and an ML-DSA-65 signature over the same bytes, and verifies only when
//! both do.

use chord_account_wire::{DeviceCertificate, HybridSignature, RotationStatement, SigningPublicKey};
use ml_dsa::{EncodedSignature, EncodedVerifyingKey, MlDsa65};

/// Whether both halves of `signature` verify `message` under the matching
/// halves of `key`: Ed25519 strictly, and ML-DSA-65 with the empty context.
/// The wire types fix every length, so a key or signature that parsed has
/// its exact length.
pub fn verifies(key: &SigningPublicKey, message: &[u8], signature: &HybridSignature) -> bool {
    ed25519_verifies(key, message, signature) && ml_dsa_verifies(key, message, signature)
}

fn ed25519_verifies(key: &SigningPublicKey, message: &[u8], signature: &HybridSignature) -> bool {
    let Ok(key) = ed25519_dalek::VerifyingKey::from_bytes(key.ed25519.as_bytes()) else {
        return false;
    };
    let signature = ed25519_dalek::Signature::from_bytes(signature.ed25519.as_bytes());
    key.verify_strict(message, &signature).is_ok()
}

fn ml_dsa_verifies(key: &SigningPublicKey, message: &[u8], signature: &HybridSignature) -> bool {
    let Ok(key) = EncodedVerifyingKey::<MlDsa65>::try_from(&key.ml_dsa_65.as_bytes()[..]) else {
        return false;
    };
    let Ok(signature) = EncodedSignature::<MlDsa65>::try_from(&signature.ml_dsa_65.as_bytes()[..])
    else {
        return false;
    };
    // A signature whose hint or response is malformed does not decode.
    let Some(signature) = ml_dsa::Signature::<MlDsa65>::decode(&signature) else {
        return false;
    };
    ml_dsa::VerifyingKey::<MlDsa65>::decode(&key).verify_with_context(message, b"", &signature)
}

/// Whether the certificate is signed by the account key whose public half is
/// `aspk`.
pub fn certificate_verifies(certificate: &DeviceCertificate, aspk: &SigningPublicKey) -> bool {
    verifies(aspk, &certificate.signing_bytes(), &certificate.signature)
}

/// Whether the statement is signed by the account key whose public half is
/// `aspk`, the one it replaces.
pub fn statement_verifies(statement: &RotationStatement, aspk: &SigningPublicKey) -> bool {
    verifies(aspk, &statement.signing_bytes(), &statement.signature)
}
