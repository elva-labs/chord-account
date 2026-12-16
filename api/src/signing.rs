//! The signatures the API checks: a device certificate against the ASPK, a
//! rotation statement against the ASPK it replaces, and a removal statement
//! and a device ticket request against the DSK of the device that made it. Each carries an Ed25519
//! and an ML-DSA-65 signature over the same bytes, and verifies only when
//! both do.

use chord_account_wire::{
    DeviceCertificate, HybridSignature, Id, RemovalStatement, RotationStatement, SigningPublicKey,
};
use ml_dsa::{EncodedSignature, EncodedVerifyingKey, MlDsa65};

/// Whether both halves of `signature` verify `message` under the matching
/// halves of `key`: Ed25519 strictly, and ML-DSA-65 with the empty context.
/// The wire types fix every length, so a key or signature that parsed has
/// its exact length.
pub fn verifies(key: &SigningPublicKey, message: &[u8], signature: &HybridSignature) -> bool {
    Verifier::new(key).verifies(message, signature)
}

/// A hybrid public key decoded once, for checking several signatures.
pub struct Verifier {
    ed25519: Option<ed25519_dalek::VerifyingKey>,
    ml_dsa: Option<ml_dsa::VerifyingKey<MlDsa65>>,
}

impl Verifier {
    /// The key decoded. A half that does not decode verifies nothing.
    pub fn new(key: &SigningPublicKey) -> Self {
        Self {
            ed25519: ed25519_dalek::VerifyingKey::from_bytes(key.ed25519.as_bytes()).ok(),
            ml_dsa: EncodedVerifyingKey::<MlDsa65>::try_from(&key.ml_dsa_65.as_bytes()[..])
                .ok()
                .map(|key| ml_dsa::VerifyingKey::<MlDsa65>::decode(&key)),
        }
    }

    /// Whether both halves of `signature` verify `message`.
    pub fn verifies(&self, message: &[u8], signature: &HybridSignature) -> bool {
        self.ed25519_verifies(message, signature) && self.ml_dsa_verifies(message, signature)
    }

    fn ed25519_verifies(&self, message: &[u8], signature: &HybridSignature) -> bool {
        let Some(key) = &self.ed25519 else {
            return false;
        };
        let signature = ed25519_dalek::Signature::from_bytes(signature.ed25519.as_bytes());
        key.verify_strict(message, &signature).is_ok()
    }

    fn ml_dsa_verifies(&self, message: &[u8], signature: &HybridSignature) -> bool {
        let Some(key) = &self.ml_dsa else {
            return false;
        };
        let Ok(signature) =
            EncodedSignature::<MlDsa65>::try_from(&signature.ml_dsa_65.as_bytes()[..])
        else {
            return false;
        };
        // A signature whose hint or response is malformed does not decode.
        let Some(signature) = ml_dsa::Signature::<MlDsa65>::decode(&signature) else {
            return false;
        };
        key.verify_with_context(message, b"", &signature)
    }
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

/// Whether the removal statement is signed by the device signing key `dsk`,
/// for the account `account`.
pub fn removal_verifies(
    statement: &RemovalStatement,
    account: &Id,
    dsk: &SigningPublicKey,
) -> bool {
    verifies(dsk, &statement.signing_bytes(account), &statement.signature)
}
