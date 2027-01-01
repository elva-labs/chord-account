//! Hybrid keys, certificates and statements made the way the design says
//! Chord makes them, from fixed seeds, for tests. Signing takes ML-DSA's
//! `rnd` as an argument, so every signature here is reproducible.

#![allow(dead_code)]

use chord_account_wire::{
    DeviceCertificate, ExchangeKey, Fixed, HybridSignature, Id, RemovalStatement,
    RotationStatement, SigningPublicKey,
};
use ed25519_dalek::Signer;
use ml_dsa::{ExpandedSigningKey, MlDsa65};
use sha2::Digest;
use x_wing::{Decapsulator, KeyExport};

/// A hybrid signing key: the ASK, or the signing half of a DSK.
pub struct HybridKey {
    ed25519: ed25519_dalek::SigningKey,
    ml_dsa: ExpandedSigningKey<MlDsa65>,
}

impl HybridKey {
    /// The key from its Ed25519 seed and its ML-DSA-65 seed ξ, expanded with
    /// ML-DSA.KeyGen_internal.
    pub fn from_seeds(ed25519: [u8; 32], ml_dsa: [u8; 32]) -> Self {
        Self {
            ed25519: ed25519_dalek::SigningKey::from_bytes(&ed25519),
            ml_dsa: ExpandedSigningKey::from_seed(&ml_dsa.into()),
        }
    }

    pub fn public(&self) -> SigningPublicKey {
        let ml_dsa: [u8; 1952] = self
            .ml_dsa
            .verifying_key()
            .encode()
            .as_slice()
            .try_into()
            .expect("an ML-DSA-65 public key is 1,952 bytes");
        SigningPublicKey {
            ed25519: Fixed::from(self.ed25519.verifying_key().to_bytes()),
            ml_dsa_65: Fixed::from(ml_dsa),
        }
    }

    /// Ed25519 over `message`, and ML-DSA.Sign over it with the empty context
    /// and `rnd` as the hedge. With the empty context ML-DSA.Sign is
    /// ML-DSA.Sign_internal over `0x00 || 0x00 || message`.
    pub fn sign(&self, message: &[u8], rnd: [u8; 32]) -> HybridSignature {
        let ml_dsa: [u8; 3309] = self
            .ml_dsa
            .sign_internal(&[&[0, 0], message], &rnd.into())
            .encode()
            .as_slice()
            .try_into()
            .expect("an ML-DSA-65 signature is 3,309 bytes");
        HybridSignature {
            ed25519: Fixed::from(self.ed25519.sign(message).to_bytes()),
            ml_dsa_65: Fixed::from(ml_dsa),
        }
    }
}

/// The X-Wing public key of the decapsulation seed `seed`.
pub fn exchange_key(seed: [u8; 32]) -> ExchangeKey {
    let key = x_wing::DecapsulationKey::from(seed);
    let public: [u8; 1216] = key
        .encapsulation_key()
        .to_bytes()
        .as_slice()
        .try_into()
        .expect("an X-Wing public key is 1,216 bytes");
    Fixed::from(public)
}

/// A device's public keys from its three seeds.
pub fn device_keys(
    dsk_ed25519: [u8; 32],
    dsk_ml_dsa: [u8; 32],
    dxk: [u8; 32],
) -> (SigningPublicKey, ExchangeKey) {
    (
        HybridKey::from_seeds(dsk_ed25519, dsk_ml_dsa).public(),
        exchange_key(dxk),
    )
}

/// A certificate for the device keys, signed by `ask` with `rnd`.
pub fn certificate(
    ask: &HybridKey,
    account: Id,
    device: Id,
    (dsk, dxk): (SigningPublicKey, ExchangeKey),
    created: u64,
    rnd: [u8; 32],
) -> DeviceCertificate {
    let mut certificate = DeviceCertificate {
        account_id: account,
        device_id: device,
        dsk,
        dxk,
        created,
        signature: unsigned(),
    };
    certificate.signature = ask.sign(&certificate.signing_bytes(), rnd);
    certificate
}

/// A statement moving from `from_epoch` to the next with `new`, signed by
/// `old` with `rnd`.
pub fn statement(
    old: &HybridKey,
    new: &HybridKey,
    account: Id,
    from_epoch: u32,
    created: u64,
    rnd: [u8; 32],
) -> RotationStatement {
    let mut statement = RotationStatement {
        account_id: account,
        from_epoch,
        to_epoch: from_epoch + 1,
        aspk: new.public(),
        created,
        device_proof: None,
        signature: unsigned(),
    };
    statement.signature = old.sign(&statement.signing_bytes(), rnd);
    statement
}

/// A removal statement at `seq` after the statement whose SHA-256 is
/// `previous`, signed by the removing device's DSK `dsk` with `rnd`.
#[allow(clippy::too_many_arguments)]
pub fn removal(
    dsk: &HybridKey,
    account: Id,
    seq: u32,
    previous: [u8; 32],
    removed: Id,
    by: Id,
    created: u64,
    rnd: [u8; 32],
) -> RemovalStatement {
    let mut statement = RemovalStatement {
        seq,
        previous: Fixed::from(previous),
        removed,
        by,
        created,
        signature: unsigned(),
        by_certificate: None,
    };
    statement.signature = dsk.sign(&statement.signing_bytes(&account), rnd);
    statement
}

/// The SHA-256 of the statement's signed bytes, which the next statement
/// names as `previous`.
pub fn removal_hash(account: Id, statement: &RemovalStatement) -> [u8; 32] {
    sha2::Sha256::digest(statement.signing_bytes(&account)).into()
}

fn unsigned() -> HybridSignature {
    HybridSignature {
        ed25519: Fixed::from([0; 64]),
        ml_dsa_65: Fixed::from([0; 3309]),
    }
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}
