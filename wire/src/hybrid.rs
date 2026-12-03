use serde::{Deserialize, Serialize};

use crate::Fixed;

/// An ML-DSA-65 public key (FIPS 204).
pub type MlDsa65PublicKey = Fixed<1952>;

/// An ML-DSA-65 signature (FIPS 204).
pub type MlDsa65Signature = Fixed<3309>;

/// An X-Wing public key: the ML-KEM-768 encapsulation key followed by the
/// X25519 public key. A device exchange key, or the joining machine's
/// ephemeral key in a pairing.
pub type ExchangeKey = Fixed<1216>;

/// An X-Wing ciphertext: the ML-KEM-768 ciphertext followed by the X25519
/// ephemeral public key. HPKE's `enc` when sealing to a device, and the
/// encapsulation to the joining machine's key in a pairing.
pub type Encapsulated = Fixed<1120>;

/// An account or device signing public key: an Ed25519 key and an ML-DSA-65
/// key. Neither half is used without the other.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct SigningPublicKey {
    pub ed25519: Fixed<32>,
    pub ml_dsa_65: MlDsa65PublicKey,
}

/// An Ed25519 signature and an ML-DSA-65 signature over the same bytes. A
/// verifier requires both.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct HybridSignature {
    pub ed25519: Fixed<64>,
    pub ml_dsa_65: MlDsa65Signature,
}
