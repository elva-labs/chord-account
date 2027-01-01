use serde::{Deserialize, Serialize};

use crate::signing::Signed;
use crate::{
    Bytes, DeviceCertificate, Encapsulated, Fixed, HybridSignature, Id, RegisterDevice,
    SigningPublicKey,
};

/// The epoch keys, each wrapped. Only a holder of the account key opens it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Keyring {
    /// The number of the newest epoch.
    pub latest: u32,
    /// The newest epoch key, as an envelope under the wrap key derived from
    /// the key-encryption key.
    pub wrapped: Bytes,
    /// Every earlier epoch key, each as an envelope under the wrap key
    /// derived from the newest epoch key.
    #[serde(default)]
    pub older: Vec<OlderKey>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OlderKey {
    pub epoch: u32,
    pub wrapped: Bytes,
}

/// `GET /v1/account/keys?after_epoch=<n>`, and the answer to a rotation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountKeys {
    /// The account signing public key.
    pub aspk: SigningPublicKey,
    pub keyring: Keyring,
    /// The statements for every epoch above the one asked after, in order,
    /// each signed by the key the one before it brought. Empty before the
    /// first rotation.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rotations: Vec<RotationStatement>,
}

/// `PUT /v1/account/keys`, made by the first machine.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreateKeys {
    pub aspk: SigningPublicKey,
    pub keyring: Keyring,
    pub device: RegisterDevice,
}

/// A new account key, signed by the one before it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RotationStatement {
    pub account_id: Id,
    pub from_epoch: u32,
    pub to_epoch: u32,
    /// The new account signing public key.
    pub aspk: SigningPublicKey,
    pub created: u64,
    /// By both halves of the old account signing key, over
    /// [`RotationStatement::signing_bytes`].
    pub signature: HybridSignature,
    /// Approval by the rotating device, verified against a locally trusted DSK.
    #[serde(
        default,
        deserialize_with = "crate::present",
        skip_serializing_if = "Option::is_none"
    )]
    pub device_proof: Option<RotationDeviceProof>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RotationDeviceProof {
    pub device_id: Id,
    /// Both halves sign [`RotationStatement::device_signing_bytes`].
    pub signature: HybridSignature,
}

impl RotationStatement {
    /// The bytes the rotating device signs, independent of both signatures.
    pub fn device_signing_bytes(&self, device_id: &Id) -> Vec<u8> {
        Signed::default()
            .lp(b"chord rotate device v1")
            .lp(device_id.as_bytes())
            .lp(&self.signing_bytes())
            .finish()
    }

    /// The bytes the signature is over.
    pub fn signing_bytes(&self) -> Vec<u8> {
        Signed::default()
            .lp(b"chord rotate v2")
            .lp(self.account_id.as_bytes())
            .u32(self.from_epoch)
            .u32(self.to_epoch)
            .signing_key(&self.aspk)
            .u64(self.created)
            .finish()
    }
}

/// `POST /v1/account/keys/rotate`. Devices without a certificate here are
/// removed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RotateKeys {
    pub statement: RotationStatement,
    pub keyring: Keyring,
    /// A certificate under the new key for every device that stays.
    pub certificates: Vec<DeviceCertificate>,
    /// The new account key sealed to every device that stays, apart from
    /// the one rotating.
    #[serde(default)]
    pub sealed: Vec<SealedKeyFor>,
    /// The devices version of the list the certificates were made from. The
    /// API answers `devices_changed` when it is no longer current.
    #[serde(default)]
    pub devices_version: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SealedKeyFor {
    pub device_id: Id,
    pub key: SealedAccountKey,
}

/// An account key sealed with HPKE to a device's exchange key.
/// `GET /v1/devices/me/sealed-key`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SealedAccountKey {
    /// The epoch the key belongs to.
    pub epoch: u32,
    /// The HPKE encapsulated key, an X-Wing ciphertext.
    pub enc: Encapsulated,
    /// The 16-byte account key and the 16-byte tag.
    pub ciphertext: Fixed<32>,
}
