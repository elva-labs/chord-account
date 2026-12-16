use std::fmt;

use serde::{Deserialize, Serialize};

use crate::signing::Signed;
use crate::{
    Bytes, DeviceCertificate, Encapsulated, ExchangeKey, Fixed, Id, RegisterDevice, Sha256,
};

/// `POST /v1/phone-pairings`, made by the desktop with its token.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpenPhonePairing {
    /// The first 16 bytes of the SHA-256 of `chord phone pairing v1`
    /// followed by the code.
    pub pairing_id: Id,
    /// The desktop's commitment, `c`.
    pub commitment: Sha256,
    /// The desktop's one-time X-Wing public key, `E_D`.
    pub xwing: ExchangeKey,
}

/// `GET /v1/phone-pairings/<id>/offer`, read by the phone without a token
/// before it sends anything.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PhonePairingOffer {
    pub commitment: Sha256,
    pub xwing: ExchangeKey,
    /// When the code stops working.
    pub expires: u64,
}

/// `POST /v1/phone-pairings/<id>/join`, made by the phone without a token,
/// once per pairing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JoinPhonePairing {
    /// The phone's one-time X-Wing public key, `E_P`.
    pub xwing: ExchangeKey,
    /// The encapsulation to the desktop's one-time key.
    pub enc: Encapsulated,
    /// The SHA-256 of the phone's poll secret.
    pub poll_hash: Sha256,
    /// The phone's public device keys, platform, Chord version and name,
    /// sealed to the desktop: the 24-byte nonce, the ciphertext and the
    /// 16-byte tag.
    pub sealed: Bytes,
}

impl JoinPhonePairing {
    /// The join as the digits and the answer's key take it.
    pub fn join_bytes(&self) -> Vec<u8> {
        Signed::default()
            .raw(self.xwing.as_bytes())
            .raw(self.enc.as_bytes())
            .raw(self.poll_hash.as_bytes())
            .lp(self.sealed.as_slice())
            .finish()
    }
}

/// `POST /v1/phone-pairings/<id>/reveal`, made by the desktop with its
/// token once the phone has joined.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RevealPhonePairing {
    /// The opening of the commitment and the desktop's name, sealed to the
    /// phone: the 24-byte nonce, the ciphertext and the 16-byte tag.
    pub sealed: Bytes,
}

/// `POST /v1/phone-pairings/<id>/answer`, made by the desktop with its
/// token once the person has pressed Add.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnswerPhonePairing {
    /// The encapsulation to the phone's one-time key.
    pub enc: Encapsulated,
    /// The account key, its newest epoch and the profile, sealed to the
    /// phone: the 24-byte nonce, the ciphertext and the 16-byte tag.
    pub sealed: Bytes,
    /// The device the phone's finish creates, with the certificate the
    /// desktop signed for it.
    pub device: RegisterDevice,
}

/// `POST /v1/phone-pairings/<id>/poll` and `POST /v1/phone-pairings/<id>/finish`,
/// made by the phone without a token. The secret is in the body so that it
/// is in no URL.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PhonePairingSecret {
    /// The 32 bytes whose SHA-256 the join carried.
    pub poll_secret: Fixed<32>,
}

/// The secret reads the pairing and finishes it, so it is not printed.
impl fmt::Debug for PhonePairingSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PhonePairingSecret")
            .field("poll_secret", &"..")
            .finish()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PhonePairingState {
    /// The code is shown and no phone has joined.
    Open,
    /// A phone has joined.
    Joined,
    /// The desktop has revealed its commitment.
    Revealed,
    /// The desktop has answered.
    Answered,
    /// The desktop cancelled the pairing.
    Cancelled,
    /// The time of the state the pairing was in has passed.
    Expired,
    #[serde(other)]
    Unknown,
}

/// A phone pairing as the desktop reads it: the answer to opening, to
/// `GET /v1/phone-pairings/<id>`, to revealing, to answering and to
/// cancelling.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PhonePairing {
    pub id: Id,
    pub state: PhonePairingState,
    pub created: u64,
    /// When the pairing's current state runs out, or for a cancelled
    /// pairing when it was cancelled.
    pub expires: u64,
    /// Present once a phone has joined.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub join: Option<JoinPhonePairing>,
}

/// What the desktop answered, as the phone reads it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PhonePairingAnswer {
    pub enc: Encapsulated,
    pub sealed: Bytes,
    /// The certificate in the device the finish creates.
    pub certificate: DeviceCertificate,
}

/// The answer to `POST /v1/phone-pairings/<id>/poll`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PhonePairingStatus {
    pub state: PhonePairingState,
    /// When the pairing's current state runs out, or for a cancelled
    /// pairing when it was cancelled.
    pub expires: u64,
    /// Present once revealed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reveal: Option<Bytes>,
    /// Present once answered.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub answer: Option<PhonePairingAnswer>,
}
