use serde::{Deserialize, Serialize};

use crate::{Bytes, Encapsulated, ExchangeKey, Fixed, Id, Platform};

/// `POST /v1/pairings`, made by the joining machine.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StartPairing {
    pub pairing_id: Id,
    /// The joiner's SPAKE2 message.
    pub msg_a: Bytes,
    /// The joiner's ephemeral X-Wing public key, which the approver
    /// encapsulates to.
    pub xwing: ExchangeKey,
    pub platform: Platform,
    pub chord_version: String,
}

/// `POST /v1/pairings/<id>/answer`, made by the approving machine.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnswerPairing {
    /// The approver's SPAKE2 message.
    pub msg_b: Bytes,
    /// The encapsulation to the joiner's X-Wing key.
    pub enc: Encapsulated,
    /// The account key, sealed under the key both sides derive: the 24-byte
    /// nonce, then the 16-byte key and the 16-byte tag.
    pub sealed: Fixed<56>,
}

/// `POST /v1/pairings/<id>/finish`, accepted only from the joining machine
/// and only for an answered pairing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct FinishPairing {
    pub outcome: PairingOutcome,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PairingOutcome {
    /// The seal opened and the machine registered.
    Joined,
    /// The seal did not open. The pairing is over.
    Mismatch,
    #[serde(other)]
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PairingState {
    Pending,
    Answered,
    Declined,
    Joined,
    Mismatch,
    Expired,
    #[serde(other)]
    Unknown,
}

/// A pairing as the API reports it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Pairing {
    pub id: Id,
    pub state: PairingState,
    pub joiner_device_id: Id,
    pub platform: Platform,
    pub chord_version: String,
    pub msg_a: Bytes,
    pub xwing: ExchangeKey,
    pub created: u64,
    pub expires: u64,
    /// Present once answered.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approver_device_id: Option<Id>,
    /// Present once answered, and only to the device that started it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub msg_b: Option<Bytes>,
    /// Present once answered, and only to the device that started it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enc: Option<Encapsulated>,
    /// Present once answered, and only to the device that started it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sealed: Option<Fixed<56>>,
}

/// `GET /v1/pairings`, those pending or answered.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PairingList {
    #[serde(default)]
    pub pairings: Vec<Pairing>,
}
