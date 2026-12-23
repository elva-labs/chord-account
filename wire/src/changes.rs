use serde::{Deserialize, Serialize};

use crate::{Id, Record};

/// `GET /v1/changes`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Changes {
    #[serde(default)]
    pub changes: Vec<Change>,
    /// The position to ask from next.
    pub next_since: u64,
    /// Whether there are more changes after these.
    #[serde(default)]
    pub more: bool,
    /// Whether the computer that asks has messages to collect with
    /// `GET /v1/messages`. A hint, absent when it has none and from a
    /// service that does not say.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub mail: bool,
}

/// One change in the feed, tagged by `type`. A Chord skips a type it does
/// not know.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Change {
    /// A record was written or deleted. Carries its current form, once per
    /// record however often it changed.
    Record { feed: u64, record: Record },
    /// A device was registered, changed or removed.
    Device {
        feed: u64,
        device_id: Id,
        #[serde(default)]
        removed: bool,
    },
    /// The account has new keys.
    Keys { feed: u64, epoch: u32 },
    /// A machine asks to join, or its pairing moved to another state.
    Pairing { feed: u64, pairing_id: Id },
    /// A session's transcript was removed from the account.
    Transcript {
        feed: u64,
        session_id: Id,
        #[serde(default)]
        removed: bool,
    },
    /// The account's settings changed.
    Account { feed: u64 },
    #[serde(other)]
    Unknown,
}
