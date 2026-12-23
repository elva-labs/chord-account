use serde::{Deserialize, Serialize};

use crate::{Id, MessagesCapability, NotificationsCapability};

/// `GET /v1/account`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Account {
    pub id: Id,
    pub created: u64,
    /// The version of the terms last accepted, and when.
    pub terms_version: String,
    pub terms_accepted: u64,
    #[serde(default)]
    pub usage: Usage,
    #[serde(default)]
    pub limits: Limits,
    #[serde(default)]
    pub settings: AccountSettings,
    /// The account's position in the change feed.
    #[serde(default)]
    pub feed: u64,
    /// Absent from a service that has no notifications.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notifications: Option<NotificationsCapability>,
    /// Absent from a service that has no mailbox.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub messages: Option<MessagesCapability>,
}

/// What the account uses of its limits.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Usage {
    pub records: u64,
    pub record_bytes: u64,
    /// Committed transcript segments, in bytes of ciphertext.
    pub storage_bytes: u64,
    pub assets: u32,
    /// Committed assets, in bytes of ciphertext. Counted apart from
    /// `storage_bytes`.
    pub asset_bytes: u64,
    pub devices: u32,
}

/// The account's limits. A value of 0 is a limit the API did not report.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Limits {
    pub records: u64,
    pub record_bytes: u64,
    pub total_record_bytes: u64,
    /// All transcripts together.
    pub storage_bytes: u64,
    pub segment_bytes: u64,
    pub assets: u32,
    /// One asset.
    pub asset_bytes: u64,
    pub devices: u32,
}

/// `PUT /v1/account/settings`, and its answer.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct AccountSettings {
    /// Transcripts last uploaded longer ago than this many days are removed.
    /// None keeps them until the storage limit needs the room.
    pub transcript_retention_days: Option<u32>,
}
