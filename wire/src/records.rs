use serde::{Deserialize, Serialize};

use crate::{Bytes, Id};

/// Whether a kind matches `^[a-z][a-z0-9-]{0,31}$`.
pub fn is_valid_kind(kind: &str) -> bool {
    let bytes = kind.as_bytes();
    matches!(bytes.first(), Some(b'a'..=b'z'))
        && bytes.len() <= 32
        && bytes
            .iter()
            .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'-'))
}

/// Whether a record id matches `^[A-Za-z0-9_-]{1,43}$`.
pub fn is_valid_record_id(id: &str) -> bool {
    (1..=43).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// A record as the server holds it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Record {
    pub kind: String,
    pub id: String,
    pub version: u64,
    pub schema: u32,
    /// When it was last written, and by which device.
    pub updated: u64,
    pub updated_by: Id,
    /// The `Chord-Version` of the request that last wrote it.
    #[serde(default)]
    pub chord_version: String,
    /// Bytes of the body, 0 once deleted.
    #[serde(default)]
    pub size: u64,
    #[serde(default)]
    pub deleted: bool,
    /// The body as an envelope. On a deleted record it is the sealed
    /// tombstone, and absent when the deletion was not sealed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body: Option<Bytes>,
}

/// `PUT /v1/records/<kind>/<id>`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PutRecord {
    /// The version this write replaces, 0 to create.
    pub if_version: u64,
    pub schema: u32,
    /// The record's body, or its sealed tombstone when `deleted`.
    pub body: Bytes,
    /// Whether this write deletes the record. A deletion replaces a record
    /// that is not deleted, its body is not empty and at most
    /// [`TOMBSTONE_BYTES`], and its schema is 1.
    #[serde(default, skip_serializing_if = "is_false")]
    pub deleted: bool,
}

/// The most bytes a sealed tombstone's envelope may hold.
pub const TOMBSTONE_BYTES: usize = 1024;

fn is_false(value: &bool) -> bool {
    !value
}

/// The answer to a record written or deleted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct WriteResult {
    pub version: u64,
    /// The change's position in the feed.
    pub feed: u64,
}

/// `GET /v1/records`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecordPage {
    #[serde(default)]
    pub records: Vec<Record>,
    /// The cursor of the next page, absent on the last.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next: Option<String>,
    /// The feed position when the listing began.
    #[serde(default)]
    pub feed: u64,
}

/// A version kept after it was replaced or deleted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HistoryEntry {
    pub kind: String,
    pub id: String,
    pub version: u64,
    /// The schema of the version kept.
    #[serde(default)]
    pub schema: u32,
    /// The device that wrote the version kept.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updated_by: Option<Id>,
    pub reason: HistoryReason,
    /// When it was replaced or deleted.
    pub at: u64,
    /// When it is removed.
    pub expires: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HistoryReason {
    Replaced,
    Deleted,
    #[serde(other)]
    Unknown,
}

/// `GET /v1/history`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HistoryList {
    #[serde(default)]
    pub entries: Vec<HistoryEntry>,
    /// The cursor of the next page, absent on the last.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next: Option<String>,
}
