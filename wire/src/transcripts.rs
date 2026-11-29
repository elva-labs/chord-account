use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::{Bytes, Id};

/// `POST /v1/transcripts/<session>/segments`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BeginSegment {
    /// One more than the last committed segment, from 1.
    pub seq: u32,
    /// Bytes of ciphertext.
    pub size: u64,
    /// Of the ciphertext, 32 bytes, in base64url like every byte string
    /// here. The checksum header in [`Upload::headers`] holds the form S3
    /// expects.
    pub sha256: Bytes,
    pub epoch: u32,
    /// Whether it is part of a base, which holds the whole session rather
    /// than a change.
    #[serde(default)]
    pub base: bool,
    /// Whether more of the base follows in the next segment. A base is
    /// complete at its first segment without it.
    #[serde(default)]
    pub more: bool,
}

/// A presigned PUT. The request sends every header here, unchanged.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Upload {
    pub url: String,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    pub expires: u64,
}

/// A presigned GET.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Download {
    pub url: String,
    pub expires: u64,
}

/// A committed segment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Segment {
    pub seq: u32,
    pub size: u64,
    pub sha256: Bytes,
    pub epoch: u32,
    #[serde(default)]
    pub base: bool,
    #[serde(default)]
    pub more: bool,
    pub committed: u64,
}

/// A session's transcript. Listings leave `segments` empty.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Transcript {
    pub session_id: Id,
    /// Bytes of committed ciphertext.
    pub bytes: u64,
    pub segment_count: u32,
    pub last_upload: u64,
    /// When it was removed from the account, which keeps this entry.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub removed_at: Option<u64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub segments: Vec<Segment>,
}

/// `GET /v1/transcripts`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TranscriptList {
    #[serde(default)]
    pub transcripts: Vec<Transcript>,
}

/// `POST /v1/transcripts/<session>/segments/<n>/commit`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommitResult {
    pub transcript: Transcript,
    /// Sessions whose transcripts were removed to make room.
    #[serde(default)]
    pub evicted: Vec<Id>,
}

/// `POST /v1/transcripts/evict`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvictTranscripts {
    /// Transcripts last uploaded before this time are removed.
    pub older_than: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvictResult {
    #[serde(default)]
    pub evicted: Vec<Id>,
}

/// `POST /v1/assets`. The machine chooses the asset's id.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BeginAsset {
    pub id: Id,
    pub size: u64,
    pub sha256: Bytes,
    pub epoch: u32,
}

/// A committed asset.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Asset {
    pub id: Id,
    pub size: u64,
    pub sha256: Bytes,
    pub epoch: u32,
    pub committed: u64,
}

/// `GET /v1/assets`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AssetList {
    #[serde(default)]
    pub assets: Vec<Asset>,
}
