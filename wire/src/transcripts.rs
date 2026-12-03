use std::collections::BTreeMap;
use std::fmt;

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
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Upload {
    pub url: String,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    pub expires: u64,
}

impl fmt::Debug for Upload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Self {
            url,
            headers,
            expires,
        } = self;
        f.debug_struct("Upload")
            .field("url", &without_query(url))
            .field("headers", headers)
            .field("expires", expires)
            .finish()
    }
}

/// A presigned GET.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Download {
    pub url: String,
    pub expires: u64,
}

impl fmt::Debug for Download {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Self { url, expires } = self;
        f.debug_struct("Download")
            .field("url", &without_query(url))
            .field("expires", expires)
            .finish()
    }
}

/// A URL as its scheme, host and path. A presigned URL's query grants access
/// to the object, so it is not printed, and neither are a fragment or user
/// info.
fn without_query(url: &str) -> String {
    let end = url.find(['?', '#']).unwrap_or(url.len());
    let url = &url[..end];
    let Some((scheme, rest)) = url.split_once("://") else {
        return url.to_owned();
    };
    let (authority, path) = rest.split_at(rest.find('/').unwrap_or(rest.len()));
    let host = authority
        .rsplit_once('@')
        .map_or(authority, |(_, host)| host);
    format!("{scheme}://{host}{path}")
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

/// `GET /v1/transcripts?after=<cursor>`: one page of the account's
/// transcripts, in order of session id.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TranscriptPage {
    #[serde(default)]
    pub transcripts: Vec<Transcript>,
    /// The cursor of the next page, absent on the last.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next: Option<String>,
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

#[cfg(test)]
mod tests {
    use super::*;

    fn transcript() -> Transcript {
        Transcript {
            session_id: Id::from([7; 16]),
            bytes: 10,
            segment_count: 1,
            last_upload: 1_700_000_000,
            removed_at: None,
            segments: Vec::new(),
        }
    }

    #[test]
    fn a_page_is_a_list_with_a_cursor() {
        let page = TranscriptPage {
            transcripts: vec![transcript()],
            next: Some("abc".to_owned()),
        };
        let json = serde_json::to_string(&page).unwrap();
        assert_eq!(
            json,
            r#"{"transcripts":[{"session_id":"BwcHBwcHBwcHBwcHBwcHBw","bytes":10,"segment_count":1,"last_upload":1700000000}],"next":"abc"}"#
        );
        assert_eq!(serde_json::from_str::<TranscriptPage>(&json).unwrap(), page);
        let list: TranscriptList = serde_json::from_str(&json).unwrap();
        assert_eq!(list.transcripts, page.transcripts);
        let last: TranscriptPage = serde_json::from_str(r#"{"transcripts":[]}"#).unwrap();
        assert_eq!(last, TranscriptPage::default());
    }

    #[test]
    fn debug_leaves_out_the_query_of_a_presigned_url() {
        let url = "https://user:pass@bucket.s3.example.com:443/t/a%20b?X-Amz-Signature=5ec2e7#frag";
        let shown = r#"url: "https://bucket.s3.example.com:443/t/a%20b""#;
        let upload = Upload {
            url: url.to_owned(),
            headers: BTreeMap::from([("content-length".to_owned(), "10".to_owned())]),
            expires: 1_700_000_000,
        };
        let download = Download {
            url: url.to_owned(),
            expires: 1_700_000_000,
        };
        assert_eq!(
            format!("{upload:?}"),
            format!(
                r#"Upload {{ {shown}, headers: {{"content-length": "10"}}, expires: 1700000000 }}"#
            )
        );
        assert_eq!(
            format!("{download:?}"),
            format!("Download {{ {shown}, expires: 1700000000 }}")
        );
        for output in [format!("{upload:?}"), format!("{download:#?}")] {
            for secret in ["X-Amz-Signature", "5ec2e7", "?", "frag", "pass"] {
                assert!(!output.contains(secret), "{secret} in {output}");
            }
        }
    }
}
