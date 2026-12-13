use serde::{Deserialize, Serialize};

use crate::signing::Signed;
use crate::{DeviceCertificate, Fixed, HybridSignature, Id};

/// A SHA-256 hash.
pub type Sha256 = Fixed<32>;

/// The last statement of an account's removal log: its `seq`, and the
/// SHA-256 of its signed bytes. An empty log's head is 0 and 32 zero bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct RemovalHead {
    pub seq: u32,
    pub hash: Sha256,
}

impl RemovalHead {
    /// The head of an empty log.
    pub const EMPTY: Self = Self {
        seq: 0,
        hash: Fixed([0; 32]),
    };
}

impl Default for RemovalHead {
    fn default() -> Self {
        Self::EMPTY
    }
}

/// One statement of an account's removal log: the device `by` removed the
/// device `removed`. Each is bound to the one before it by `previous`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemovalStatement {
    /// The statement's place in the log, from 1.
    pub seq: u32,
    /// The SHA-256 of the signed bytes of statement `seq - 1`, or 32 zero
    /// bytes for the first.
    pub previous: Sha256,
    pub removed: Id,
    /// The removing device.
    pub by: Id,
    pub created: u64,
    /// By both halves of the removing device's signing key, over
    /// [`RemovalStatement::signing_bytes`].
    pub signature: HybridSignature,
    /// The removing device's certificate, as it was when the statement was
    /// taken. Present in an answer, and ignored in a request.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub by_certificate: Option<DeviceCertificate>,
}

impl RemovalStatement {
    /// The bytes the signature is over. The account id is not in the
    /// statement, since a statement is only ever read under its account.
    pub fn signing_bytes(&self, account_id: &Id) -> Vec<u8> {
        Signed::default()
            .lp(b"chord remove v1")
            .lp(account_id.as_bytes())
            .u32(self.seq)
            .raw(self.previous.as_bytes())
            .lp(self.removed.as_bytes())
            .lp(self.by.as_bytes())
            .u64(self.created)
            .finish()
    }

    /// The head of a log whose last statement this is, given the SHA-256 of
    /// its signed bytes.
    pub fn head(&self, hash: Sha256) -> RemovalHead {
        RemovalHead {
            seq: self.seq,
            hash,
        }
    }

    /// Whether the statement continues a log whose head is `head`.
    pub fn follows(&self, head: &RemovalHead) -> bool {
        head.seq.checked_add(1) == Some(self.seq) && self.previous == head.hash
    }
}

/// `DELETE /v1/devices/me` and `DELETE /v1/devices/<id>`. A request without
/// a body, or without `removal`, removes the device all the same and adds
/// nothing to the log.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct RemoveDevice {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub removal: Option<RemovalStatement>,
}

/// `POST /v1/pairings/<id>/decline`. `removal` removes the joining device.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct DeclinePairing {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub removal: Option<RemovalStatement>,
}

/// `POST /v1/account/sign-out-everywhere`. When `removals` is not empty it
/// holds one statement for each registered device, the caller's included,
/// in the order of the log.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SignOutEverywhere {
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub removals: Vec<RemovalStatement>,
}

/// `GET /v1/devices/removals?after=<seq>&limit=`: the statements after
/// `after`, in order, each with its removing device's certificate.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemovalPage {
    #[serde(default)]
    pub removals: Vec<RemovalStatement>,
    /// The `after` of the next page, absent on the last.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next: Option<u32>,
}
