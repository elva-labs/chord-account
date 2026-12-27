use serde::{Deserialize, Serialize};

use crate::Record;

/// The body of every error the API returns.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ErrorBody {
    pub error: ErrorCode,
    #[serde(default)]
    pub message: String,
    /// With `version_conflict`, the record as it is now.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current: Option<Record>,
    /// With `upgrade_required`, the oldest Chord the API accepts.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_version: Option<String>,
    /// With `rate_limited` or `relay_unavailable`, the seconds to wait before trying again.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retry_after: Option<u64>,
    /// With `clock_skew`, the API's time.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub time: Option<u64>,
}

impl ErrorBody {
    pub fn new(error: ErrorCode, message: impl Into<String>) -> Self {
        Self {
            error,
            message: message.into(),
            current: None,
            min_version: None,
            retry_after: None,
            time: None,
        }
    }
}

/// What went wrong. A Chord that reads a code it does not know acts on the
/// status alone.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCode {
    BadRequest,
    Unauthorized,
    SignedOut,
    DeviceRevoked,
    DeviceRequired,
    SignInRequired,
    ClientNotAllowed,
    NotFound,
    NoKeys,
    /// The computer a message is for is no longer a device of the account.
    RecipientGone,
    VersionConflict,
    KeysExist,
    SchemaNewer,
    PairingClosed,
    TimeReused,
    DevicesChanged,
    CursorExpired,
    TooLarge,
    QuotaExceeded,
    UpgradeRequired,
    RateLimited,
    ClockSkew,
    Internal,
    RelayUnavailable,
    #[serde(other)]
    Unknown,
}

impl ErrorCode {
    /// The HTTP status the API answers with.
    pub fn status(self) -> u16 {
        match self {
            Self::BadRequest | Self::ClockSkew => 400,
            Self::Unauthorized | Self::SignedOut | Self::DeviceRevoked => 401,
            Self::DeviceRequired | Self::SignInRequired | Self::ClientNotAllowed => 403,
            Self::NotFound | Self::NoKeys | Self::RecipientGone => 404,
            Self::VersionConflict
            | Self::KeysExist
            | Self::SchemaNewer
            | Self::PairingClosed
            | Self::TimeReused
            | Self::DevicesChanged => 409,
            Self::CursorExpired => 410,
            Self::TooLarge | Self::QuotaExceeded => 413,
            Self::UpgradeRequired => 426,
            Self::RateLimited => 429,
            Self::Internal | Self::Unknown => 500,
            Self::RelayUnavailable => 503,
        }
    }
}
