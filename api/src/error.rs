//! The error every handler returns, and how it becomes a response.

use chord_account_wire::{ErrorBody, ErrorCode, Record};

/// A refusal the API answers with, or a failure it answers `500 internal` for.
#[derive(Debug)]
pub struct ApiError {
    /// Boxed, as it can carry a whole record and a `Result` is passed often.
    pub body: Box<ErrorBody>,
}

pub type Result<T> = std::result::Result<T, ApiError>;

impl ApiError {
    pub fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        Self {
            body: Box::new(ErrorBody::new(code, message)),
        }
    }

    pub fn status(&self) -> u16 {
        self.body.error.status()
    }

    pub fn bad_request(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::BadRequest, message)
    }

    pub fn not_found(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::NotFound, message)
    }

    pub fn unauthorized() -> Self {
        Self::new(
            ErrorCode::Unauthorized,
            "The token is missing or invalid, or the account is gone.",
        )
    }

    pub fn client_not_allowed() -> Self {
        Self::new(
            ErrorCode::ClientNotAllowed,
            "This request takes no token issued to this client.",
        )
    }

    pub fn device_required() -> Self {
        Self::new(
            ErrorCode::DeviceRequired,
            "This request needs a registered device.",
        )
    }

    pub fn version_conflict(current: Option<Record>) -> Self {
        let mut error = Self::new(
            ErrorCode::VersionConflict,
            "The record has changed since it was read.",
        );
        error.body.current = current;
        error
    }

    pub fn too_large(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::TooLarge, message)
    }

    pub fn quota_exceeded(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::QuotaExceeded, message)
    }

    pub fn rate_limited(retry_after: u64) -> Self {
        let mut error = Self::new(
            ErrorCode::RateLimited,
            "Too many requests of this kind this hour.",
        );
        error.body.retry_after = Some(retry_after);
        error
    }

    pub fn upgrade_required(min_version: &str) -> Self {
        let mut error = Self::new(
            ErrorCode::UpgradeRequired,
            "This version of Chord is too old to sync.",
        );
        error.body.min_version = Some(min_version.to_owned());
        error
    }

    pub fn pairing_closed() -> Self {
        Self::new(
            ErrorCode::PairingClosed,
            "The pairing is not in a state this request can move it from, or has expired.",
        )
    }

    /// The answer to a device ticket request whose time is too far from
    /// `now`, the API's own.
    pub fn clock_skew(now: u64) -> Self {
        let mut error = Self::new(
            ErrorCode::ClockSkew,
            "The time is more than two minutes from the server's.",
        );
        error.body.time = Some(now);
        error
    }

    /// A failure that is the server's, logged with its cause and answered
    /// without it.
    pub fn internal(cause: impl std::fmt::Display) -> Self {
        tracing::error!(%cause, "internal error");
        Self::new(ErrorCode::Internal, "Something went wrong on the server.")
    }
}

impl<E, R> From<aws_sdk_dynamodb::error::SdkError<E, R>> for ApiError
where
    E: std::error::Error + 'static,
    R: std::fmt::Debug,
{
    fn from(error: aws_sdk_dynamodb::error::SdkError<E, R>) -> Self {
        Self::internal(aws_sdk_dynamodb::error::DisplayErrorContext(error))
    }
}

impl From<aws_sdk_dynamodb::error::BuildError> for ApiError {
    fn from(error: aws_sdk_dynamodb::error::BuildError) -> Self {
        Self::internal(error)
    }
}
