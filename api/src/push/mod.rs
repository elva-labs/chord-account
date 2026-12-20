//! Sending data messages to Android phones through Firebase Cloud Messaging,
//! as a Google service account reached from the function's own AWS role. No
//! Google key is stored anywhere: `token` signs a request with the role's
//! credentials, which Google exchanges for a short-lived access token.
//!
//! No token, registration token or message id is logged or put in an error.

pub mod config;
pub mod fcm;
pub mod proof;
pub mod token;

mod answer;
mod subject;

use std::time::Duration;

pub use config::PushConfig;
pub use fcm::{RegistrationToken, Sender};
pub use token::Tokens;

/// How long one call to Google may take.
const CALL_TIMEOUT: Duration = Duration::from_secs(5);

/// The call to Google that an error came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    /// Google's Security Token Service, which checks the AWS role.
    Exchange,
    /// The IAM Credentials API, which gives the service account's token.
    Impersonation,
    /// FCM.
    Send,
}

impl Step {
    pub fn name(self) -> &'static str {
        match self {
            Self::Exchange => "exchange",
            Self::Impersonation => "impersonation",
            Self::Send => "send",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PushError {
    /// The function's AWS credentials could not be read or signed with.
    Credentials,
    /// No answer came, so whether the call took effect is not known.
    Unreachable(Step),
    /// The answer was a success that does not read.
    Unreadable(Step),
    /// FCM no longer knows the registration token, which is to be forgotten.
    Unregistered,
    /// FCM does not take the message. The registration token may be
    /// malformed, but so may anything else in the message, so this alone is
    /// no reason to forget it.
    InvalidArgument,
    /// Google is over a limit, unavailable or failed for the moment, and is
    /// to be asked nothing more before `at`, in seconds since 1970. Waiting
    /// is the caller's, since a function is billed while it sleeps, and so is
    /// waiting longer each time the same message comes back with this.
    Later { step: Step, at: u64 },
    /// Any other refusal, with the code Google names.
    Refused {
        step: Step,
        status: u16,
        code: Option<String>,
    },
}

impl std::fmt::Display for PushError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Credentials => f.write_str("the AWS credentials could not be used"),
            Self::Unreachable(step) => write!(f, "the {} got no answer", step.name()),
            Self::Unreadable(step) => write!(f, "the {}'s answer does not read", step.name()),
            Self::Unregistered => f.write_str("the registration token is no longer registered"),
            Self::InvalidArgument => f.write_str("FCM does not take the message"),
            Self::Later { step, at } => write!(f, "the {} is to wait until {at}", step.name()),
            Self::Refused { step, status, code } => write!(
                f,
                "the {} was refused with {status} {}",
                step.name(),
                code.as_deref().unwrap_or("and no code")
            ),
        }
    }
}

impl std::error::Error for PushError {}

/// The client every call to Google is made with. It follows no redirect, so
/// a token goes only where the configuration says.
pub fn http_client() -> reqwest::Result<reqwest::Client> {
    reqwest::Client::builder()
        .timeout(CALL_TIMEOUT)
        .redirect(reqwest::redirect::Policy::none())
        .build()
}
