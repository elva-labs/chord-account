//! Reading what Google answers.

use aws_smithy_types::date_time::{DateTime, Format};
use reqwest::header::{HeaderMap, RETRY_AFTER};
use serde_json::Value;

use super::{PushError, Step};

/// How long to wait after a 429 that does not say. FCM's documentation asks
/// for at least a minute.
const QUOTA_WAIT: u64 = 60;
/// How long to wait after a 500 or a 503 that does not say. FCM's
/// documentation asks for at least ten seconds before any retry.
const FAILURE_WAIT: u64 = 10;

/// Sends `request` and returns the body of a success, or what the refusal
/// means.
pub async fn read(
    step: Step,
    now: u64,
    request: reqwest::RequestBuilder,
) -> Result<Value, PushError> {
    // The error holds the address, and no more is said than that there was
    // no answer.
    let response = request
        .send()
        .await
        .map_err(|_| PushError::Unreachable(step))?;
    let status = response.status();
    let wait = retry_after(response.headers(), now);
    let body = response
        .bytes()
        .await
        .map_err(|_| PushError::Unreachable(step))?;
    if status.is_success() {
        return serde_json::from_slice(&body).map_err(|_| PushError::Unreadable(step));
    }
    let default = match status.as_u16() {
        429 => Some(QUOTA_WAIT),
        500 | 503 => Some(FAILURE_WAIT),
        _ => None,
    };
    if let Some(default) = default {
        return Err(PushError::Later {
            step,
            at: now.saturating_add(wait.unwrap_or(default)),
        });
    }
    Err(PushError::Refused {
        step,
        status: status.as_u16(),
        code: code(&serde_json::from_slice(&body).unwrap_or_default()),
    })
}

/// The seconds a `Retry-After` asks for, given as a number or as a date.
pub(super) fn retry_after(headers: &HeaderMap, now: u64) -> Option<u64> {
    let value = headers.get(RETRY_AFTER)?.to_str().ok()?.trim();
    value.parse().ok().or_else(|| {
        let at = DateTime::from_str(value, Format::HttpDate).ok()?.secs();
        Some(u64::try_from(at).ok()?.saturating_sub(now))
    })
}

/// The code a refusal names: FCM's own, else the API's status, else an OAuth
/// error. Google's message beside it is left out, as it may quote the
/// request.
fn code(body: &Value) -> Option<String> {
    let error = &body["error"];
    let fcm = error["details"].as_array().and_then(|details| {
        details
            .iter()
            .filter(|detail| {
                detail["@type"] == "type.googleapis.com/google.firebase.fcm.v1.FcmError"
            })
            .find_map(|detail| detail["errorCode"].as_str())
    });
    fcm.or_else(|| error["status"].as_str())
        .or_else(|| error.as_str())
        .filter(|code| {
            // An opaque address can look like an error code. Only named
            // provider constants are safe to put into a logged error.
            matches!(
                *code,
                "UNSPECIFIED_ERROR"
                    | "INVALID_ARGUMENT"
                    | "UNREGISTERED"
                    | "SENDER_ID_MISMATCH"
                    | "QUOTA_EXCEEDED"
                    | "UNAVAILABLE"
                    | "INTERNAL"
                    | "THIRD_PARTY_AUTH_ERROR"
                    | "NOT_FOUND"
                    | "UNAUTHENTICATED"
                    | "PERMISSION_DENIED"
                    | "RESOURCE_EXHAUSTED"
                    | "FAILED_PRECONDITION"
                    | "invalid_request"
                    | "invalid_client"
                    | "invalid_grant"
                    | "unauthorized_client"
                    | "unsupported_grant_type"
                    | "invalid_scope"
                    | "invalid_target"
                    | "access_denied"
            )
        })
        .map(str::to_owned)
}
