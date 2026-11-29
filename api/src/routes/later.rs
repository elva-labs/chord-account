//! Transcripts and assets, which this API does not serve yet.

use crate::error::{ApiError, Result};
use crate::http::Response;

pub fn not_served() -> Result<Response> {
    Err(ApiError::not_found(
        "Transcripts and assets are not served yet.",
    ))
}
