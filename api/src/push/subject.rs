//! The token that shows Google which AWS role the function runs as: a
//! signed `GetCallerIdentity` request, which Google sends to AWS itself and
//! reads the role's ARN from the answer. The request names the workload
//! identity provider it is for, so it is of no use to anyone else.

use std::time::{Duration, UNIX_EPOCH};

use aws_credential_types::Credentials;
use aws_sigv4::http_request::{SignableBody, SignableRequest, SigningSettings, sign};
use aws_sigv4::sign::v4;
use percent_encoding::{NON_ALPHANUMERIC, utf8_percent_encode};
use serde_json::{Value, json};

use super::{PushConfig, PushError};

const TARGET: &str = "x-goog-cloud-target-resource";

/// The subject token at `now`: the request as JSON, percent-encoded.
pub fn token(config: &PushConfig, credentials: Credentials, now: u64) -> Result<String, PushError> {
    let url = format!(
        "{}?Action=GetCallerIdentity&Version=2011-06-15",
        config.aws_sts
    );
    let host = config
        .aws_sts
        .split_once("://")
        .map_or(config.aws_sts.as_str(), |(_, host)| host);
    let headers = [("host", host), (TARGET, config.audience.as_str())];

    let identity = credentials.into();
    let params = v4::SigningParams::builder()
        .identity(&identity)
        .region(&config.region)
        .name("sts")
        .time(UNIX_EPOCH + Duration::from_secs(now))
        .settings(SigningSettings::default())
        .build()
        .map_err(|_| PushError::Credentials)?
        .into();
    let request = SignableRequest::new("POST", &url, headers.into_iter(), SignableBody::empty())
        .map_err(|_| PushError::Credentials)?;
    let (signed, _) = sign(request, &params)
        .map_err(|_| PushError::Credentials)?
        .into_parts();

    let headers: Vec<Value> = headers
        .into_iter()
        .chain(signed.headers())
        .map(|(key, value)| json!({ "key": key, "value": value }))
        .collect();
    let request = json!({ "url": url, "method": "POST", "headers": headers });
    Ok(utf8_percent_encode(&request.to_string(), NON_ALPHANUMERIC).to_string())
}
