//! IoT Core calls the relay authorizer at connect and policy refresh.
//! Log only fixed refusal reasons and service error codes.

use aws_sdk_dynamodb::error::ProvideErrorMetadata;
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use chord_account_wire::{Id, TOPIC_PREFIX, all_filter, device_filter};
use serde_json::{Value, json};

use crate::App;
pub use crate::admission::Keys;
use crate::admission::{self, Allowed};

/// How often IoT asks again, in seconds.
const REFRESH_AFTER: u64 = 300;
/// The least `disconnectAfterInSeconds` IoT takes.
const LEAST_DISCONNECT: u64 = 300;

/// Whether `event` is IoT's call to a custom authorizer.
pub fn is_event(event: &Value) -> bool {
    event.get("protocolData").is_some() && event.get("connectionMetadata").is_some()
}

/// IoT's answer to `event`.
pub async fn authorize(app: &App, event: &Value) -> Value {
    match check(app, event).await {
        Ok(allowed) => answer(app, &allowed),
        Err(reason) => {
            tracing::info!(reason, "a relay connection is refused");
            json!({ "isAuthenticated": false })
        }
    }
}

async fn check<'a>(app: &'a App, event: &Value) -> Result<Allowed<'a>, &'static str> {
    if app.config.relay.iot_arn.is_none() || app.config.relay.issuer.is_none() {
        return Err("the authorizer is not configured");
    }
    let mqtt = &event["protocolData"]["mqtt"];
    let token = mqtt["password"]
        .as_str()
        .and_then(|password| STANDARD.decode(password).ok())
        .and_then(|bytes| String::from_utf8(bytes).ok())
        .ok_or("no token")?;
    let allowed = admission::admit(
        app,
        admission::Broker::Iot,
        &token,
        mqtt["clientId"].as_str(),
        mqtt["username"].as_str().and_then(chord_version),
    )
    .await
    .map_err(admission::Failure::reason)?;
    if allowed.settings.own_host.is_some() {
        // Refreshes renew the record. Only active hours are queried, regardless of TTL cleanup lag.
        let now = app.clock.now();
        use aws_sdk_dynamodb::types::AttributeValue::{N, S};
        app.db
            .put_item()
            .table_name(&app.config.table)
            .item("pk", S(format!("IOT#{}", now / 3600)))
            .item("sk", S(allowed.device.to_string()))
            .item("ownerHash", S(admission::account_hash(&allowed.account)))
            .item("ttl", N((now + 1200).to_string()))
            .send()
            .await
            .map_err(|error| {
                tracing::error!(
                    reason = "grant_write",
                    code = error.code().unwrap_or("transport"),
                    "IoT grant could not be recorded"
                );
                "IoT grant could not be recorded"
            })?;
    }
    Ok(allowed)
}

/// The version in a user name of the form `?v=<version>`, among any other
/// query parameters, which are ignored.
fn chord_version(username: &str) -> Option<&str> {
    let (_, query) = username.split_once('?')?;
    query
        .split('&')
        .find_map(|pair| pair.strip_prefix("v="))
        .filter(|version| !version.is_empty())
}

fn hex(id: &Id) -> String {
    id.as_bytes().iter().map(|b| format!("{b:02x}")).collect()
}

fn answer(app: &App, allowed: &Allowed<'_>) -> Value {
    let arn = allowed.settings.iot_arn.as_deref().unwrap_or_default();
    let (account, device) = (allowed.account, allowed.device);
    let policy = json!({
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": "iot:Connect",
                "Resource": format!("{arn}:client/{device}"),
            },
            {
                "Effect": "Allow",
                "Action": "iot:Publish",
                "Resource": format!("{arn}:topic/{TOPIC_PREFIX}/{account}/*/{device}"),
            },
            {
                "Effect": "Allow",
                "Action": "iot:Subscribe",
                "Resource": [
                    format!("{arn}:topicfilter/{}", device_filter(&account, &device)),
                    format!("{arn}:topicfilter/{}", all_filter(&account)),
                ],
            },
            {
                "Effect": "Allow",
                "Action": "iot:Receive",
                "Resource": [
                    format!("{arn}:topic/{TOPIC_PREFIX}/{account}/{device}/*"),
                    format!("{arn}:topic/{TOPIC_PREFIX}/{account}/all/*"),
                ],
            },
        ],
    });
    let left = allowed.exp.saturating_sub(app.clock.now());
    json!({
        "isAuthenticated": true,
        "principalId": format!("{}{}", hex(&account), hex(&device)),
        "refreshAfterInSeconds": REFRESH_AFTER,
        "disconnectAfterInSeconds": left.max(LEAST_DISCONNECT),
        "policyDocuments": [policy.to_string()],
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_version_is_read_from_the_user_name() {
        assert_eq!(chord_version("?v=1.0.0-beta.21"), Some("1.0.0-beta.21"));
        assert_eq!(chord_version("?x=1&v=1.2.0&y"), Some("1.2.0"));
        assert_eq!(chord_version("?v="), None);
        assert_eq!(chord_version("v=1.2.0"), None);
        assert_eq!(chord_version(""), None);
    }

    #[test]
    fn only_iots_event_is_taken_for_one() {
        assert!(is_event(&json!({
            "protocolData": { "mqtt": {} },
            "connectionMetadata": { "id": "c" },
        })));
        assert!(!is_event(&json!({ "source": "chord.sweep" })));
        assert!(!is_event(
            &json!({ "rawPath": "/v1/relay", "protocolData": {} })
        ));
    }
}
