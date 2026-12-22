//! The sender: the API's program run on messages from the queue, one at a
//! time. Before each message to a provider it reads the stop switch, the event, the
//! account and both devices, and drops what no longer stands. What the provider
//! answers decides whether the message is done, tried again later, or the
//! phone's registration removed.
//!
//! Nothing it logs or returns holds an id, an address, a token or anything
//! of an event but its state: each line names an outcome and, for a
//! refusal, the provider's status and public code.

use std::collections::HashMap;

use aws_sdk_dynamodb::operation::update_item::UpdateItemError;
use aws_sdk_dynamodb::types::KeysAndAttributes;
use chord_account_wire::{
    NotificationState, NotificationsCapability, NotificationsState, PushProvider, PushRegistration,
};
use serde_json::{Value, json};

use crate::App;
use crate::error::{ApiError, Result};
use crate::notifications::{self, StoredEvent, WAKE_SECONDS};
use crate::push::{PushError, RegistrationToken, Step};
use crate::queue::Message;
use crate::store::{self, Attrs, DAY, Expr, Item, META};

/// The times a message is tried at most. The queue's redrive policy moves it
/// to the dead-letter queue when it would be received once more.
pub const MAX_TRIES: u64 = 5;
/// A registration not refreshed for this long is removed.
const STALE_AFTER: u64 = 270 * DAY;
/// How long to wait before a message is tried again after no answer, or a
/// failure of the service's own.
const FAILURE_WAIT: u64 = 10;
/// The longest wait before a message is tried again: the whole of an event's
/// time to wake phones.
const MAX_WAIT: u64 = WAKE_SECONDS;

/// Whether `event` is a batch of messages from SQS.
pub fn is_event(event: &Value) -> bool {
    event["Records"].as_array().is_some_and(|records| {
        !records.is_empty()
            && records
                .iter()
                .all(|record| record["eventSource"] == "aws:sqs")
    })
}

/// Handles each message of the batch, and answers with those to be received
/// again: Lambda deletes the others from the queue.
pub async fn run(app: &App, event: &Value) -> Value {
    let mut failures = Vec::new();
    for record in event["Records"].as_array().into_iter().flatten() {
        if !handle(app, record).await {
            failures.push(json!({ "itemIdentifier": record["messageId"] }));
        }
    }
    json!({ "batchItemFailures": failures })
}

/// What became of one message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Outcome {
    /// Nothing more is to be done with it.
    Done,
    /// It is to be tried again no sooner than `at`, and not at all once
    /// `ends` has passed, when that is known.
    Later { at: u64, ends: Option<u64> },
}

/// Handles one message, and says whether it is done with.
async fn handle(app: &App, record: &Value) -> bool {
    let now = app.clock.now();
    let tries = record["attributes"]["ApproximateReceiveCount"]
        .as_str()
        .and_then(|count| count.parse().ok())
        .unwrap_or(1);
    let receipt = record["receiptHandle"].as_str().unwrap_or_default();
    // What is wrong with the body is not said, since serde's errors quote it.
    let Some(message) = record["body"]
        .as_str()
        .and_then(|body| serde_json::from_str::<Message>(body).ok())
    else {
        tracing::error!(outcome = "malformed", "chord_push");
        return true;
    };
    let (at, ends) = match deliver(app, &message, now).await {
        Outcome::Done => return true,
        Outcome::Later { at, ends } => (at, ends),
    };
    if tries >= MAX_TRIES {
        tracing::error!(outcome = "dead_letter", "chord_push");
        return false;
    }
    let wait = wait(at.saturating_sub(now), tries, random());
    if ends.is_some_and(|ends| now + wait >= ends) {
        tracing::info!(outcome = "dropped", reason = "expired", "chord_push");
        return true;
    }
    tracing::info!(outcome = "retried", wait, "chord_push");
    if let Err(error) = app.queue.delay(receipt, wait).await {
        // The message comes back after the queue's own visibility timeout.
        tracing::warn!(?error, "the wait before the next try was not set");
    }
    false
}

/// How long to wait before the next try: `base`, doubled for each try
/// after the first, and a random part of up to half of that added.
fn wait(base: u64, tries: u64, random: u64) -> u64 {
    let doubling = u32::try_from(tries.saturating_sub(1).min(10)).unwrap_or(10);
    let grown = base.max(1).saturating_mul(1 << doubling).min(MAX_WAIT);
    (grown + random % (grown / 2 + 1)).min(MAX_WAIT)
}

fn random() -> u64 {
    let mut bytes = [0; 8];
    getrandom::fill(&mut bytes).map_or(0, |()| u64::from_le_bytes(bytes))
}

fn dropped(reason: &'static str) -> Outcome {
    tracing::info!(outcome = "dropped", reason, "chord_push");
    Outcome::Done
}

/// A failure of the service's own, tried again as after no answer.
fn failed(now: u64, ends: Option<u64>, error: &ApiError) -> Outcome {
    tracing::warn!(?error, outcome = "failed", "chord_push");
    Outcome::Later {
        at: now + FAILURE_WAIT,
        ends,
    }
}

/// Sends the message when everything it depends on still stands.
async fn deliver(app: &App, message: &Message, now: u64) -> Outcome {
    let (stopped, event) = match read_inbox(app, message).await {
        Ok(read) => read,
        Err(error) => return failed(now, None, &error),
    };
    if stopped {
        return dropped("stopped");
    }
    let Some(event) = event else {
        return dropped("gone");
    };
    if event.state != NotificationState::Waiting {
        return dropped("ended");
    }
    let ends = (event.created + WAKE_SECONDS).min(event.expires);
    if now >= ends {
        return dropped("expired");
    }
    let phone = match read_account(app, message, &event, now).await {
        Ok(Ok(phone)) => phone,
        Ok(Err(reason)) => return dropped(reason),
        Err(error) => return failed(now, Some(ends), &error),
    };
    let capability = NotificationsCapability {
        state: NotificationsState::On,
        senders: app.config.notifications.senders.clone(),
    };
    let to = &phone.registration;
    if !capability.takes(to) {
        return dropped("no_sender");
    }
    if phone.refreshed + STALE_AFTER <= now {
        if let Err(error) = unregister(app, message, &phone).await {
            tracing::warn!(?error, "a stale registration was not removed");
        }
        return dropped("stale");
    }
    let result = match to.provider {
        PushProvider::Fcm => {
            let Some(sender) = &app.fcm else {
                return dropped("no_sender");
            };
            let token = RegistrationToken::new(to.address.clone());
            sender
                .send_within(&token, &message.event.to_string(), ends - now)
                .await
        }
        PushProvider::Apns => {
            let Some(sender) = app.apns.get(&to.environment) else {
                return dropped("no_sender");
            };
            sender
                .send(&to.address, phone.refreshed, message.event, ends)
                .await
        }
        PushProvider::Unknown => return dropped("no_sender"),
    };
    answered(app, message, &phone, result, now, ends).await
}

/// Acts on the provider’s answer.
async fn answered(
    app: &App,
    message: &Message,
    phone: &Registration,
    result: std::result::Result<(), PushError>,
    now: u64,
    ends: u64,
) -> Outcome {
    let provider = match phone.registration.provider {
        PushProvider::Fcm => "fcm",
        PushProvider::Apns => "apns",
        PushProvider::Unknown => "unknown",
    };
    let later = |at| Outcome::Later {
        at,
        ends: Some(ends),
    };
    match result {
        Ok(()) => {
            tracing::info!(outcome = "accepted", provider, "chord_push");
            Outcome::Done
        }
        Err(PushError::Unregistered) => {
            tracing::info!(outcome = "unregistered", provider, "chord_push");
            if let Err(error) = unregister(app, message, phone).await {
                tracing::warn!(?error, "an unregistered address was not removed");
            }
            Outcome::Done
        }
        Err(PushError::Later { step, at }) => {
            tracing::warn!(outcome = "later", step = step.name(), "chord_push");
            later(at)
        }
        Err(PushError::Unreachable(step)) => {
            tracing::warn!(outcome = "unreachable", step = step.name(), "chord_push");
            later(now + FAILURE_WAIT)
        }
        // FCM said it took the message; trying again could send it twice.
        Err(PushError::Unreadable(Step::Send)) => {
            tracing::warn!(outcome = "unreadable", step = "send", "chord_push");
            Outcome::Done
        }
        Err(PushError::Unreadable(step)) => {
            tracing::warn!(outcome = "unreadable", step = step.name(), "chord_push");
            later(now + FAILURE_WAIT)
        }
        // A bad signing key needs the operator. A failure to reach the
        // credential store is retried as an unreachable service.
        Err(PushError::BadKey) => {
            tracing::error!(
                outcome = "credentials",
                step = "apns_key",
                "chord_push_credentials"
            );
            Outcome::Done
        }
        Err(PushError::Credentials) => {
            tracing::error!(outcome = "credentials", "chord_push_credentials");
            later(now + FAILURE_WAIT)
        }
        Err(PushError::InvalidArgument) => {
            tracing::warn!(outcome = "invalid_argument", provider, "chord_push");
            Outcome::Done
        }
        Err(PushError::Refused {
            step: Step::Apns,
            status: status @ 500..=599,
            ..
        }) => {
            tracing::error!(
                outcome = "server_error",
                provider,
                status,
                "chord_push_apns_server_error"
            );
            Outcome::Done
        }
        // A provider refusal can affect every message. The alarm counts it.
        Err(PushError::Refused { step, status, code }) => {
            tracing::error!(
                outcome = "refused",
                provider,
                step = step.name(),
                status,
                code = code.as_deref().unwrap_or(""),
                "chord_push_refused"
            );
            Outcome::Done
        }
    }
}

/// The stop switch and the event, read in one request. The envelope is not
/// read.
async fn read_inbox(app: &App, message: &Message) -> Result<(bool, Option<StoredEvent>)> {
    let table = notifications::table(app)?;
    let keys = vec![
        notifications::stop_key(),
        notifications::event_key(&message.account, &message.event),
    ];
    let attributes = [
        "pk", "sk", "stopped", "host", "state", "created", "expires", "gen",
    ];
    let items = batch_get(app, table, keys, &attributes).await?;
    let mut stopped = false;
    let mut event = None;
    for item in &items {
        if item.str("pk")? == "SENDER" {
            stopped = notifications::is_stopped(Some(item));
        } else {
            event = Some(StoredEvent::from_item(item)?);
        }
    }
    Ok((stopped, event))
}

/// A phone's registration as the sender reads it.
struct Registration {
    registration: PushRegistration,
    refreshed: u64,
    held: Item,
}

/// The phone's registration, or why the message is dropped: the account is
/// gone or was reset since the event, either device is no longer
/// registered, or the phone has no registration.
async fn read_account(
    app: &App,
    message: &Message,
    event: &StoredEvent,
    now: u64,
) -> Result<std::result::Result<Registration, &'static str>> {
    let pk = store::pk(&message.account);
    let keys = vec![
        store::key(&pk, META),
        store::key(&pk, store::device_sk(&message.phone)),
        store::key(&pk, store::device_sk(&event.host)),
        store::key(&pk, store::revoked_sk(&message.phone)),
        store::key(&pk, store::revoked_sk(&event.host)),
    ];
    let items = batch_get(
        app,
        &app.config.table,
        keys,
        &["pk", "sk", "generation", "push", "ttl"],
    )
    .await?;
    let find = |sk: &str| {
        items
            .iter()
            .find(|item| item.str("sk").is_ok_and(|found| found == sk))
    };
    let Some(meta) = find(META) else {
        return Ok(Err("account_gone"));
    };
    if event.generation < meta.opt_num("generation")?.unwrap_or(0) {
        return Ok(Err("reset"));
    }
    for device in [&message.phone, &event.host] {
        if let Some(revoked) = find(&store::revoked_sk(device))
            && revoked.opt_num("ttl")?.is_none_or(|ttl| now < ttl)
        {
            return Ok(Err("removed"));
        }
    }
    if find(&store::device_sk(&event.host)).is_none() {
        return Ok(Err("removed"));
    }
    let Some(phone) = find(&store::device_sk(&message.phone)) else {
        return Ok(Err("removed"));
    };
    let Some(push) = phone.opt_map("push")? else {
        return Ok(Err("unregistered"));
    };
    let Ok(registration) = serde_json::from_value(json!({
        "provider": push.str("provider")?,
        "environment": push.str("environment")?,
        "address_version": push.small("address_version")?,
        "address": push.str("address")?,
    })) else {
        return Ok(Err("no_sender"));
    };
    Ok(Ok(Registration {
        registration,
        refreshed: push.num("refreshed")?,
        held: push.clone(),
    }))
}

/// A new registration can reuse the same address under another provider,
/// environment or refresh time. Only remove the map that was read.
async fn unregister(app: &App, message: &Message, phone: &Registration) -> Result<()> {
    let mut expr = Expr::default();
    let push = expr.name("push");
    let held = expr.value(aws_sdk_dynamodb::types::AttributeValue::M(
        phone.held.clone(),
    ));
    let condition = format!("{push} = {held}");
    let key = store::key(
        store::pk(&message.account),
        store::device_sk(&message.phone),
    );
    let result = app
        .db
        .update_item()
        .table_name(&app.config.table)
        .set_key(Some(key))
        .update_expression(format!("REMOVE {push}"))
        .condition_expression(condition)
        .set_expression_attribute_names(expr.names())
        .set_expression_attribute_values(expr.values())
        .send()
        .await;
    match result {
        Ok(_) => Ok(()),
        // The phone registered another address, or none, since it was read.
        Err(error)
            if matches!(
                error.as_service_error(),
                Some(UpdateItemError::ConditionalCheckFailedException(_))
            ) =>
        {
            Ok(())
        }
        Err(error) => Err(error.into()),
    }
}

/// Reads `keys` of `table`, and of each item only `attributes`.
async fn batch_get(
    app: &App,
    table: &str,
    keys: Vec<Item>,
    attributes: &[&str],
) -> Result<Vec<Item>> {
    let names: HashMap<String, String> = attributes
        .iter()
        .map(|name| (format!("#{name}"), (*name).to_owned()))
        .collect();
    let projection = attributes
        .iter()
        .map(|name| format!("#{name}"))
        .collect::<Vec<_>>()
        .join(", ");
    let mut pending = Some(
        KeysAndAttributes::builder()
            .set_keys(Some(keys))
            .projection_expression(projection)
            .set_expression_attribute_names(Some(names))
            .consistent_read(true)
            .build()?,
    );
    let mut items = Vec::new();
    let mut attempt = 0;
    while let Some(request) = pending.take() {
        let output = app
            .db
            .batch_get_item()
            .request_items(table, request)
            .send()
            .await?;
        if let Some(mut responses) = output.responses {
            items.extend(responses.remove(table).unwrap_or_default());
        }
        pending = output
            .unprocessed_keys
            .and_then(|mut unprocessed| unprocessed.remove(table))
            .filter(|left| !left.keys.is_empty());
        if pending.is_some() {
            attempt += 1;
            store::backoff(attempt).await?;
        }
    }
    Ok(items)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_wait_grows_and_has_a_random_part() {
        assert_eq!(wait(10, 1, 0), 10);
        assert_eq!(wait(10, 2, 0), 20);
        assert_eq!(wait(10, 3, 0), 40);
        assert_eq!(wait(60, 1, 0), 60);
        // Half of the wait at most is added.
        assert_eq!(wait(10, 1, 5), 15);
        assert_eq!(wait(10, 1, 6), 10);
        assert_eq!(wait(10, 2, 10), 30);
        // A Retry-After that has passed still waits.
        assert_eq!(wait(0, 1, 0), 1);
        assert_eq!(wait(10, 99, u64::MAX), MAX_WAIT);
    }

    #[test]
    fn a_batch_from_sqs_is_told_from_other_events() {
        assert!(is_event(
            &json!({ "Records": [{ "eventSource": "aws:sqs", "body": "{}" }] })
        ));
        assert!(!is_event(&json!({ "Records": [] })));
        assert!(!is_event(
            &json!({ "Records": [{ "eventSource": "aws:s3" }] })
        ));
        assert!(!is_event(&json!({ "source": "chord.inbox" })));
    }
}
