//! The change feed: what changed after a position, each record once and in
//! its current form.

use std::collections::HashMap;

use chord_account_wire::{Change, Changes, ErrorCode};

use super::{Context, messages};
use crate::error::{ApiError, Result};
use crate::feed::FeedChange;
use crate::http::Response;
use crate::store::{self, Attrs, Item, Range};

const DEFAULT_LIMIT: u64 = 200;
const MAX_LIMIT: u64 = 500;
/// A page holds about this many bytes, below the 6 MB a Lambda answers.
const PAGE_BYTES: usize = 4 << 20;
/// A change's weight in a page besides a record's own.
const CHANGE_BYTES: usize = 128;

pub async fn get(ctx: &Context<'_>) -> Result<Response> {
    let since = ctx
        .request
        .query_number("since")?
        .ok_or_else(|| ApiError::bad_request("since is required."))?;
    let limit = match ctx.request.query_number("limit")? {
        None => DEFAULT_LIMIT,
        Some(0) => return Err(ApiError::bad_request("The limit is at least 1.")),
        Some(limit) => limit.min(MAX_LIMIT),
    };
    let meta = &ctx.caller.meta;
    if since > meta.feed {
        return Err(ApiError::bad_request("since is past the feed's position."));
    }
    if since == meta.feed {
        return Response::ok(&Changes {
            changes: Vec::new(),
            next_since: since,
            more: false,
            mail: messages::has_mail(ctx).await,
        });
    }
    if since + 1 < meta.feed_floor {
        return Err(expired());
    }

    let account = ctx.account();
    let pk = store::pk(&account);
    let last = meta.feed.min(since + limit);
    let items = store::query_all(
        ctx.app,
        &pk,
        &Range::Between(store::feed_sk(since + 1), store::feed_sk(last)),
        false,
    )
    .await?;
    let now = ctx.now();
    let mut read = Vec::with_capacity(items.len());
    for (offset, item) in items.iter().enumerate() {
        let position = feed_position(item)?;
        // The feed holds every position up to its own; one missing or past
        // its time is one the feed no longer keeps.
        if position != since + 1 + offset as u64 || item.expired(now)? {
            return Err(expired());
        }
        read.push((position, FeedChange::from_item(item)?));
    }
    if read.len() as u64 != last - since {
        return Err(expired());
    }

    // Each record appears at the last place it changed in the page.
    let mut last_change = HashMap::new();
    for (position, change) in &read {
        if let Some(FeedChange::Record { kind, id }) = change {
            last_change.insert((kind.clone(), id.clone()), *position);
        }
    }
    let keys = last_change
        .keys()
        .map(|(kind, id)| store::key(&pk, store::record_sk(kind, id)))
        .collect();
    let mut records = HashMap::new();
    for item in store::batch_get(ctx.app, keys).await? {
        if !item.live(meta.generation)? {
            continue;
        }
        let record = store::record_from_item(&item)?;
        records.insert((record.kind.clone(), record.id.clone()), record);
    }

    let mut changes = Vec::new();
    let mut bytes = 0;
    let mut next_since = since;
    for (position, change) in read {
        let (change, weight) = match change {
            Some(FeedChange::Record { kind, id }) => {
                if last_change.get(&(kind.clone(), id.clone())) != Some(&position) {
                    next_since = position;
                    continue;
                }
                // A record the sweep has removed since, or one a reset left
                // behind, has nothing to show.
                let Some(record) = records.remove(&(kind, id)) else {
                    next_since = position;
                    continue;
                };
                let weight = store::record_weight(&record) + CHANGE_BYTES;
                (
                    Change::Record {
                        feed: position,
                        record,
                    },
                    weight,
                )
            }
            Some(FeedChange::Device { id, removed }) => (
                Change::Device {
                    feed: position,
                    device_id: id,
                    removed,
                },
                CHANGE_BYTES,
            ),
            Some(FeedChange::Keys { epoch }) => (
                Change::Keys {
                    feed: position,
                    epoch,
                },
                CHANGE_BYTES,
            ),
            Some(FeedChange::Pairing { id }) => (
                Change::Pairing {
                    feed: position,
                    pairing_id: id,
                },
                CHANGE_BYTES,
            ),
            Some(FeedChange::Transcript { session, removed }) => (
                Change::Transcript {
                    feed: position,
                    session_id: session,
                    removed,
                },
                CHANGE_BYTES,
            ),
            Some(FeedChange::Account) => (Change::Account { feed: position }, CHANGE_BYTES),
            None => {
                next_since = position;
                continue;
            }
        };
        if !changes.is_empty() && bytes + weight > PAGE_BYTES {
            break;
        }
        bytes += weight;
        changes.push(change);
        next_since = position;
    }
    Response::ok(&Changes {
        changes,
        next_since,
        more: next_since < meta.feed,
        mail: messages::has_mail(ctx).await,
    })
}

fn feed_position(item: &Item) -> Result<u64> {
    store::sk_rest(item, "FEED#")?
        .parse()
        .map_err(|_| ApiError::internal("a feed item has a malformed sort key"))
}

fn expired() -> ApiError {
    ApiError::new(
        ErrorCode::CursorExpired,
        "The feed no longer holds that position; list the records again.",
    )
}
