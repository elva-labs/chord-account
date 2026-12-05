//! Records: the listing, a record, a write and a delete.

use chord_account_wire::{
    HistoryReason, Id, PutRecord, Record, RecordPage, TOMBSTONE_BYTES, WriteResult, is_valid_kind,
    is_valid_record_id,
};

use super::Context;
use crate::error::{ApiError, Result};
use crate::feed::{self, FeedChange, MetaUpdate, Write};
use crate::http::Response;
use crate::rate;
use crate::store::{self, Attrs, Meta, Range};

/// A page holds at most this many records.
pub const PAGE_ITEMS: usize = 500;
/// A page holds about this many bytes, below the 6 MB a Lambda answers.
pub const PAGE_BYTES: usize = 4 << 20;

/// Every record of the account, or of a kind, tombstones included, in pages.
/// The cursor carries the feed position of the listing's first page, so
/// every page reports where to follow the feed from.
pub async fn list(ctx: &Context<'_>) -> Result<Response> {
    let kind = ctx.request.query("kind").filter(|kind| !kind.is_empty());
    if let Some(kind) = kind
        && !is_valid_kind(kind)
    {
        return Err(ApiError::bad_request("The kind is not valid."));
    }
    let prefix = match kind {
        Some(kind) => format!("REC#{kind}#"),
        None => "REC#".to_owned(),
    };
    let (feed, after) = match ctx.request.query("after").filter(|after| !after.is_empty()) {
        Some(cursor) => {
            let cursor = store::decode_cursor(cursor)?;
            let (feed, sk) = cursor
                .split_once('#')
                .and_then(|(feed, sk)| Some((feed.parse::<u64>().ok()?, sk.to_owned())))
                .filter(|(_, sk)| sk.starts_with(&prefix))
                .ok_or_else(|| ApiError::bad_request("The cursor is not valid."))?;
            (feed, Some(sk))
        }
        None => (ctx.caller.meta.feed, None),
    };
    let generation = ctx.caller.meta.generation;
    let page = store::collect(
        ctx.app,
        &store::pk(&ctx.account()),
        &Range::Prefix(prefix),
        after.as_deref(),
        PAGE_ITEMS,
        PAGE_BYTES,
        |item| {
            if !item.live(generation)? {
                return Ok(None);
            }
            let record = store::record_from_item(item)?;
            let weight = store::record_weight(&record);
            Ok(Some((record, weight)))
        },
    )
    .await?;
    let next = match (&page.last_sk, page.more) {
        (Some(last), true) => Some(store::encode_cursor(&format!("{feed}#{last}"))),
        _ => None,
    };
    Response::ok(&RecordPage {
        records: page.values,
        next,
        feed,
    })
}

pub async fn get(ctx: &Context<'_>, kind: &str, id: &str) -> Result<Response> {
    check_names(kind, id)?;
    let record = load(ctx, kind, id, ctx.caller.meta.generation)
        .await?
        .ok_or_else(not_found)?;
    Response::ok(&record)
}

/// Writes a record, or deletes it with a sealed tombstone when the request
/// says it deletes.
pub async fn put(ctx: &Context<'_>, kind: &str, id: &str) -> Result<Response> {
    check_names(kind, id)?;
    let request: PutRecord = ctx.request.json()?;
    if request.deleted {
        return delete_with(ctx, kind, id, request.if_version, Some(request)).await;
    }
    let limits = &ctx.app.config.limits;
    let size = request.body.0.len() as u64;
    if size > limits.record_bytes {
        return Err(ApiError::too_large(format!(
            "A record's body is at most {} bytes.",
            limits.record_bytes
        )));
    }
    let account = ctx.account();
    rate::count(ctx.app, &account, rate::WRITES, limits.writes_per_hour).await?;
    let now = ctx.now();
    let caller = ctx.caller.device_id();
    let committed = feed::write(ctx.app, &account, &ctx.caller.meta, async |meta| {
        let current = load(ctx, kind, id, meta.generation).await?;
        let version = current.as_ref().map_or(0, |record| record.version);
        if request.if_version != version {
            return Err(ApiError::version_conflict(current));
        }
        if request.schema < meta.schema(kind) {
            return Err(ApiError::new(
                chord_account_wire::ErrorCode::SchemaNewer,
                "A newer schema of this kind has been written.",
            ));
        }
        if current.is_none() && meta.records >= limits.records {
            return Err(ApiError::quota_exceeded(
                "The account holds as many records as it may.",
            ));
        }
        let old_size = current.as_ref().map_or(0, |record| record.size);
        if size > old_size
            && meta.record_bytes - old_size.min(meta.record_bytes) + size
                > limits.total_record_bytes
        {
            return Err(ApiError::quota_exceeded(
                "The account's records hold as many bytes as they may.",
            ));
        }
        let record = Record {
            kind: kind.to_owned(),
            id: id.to_owned(),
            version: version + 1,
            schema: request.schema,
            updated: now,
            updated_by: caller,
            chord_version: ctx.chord_version.clone(),
            size,
            deleted: false,
            body: Some(request.body.clone()),
        };
        let mut write = Write::new(record.version);
        write.needs_device(ctx.app, &account, &caller)?;
        write.items.push(feed::put_at_version(
            ctx.app,
            store::record_item(&account, &record),
            version,
            meta.generation,
        )?);
        if let Some(current) = current.as_ref().filter(|current| !current.deleted) {
            write.items.push(feed::put(
                ctx.app,
                store::history_item(&account, current, HistoryReason::Replaced, now),
            )?);
        }
        let mut update = MetaUpdate::default()
            .add("records", i64::from(current.is_none()))
            .add("record_bytes", size as i64 - old_size as i64);
        if request.schema > meta.schema(kind) {
            let mut schemas = meta.schemas.clone();
            schemas.insert(kind.to_owned(), request.schema);
            update = update.set("schemas", store::schemas_attr(&schemas));
        }
        write.meta = update;
        write.changes.push(FeedChange::Record {
            kind: kind.to_owned(),
            id: id.to_owned(),
        });
        Ok(write)
    })
    .await?;
    Response::ok(&WriteResult {
        version: committed.value,
        feed: committed.feed,
    })
}

/// Deletes a record without a tombstone: it keeps its key and a new
/// version, without a body, until the sweep removes it.
pub async fn delete(ctx: &Context<'_>, kind: &str, id: &str) -> Result<Response> {
    check_names(kind, id)?;
    let if_version = ctx
        .request
        .query_number("if_version")?
        .ok_or_else(|| ApiError::bad_request("if_version is required."))?;
    delete_with(ctx, kind, id, if_version, None).await
}

/// Deletes the record at `if_version`, keeping `sealed`'s body as its
/// tombstone when there is one. The deleted record keeps its key until the
/// sweep removes it. Deleting a deleted record at its version changes
/// nothing.
async fn delete_with(
    ctx: &Context<'_>,
    kind: &str,
    id: &str,
    if_version: u64,
    sealed: Option<PutRecord>,
) -> Result<Response> {
    if let Some(sealed) = &sealed {
        if sealed.body.0.is_empty() {
            return Err(ApiError::bad_request("A deletion needs its tombstone."));
        }
        if sealed.body.0.len() > TOMBSTONE_BYTES {
            return Err(ApiError::too_large(format!(
                "A tombstone is at most {TOMBSTONE_BYTES} bytes."
            )));
        }
    }
    let account = ctx.account();
    let limits = &ctx.app.config.limits;
    rate::count(ctx.app, &account, rate::WRITES, limits.writes_per_hour).await?;
    let now = ctx.now();
    let caller = ctx.caller.device_id();
    let committed = feed::write(ctx.app, &account, &ctx.caller.meta, async |meta| {
        let current = load(ctx, kind, id, meta.generation)
            .await?
            .ok_or_else(not_found)?;
        if current.version != if_version {
            return Err(ApiError::version_conflict(Some(current)));
        }
        if current.deleted {
            return Ok(Write::new(current.version));
        }
        deletion(ctx, &account, meta, current, sealed.as_ref(), caller, now)
    })
    .await?;
    Response::ok(&WriteResult {
        version: committed.value,
        feed: committed.feed,
    })
}

/// The write that replaces `current` with its tombstone: `sealed`'s body
/// and schema, or no body and `current`'s schema.
fn deletion(
    ctx: &Context<'_>,
    account: &Id,
    meta: &Meta,
    current: Record,
    sealed: Option<&PutRecord>,
    caller: Id,
    now: u64,
) -> Result<Write<u64>> {
    let tombstone = Record {
        version: current.version + 1,
        schema: sealed.map_or(current.schema, |sealed| sealed.schema),
        updated: now,
        updated_by: caller,
        chord_version: ctx.chord_version.clone(),
        size: 0,
        deleted: true,
        body: sealed.map(|sealed| sealed.body.clone()),
        ..current.clone()
    };
    let mut write = Write::new(tombstone.version);
    write.needs_device(ctx.app, account, &caller)?;
    write.items.push(feed::put_at_version(
        ctx.app,
        store::record_item(account, &tombstone),
        current.version,
        meta.generation,
    )?);
    write.items.push(feed::put(
        ctx.app,
        store::history_item(account, &current, HistoryReason::Deleted, now),
    )?);
    write.meta = MetaUpdate::default().add("record_bytes", -(current.size as i64));
    write.changes.push(FeedChange::Record {
        kind: current.kind.clone(),
        id: current.id.clone(),
    });
    Ok(write)
}

/// A kind or id that does not match its pattern names no record.
fn check_names(kind: &str, id: &str) -> Result<()> {
    if is_valid_kind(kind) && is_valid_record_id(id) {
        Ok(())
    } else {
        Err(not_found())
    }
}

/// The record as the account's `generation` holds it.
async fn load(ctx: &Context<'_>, kind: &str, id: &str, generation: u64) -> Result<Option<Record>> {
    let item = store::get(
        ctx.app,
        store::key(store::pk(&ctx.account()), store::record_sk(kind, id)),
    )
    .await?;
    match item {
        Some(item) if item.live(generation)? => Ok(Some(store::record_from_item(&item)?)),
        _ => Ok(None),
    }
}

fn not_found() -> ApiError {
    ApiError::not_found("There is no such record.")
}
