//! The versions kept after a record was replaced or deleted.

use chord_account_wire::{HistoryList, is_valid_kind, is_valid_record_id};

use super::Context;
use crate::error::{ApiError, Result};
use crate::http::Response;
use crate::store::{self, Attrs, Range};

use super::records::{PAGE_BYTES, PAGE_ITEMS};

/// An entry's weight in a page, roughly: it has no body.
const ENTRY_BYTES: usize = 256;

/// The entries of the account, of a kind or of a record, in pages in the
/// order of their sort keys: by kind, then id, then version.
pub async fn list(ctx: &Context<'_>) -> Result<Response> {
    let kind = ctx.request.query("kind").filter(|kind| !kind.is_empty());
    let id = ctx.request.query("id").filter(|id| !id.is_empty());
    let prefix = match (kind, id) {
        (None, None) => "HIST#".to_owned(),
        (Some(kind), None) if is_valid_kind(kind) => format!("HIST#{kind}#"),
        (Some(kind), Some(id)) if is_valid_kind(kind) && is_valid_record_id(id) => {
            format!("HIST#{kind}#{id}#")
        }
        (None, Some(_)) => return Err(ApiError::bad_request("An id needs its kind.")),
        _ => return Err(ApiError::bad_request("The kind or the id is not valid.")),
    };
    let limit = match ctx.request.query_number("limit")? {
        None => PAGE_ITEMS,
        Some(0) => return Err(ApiError::bad_request("The limit is at least 1.")),
        Some(limit) => usize::try_from(limit).unwrap_or(PAGE_ITEMS).min(PAGE_ITEMS),
    };
    let after = match ctx
        .request
        .query("cursor")
        .filter(|cursor| !cursor.is_empty())
    {
        Some(cursor) => {
            let sk = store::decode_cursor(cursor)?;
            if !sk.starts_with(&prefix) {
                return Err(ApiError::bad_request("The cursor is not valid."));
            }
            Some(sk)
        }
        None => None,
    };
    let now = ctx.now();
    let generation = ctx.caller.meta.generation;
    let page = store::collect(
        ctx.app,
        &store::pk(&ctx.account()),
        &Range::Prefix(prefix),
        after.as_deref(),
        limit,
        PAGE_BYTES,
        |item| {
            if item.expired(now)? || !item.live(generation)? {
                return Ok(None);
            }
            Ok(Some((store::history_entry(item)?, ENTRY_BYTES)))
        },
    )
    .await?;
    let next = match (&page.last_sk, page.more) {
        (Some(last), true) => Some(store::encode_cursor(last)),
        _ => None,
    };
    Response::ok(&HistoryList {
        entries: page.values,
        next,
    })
}

/// A version kept, with its body.
pub async fn get(ctx: &Context<'_>, kind: &str, id: &str, version: &str) -> Result<Response> {
    let not_found = || ApiError::not_found("There is no such version.");
    let version: u64 = version.parse().map_err(|_| not_found())?;
    if !is_valid_kind(kind) || !is_valid_record_id(id) {
        return Err(not_found());
    }
    let item = store::get(
        ctx.app,
        store::key(
            store::pk(&ctx.account()),
            store::history_sk(kind, id, version),
        ),
    )
    .await?
    .ok_or_else(not_found)?;
    if item.expired(ctx.now())? || !item.live(ctx.caller.meta.generation)? {
        return Err(not_found());
    }
    Response::ok(&store::history_record(&item)?)
}
