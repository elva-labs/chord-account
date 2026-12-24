//! Transcripts: the listing, a session's transcript and its segments,
//! beginning and committing a segment, and removing transcripts.

use chord_account_wire::{
    BeginSegment, Bytes, CommitResult, EvictResult, EvictTranscripts, Id, TranscriptPage,
};

use super::Context;
use crate::App;
use crate::error::{ApiError, Result};
use crate::feed::{self, FeedChange, MetaUpdate, Write};
use crate::http::Response;
use crate::rate;
use crate::storage;
use crate::store::{self, Attrs, DAY, Expr, Meta, Range, StoredSegment, StoredTranscript};

/// A page of the listing holds at most this many transcripts.
pub const PAGE_ITEMS: usize = 1_000;
/// A page holds about this many bytes, below the 6 MB a Lambda answers.
pub const PAGE_BYTES: usize = 4 << 20;
/// What a transcript in the listing weighs, at most, in bytes of JSON.
const LISTED_BYTES: usize = 200;
/// A removal writes at most this many transcripts in one transaction, with
/// a feed change for each.
const REMOVALS: usize = 40;
/// A commit removes transcripts in at most this many rounds to bring the
/// account under its limit.
const EVICTION_ROUNDS: usize = 8;
/// The held transcripts one read of the index returns.
const HELD_PAGE: i32 = 100;

/// The account's transcripts in order of session id, removed ones
/// included, without their segments.
pub async fn list(ctx: &Context<'_>) -> Result<Response> {
    let prefix = "TRANSCRIPT#";
    let after = match ctx.request.query("after").filter(|after| !after.is_empty()) {
        Some(cursor) => {
            let sk = store::decode_cursor(cursor)?;
            if !sk.starts_with(prefix) {
                return Err(ApiError::bad_request("The cursor is not valid."));
            }
            Some(sk)
        }
        None => None,
    };
    let generation = ctx.caller.meta.generation;
    let page = store::collect(
        ctx.app,
        &store::pk(&ctx.account()),
        &Range::Prefix(prefix.to_owned()),
        after.as_deref(),
        PAGE_ITEMS,
        PAGE_BYTES,
        |item| {
            if !item.live(generation)? {
                return Ok(None);
            }
            let transcript = StoredTranscript::from_item(item)?;
            Ok(Some((transcript.to_wire(Vec::new()), LISTED_BYTES)))
        },
    )
    .await?;
    let next = match (&page.last_sk, page.more) {
        (Some(last), true) => Some(store::encode_cursor(last)),
        _ => None,
    };
    Response::ok(&TranscriptPage {
        transcripts: page.values,
        next,
    })
}

/// The session's transcript with its committed segments from `first` to
/// `last`.
pub async fn get(ctx: &Context<'_>, session: Id) -> Result<Response> {
    let account = ctx.account();
    let generation = ctx.caller.meta.generation;
    let transcript = load(ctx.app, &account, session, generation).await?;
    if transcript.rev == 0 {
        return Err(not_found());
    }
    let mut segments = Vec::new();
    if transcript.last >= transcript.first {
        let items = store::query_all(
            ctx.app,
            &store::pk(&account),
            &Range::Between(
                store::seg_sk(&session, transcript.life, transcript.first),
                store::seg_sk(&session, transcript.life, transcript.last),
            ),
            false,
        )
        .await?;
        for item in &items {
            if item.live(generation)? {
                let segment = StoredSegment::from_item(item)?;
                if segment.committed.is_some() {
                    segments.push(segment.to_wire());
                }
            }
        }
    }
    Response::ok(&transcript.to_wire(segments))
}

/// A URL to download committed segment `n` of the transcript.
pub async fn get_segment(ctx: &Context<'_>, session: Id, n: u32) -> Result<Response> {
    let account = ctx.account();
    let generation = ctx.caller.meta.generation;
    let transcript = load(ctx.app, &account, session, generation).await?;
    if transcript.rev == 0 || n < transcript.first || n > transcript.last {
        return Err(not_found());
    }
    let segment = load_segment(ctx.app, &account, &transcript, n, generation)
        .await?
        .filter(|segment| segment.committed.is_some())
        .ok_or_else(not_found)?;
    Response::ok(
        &ctx.app
            .storage
            .presign_get(&segment.object, ctx.now(), storage::URL_SECONDS)
            .await?,
    )
}

/// Begins segment `seq` of the transcript, which is one more than the last
/// committed, and answers with the URL to put its object to.
pub async fn begin(ctx: &Context<'_>, session: Id) -> Result<Response> {
    let request: BeginSegment = ctx.request.json()?;
    let sha256 = sha256(&request.sha256)?;
    if request.seq == 0 {
        return Err(ApiError::bad_request("Segments are numbered from 1."));
    }
    if request.more && !request.base {
        return Err(ApiError::bad_request(
            "Only a segment of a base has more after it.",
        ));
    }
    let limits = &ctx.app.config.limits;
    if request.size == 0 {
        return Err(ApiError::bad_request("A segment is at least one byte."));
    }
    if request.size > limits.segment_bytes {
        return Err(ApiError::too_large(format!(
            "A segment is at most {} bytes.",
            limits.segment_bytes
        )));
    }
    let account = ctx.account();
    rate::count(ctx.app, &account, rate::SEGMENTS, limits.segments_per_hour).await?;
    let app = ctx.app;
    let now = ctx.now();
    let caller = ctx.caller.device_id();
    let upload = storage::upload_id()?;
    let committed = feed::write(app, &account, &ctx.caller.meta, async |meta| {
        let generation = meta.generation;
        let transcript = load(app, &account, session, generation).await?;
        if request.seq != transcript.last + 1 {
            return Err(out_of_turn());
        }
        let object = storage::segment_key(
            &account.to_string(),
            &session.to_string(),
            transcript.life,
            request.seq,
            &upload,
        );
        let sk = store::seg_sk(&session, transcript.life, request.seq);
        let key = store::key(store::pk(&account), &sk);
        let current = store::get(app, key.clone()).await?;
        let mut write = Write::new(object.clone());
        write.guard_stale(unchanged(app, &account, &transcript, generation)?);
        let segment = StoredSegment {
            session,
            life: transcript.life,
            seq: request.seq,
            size: request.size,
            sha256,
            epoch: request.epoch,
            base: request.base,
            more: request.more,
            upload: upload.clone(),
            object: object.clone(),
            begun: now,
            committed: None,
        };
        let condition = match &current {
            Some(item) if item.live(generation)? => {
                let begun = StoredSegment::from_item(item)?;
                if begun.committed.is_some() {
                    return Err(out_of_turn());
                }
                let mut expr = Expr::default();
                let condition = still_begun(&mut expr, &begun.upload);
                if same_segment(&begun, &segment) {
                    // The upload already begun gets a new URL, so it is
                    // begun now and has another day.
                    let again = StoredSegment {
                        begun: now,
                        ..begun
                    };
                    write.guard_stale(feed::put_if(
                        app,
                        again.to_item(&account),
                        Some(condition),
                        expr,
                    )?);
                    write.items.push(feed::put(
                        app,
                        store::upload_item(
                            &account,
                            &again.upload,
                            &again.object,
                            &sk,
                            now,
                            now + DAY,
                        ),
                    )?);
                    write.needs_device(app, &account, &caller)?;
                    return Ok(write.with(again.object));
                }
                write.items.push(feed::put(
                    app,
                    store::upload_item(
                        &account,
                        &begun.upload,
                        &begun.object,
                        &sk,
                        begun.begun,
                        store::after_url(now, begun.begun),
                    ),
                )?);
                (condition, expr)
            }
            other => {
                // An item of an earlier generation is written over, and its
                // object left to the sweep.
                if let Some(item) = other
                    && let (Ok(old_upload), Ok(old_object)) =
                        (item.str("upload"), item.str("object"))
                {
                    let begun = item.opt_num("begun")?.unwrap_or(now);
                    write.items.push(feed::put(
                        app,
                        store::upload_item(
                            &account,
                            old_upload,
                            old_object,
                            &sk,
                            begun,
                            store::after_url(now, begun),
                        ),
                    )?);
                }
                let mut expr = Expr::default();
                (feed::vacant(&mut expr, generation), expr)
            }
        };
        write.guard_stale(feed::put_if(
            app,
            segment.to_item(&account),
            Some(condition.0),
            condition.1,
        )?);
        write.items.push(feed::put(
            app,
            store::upload_item(&account, &upload, &object, &sk, now, now + DAY),
        )?);
        write.needs_device(app, &account, &caller)?;
        Ok(write)
    })
    .await?;
    let url = app
        .storage
        .presign_put(&committed.value, request.size, &sha256, now)
        .await?;
    Response::ok(&url)
}

/// Commits segment `n` once its object is in the store with the size and
/// SHA-256 it was begun with, then removes the least recently uploaded
/// other transcripts while the account is over its limit. Committing a
/// committed segment changes nothing.
pub async fn commit(ctx: &Context<'_>, session: Id, n: u32) -> Result<Response> {
    let app = ctx.app;
    let account = ctx.account();
    let now = ctx.now();
    let caller = ctx.caller.device_id();
    let limits = &app.config.limits;
    let generation = ctx.caller.meta.generation;
    let transcript = load(app, &account, session, generation).await?;
    let begun = load_segment(app, &account, &transcript, n, generation)
        .await?
        .ok_or_else(out_of_turn)?;
    if begun.committed.is_none() {
        let object = app
            .storage
            .head(&begun.object)
            .await?
            .ok_or_else(|| ApiError::bad_request("The segment has not been uploaded."))?;
        if object.size != begun.size || object.sha256 != Some(begun.sha256) {
            return Err(ApiError::bad_request(
                "The uploaded segment does not have the size and SHA-256 it was begun with.",
            ));
        }
    }
    let committed = feed::write(app, &account, &ctx.caller.meta, async |meta| {
        let generation = meta.generation;
        let transcript = load(app, &account, session, generation).await?;
        let segment = load_segment(app, &account, &transcript, n, generation)
            .await?
            .filter(|segment| segment.upload == begun.upload)
            .ok_or_else(out_of_turn)?;
        if segment.committed.is_some() {
            return Ok(Write::new(transcript));
        }
        if n != transcript.last + 1 {
            return Err(out_of_turn());
        }
        let next = committed_transcript(&transcript, &segment, now);
        if next.bytes > limits.storage_bytes {
            return Err(ApiError::quota_exceeded(format!(
                "A transcript is at most {} bytes.",
                limits.storage_bytes
            )));
        }
        let mut write = Write::new(next.clone());
        let mut expr = Expr::default();
        let condition = unchanged_condition(&mut expr, &transcript, generation);
        write.guard_stale(feed::put_if(
            app,
            next.to_item(&account, generation),
            Some(condition),
            expr,
        )?);
        if next.first > transcript.first {
            write.items.push(feed::put(
                app,
                store::trim_item(&account, &session, now + store::URL_DEAD),
            )?);
        }
        let mut expr = Expr::default();
        let condition = still_begun(&mut expr, &segment.upload);
        let done = StoredSegment {
            committed: Some(now),
            ..segment.clone()
        };
        write.guard(
            feed::put_if(app, done.to_item(&account), Some(condition), expr)?,
            out_of_turn(),
        );
        write.items.push(feed::delete(
            app,
            store::key(store::pk(&account), store::upload_sk(&segment.upload)),
        )?);
        write.needs_device(app, &account, &caller)?;
        write.meta = MetaUpdate::default().add(
            "transcript_bytes",
            next.bytes as i64 - transcript.bytes as i64,
        );
        if transcript.removed_at.is_some() {
            write.changes.push(FeedChange::Transcript {
                session,
                removed: false,
            });
        }
        Ok(write)
    })
    .await?;
    let evicted = make_room(app, &account, session, now, caller).await?;
    Response::ok(&CommitResult {
        transcript: committed.value.to_wire(Vec::new()),
        evicted,
    })
}

/// Removes the session's transcript from the account.
pub async fn delete(ctx: &Context<'_>, session: Id) -> Result<Response> {
    let account = ctx.account();
    let limits = &ctx.app.config.limits;
    rate::count(ctx.app, &account, rate::WRITES, limits.writes_per_hour).await?;
    let transcript = load(ctx.app, &account, session, ctx.caller.meta.generation).await?;
    if transcript.rev == 0 {
        return Err(not_found());
    }
    remove(
        ctx.app,
        &account,
        &ctx.caller.meta,
        &[session],
        ctx.now(),
        Some(ctx.caller.device_id()),
    )
    .await?;
    Ok(Response::no_content())
}

/// Removes every transcript last uploaded before `older_than`.
pub async fn evict(ctx: &Context<'_>) -> Result<Response> {
    let request: EvictTranscripts = ctx.request.json()?;
    let account = ctx.account();
    let limits = &ctx.app.config.limits;
    rate::count(ctx.app, &account, rate::WRITES, limits.writes_per_hour).await?;
    let mut sessions = Vec::new();
    held(
        ctx.app,
        &account,
        ctx.caller.meta.generation,
        request.older_than,
        |transcript| {
            sessions.push(transcript.session);
            true
        },
    )
    .await?;
    let evicted = remove(
        ctx.app,
        &account,
        &ctx.caller.meta,
        &sessions,
        ctx.now(),
        Some(ctx.caller.device_id()),
    )
    .await?;
    Response::ok(&EvictResult { evicted })
}

/// Removes the transcripts of `sessions` that are held and not yet removed,
/// and answers with those it removed. Each keeps its item, marked with the
/// time and with nothing in it, under a new life, and its segments are left
/// to the sweep. `device`, when given, must still be registered.
pub async fn remove(
    app: &App,
    account: &Id,
    initial: &Meta,
    sessions: &[Id],
    now: u64,
    device: Option<Id>,
) -> Result<Vec<Id>> {
    let mut meta = initial.clone();
    let mut removed = Vec::new();
    for chunk in sessions.chunks(REMOVALS) {
        let committed = feed::write(app, account, &meta, async |meta| {
            let generation = meta.generation;
            let keys = chunk
                .iter()
                .map(|session| store::key(store::pk(account), store::transcript_sk(session)))
                .collect();
            let items = store::batch_get(app, keys).await?;
            let mut write = Write::new(Vec::new());
            let mut bytes = 0;
            for item in &items {
                if !item.live(generation)? {
                    continue;
                }
                let transcript = StoredTranscript::from_item(item)?;
                if transcript.removed_at.is_some() {
                    continue;
                }
                let gone = StoredTranscript {
                    life: transcript.life + 1,
                    first: 1,
                    last: 0,
                    bytes: 0,
                    removed_at: Some(now),
                    rev: transcript.rev + 1,
                    open_base: None,
                    base_bytes: 0,
                    ..transcript.clone()
                };
                let mut expr = Expr::default();
                let condition = unchanged_condition(&mut expr, &transcript, generation);
                write.guard_stale(feed::put_if(
                    app,
                    gone.to_item(account, generation),
                    Some(condition),
                    expr,
                )?);
                write.items.push(feed::put(
                    app,
                    store::trim_item(account, &transcript.session, now + store::URL_DEAD),
                )?);
                write.changes.push(FeedChange::Transcript {
                    session: transcript.session,
                    removed: true,
                });
                write.value.push(transcript.session);
                bytes += transcript.bytes;
            }
            if write.items.is_empty() {
                return Ok(write);
            }
            if let Some(device) = &device {
                write.needs_device(app, account, device)?;
            }
            write.meta = MetaUpdate::default().add("transcript_bytes", -(bytes as i64));
            Ok(write)
        })
        .await?;
        removed.extend(committed.value);
        if let Some(next) = store::load_meta(app, account).await? {
            meta = next;
        }
    }
    Ok(removed)
}

/// Removes other sessions' transcripts, least recently uploaded first,
/// while the account holds more than its limit.
async fn make_room(app: &App, account: &Id, keep: Id, now: u64, device: Id) -> Result<Vec<Id>> {
    let limit = app.config.limits.storage_bytes;
    let mut evicted = Vec::new();
    for _ in 0..EVICTION_ROUNDS {
        let meta = store::load_meta(app, account)
            .await?
            .ok_or_else(ApiError::unauthorized)?;
        if meta.transcript_bytes <= limit {
            break;
        }
        let excess = meta.transcript_bytes - limit;
        let (mut candidates, mut freed) = (Vec::new(), 0);
        held(app, account, meta.generation, u64::MAX, |transcript| {
            if transcript.session != keep && transcript.bytes > 0 {
                freed += transcript.bytes;
                candidates.push(transcript);
            }
            freed < excess
        })
        .await?;
        let victims = victims(&mut candidates, excess);
        if victims.is_empty() {
            break;
        }
        evicted.extend(remove(app, account, &meta, &victims, now, Some(device)).await?);
    }
    Ok(evicted)
}

/// The least recently uploaded of `candidates` that together hold at least
/// `excess` bytes, or all of them when they hold less.
fn victims(candidates: &mut [StoredTranscript], excess: u64) -> Vec<Id> {
    candidates.sort_by_key(|transcript| (transcript.last_upload, transcript.session));
    let mut freed = 0;
    let mut victims = Vec::new();
    for transcript in candidates.iter() {
        if freed >= excess {
            break;
        }
        freed += transcript.bytes;
        victims.push(transcript.session);
    }
    victims
}

/// Gives `take` the account's transcripts that are held and not removed
/// and were last uploaded before `before`, least recently uploaded first,
/// until it answers false. It reads them a page at a time from the `sweep`
/// index, where only such transcripts are, and then each item again.
pub(crate) async fn held(
    app: &App,
    account: &Id,
    generation: u64,
    before: u64,
    mut take: impl FnMut(StoredTranscript) -> bool,
) -> Result<()> {
    let pk = store::pk(account);
    let mut start = None;
    loop {
        let mut expr = Expr::default();
        let sweep_pk = expr.name("sweep_pk");
        let due = expr.name("sweep_due");
        let held_pk = expr.value(store::s(store::held_pk(account, generation)));
        let before_value = expr.value(store::n(before));
        let output = app
            .db
            .query()
            .table_name(&app.config.table)
            .index_name("sweep")
            .key_condition_expression(format!("{sweep_pk} = {held_pk} AND {due} < {before_value}"))
            .set_expression_attribute_names(expr.names())
            .set_expression_attribute_values(expr.values())
            .set_exclusive_start_key(start)
            .limit(HELD_PAGE)
            .send()
            .await?;
        let keys = output
            .items
            .unwrap_or_default()
            .iter()
            .filter_map(|item| {
                item.opt_str("sk")
                    .ok()
                    .flatten()
                    .map(|sk| store::key(&pk, sk))
            })
            .collect();
        // The index is read eventually consistent, so each item is read
        // again.
        let mut page = Vec::new();
        for item in store::batch_get(app, keys).await? {
            if item.live(generation)? {
                let transcript = StoredTranscript::from_item(&item)?;
                if transcript.removed_at.is_none() && transcript.last_upload < before {
                    page.push(transcript);
                }
            }
        }
        page.sort_by_key(|transcript| (transcript.last_upload, transcript.session));
        for transcript in page {
            if !take(transcript) {
                return Ok(());
            }
        }
        match output.last_evaluated_key {
            Some(next) => start = Some(next),
            None => return Ok(()),
        }
    }
}

/// The transcript once `segment`, the next of its numbers, is committed.
fn committed_transcript(
    transcript: &StoredTranscript,
    segment: &StoredSegment,
    now: u64,
) -> StoredTranscript {
    let mut next = StoredTranscript {
        rev: transcript.rev + 1,
        last: segment.seq,
        last_upload: now,
        removed_at: None,
        ..transcript.clone()
    };
    match (segment.base, segment.more) {
        (true, true) => {
            next.open_base = Some(transcript.open_base.unwrap_or(segment.seq));
            next.base_bytes = transcript.base_bytes + segment.size;
            next.bytes = transcript.bytes + segment.size;
        }
        (true, false) => {
            let start = transcript.open_base.unwrap_or(segment.seq);
            let base_bytes = if transcript.open_base.is_some() {
                transcript.base_bytes
            } else {
                0
            };
            next.first = start;
            next.bytes = base_bytes + segment.size;
            next.open_base = None;
            next.base_bytes = 0;
        }
        _ => {
            next.open_base = None;
            next.base_bytes = 0;
            next.bytes = transcript.bytes + segment.size;
        }
    }
    next
}

/// The session's transcript as `generation` holds it. One the account does
/// not hold reads as empty with `rev` 0, in the life after that of an item
/// an earlier generation left.
async fn load(app: &App, account: &Id, session: Id, generation: u64) -> Result<StoredTranscript> {
    let item = store::get(
        app,
        store::key(store::pk(account), store::transcript_sk(&session)),
    )
    .await?;
    Ok(match item {
        Some(item) if item.live(generation)? => StoredTranscript::from_item(&item)?,
        Some(item) => StoredTranscript::empty(session, item.opt_num("life")?.unwrap_or(0) + 1),
        None => StoredTranscript::empty(session, 0),
    })
}

async fn load_segment(
    app: &App,
    account: &Id,
    transcript: &StoredTranscript,
    seq: u32,
    generation: u64,
) -> Result<Option<StoredSegment>> {
    let item = store::get(
        app,
        store::key(
            store::pk(account),
            store::seg_sk(&transcript.session, transcript.life, seq),
        ),
    )
    .await?;
    match item {
        Some(item) if item.live(generation)? => Ok(Some(StoredSegment::from_item(&item)?)),
        _ => Ok(None),
    }
}

/// The condition that the transcript item is still the one read.
fn unchanged_condition(expr: &mut Expr, transcript: &StoredTranscript, generation: u64) -> String {
    if transcript.rev == 0 {
        feed::vacant(expr, generation)
    } else {
        let name = expr.name("rev");
        let value = expr.value(store::n(transcript.rev));
        format!("{name} = {value}")
    }
}

/// A check that the transcript item is still the one read.
fn unchanged(
    app: &App,
    account: &Id,
    transcript: &StoredTranscript,
    generation: u64,
) -> Result<aws_sdk_dynamodb::types::TransactWriteItem> {
    let mut expr = Expr::default();
    let condition = unchanged_condition(&mut expr, transcript, generation);
    feed::check_if(
        app,
        store::key(
            store::pk(account),
            store::transcript_sk(&transcript.session),
        ),
        condition,
        expr,
    )
}

/// The condition that an item is still begun under `upload`.
pub fn still_begun(expr: &mut Expr, upload: &str) -> String {
    let state = expr.name("state");
    let begun = expr.value(store::s("begun"));
    let upload_name = expr.name("upload");
    let upload = expr.value(store::s(upload));
    format!("{state} = {begun} AND {upload_name} = {upload}")
}

fn same_segment(a: &StoredSegment, b: &StoredSegment) -> bool {
    (a.size, a.sha256, a.epoch, a.base, a.more) == (b.size, b.sha256, b.epoch, b.base, b.more)
}

/// A SHA-256 in a request.
pub fn sha256(bytes: &Bytes) -> Result<[u8; 32]> {
    <[u8; 32]>::try_from(bytes.0.as_slice())
        .map_err(|_| ApiError::bad_request("A SHA-256 is 32 bytes."))
}

/// The answer to a segment begun or committed out of turn, which another
/// machine has taken or replaced.
fn out_of_turn() -> ApiError {
    ApiError::new(
        chord_account_wire::ErrorCode::VersionConflict,
        "The segment is not the next of the transcript, or was begun again.",
    )
}

fn not_found() -> ApiError {
    ApiError::not_found("There is no such transcript.")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn transcript(session: u8, last_upload: u64, bytes: u64) -> StoredTranscript {
        StoredTranscript {
            last_upload,
            bytes,
            ..StoredTranscript::empty(Id::from([session; 16]), 0)
        }
    }

    fn segment(seq: u32, size: u64, base: bool, more: bool) -> StoredSegment {
        StoredSegment {
            session: Id::from([1; 16]),
            life: 0,
            seq,
            size,
            sha256: [0; 32],
            epoch: 1,
            base,
            more,
            upload: "u".to_owned(),
            object: "o".to_owned(),
            begun: 0,
            committed: None,
        }
    }

    #[test]
    fn victims_are_the_least_recently_uploaded_that_free_enough() {
        let mut candidates = vec![
            transcript(1, 30, 100),
            transcript(2, 10, 100),
            transcript(3, 20, 100),
        ];
        let ids = |sessions: &[u8]| {
            sessions
                .iter()
                .map(|session| Id::from([*session; 16]))
                .collect::<Vec<_>>()
        };
        assert_eq!(victims(&mut candidates, 0), ids(&[]));
        assert_eq!(victims(&mut candidates, 100), ids(&[2]));
        assert_eq!(victims(&mut candidates, 101), ids(&[2, 3]));
        assert_eq!(victims(&mut candidates, 1_000), ids(&[2, 3, 1]));
        // Ties in time fall to the session, so every machine picks the same.
        let mut tied = vec![transcript(5, 10, 100), transcript(4, 10, 100)];
        assert_eq!(victims(&mut tied, 1), ids(&[4]));
    }

    #[test]
    fn plain_segments_add_to_the_transcript() {
        let start = StoredTranscript::empty(Id::from([1; 16]), 0);
        let one = committed_transcript(&start, &segment(1, 10, false, false), 5);
        assert_eq!((one.first, one.last, one.bytes, one.rev), (1, 1, 10, 1));
        assert_eq!(one.last_upload, 5);
        let two = committed_transcript(&one, &segment(2, 20, false, false), 6);
        assert_eq!((two.first, two.last, two.bytes, two.rev), (1, 2, 30, 2));
    }

    #[test]
    fn a_complete_base_replaces_what_came_before() {
        let mut held = transcript(1, 0, 300);
        held.last = 3;
        held.rev = 3;
        let opened = committed_transcript(&held, &segment(4, 40, true, true), 7);
        assert_eq!((opened.open_base, opened.base_bytes), (Some(4), 40));
        assert_eq!((opened.first, opened.bytes), (1, 340));
        let more = committed_transcript(&opened, &segment(5, 50, true, true), 8);
        assert_eq!(
            (more.open_base, more.base_bytes, more.bytes),
            (Some(4), 90, 390)
        );
        let closed = committed_transcript(&more, &segment(6, 60, true, false), 9);
        assert_eq!((closed.first, closed.last, closed.bytes), (4, 6, 150));
        assert_eq!((closed.open_base, closed.base_bytes), (None, 0));
    }

    #[test]
    fn a_base_in_one_segment_stands_alone() {
        let mut held = transcript(1, 0, 100);
        held.last = 2;
        let based = committed_transcript(&held, &segment(3, 30, true, false), 4);
        assert_eq!((based.first, based.bytes), (3, 30));
        // The first segment as a base leaves nothing below it to sweep.
        let start = StoredTranscript::empty(Id::from([1; 16]), 0);
        let first = committed_transcript(&start, &segment(1, 10, true, false), 4);
        assert_eq!((first.first, first.bytes), (1, 10));
    }

    #[test]
    fn a_plain_segment_abandons_an_open_base() {
        let mut held = transcript(1, 0, 140);
        held.last = 4;
        held.open_base = Some(4);
        held.base_bytes = 40;
        let next = committed_transcript(&held, &segment(5, 50, false, false), 6);
        assert_eq!((next.open_base, next.base_bytes), (None, 0));
        assert_eq!((next.first, next.bytes), (1, 190));
    }

    #[test]
    fn a_commit_restores_a_removed_transcript() {
        let mut removed = transcript(1, 0, 10);
        removed.removed_at = Some(3);
        let next = committed_transcript(&removed, &segment(1, 10, false, false), 4);
        assert_eq!(next.removed_at, None);
    }

    #[test]
    fn a_sha256_is_32_bytes() {
        assert_eq!(sha256(&Bytes(vec![7; 32])).unwrap(), [7; 32]);
        assert_eq!(sha256(&Bytes(vec![7; 31])).unwrap_err().status(), 400);
    }
}
