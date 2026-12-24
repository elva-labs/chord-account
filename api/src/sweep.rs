//! The sweep: the hourly run that removes what accounts no longer hold.
//!
//! It reads the `sweep` index for items due and handles each by its sort
//! key. Every step reads the item again, acts on conditions that hold only
//! while the item is as read, and moves `sweep_due` or deletes the item
//! last, so a run that stops anywhere leaves the item due and the next run
//! takes it up again. A run stops at its budget and leaves the rest due.

use std::collections::HashSet;
use std::time::{Duration, Instant};

use aws_sdk_dynamodb::error::SdkError;
use aws_sdk_dynamodb::types::{
    AttributeValue, ConditionCheck, Delete, DeleteRequest, TransactWriteItem, Update, WriteRequest,
};
use chord_account_wire::Id;
use serde_json::{Value, json};

use crate::App;
use crate::error::{ApiError, Result};
use crate::feed::{generation_attr_is, generation_is};
use crate::messages::{StoredMessage, message_key};
use crate::routes::transcripts;
use crate::storage::{self, DELETE_KEYS};
use crate::store::{
    self, Attrs, DAY, Expr, GENERATION_PREFIXES, Item, META, Meta, PURGE, Range, SWEEP,
    StoredTranscript,
};

/// A feed item older than this is past what the feed promises to keep.
const FEED_AGE: u64 = 89 * DAY;
/// The index keys one query of the index returns.
const INDEX_PAGE: i32 = 100;

/// How much one run may do.
#[derive(Debug, Clone, Copy)]
pub struct Budget {
    /// The items of the index the run visits at most.
    pub visits: usize,
    /// How long the run goes on starting visits.
    pub time: Duration,
    /// The items or objects one visit handles at most before it leaves the
    /// rest due.
    pub items: usize,
}

impl Default for Budget {
    /// Within the five minutes the sweep's function has, with a minute to
    /// finish the visit under way.
    fn default() -> Self {
        Self {
            visits: 5_000,
            time: Duration::from_secs(240),
            items: 2_000,
        }
    }
}

/// What a visit to one item came to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Visit {
    /// The item's work is done, and it is gone or due later.
    Done,
    /// Work is left, and the item is still due.
    More,
}

/// Runs the sweep over the items due now, within `budget`, and answers with
/// counts of what it did.
pub async fn run(app: &App, budget: Budget) -> Value {
    let started = Instant::now();
    let now = app.clock.now();
    let mut start = None;
    let (mut visited, mut done, mut left, mut failed) = (0, 0, 0, 0);
    let mut out_of_budget = false;
    'pages: loop {
        let page = match due(app, now, start.take()).await {
            Ok(page) => page,
            Err(error) => {
                tracing::error!(?error, "the sweep could not read its index");
                failed += 1;
                break;
            }
        };
        for key in &page.0 {
            if visited >= budget.visits || started.elapsed() >= budget.time {
                out_of_budget = true;
                break 'pages;
            }
            visited += 1;
            match visit(app, key, now, budget.items).await {
                Ok(Visit::Done) => done += 1,
                Ok(Visit::More) => left += 1,
                Err(error) => {
                    failed += 1;
                    tracing::warn!(
                        ?error,
                        kind = kind(key.str("sk").unwrap_or_default()),
                        "the sweep could not finish an item"
                    );
                }
            }
        }
        match page.1 {
            Some(next) => start = Some(next),
            None => break,
        }
    }
    tracing::info!(visited, done, left, failed, out_of_budget, "swept");
    json!({
        "visited": visited,
        "done": done,
        "left": left,
        "failed": failed,
        "out_of_budget": out_of_budget,
    })
}

/// A page of the keys due by `now`.
async fn due(app: &App, now: u64, start: Option<Item>) -> Result<(Vec<Item>, Option<Item>)> {
    let mut expr = Expr::default();
    let pk = expr.name("sweep_pk");
    let due = expr.name("sweep_due");
    let sweep = expr.value(store::s(SWEEP));
    let now = expr.value(store::n(now));
    let output = app
        .db
        .query()
        .table_name(&app.config.table)
        .index_name("sweep")
        .key_condition_expression(format!("{pk} = {sweep} AND {due} <= {now}"))
        .set_expression_attribute_names(expr.names())
        .set_expression_attribute_values(expr.values())
        .set_exclusive_start_key(start)
        .limit(INDEX_PAGE)
        .send()
        .await?;
    let keys = output
        .items
        .unwrap_or_default()
        .into_iter()
        .map(|mut item| {
            let mut key = Item::new();
            for name in ["pk", "sk"] {
                if let Some(value) = item.remove(name) {
                    key.insert(name.into(), value);
                }
            }
            key
        })
        .collect();
    Ok((keys, output.last_evaluated_key))
}

async fn visit(app: &App, key: &Item, now: u64, max: usize) -> Result<Visit> {
    let pk = key.str("pk")?;
    let sk = key.str("sk")?;
    if let Some(account) = pk.strip_prefix("PURGE#") {
        return purge(app, pk, &parse_account(account)?, now, max).await;
    }
    let account = parse_account(pk.strip_prefix("ACCOUNT#").unwrap_or(pk))?;
    // The index is read eventually consistent, so the item is read again.
    let Some(item) = store::get(app, key.clone()).await? else {
        return Ok(Visit::Done);
    };
    if item.opt_num("sweep_due")?.is_none_or(|due| due > now) {
        return Ok(Visit::Done);
    }
    match kind(sk) {
        META => account_due(app, &account, now, max).await,
        "REC" => tombstone(app, &account, &item, now).await,
        "RESET" => reset(app, &account, &item, max).await,
        "TRIM" => trim(app, &account, &item, max).await,
        "UPLOAD" => upload(app, &account, &item).await,
        _ => {
            tracing::warn!(kind = kind(sk), "the sweep does not know an item due");
            Ok(Visit::Done)
        }
    }
}

/// What an item is, from its sort key. It is all that is logged of a key,
/// since the rest names an account and what is its.
fn kind(sk: &str) -> &str {
    sk.split_once('#').map_or(sk, |(kind, _)| kind)
}

fn parse_account(text: &str) -> Result<Id> {
    text.parse()
        .map_err(|_| ApiError::internal("a key due in the sweep names no account"))
}

/// The daily visit to an account: the feed floor, up to `max` transcripts
/// past the retention, then with what is left of `max` the next part of the
/// search for unnamed objects, and the next visit a day later once no
/// transcript past the retention is left.
async fn account_due(app: &App, account: &Id, now: u64, max: usize) -> Result<Visit> {
    let Some(meta) = store::load_meta(app, account).await? else {
        return Ok(Visit::Done);
    };
    raise_floor(app, account, &meta, now).await?;
    let mut left = max;
    if let Some(days) = meta.settings.transcript_retention_days {
        let before = now.saturating_sub(u64::from(days) * DAY);
        let mut old = Vec::new();
        transcripts::held(app, account, meta.generation, before, |transcript| {
            old.push(transcript.session);
            old.len() < max
        })
        .await?;
        if !old.is_empty() {
            let removed = transcripts::remove(app, account, &meta, &old, now, None).await?;
            tracing::info!(removed = removed.len(), "transcripts past their retention");
        }
        if old.len() >= max {
            return Ok(Visit::More);
        }
        left -= old.len();
    }
    let reached = delete_orphans(app, account, meta.orphans_after.as_deref(), left).await?;
    let mut expr = Expr::default();
    let pk = expr.name("pk");
    let due = expr.name("sweep_due");
    let next = expr.value(store::n(now + DAY));
    let after = expr.name("orphans_after");
    let expression = match reached {
        Some(last) => {
            let last = expr.value(store::s(last));
            format!("SET {due} = {next}, {after} = {last}")
        }
        None => format!("SET {due} = {next} REMOVE {after}"),
    };
    update(
        app,
        store::key(store::pk(account), META),
        expression,
        format!("attribute_exists({pk})"),
        expr,
    )
    .await?;
    Ok(Visit::Done)
}

/// Raises `feed_floor` to the first feed item younger than [`FEED_AGE`],
/// or past every item when none is, and never lowers it.
async fn raise_floor(app: &App, account: &Id, meta: &Meta, now: u64) -> Result<()> {
    let pk = store::pk(account);
    let after = meta.feed_floor.checked_sub(1).map(store::feed_sk);
    let page = store::collect(
        app,
        &pk,
        &Range::Prefix("FEED#".to_owned()),
        after.as_deref(),
        1,
        usize::MAX,
        |item| {
            let position = store::sk_rest(item, "FEED#")?
                .parse::<u64>()
                .map_err(|_| ApiError::internal("a feed item's position is malformed"))?;
            Ok((item.num("at")? + FEED_AGE > now).then_some((position, 0)))
        },
    )
    .await?;
    let floor = match (page.values.first(), &page.last_sk) {
        (Some(position), _) => *position,
        // Every item read is older; the floor moves past the last of them.
        (None, Some(last)) => {
            last.strip_prefix("FEED#")
                .and_then(|position| position.parse::<u64>().ok())
                .ok_or_else(|| ApiError::internal("a feed item's position is malformed"))?
                + 1
        }
        (None, None) => meta.feed + 1,
    };
    if floor <= meta.feed_floor {
        return Ok(());
    }
    let mut expr = Expr::default();
    let floor_name = expr.name("feed_floor");
    let floor_value = expr.value(store::n(floor));
    let condition = format!(
        "{} AND (attribute_not_exists({floor_name}) OR {floor_name} < {floor_value})",
        generation_is(&mut expr, meta.generation)
    );
    let result = update(
        app,
        store::key(&pk, META),
        format!("SET {floor_name} = {floor_value}"),
        condition,
        expr,
    )
    .await;
    match result {
        Err(Failed::Condition) => Ok(()),
        other => other.map_err(Into::into),
    }
}

/// A deleted record that is due. One of the account's generation goes with
/// its count; one of an earlier generation was counted nowhere since the
/// reset and goes alone.
async fn tombstone(app: &App, account: &Id, item: &Item, now: u64) -> Result<Visit> {
    let Some(meta) = store::load_meta(app, account).await? else {
        return Ok(Visit::Done);
    };
    let pk = store::pk(account);
    let sk = item.str("sk")?.to_owned();
    let generation = item.num("gen")?;
    if generation > meta.generation {
        return Ok(Visit::More);
    }
    let mut expr = Expr::default();
    let deleted = expr.name("deleted");
    let yes = expr.value(AttributeValue::Bool(true));
    let due = expr.name("sweep_due");
    let now_value = expr.value(store::n(now));
    let gen_condition = if generation == meta.generation {
        generation_attr_is(&mut expr, "gen", generation)
    } else {
        let name = expr.name("gen");
        let current = expr.value(store::n(meta.generation));
        format!("(attribute_not_exists({name}) OR {name} < {current})")
    };
    let condition = format!("{deleted} = {yes} AND {due} <= {now_value} AND {gen_condition}");
    let delete = Delete::builder()
        .table_name(&app.config.table)
        .set_key(Some(store::key(&pk, &sk)))
        .condition_expression(condition)
        .set_expression_attribute_names(expr.names())
        .set_expression_attribute_values(expr.values())
        .build()?;
    let result = if generation == meta.generation {
        let mut expr = Expr::default();
        let records = expr.name("records");
        let one = expr.value(store::n(-1));
        let condition = generation_is(&mut expr, meta.generation);
        let lower = Update::builder()
            .table_name(&app.config.table)
            .set_key(Some(store::key(&pk, META)))
            .update_expression(format!("ADD {records} {one}"))
            .condition_expression(condition)
            .set_expression_attribute_names(expr.names())
            .set_expression_attribute_values(expr.values())
            .build()?;
        app.db
            .transact_write_items()
            .transact_items(TransactWriteItem::builder().delete(delete).build())
            .transact_items(TransactWriteItem::builder().update(lower).build())
            .send()
            .await
            .map(|_| ())
            .map_err(|error| {
                let cancelled = error
                    .as_service_error()
                    .is_some_and(|error| error.is_transaction_canceled_exception());
                if cancelled {
                    Failed::Condition
                } else {
                    Failed::Other(error.into())
                }
            })
    } else {
        delete_with(app, delete).await
    };
    match result {
        // The record was written again or the account reset meanwhile; the
        // next run reads it as it is.
        Err(Failed::Condition) => Ok(Visit::More),
        other => other.map(|()| Visit::Done).map_err(Into::into),
    }
}

/// A reset's leftovers: the objects of its items, its items, then every
/// object no item names, then the `RESET` item.
async fn reset(app: &App, account: &Id, marker: &Item, max: usize) -> Result<Visit> {
    let pk = store::pk(account);
    let generation = marker.num("gen")?;
    let mut left = max;
    for prefix in GENERATION_PREFIXES {
        let old = below(app, &pk, prefix, generation, left).await?;
        let objects = old
            .iter()
            .filter_map(|item| item.opt_str("object").ok().flatten().map(str::to_owned))
            .collect::<Vec<_>>();
        for chunk in objects.chunks(DELETE_KEYS) {
            app.storage.delete_many(chunk).await?;
        }
        for item in &old {
            let mut expr = Expr::default();
            let name = expr.name("gen");
            let below = expr.value(store::n(generation));
            let delete = Delete::builder()
                .table_name(&app.config.table)
                .set_key(Some(store::key(&pk, item.str("sk")?)))
                .condition_expression(format!("attribute_not_exists({name}) OR {name} < {below}"))
                .set_expression_attribute_names(expr.names())
                .set_expression_attribute_values(expr.values())
                .build()?;
            match delete_with(app, delete).await {
                Ok(()) | Err(Failed::Condition) => {}
                Err(Failed::Other(error)) => return Err(error),
            }
        }
        left = left.saturating_sub(old.len());
        if left == 0 {
            return Ok(Visit::More);
        }
    }
    let after = marker.opt_str("orphans_after")?;
    if let Some(last) = delete_orphans(app, account, after, left).await? {
        let mut expr = Expr::default();
        let name = expr.name("orphans_after");
        let value = expr.value(store::s(last));
        let condition = generation_attr_is(&mut expr, "gen", generation);
        return match update(
            app,
            store::key(&pk, marker.str("sk")?),
            format!("SET {name} = {value}"),
            condition,
            expr,
        )
        .await
        {
            Ok(()) | Err(Failed::Condition) => Ok(Visit::More),
            Err(Failed::Other(error)) => Err(error),
        };
    }
    let mut expr = Expr::default();
    let name = expr.name("gen");
    let value = expr.value(store::n(generation));
    let delete = Delete::builder()
        .table_name(&app.config.table)
        .set_key(Some(store::key(&pk, marker.str("sk")?)))
        .condition_expression(format!("{name} = {value}"))
        .set_expression_attribute_names(expr.names())
        .set_expression_attribute_values(expr.values())
        .build()?;
    match delete_with(app, delete).await {
        Ok(()) | Err(Failed::Condition) => Ok(Visit::Done),
        Err(Failed::Other(error)) => Err(error),
    }
}

/// Up to `max` items under `prefix` written before `generation`.
async fn below(
    app: &App,
    pk: &str,
    prefix: &str,
    generation: u64,
    max: usize,
) -> Result<Vec<Item>> {
    let mut old = Vec::new();
    let mut start = None;
    loop {
        let (page, next) = store::query_page(
            app,
            pk,
            &Range::Prefix(prefix.to_owned()),
            start.take(),
            Some(1_000),
            false,
        )
        .await?;
        for item in page {
            if !item.live(generation)? {
                old.push(item);
                if old.len() >= max {
                    return Ok(old);
                }
            }
        }
        match next {
            Some(next) => start = Some(next),
            None => return Ok(old),
        }
    }
}

/// Lists up to `max` of the account's objects after `after` and deletes
/// those that no segment, asset, upload or message item names. Answers with the last
/// key listed when the listing goes on past it, and `None` once it reaches
/// the end. An object is put only after the item that names it is written,
/// and an item goes only after its object, so one listed and then found
/// unnamed was put after its item went: it is left over, and safe to delete
/// while URLs to put objects are still in use.
async fn delete_orphans(
    app: &App,
    account: &Id,
    after: Option<&str>,
    max: usize,
) -> Result<Option<String>> {
    let (mut listed, more) = list_from(app, account, after, max).await?;
    let pk = store::pk(account);
    let account_text = account.to_string();
    for page in listed.chunks(DELETE_KEYS) {
        let mut keys = HashSet::new();
        let mut messages = HashSet::new();
        for object in page {
            match storage::key_of(&account_text, object) {
                Some(storage::KeyOf::Segment {
                    session,
                    life,
                    seq,
                    upload,
                }) => {
                    keys.insert(store::seg_sk(&session, life, seq));
                    keys.insert(store::upload_sk(&upload));
                }
                Some(storage::KeyOf::Asset { asset, upload }) => {
                    keys.insert(store::asset_sk(&asset));
                    keys.insert(store::upload_sk(&upload));
                }
                Some(storage::KeyOf::Part { message }) => {
                    messages.insert(message);
                }
                None => {}
            }
        }
        let keys = keys.into_iter().map(|sk| store::key(&pk, sk)).collect();
        let mut named = HashSet::new();
        for item in store::batch_get(app, keys).await? {
            if let Some(object) = item.opt_str("object")? {
                named.insert(object.to_owned());
            }
        }
        if let Some(table) = app.config.messages.table.as_deref()
            && !messages.is_empty()
        {
            let keys = messages.iter().map(|id| message_key(account, id));
            for item in store::batch_get_in(app, table, keys.collect()).await? {
                let message = StoredMessage::from_item(&item)?;
                if let Some(parts) = &message.parts {
                    named.extend(parts.keys(account, &message.id));
                }
            }
        }
        let orphans = page
            .iter()
            .filter(|key| !named.contains(*key))
            .cloned()
            .collect::<Vec<_>>();
        if !orphans.is_empty() {
            app.storage.delete_many(&orphans).await?;
        }
    }
    Ok(listed.pop().filter(|_| more))
}

/// Up to `max` of the account's object keys that sort after `after`, in
/// order, and whether any follow them.
async fn list_from(
    app: &App,
    account: &Id,
    after: Option<&str>,
    max: usize,
) -> Result<(Vec<String>, bool)> {
    let mut listed = Vec::new();
    for prefix in storage::account_prefixes(&account.to_string()) {
        let mut start = match after {
            Some(after) if after.starts_with(&prefix) => Some(after.to_owned()),
            // Past every key under this prefix.
            Some(after) if after > prefix.as_str() => continue,
            _ => None,
        };
        loop {
            let left = max - listed.len();
            if left == 0 {
                return Ok((listed, true));
            }
            let listing = app
                .storage
                .list(&prefix, start.as_deref(), left.min(DELETE_KEYS))
                .await?;
            listed.extend(listing.keys);
            match listing.next {
                Some(next) => start = Some(next),
                None => break,
            }
        }
    }
    Ok((listed, false))
}

/// A deleted account: up to `max` of its objects and items, its notification
/// events and messages included, then the `PURGE` item once a visit finds
/// nothing left and every PUT begun before the deletion has ended. The items
/// go without a condition, since with `META` gone
/// nothing writes to the partition.
async fn purge(app: &App, purge_pk: &str, account: &Id, now: u64, max: usize) -> Result<Visit> {
    let mut found = 0;
    for prefix in storage::account_prefixes(&account.to_string()) {
        let mut after = None;
        while found < max {
            let listing = app
                .storage
                .list(&prefix, after.as_deref(), (max - found).min(DELETE_KEYS))
                .await?;
            found += listing.keys.len();
            if !listing.keys.is_empty() {
                app.storage.delete_many(&listing.keys).await?;
            }
            match listing.next {
                Some(next) => after = Some(next),
                None => break,
            }
        }
    }
    let pk = store::pk(account);
    let tables = [
        Some(app.config.table.as_str()),
        app.config.notifications.table.as_deref(),
        app.config.messages.table.as_deref(),
    ];
    for table in tables.into_iter().flatten() {
        let mut start = None;
        while found < max {
            let limit = i32::try_from((max - found).min(1_000)).unwrap_or(1_000);
            let range = Range::All;
            let (page, next) =
                store::query_page_in(app, table, &pk, &range, start.take(), Some(limit), true)
                    .await?;
            found += page.len();
            batch_delete(app, table, page).await?;
            match next {
                Some(next) => start = Some(next),
                None => break,
            }
        }
    }
    let key = store::key(purge_pk, PURGE);
    if found == 0 {
        let item = store::get(app, key.clone()).await?;
        let until = item.map(|item| item.opt_num("until")).transpose()?;
        if let Some(until) = until.flatten().filter(|until| now < *until) {
            let mut expr = Expr::default();
            let (pk, due) = (expr.name("pk"), expr.name("sweep_due"));
            let set = format!("SET {due} = {}", expr.value(store::n(until)));
            update(app, key, set, format!("attribute_exists({pk})"), expr).await?;
            return Ok(Visit::Done);
        }
        let delete = Delete::builder()
            .table_name(&app.config.table)
            .set_key(Some(key))
            .build()?;
        return match delete_with(app, delete).await {
            Ok(()) | Err(Failed::Condition) => Ok(Visit::Done),
            Err(Failed::Other(error)) => Err(error),
        };
    }
    // The next run looks again and deletes the item once nothing is left.
    Ok(Visit::More)
}

/// A transcript removed or rebased: up to `max` of the segments of its
/// earlier lives and those below its first, their objects, and then the
/// `TRIM` item once none are left. Those segments sort below every segment
/// the transcript holds, so the read takes only what goes.
async fn trim(app: &App, account: &Id, item: &Item, max: usize) -> Result<Visit> {
    let pk = store::pk(account);
    let sk = item.str("sk")?;
    let due = item.num("sweep_due")?;
    let session: Id = sk
        .strip_prefix("TRIM#")
        .and_then(|session| session.parse().ok())
        .ok_or_else(|| ApiError::internal("a trim's sort key is malformed"))?;
    let Some(meta) = store::load_meta(app, account).await? else {
        return Ok(Visit::Done);
    };
    let transcript = store::get(app, store::key(&pk, store::transcript_sk(&session))).await?;
    let gone = match transcript {
        Some(transcript) if transcript.live(meta.generation)? => {
            let transcript = StoredTranscript::from_item(&transcript)?;
            // The highest sort key below the transcript's first segment.
            let below = store::seg_sk(
                &session,
                transcript.life,
                transcript.first.saturating_sub(1),
            );
            let range = Range::Between(store::seg_prefix(&session), below);
            let mut gone = Vec::new();
            let mut start = None;
            while gone.len() < max {
                let limit = i32::try_from((max - gone.len()).min(1_000)).unwrap_or(1_000);
                let (page, next) =
                    store::query_page(app, &pk, &range, start.take(), Some(limit), false).await?;
                gone.extend(page);
                match next {
                    Some(next) => start = Some(next),
                    None => break,
                }
            }
            gone
        }
        // The reset's marker removes the segments of an earlier generation.
        _ => Vec::new(),
    };
    let objects = gone
        .iter()
        .filter_map(|segment| segment.opt_str("object").ok().flatten().map(str::to_owned))
        .collect::<Vec<_>>();
    for chunk in objects.chunks(DELETE_KEYS) {
        app.storage.delete_many(chunk).await?;
    }
    for segment in &gone {
        let mut expr = Expr::default();
        let upload = expr.name("upload");
        let value = expr.value(store::s(segment.str("upload")?));
        let delete = Delete::builder()
            .table_name(&app.config.table)
            .set_key(Some(store::key(&pk, segment.str("sk")?)))
            .condition_expression(format!("{upload} = {value}"))
            .set_expression_attribute_names(expr.names())
            .set_expression_attribute_values(expr.values())
            .build()?;
        match delete_with(app, delete).await {
            Ok(()) | Err(Failed::Condition) => {}
            Err(Failed::Other(error)) => return Err(error),
        }
    }
    if gone.len() >= max {
        return Ok(Visit::More);
    }
    // A removal or base since the read puts the item again, due later.
    let mut expr = Expr::default();
    let condition = due_is(&mut expr, due);
    let delete = Delete::builder()
        .table_name(&app.config.table)
        .set_key(Some(store::key(&pk, sk)))
        .condition_expression(condition)
        .set_expression_attribute_names(expr.names())
        .set_expression_attribute_values(expr.values())
        .build()?;
    match delete_with(app, delete).await {
        Ok(()) | Err(Failed::Condition) => Ok(Visit::Done),
        Err(Failed::Other(error)) => Err(error),
    }
}

/// An upload due: its object goes unless the item it belongs to was
/// committed with it.
async fn upload(app: &App, account: &Id, item: &Item) -> Result<Visit> {
    let pk = store::pk(account);
    let sk = item.str("sk")?;
    let upload = sk.strip_prefix("UPLOAD#").unwrap_or(sk).to_owned();
    let object = item.str("object")?.to_owned();
    let owner_sk = item.str("owner")?.to_owned();
    let due = item.num("sweep_due")?;
    let owner = store::get(app, store::key(&pk, &owner_sk)).await?;
    let names = owner
        .as_ref()
        .is_some_and(|owner| owner.opt_str("upload").ok().flatten() == Some(upload.as_str()));
    let state = owner
        .as_ref()
        .and_then(|owner| owner.opt_str("state").ok().flatten().map(str::to_owned));
    if names && state.as_deref() == Some("committed") {
        return delete_upload(app, &pk, sk, due).await;
    }
    if names {
        // The owner was begun with this upload and never committed. It goes
        // in one transaction with a check that the upload was not begun
        // again since it was read.
        let mut expr = Expr::default();
        let condition = transcripts::still_begun(&mut expr, &upload);
        let delete = Delete::builder()
            .table_name(&app.config.table)
            .set_key(Some(store::key(&pk, &owner_sk)))
            .condition_expression(condition)
            .set_expression_attribute_names(expr.names())
            .set_expression_attribute_values(expr.values())
            .build()?;
        let mut expr = Expr::default();
        let condition = due_is(&mut expr, due);
        let check = ConditionCheck::builder()
            .table_name(&app.config.table)
            .set_key(Some(store::key(&pk, sk)))
            .condition_expression(condition)
            .set_expression_attribute_names(expr.names())
            .set_expression_attribute_values(expr.values())
            .build()?;
        let result = app
            .db
            .transact_write_items()
            .transact_items(TransactWriteItem::builder().condition_check(check).build())
            .transact_items(TransactWriteItem::builder().delete(delete).build())
            .send()
            .await;
        if let Err(error) = result {
            if error
                .as_service_error()
                .is_some_and(|error| error.is_transaction_canceled_exception())
            {
                // Begun again or committed meanwhile; the next run reads it
                // as it is.
                return Ok(Visit::More);
            }
            return Err(error.into());
        }
    }
    app.storage.delete(&object).await?;
    delete_upload(app, &pk, sk, due).await
}

async fn delete_upload(app: &App, pk: &str, sk: &str, due: u64) -> Result<Visit> {
    let mut expr = Expr::default();
    let condition = due_is(&mut expr, due);
    let delete = Delete::builder()
        .table_name(&app.config.table)
        .set_key(Some(store::key(pk, sk)))
        .condition_expression(condition)
        .set_expression_attribute_names(expr.names())
        .set_expression_attribute_values(expr.values())
        .build()?;
    match delete_with(app, delete).await {
        Ok(()) => Ok(Visit::Done),
        // Given another day meanwhile.
        Err(Failed::Condition) => Ok(Visit::More),
        Err(Failed::Other(error)) => Err(error),
    }
}

/// Deletes the items of `table` with these keys, retrying what DynamoDB
/// leaves.
async fn batch_delete(app: &App, table: &str, keys: Vec<Item>) -> Result<()> {
    for chunk in keys.chunks(25) {
        let mut requests = chunk
            .iter()
            .map(|key| {
                Ok(WriteRequest::builder()
                    .delete_request(
                        DeleteRequest::builder()
                            .set_key(Some(key.clone()))
                            .build()?,
                    )
                    .build())
            })
            .collect::<Result<Vec<_>>>()?;
        let mut attempt = 0;
        while !requests.is_empty() {
            let output = app
                .db
                .batch_write_item()
                .request_items(table, requests)
                .send()
                .await?;
            requests = output
                .unprocessed_items
                .and_then(|mut left| left.remove(table))
                .unwrap_or_default();
            if !requests.is_empty() {
                attempt += 1;
                store::backoff(attempt).await?;
            }
        }
    }
    Ok(())
}

/// Why a conditional write did not happen.
pub enum Failed {
    Condition,
    Other(ApiError),
}

impl From<Failed> for ApiError {
    fn from(failed: Failed) -> Self {
        match failed {
            Failed::Condition => ApiError::internal("a condition of the sweep failed"),
            Failed::Other(error) => error,
        }
    }
}

pub async fn delete_with(app: &App, delete: Delete) -> std::result::Result<(), Failed> {
    let mut request = app
        .db
        .delete_item()
        .table_name(delete.table_name)
        .set_key(Some(delete.key))
        .set_expression_attribute_names(delete.expression_attribute_names)
        .set_expression_attribute_values(delete.expression_attribute_values);
    if let Some(condition) = delete.condition_expression {
        request = request.condition_expression(condition);
    }
    request
        .send()
        .await
        .map(|_| ())
        .map_err(|error| match &error {
            SdkError::ServiceError(service)
                if service.err().is_conditional_check_failed_exception() =>
            {
                Failed::Condition
            }
            _ => Failed::Other(error.into()),
        })
}

async fn update(
    app: &App,
    key: Item,
    expression: String,
    condition: String,
    expr: Expr,
) -> std::result::Result<(), Failed> {
    app.db
        .update_item()
        .table_name(&app.config.table)
        .set_key(Some(key))
        .update_expression(expression)
        .condition_expression(condition)
        .set_expression_attribute_names(expr.names())
        .set_expression_attribute_values(expr.values())
        .send()
        .await
        .map(|_| ())
        .map_err(|error| match &error {
            SdkError::ServiceError(service)
                if service.err().is_conditional_check_failed_exception() =>
            {
                Failed::Condition
            }
            _ => Failed::Other(error.into()),
        })
}

fn due_is(expr: &mut Expr, due: u64) -> String {
    let name = expr.name("sweep_due");
    let value = expr.value(store::n(due));
    format!("{name} = {value}")
}
