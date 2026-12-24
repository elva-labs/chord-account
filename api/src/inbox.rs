//! The inbox worker: the run of every minute that removes the notification
//! events that have expired and the counts whose day has ended, and queues
//! the messages of the `OUTBOX` items no request has handled. In the
//! messages table it expires the messages whose time ran out, removes those
//! that ended long enough ago or that the account no longer holds, lets
//! those wait whose parts have all arrived, and deletes the parts of those
//! that ended.
//!
//! No key is logged, since it names an account and an event or a message.

use std::time::{Duration, Instant};

use aws_sdk_dynamodb::types::{Delete, TransactWriteItem};
use chord_account_wire::{Id, MessageState, NotificationState};
use serde_json::{Value, json};

use crate::App;
use crate::error::Result;
use crate::feed;
use crate::messages::{self, MESSAGE_PREFIX, StoredMessage, Tally};
use crate::notifications::{self, DUE, EVENT_PREFIX, OUTBOX_PREFIX, StoredEvent, WAKE_SECONDS};
use crate::store::{self, Attrs, DAY, Expr, Item, META, malformed};
use crate::sweep::{Failed, delete_with};

/// The items one run handles at most.
pub const RUN_ITEMS: usize = 2_000;
/// How long a run goes on starting items, within the minute its function
/// has.
const RUN_TIME: Duration = Duration::from_secs(45);
/// An item that has been due for longer than this is logged for the alarm.
const LONG_DUE: u64 = 15 * 60;
/// The keys one query of the index returns.
const INDEX_PAGE: i32 = 100;

/// What a run has done so far.
#[derive(Default)]
struct Run {
    visited: usize,
    deleted: usize,
    left: usize,
    failed: usize,
    out_of_budget: bool,
}

/// Handles up to `max` of the items due now in the two tables together, and
/// answers with counts of what it did. What is left stays due for the next
/// run.
pub async fn run(app: &App, max: usize) -> Value {
    let started = Instant::now();
    let now = app.clock.now();
    let mut run = Run::default();
    let tables = [
        app.config.notifications.table.as_deref(),
        app.config.messages.table.as_deref(),
    ];
    for table in tables.into_iter().flatten() {
        work(app, table, now, started, max, &mut run).await;
    }
    let Run {
        visited,
        deleted,
        left,
        failed,
        out_of_budget,
    } = run;
    if failed > 0 {
        tracing::error!(failed, "chord_inbox_failed");
    }
    tracing::info!(
        visited,
        deleted,
        left,
        failed,
        out_of_budget,
        "inbox worked"
    );
    json!({
        "visited": visited,
        "deleted": deleted,
        "left": left,
        "failed": failed,
        "out_of_budget": out_of_budget,
    })
}

/// Handles the items of `table` that are due.
async fn work(app: &App, table: &str, now: u64, started: Instant, max: usize, run: &mut Run) {
    let mut start = None;
    let mut first = true;
    loop {
        let (page, next) = match due(app, table, now, start.take()).await {
            Ok(page) => page,
            Err(error) => {
                tracing::error!(?error, "chord_inbox_unreadable");
                run.failed += 1;
                return;
            }
        };
        // The index is in the order the items came due.
        if std::mem::take(&mut first)
            && let Some(oldest) = page.first()
            && oldest.num("due").is_ok_and(|due| due + LONG_DUE < now)
        {
            tracing::error!("chord_inbox_long_due");
        }
        for item in &page {
            if run.visited >= max || started.elapsed() >= RUN_TIME {
                run.out_of_budget = true;
                return;
            }
            run.visited += 1;
            // A run takes most of a minute, so each visit reads the time.
            match visit(app, table, item, app.clock.now()).await {
                Ok(true) => run.deleted += 1,
                Ok(false) => run.left += 1,
                Err(error) => {
                    run.failed += 1;
                    tracing::warn!(?error, "the inbox worker could not finish an item");
                }
            }
        }
        match next {
            Some(next) => start = Some(next),
            None => return,
        }
    }
}

/// A page of the index's items due by `now`, which hold their keys and
/// `due`.
async fn due(
    app: &App,
    table: &str,
    now: u64,
    start: Option<Item>,
) -> Result<(Vec<Item>, Option<Item>)> {
    let mut expr = Expr::default();
    let pk = expr.name("due_pk");
    let due = expr.name("due");
    let all = expr.value(store::s(DUE));
    let now = expr.value(store::n(now));
    let output = app
        .db
        .query()
        .table_name(table)
        .index_name("due")
        .key_condition_expression(format!("{pk} = {all} AND {due} <= {now}"))
        .set_expression_attribute_names(expr.names())
        .set_expression_attribute_values(expr.values())
        .set_exclusive_start_key(start)
        .limit(INDEX_PAGE)
        .send()
        .await?;
    Ok((output.items.unwrap_or_default(), output.last_evaluated_key))
}

/// Handles one item, and says whether it is gone. An `OUTBOX` item of an
/// event that still wakes phones has its messages queued and goes; one of an
/// event that no longer does goes alone.
async fn visit(app: &App, table: &str, item: &Item, now: u64) -> Result<bool> {
    let (pk, sk) = (item.str("pk")?, item.str("sk")?);
    if app.config.messages.table.as_deref() == Some(table) {
        let account = account_of(pk)?;
        return match sk.strip_prefix(MESSAGE_PREFIX) {
            Some(message) => {
                let message: Id = message.parse().map_err(|_| malformed("sk"))?;
                visit_message(app, table, &account, &message, now).await
            }
            None => visit_tally(app, table, &account, now).await,
        };
    }
    if let Some(event) = sk.strip_prefix(OUTBOX_PREFIX) {
        let event: Id = event.parse().map_err(|_| malformed("sk"))?;
        if is_to_send(app, pk, &event, now).await? {
            notifications::wake(app, &account_of(pk)?, &event).await?;
            return Ok(true);
        }
    }
    // An event or a count written since the index was read is due later.
    delete_due(app, table, store::key(pk, sk), now).await
}

fn account_of(pk: &str) -> Result<Id> {
    pk.strip_prefix("ACCOUNT#")
        .and_then(|id| id.parse().ok())
        .ok_or_else(|| malformed("pk"))
}

/// Deletes the item with `key` while it is due.
async fn delete_due(app: &App, table: &str, key: Item, now: u64) -> Result<bool> {
    let mut expr = Expr::default();
    let due = expr.name("due");
    let now = expr.value(store::n(now));
    let delete = Delete::builder()
        .table_name(table)
        .set_key(Some(key))
        .condition_expression(format!("{due} <= {now}"))
        .set_expression_attribute_names(expr.names())
        .set_expression_attribute_values(expr.values())
        .build()?;
    match delete_with(app, delete).await {
        Ok(()) | Err(Failed::Condition) => Ok(true),
        Err(Failed::Other(error)) => Err(error),
    }
}

/// Handles a message, and says whether it is gone. One that is open expires
/// when its time runs out, and goes at once when the account no longer holds
/// it: it is from before a reset, or its phone or computer was removed. One
/// that arrives waits once its parts are all there. One that has ended loses
/// its parts, and goes when its record is no longer kept. Any other is due
/// again in a day.
async fn visit_message(app: &App, table: &str, account: &Id, id: &Id, now: u64) -> Result<bool> {
    let keys = vec![
        messages::message_key(account, id),
        messages::count_key(account),
    ];
    let items = store::batch_get_in(app, table, keys).await?;
    let (mut stored, mut tally) = (None, None);
    for item in &items {
        if item.str("sk")?.starts_with(MESSAGE_PREFIX) {
            stored = Some((StoredMessage::from_item(item)?, item.num("due")?));
        } else {
            tally = Some(Tally::from_item(item)?);
        }
    }
    let Some((message, due)) = stored else {
        return Ok(true);
    };
    if due > now {
        return Ok(false);
    }
    if !message.is_open() {
        if delete_parts(app, table, account, &message, now).await? {
            return Ok(false);
        }
        let mut items = vec![message.delete(table, account)?];
        if message.take_back {
            items.push(message.delete_mail(table, account)?);
        }
        return notifications::commit(app, items).await;
    }
    let gone = !is_held(app, account, &message).await?;
    // A removal can clear released between our reads of COUNT and the
    // devices. Check again before deleting a message without lowering the count.
    if gone && tally.is_some_and(|read| read.released && read.holds(&message)) {
        tally = store::batch_get_in(app, table, vec![messages::count_key(account)])
            .await?
            .first()
            .map(Tally::from_item)
            .transpose()?;
    }
    let lower_count = || {
        tally
            .as_ref()
            .filter(|read| (!gone || !read.released) && read.holds(&message))
            .map(|read| Tally::remove(table, account, &message, Some(read)))
            .transpose()
    };
    let items = if gone {
        if let Some(parts) = &message.parts {
            app.storage.delete_many(&parts.keys(account, id)).await?;
            let until = parts.settled();
            if now < until {
                let again = message.replace_until(table, account, &message, until)?;
                notifications::commit(app, vec![again]).await?;
                return Ok(false);
            }
        }
        messages::drop_waiting(table, account, &message, lower_count()?)?
    } else {
        let next = message.clone().at(now);
        if next.is_open() {
            arriving(app, table, account, &message, now).await?
        } else {
            messages::end(table, account, &message, &next, lower_count()?, now)?
        }
    };
    // What changed meanwhile is due when it says, or again next minute.
    Ok(notifications::commit(app, items).await? && gone)
}

/// The items a visit to an open message writes: those that let an arriving
/// one wait when all of its parts are there, since the phone's app may never
/// have run after it put the last of them, and otherwise the message with
/// the parts found and its next visit.
async fn arriving(
    app: &App,
    table: &str,
    account: &Id,
    message: &StoredMessage,
    now: u64,
) -> Result<Vec<TransactWriteItem>> {
    let mut next = message.clone();
    if message.state == MessageState::Arriving
        && !message.is_closing(now)
        && let Some(parts) = &message.parts
    {
        let parts = parts.look(app, account, &message.id, now).await?;
        let all_found = parts.all_found();
        next.parts = Some(parts);
        if all_found {
            let key = vec![message.arriving_key(account)];
            let items = store::batch_get_in(app, table, key).await?;
            // Without the item it ended or began to wait since it was read.
            if let Some(item) = items.first() {
                let (sealed, signature) = messages::sealed_from_item(item)?;
                let (_, items) =
                    next.arrive(table, account, message, (&sealed, &signature), now)?;
                return Ok(items);
            }
        }
    }
    Ok(vec![next.replace(table, account, message, now)?])
}

/// Deletes the parts of a message that has ended, and says whether that is
/// all there is to do now. While a PUT begun through a phone's address may
/// still end, they are deleted again once none can, and only then does the
/// message no longer name them.
async fn delete_parts(
    app: &App,
    table: &str,
    account: &Id,
    message: &StoredMessage,
    now: u64,
) -> Result<bool> {
    let Some(parts) = &message.parts else {
        return Ok(false);
    };
    let keys = parts.keys(account, &message.id);
    app.storage.delete_many(&keys).await?;
    let mut next = message.clone();
    let due = if now < parts.settled() {
        parts.settled()
    } else {
        next.parts = None;
        next.expires
    };
    let items = vec![next.replace_until(table, account, message, due)?];
    notifications::commit(app, items).await?;
    Ok(true)
}

/// Whether the account still holds the message, from its generation and the
/// keys of the two devices alone.
async fn is_held(app: &App, account: &Id, message: &StoredMessage) -> Result<bool> {
    let pk = store::pk(account);
    let keys = vec![
        store::key(&pk, META),
        store::key(&pk, store::device_sk(&message.from)),
        store::key(&pk, store::device_sk(&message.to)),
    ];
    let attributes = ["pk", "sk", "generation"];
    let items = store::batch_get_attributes(app, &app.config.table, keys, &attributes).await?;
    if items.len() < 3 {
        return Ok(false);
    }
    for item in &items {
        if item.str("sk")? == META {
            return Ok(message.generation >= item.num("generation")?);
        }
    }
    Ok(false)
}

/// Handles the count of an account's messages, and says whether it is gone:
/// it goes once its day has ended and no message waits, and is otherwise due
/// again in a day.
async fn visit_tally(app: &App, table: &str, account: &Id, now: u64) -> Result<bool> {
    let mut expr = Expr::default();
    let (due, waiting) = (expr.name("due"), expr.name("waiting"));
    let (now_value, none) = (expr.value(store::n(now)), expr.value(store::n(0)));
    let delete = Delete::builder()
        .table_name(table)
        .set_key(Some(messages::count_key(account)))
        .condition_expression(format!("{due} <= {now_value} AND {waiting} = {none}"))
        .set_expression_attribute_names(expr.names())
        .set_expression_attribute_values(expr.values())
        .build()?;
    match delete_with(app, delete).await {
        Ok(()) => return Ok(true),
        Err(Failed::Condition) => {}
        Err(Failed::Other(error)) => return Err(error),
    }
    let mut expr = Expr::default();
    let due = expr.name("due");
    let now_value = expr.value(store::n(now));
    let later = expr.value(store::n(now + DAY));
    let update = feed::update_in(
        table,
        messages::count_key(account),
        format!("SET {due} = {later}"),
        format!("{due} <= {now_value}"),
        expr,
    )?;
    notifications::commit(app, vec![update]).await?;
    Ok(false)
}

/// Whether the phones are still to be woken for the event an `OUTBOX` item
/// names: it waits, and is at most 15 minutes old.
async fn is_to_send(app: &App, pk: &str, event: &Id, now: u64) -> Result<bool> {
    let key = store::key(pk, format!("{EVENT_PREFIX}{event}"));
    let items = store::batch_get_in(app, notifications::table(app)?, vec![key]).await?;
    let Some(event) = items.first().map(StoredEvent::from_item).transpose()? else {
        return Ok(false);
    };
    Ok(event.state == NotificationState::Waiting && now <= event.created + WAKE_SECONDS)
}
