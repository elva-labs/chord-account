//! The inbox worker: the run of every minute that removes the notification
//! events that have expired and the counts whose day has ended, and queues
//! the messages of the `OUTBOX` items no request has handled.
//!
//! No key is logged, since it names an account and an event.

use std::time::{Duration, Instant};

use aws_sdk_dynamodb::types::Delete;
use chord_account_wire::{Id, NotificationState};
use serde_json::{Value, json};

use crate::App;
use crate::error::Result;
use crate::notifications::{self, DUE, EVENT_PREFIX, OUTBOX_PREFIX, StoredEvent, WAKE_SECONDS};
use crate::store::{self, Attrs, Expr, Item, malformed};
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

/// Handles up to `max` of the items due now, and answers with counts of what
/// it did. What is left stays due for the next run.
pub async fn run(app: &App, max: usize) -> Value {
    let started = Instant::now();
    let now = app.clock.now();
    let (mut visited, mut deleted, mut left, mut failed) = (0, 0, 0, 0);
    let mut start = None;
    let mut out_of_budget = false;
    'pages: loop {
        let (page, next) = match due(app, now, start.take()).await {
            Ok(page) => page,
            Err(error) => {
                tracing::error!(?error, "chord_inbox_unreadable");
                failed += 1;
                break;
            }
        };
        // The index is in the order the items came due.
        if visited == 0
            && let Some(oldest) = page.first()
            && oldest.num("due").is_ok_and(|due| due + LONG_DUE < now)
        {
            tracing::error!("chord_inbox_long_due");
        }
        for item in &page {
            if visited >= max || started.elapsed() >= RUN_TIME {
                out_of_budget = true;
                break 'pages;
            }
            visited += 1;
            match visit(app, item, now).await {
                Ok(true) => deleted += 1,
                Ok(false) => left += 1,
                Err(error) => {
                    failed += 1;
                    tracing::warn!(?error, "the inbox worker could not finish an item");
                }
            }
        }
        match next {
            Some(next) => start = Some(next),
            None => break,
        }
    }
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

/// A page of the index's items due by `now`, which hold their keys and
/// `due`.
async fn due(app: &App, now: u64, start: Option<Item>) -> Result<(Vec<Item>, Option<Item>)> {
    let mut expr = Expr::default();
    let pk = expr.name("due_pk");
    let due = expr.name("due");
    let all = expr.value(store::s(DUE));
    let now = expr.value(store::n(now));
    let output = app
        .db
        .query()
        .table_name(notifications::table(app)?)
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
async fn visit(app: &App, item: &Item, now: u64) -> Result<bool> {
    let (pk, sk) = (item.str("pk")?, item.str("sk")?);
    if let Some(event) = sk.strip_prefix(OUTBOX_PREFIX) {
        let event: Id = event.parse().map_err(|_| malformed("sk"))?;
        if is_to_send(app, pk, &event, now).await? {
            let account: Id = pk
                .strip_prefix("ACCOUNT#")
                .and_then(|id| id.parse().ok())
                .ok_or_else(|| malformed("pk"))?;
            notifications::wake(app, &account, &event).await?;
            return Ok(true);
        }
    }
    // An event or a count written since the index was read is due later.
    let mut expr = Expr::default();
    let due = expr.name("due");
    let now = expr.value(store::n(now));
    let delete = Delete::builder()
        .table_name(notifications::table(app)?)
        .set_key(Some(store::key(pk, sk)))
        .condition_expression(format!("{due} <= {now}"))
        .set_expression_attribute_names(expr.names())
        .set_expression_attribute_values(expr.values())
        .build()?;
    match delete_with(app, delete).await {
        Ok(()) | Err(Failed::Condition) => Ok(true),
        Err(Failed::Other(error)) => Err(error),
    }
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
