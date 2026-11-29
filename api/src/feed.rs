//! Writes that move the change feed. Each is one transaction that moves
//! `META`'s feed position from the one it was read at, so writes to an
//! account are ordered, and one that loses a race is built again from what
//! won.

use std::time::Duration;

use aws_sdk_dynamodb::error::SdkError;
use aws_sdk_dynamodb::operation::transact_write_items::TransactWriteItemsError;
use aws_sdk_dynamodb::types::{AttributeValue, Delete, Put, TransactWriteItem, Update};
use chord_account_wire::Id;

use crate::App;
use crate::error::{ApiError, Result};
use crate::store::{self, Attrs, Expr, FEED_TTL, Item, META, Meta};

/// A transaction holds at most 100 items.
const TRANSACTION_ITEMS: usize = 100;
const ATTEMPTS: u32 = 8;

/// A change as the feed keeps it. Records are read when the feed is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FeedChange {
    Record { kind: String, id: String },
    Device { id: Id, removed: bool },
    Keys { epoch: u32 },
    Pairing { id: Id },
    Account,
}

impl FeedChange {
    fn to_item(&self, account: &Id, position: u64, now: u64) -> Item {
        let mut item = store::key(store::pk(account), store::feed_sk(position));
        let kind = match self {
            Self::Record { kind, id } => {
                item.insert("kind".into(), store::s(kind));
                item.insert("id".into(), store::s(id));
                "record"
            }
            Self::Device { id, removed } => {
                item.insert("device".into(), store::s(id.to_string()));
                item.insert("removed".into(), AttributeValue::Bool(*removed));
                "device"
            }
            Self::Keys { epoch } => {
                item.insert("epoch".into(), store::n(epoch));
                "keys"
            }
            Self::Pairing { id } => {
                item.insert("pairing".into(), store::s(id.to_string()));
                "pairing"
            }
            Self::Account => "account",
        };
        item.insert("type".into(), store::s(kind));
        item.insert("at".into(), store::n(now));
        item.insert("ttl".into(), store::n(now + FEED_TTL));
        item
    }

    /// The change a `FEED` item holds, `None` for a type this API does not
    /// know.
    pub fn from_item(item: &Item) -> Result<Option<Self>> {
        Ok(Some(match item.str("type")? {
            "record" => Self::Record {
                kind: item.str("kind")?.to_owned(),
                id: item.str("id")?.to_owned(),
            },
            "device" => Self::Device {
                id: item.id("device")?,
                removed: item.flag("removed")?,
            },
            "keys" => Self::Keys {
                epoch: item.small("epoch")?,
            },
            "pairing" => Self::Pairing {
                id: item.id("pairing")?,
            },
            "account" => Self::Account,
            _ => return Ok(None),
        }))
    }
}

/// What a write does to `META` besides moving the feed.
#[derive(Debug, Default)]
pub struct MetaUpdate {
    pub set: Vec<(&'static str, AttributeValue)>,
    pub add: Vec<(&'static str, i64)>,
}

impl MetaUpdate {
    pub fn set(mut self, name: &'static str, value: AttributeValue) -> Self {
        self.set.push((name, value));
        self
    }

    /// Adds `delta` to a counter. A zero changes nothing and is left out.
    pub fn add(mut self, name: &'static str, delta: i64) -> Self {
        if delta != 0 {
            self.add.push((name, delta));
        }
        self
    }

    fn is_empty(&self) -> bool {
        self.set.is_empty() && self.add.is_empty()
    }
}

/// One attempt at a write, built from `META` as it was read.
#[derive(Debug)]
pub struct Write<T> {
    pub items: Vec<TransactWriteItem>,
    pub meta: MetaUpdate,
    pub changes: Vec<FeedChange>,
    pub value: T,
}

impl<T> Write<T> {
    pub fn new(value: T) -> Self {
        Self {
            items: Vec::new(),
            meta: MetaUpdate::default(),
            changes: Vec::new(),
            value,
        }
    }
}

#[derive(Debug)]
pub struct Committed<T> {
    pub value: T,
    /// The feed position after the write.
    pub feed: u64,
}

/// Runs a write. `build` is given `META` as last read and returns the write
/// to make, or the refusal it amounts to; when the transaction is cancelled
/// by a condition or a conflict, `META` is read again and `build` runs again,
/// so it reads anything else it depends on itself.
pub async fn write<T>(
    app: &App,
    account: &Id,
    initial: &Meta,
    mut build: impl AsyncFnMut(&Meta) -> Result<Write<T>>,
) -> Result<Committed<T>> {
    let mut meta = initial.clone();
    let mut attempt = 0;
    loop {
        attempt += 1;
        let write = build(&meta).await?;
        if write.items.is_empty() && write.changes.is_empty() && write.meta.is_empty() {
            return Ok(Committed {
                value: write.value,
                feed: meta.feed,
            });
        }
        let now = app.clock.now();
        let next = meta.feed + write.changes.len() as u64;
        let mut items = Vec::with_capacity(write.items.len() + write.changes.len() + 1);
        items.push(meta_update(app, account, meta.feed, next, &write.meta)?);
        items.extend(write.items);
        for (offset, change) in write.changes.iter().enumerate() {
            items.push(put(
                app,
                change.to_item(account, meta.feed + 1 + offset as u64, now),
            )?);
        }
        if items.len() > TRANSACTION_ITEMS {
            return Err(ApiError::internal(format!(
                "a write of {} items is more than one transaction holds",
                items.len()
            )));
        }
        let result = app
            .db
            .transact_write_items()
            .set_transact_items(Some(items))
            .send()
            .await;
        match result {
            Ok(_) => {
                return Ok(Committed {
                    value: write.value,
                    feed: next,
                });
            }
            Err(error) if attempt < ATTEMPTS && lost_a_race(&error) => {
                tokio::time::sleep(Duration::from_millis(10 * u64::from(attempt))).await;
                meta = store::load_meta(app, account)
                    .await?
                    .ok_or_else(ApiError::unauthorized)?;
            }
            Err(error) => return Err(error.into()),
        }
    }
}

/// Whether the transaction was cancelled by a condition that no longer held
/// or by another write to the same items.
fn lost_a_race(error: &SdkError<TransactWriteItemsError, impl std::fmt::Debug>) -> bool {
    let Some(TransactWriteItemsError::TransactionCanceledException(cancelled)) =
        error.as_service_error()
    else {
        return false;
    };
    cancelled.cancellation_reasons().iter().any(|reason| {
        matches!(
            reason.code(),
            Some("ConditionalCheckFailed" | "TransactionConflict")
        )
    })
}

fn meta_update(
    app: &App,
    account: &Id,
    feed: u64,
    next: u64,
    update: &MetaUpdate,
) -> Result<TransactWriteItem> {
    let mut expr = Expr::default();
    let pk = expr.name("pk");
    let feed_name = expr.name("feed");
    let next_value = expr.value(store::n(next));
    let mut sets = vec![format!("{feed_name} = {next_value}")];
    for (name, value) in &update.set {
        let name = expr.name(name);
        let value = expr.value(value.clone());
        sets.push(format!("{name} = {value}"));
    }
    let mut expression = format!("SET {}", sets.join(", "));
    if !update.add.is_empty() {
        let adds = update
            .add
            .iter()
            .map(|(name, delta)| {
                let name = expr.name(name);
                let value = expr.value(store::n(delta));
                format!("{name} {value}")
            })
            .collect::<Vec<_>>();
        expression.push_str(&format!(" ADD {}", adds.join(", ")));
    }
    let current = expr.value(store::n(feed));
    let condition = if feed == 0 {
        format!(
            "attribute_exists({pk}) AND (attribute_not_exists({feed_name}) OR {feed_name} = {current})"
        )
    } else {
        format!("attribute_exists({pk}) AND {feed_name} = {current}")
    };
    let update = Update::builder()
        .table_name(&app.config.table)
        .set_key(Some(store::key(store::pk(account), META)))
        .update_expression(expression)
        .condition_expression(condition)
        .set_expression_attribute_names(expr.names())
        .set_expression_attribute_values(expr.values())
        .build()?;
    Ok(TransactWriteItem::builder().update(update).build())
}

pub fn put(app: &App, item: Item) -> Result<TransactWriteItem> {
    put_if(app, item, None, Expr::default())
}

/// A put on a condition whose names and values are in `expr`.
pub fn put_if(
    app: &App,
    item: Item,
    condition: Option<String>,
    expr: Expr,
) -> Result<TransactWriteItem> {
    let put = Put::builder()
        .table_name(&app.config.table)
        .set_item(Some(item))
        .set_condition_expression(condition)
        .set_expression_attribute_names(expr.names())
        .set_expression_attribute_values(expr.values())
        .build()?;
    Ok(TransactWriteItem::builder().put(put).build())
}

pub fn delete(app: &App, key: Item) -> Result<TransactWriteItem> {
    delete_if(app, key, None, Expr::default())
}

pub fn delete_if(
    app: &App,
    key: Item,
    condition: Option<String>,
    expr: Expr,
) -> Result<TransactWriteItem> {
    let delete = Delete::builder()
        .table_name(&app.config.table)
        .set_key(Some(key))
        .set_condition_expression(condition)
        .set_expression_attribute_names(expr.names())
        .set_expression_attribute_values(expr.values())
        .build()?;
    Ok(TransactWriteItem::builder().delete(delete).build())
}

/// An update of the item with `key`, on the condition that it exists.
pub fn update_existing(
    app: &App,
    key: Item,
    expression: String,
    mut expr: Expr,
) -> Result<TransactWriteItem> {
    let pk = expr.name("pk");
    let update = Update::builder()
        .table_name(&app.config.table)
        .set_key(Some(key))
        .update_expression(expression)
        .condition_expression(format!("attribute_exists({pk})"))
        .set_expression_attribute_names(expr.names())
        .set_expression_attribute_values(expr.values())
        .build()?;
    Ok(TransactWriteItem::builder().update(update).build())
}

/// A put of `item` on the condition that no item has its key.
pub fn put_new(app: &App, item: Item) -> Result<TransactWriteItem> {
    let mut expr = Expr::default();
    let pk = expr.name("pk");
    put_if(app, item, Some(format!("attribute_not_exists({pk})")), expr)
}

/// A put of `item` on the condition that the item it replaces has
/// `version`, or that there is none when `version` is 0.
pub fn put_at_version(app: &App, item: Item, version: u64) -> Result<TransactWriteItem> {
    let mut expr = Expr::default();
    let condition = if version == 0 {
        let pk = expr.name("pk");
        format!("attribute_not_exists({pk})")
    } else {
        let name = expr.name("version");
        let value = expr.value(store::n(version));
        format!("{name} = {value}")
    };
    put_if(app, item, Some(condition), expr)
}

/// A delete of the item with `key` on the condition that it exists.
pub fn delete_existing(app: &App, key: Item) -> Result<TransactWriteItem> {
    let mut expr = Expr::default();
    let pk = expr.name("pk");
    delete_if(app, key, Some(format!("attribute_exists({pk})")), expr)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_change_reads_back_from_its_item() {
        let account = Id::from([1; 16]);
        for change in [
            FeedChange::Record {
                kind: "note".into(),
                id: "a".into(),
            },
            FeedChange::Device {
                id: Id::from([2; 16]),
                removed: true,
            },
            FeedChange::Keys { epoch: 3 },
            FeedChange::Pairing {
                id: Id::from([4; 16]),
            },
            FeedChange::Account,
        ] {
            let item = change.to_item(&account, 7, 100);
            assert_eq!(item.str("sk").unwrap(), store::feed_sk(7));
            assert_eq!(item.num("ttl").unwrap(), 100 + FEED_TTL);
            assert_eq!(FeedChange::from_item(&item).unwrap(), Some(change));
        }
    }

    #[test]
    fn an_empty_update_adds_nothing() {
        let update = MetaUpdate::default().add("records", 0);
        assert!(update.is_empty());
    }
}
