//! Writes that move the change feed. Each is one transaction that moves
//! `META`'s feed position from the one it was read at, so writes to an
//! account are ordered, and one that loses a race is built again from what
//! won.

use std::time::Duration;

use aws_sdk_dynamodb::error::SdkError;
use aws_sdk_dynamodb::operation::transact_write_items::TransactWriteItemsError;
use aws_sdk_dynamodb::types::{
    AttributeValue, ConditionCheck, Delete, Put, TransactWriteItem, Update,
};
use chord_account_wire::{ErrorCode, Id};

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
    Transcript { session: Id, removed: bool },
    Account,
}

impl FeedChange {
    /// Whether the devices connected to the relay are told at once: of a
    /// machine that asks to join, and of who is in the account.
    fn nudges(&self) -> bool {
        match self {
            Self::Device { .. } | Self::Keys { .. } | Self::Pairing { .. } => true,
            Self::Record { .. } | Self::Transcript { .. } | Self::Account => false,
        }
    }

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
            Self::Transcript { session, removed } => {
                item.insert("session".into(), store::s(session.to_string()));
                item.insert("removed".into(), AttributeValue::Bool(*removed));
                "transcript"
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
            "transcript" => Self::Transcript {
                session: item.id("session")?,
                removed: item.flag("removed")?,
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
    pub remove: Vec<&'static str>,
    /// Counters that must be at most the given value before the write. One
    /// that is over makes the write a race, so it is built again from
    /// `META` as it is.
    pub within: Vec<(&'static str, i64)>,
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

    /// Removes an attribute.
    pub fn remove(mut self, name: &'static str) -> Self {
        self.remove.push(name);
        self
    }

    /// Makes the write depend on the counter being at most `max`.
    pub fn within(mut self, name: &'static str, max: i64) -> Self {
        self.within.push((name, max));
        self
    }

    /// Whether the update neither changes nor checks a counter.
    fn is_empty(&self) -> bool {
        self.set.is_empty()
            && self.add.is_empty()
            && self.remove.is_empty()
            && self.within.is_empty()
    }
}

/// One attempt at a write, built from `META` as it was read.
#[derive(Debug)]
pub struct Write<T> {
    pub items: Vec<TransactWriteItem>,
    pub meta: MetaUpdate,
    pub changes: Vec<FeedChange>,
    /// What a failed condition on one of `items` means, by its index there.
    pub refusals: Vec<(usize, ApiError)>,
    /// The indexes in `items` of those conditioned on what the write read
    /// of them. A failed condition on one means it changed since, and the
    /// write is built again.
    pub stale: Vec<usize>,
    /// Whether the write is a reset, whose items belong to the generation
    /// it begins.
    pub resets: bool,
    /// Devices to disconnect only once this attempt commits.
    pub ends: Vec<Id>,
    pub value: T,
}

impl<T> Write<T> {
    pub fn new(value: T) -> Self {
        Self {
            items: Vec::new(),
            meta: MetaUpdate::default(),
            changes: Vec::new(),
            refusals: Vec::new(),
            stale: Vec::new(),
            resets: false,
            ends: Vec::new(),
            value,
        }
    }

    /// The same write with another value.
    pub fn with<U>(self, value: U) -> Write<U> {
        Write {
            items: self.items,
            meta: self.meta,
            changes: self.changes,
            refusals: self.refusals,
            stale: self.stale,
            resets: self.resets,
            ends: self.ends,
            value,
        }
    }

    /// Adds an item whose failed condition is answered with `refusal`.
    pub fn guard(&mut self, item: TransactWriteItem, refusal: ApiError) {
        self.refusals.push((self.items.len(), refusal));
        self.items.push(item);
    }

    /// Adds an item conditioned on what the write read of it, so a failed
    /// condition builds the write again.
    pub fn guard_stale(&mut self, item: TransactWriteItem) {
        self.stale.push(self.items.len());
        self.items.push(item);
    }

    /// Makes the write depend on the device still being registered, so one
    /// removed while its request was under way writes nothing.
    pub fn needs_device(&mut self, app: &App, account: &Id, device: &Id) -> Result<()> {
        self.guard(device_exists(app, account, device)?, device_removed());
        Ok(())
    }

    /// Makes the write depend on the device not being marked removed, so a
    /// registration that a removal overtook registers nothing.
    pub fn not_revoked(&mut self, app: &App, account: &Id, device: &Id, now: u64) -> Result<()> {
        self.guard(not_revoked(app, account, device, now)?, device_removed());
        Ok(())
    }
}

/// A check that the device has no mark of its removal that is still in
/// force.
pub fn not_revoked(app: &App, account: &Id, device: &Id, now: u64) -> Result<TransactWriteItem> {
    let mut expr = Expr::default();
    let pk = expr.name("pk");
    let ttl = expr.name("ttl");
    let now = expr.value(store::n(now));
    check_if(
        app,
        store::key(store::pk(account), store::revoked_sk(device)),
        format!("attribute_not_exists({pk}) OR {ttl} <= {now}"),
        expr,
    )
}

/// The answer to a device that was removed from the account.
pub fn device_removed() -> ApiError {
    ApiError::new(
        ErrorCode::DeviceRevoked,
        "This device was removed from the account.",
    )
}

#[derive(Debug)]
pub struct Committed<T> {
    pub value: T,
    /// The feed position after the write.
    pub feed: u64,
}

/// Runs a write. `build` is given `META` as last read and returns the write
/// to make, or the refusal it amounts to; when the transaction is cancelled
/// because the feed moved or by a conflict, `META` is read again and `build`
/// runs again, so it reads anything else it depends on itself. A condition
/// that fails on another item while the feed stood still is answered with
/// the refusal the write names for it.
///
/// Every item put under a prefix in [`store::GENERATION_PREFIXES`] is given
/// the account's generation as `gen`.
///
/// A committed write with a change the devices are to hear of at once is
/// followed by a nudge over the relay, when it is on for the account.
pub async fn write<T>(
    app: &App,
    account: &Id,
    initial: &Meta,
    mut build: impl AsyncFnMut(&Meta) -> Result<Write<T>>,
) -> Result<Committed<T>> {
    let mut meta = initial.clone();
    let mut recount = crate::messages::Recount::new();
    let mut attempt = 0;
    loop {
        attempt += 1;
        let mut write = build(&meta).await?;
        let deferred = recount
            .prepare(app, account, meta.generation, attempt, &mut write)
            .await?;
        if write.items.is_empty() && write.changes.is_empty() && write.meta.is_empty() {
            return Ok(Committed {
                value: write.value,
                feed: meta.feed,
            });
        }
        let now = app.clock.now();
        let next = meta.feed + write.changes.len() as u64;
        let generation = meta.generation + u64::from(write.resets);
        let mut items = Vec::with_capacity(write.items.len() + write.changes.len() + 1);
        items.push(meta_update(app, account, meta.feed, next, &write.meta)?);
        items.extend(write.items);
        for (offset, change) in write.changes.iter().enumerate() {
            items.push(put(
                app,
                change.to_item(account, meta.feed + 1 + offset as u64, now),
            )?);
        }
        for item in &mut items {
            stamp(item, generation);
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
                let nudges = write.changes.iter().any(FeedChange::nudges);
                let hint = (nudges && app.config.relay.on_for(account) && !meta.relay_blocked)
                    .then_some(next);
                app.relay.committed(account, &write.ends, hint).await;
                return Ok(Committed {
                    value: write.value,
                    feed: next,
                });
            }
            Err(error) => match cancelled(&error) {
                Cancelled::Race if attempt < ATTEMPTS => {
                    meta = reload(app, account, attempt).await?;
                }
                Cancelled::Condition(index)
                    if attempt < ATTEMPTS && write.stale.contains(&(index - 1)) =>
                {
                    if deferred == Some(index - 1) {
                        // Only the existence check on COUNT failed.
                        recount = crate::messages::Recount::Absent;
                    }
                    meta = reload(app, account, attempt).await?;
                }
                // The first of the transaction's items is `META`, so the
                // write's own begin at 1.
                Cancelled::Condition(index) => {
                    let refusal = write
                        .refusals
                        .into_iter()
                        .find(|(item, _)| item + 1 == index)
                        .map(|(_, refusal)| refusal);
                    return Err(refusal.unwrap_or_else(|| error.into()));
                }
                Cancelled::Race | Cancelled::Other => return Err(error.into()),
            },
        }
    }
}

/// `META` read again after a pause that grows with each attempt.
async fn reload(app: &App, account: &Id, attempt: u32) -> Result<Meta> {
    tokio::time::sleep(Duration::from_millis(10 * u64::from(attempt))).await;
    store::load_meta(app, account)
        .await?
        .ok_or_else(ApiError::unauthorized)
}

/// Why a transaction did not commit.
#[derive(Debug, PartialEq, Eq)]
pub enum Cancelled {
    /// The condition on the first item failed, which for a write to the feed
    /// means it moved since `META` was read, or another write held one of
    /// the items. The write is built again.
    Race,
    /// The first item's condition held and the one on the item at this
    /// index failed.
    Condition(usize),
    Other,
}

pub fn cancelled(error: &SdkError<TransactWriteItemsError, impl std::fmt::Debug>) -> Cancelled {
    let Some(TransactWriteItemsError::TransactionCanceledException(cancelled)) =
        error.as_service_error()
    else {
        return Cancelled::Other;
    };
    classify(
        cancelled
            .cancellation_reasons()
            .iter()
            .map(|reason| reason.code()),
    )
}

fn classify<'a>(codes: impl Iterator<Item = Option<&'a str>>) -> Cancelled {
    let mut failed = None;
    for (index, code) in codes.enumerate() {
        match code {
            Some("TransactionConflict") => return Cancelled::Race,
            Some("ConditionalCheckFailed") if index == 0 => return Cancelled::Race,
            Some("ConditionalCheckFailed") if failed.is_none() => failed = Some(index),
            _ => {}
        }
    }
    failed.map_or(Cancelled::Other, Cancelled::Condition)
}

/// Gives a put under a generation prefix its `gen`.
fn stamp(item: &mut TransactWriteItem, generation: u64) {
    let Some(put) = &mut item.put else {
        return;
    };
    let stamped = put.item.str("sk").is_ok_and(|sk| {
        store::GENERATION_PREFIXES
            .iter()
            .any(|prefix| sk.starts_with(prefix))
    });
    if stamped {
        put.item.insert("gen".into(), store::n(generation));
    }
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
    if !update.remove.is_empty() {
        let removes = update
            .remove
            .iter()
            .map(|name| expr.name(name))
            .collect::<Vec<_>>();
        expression.push_str(&format!(" REMOVE {}", removes.join(", ")));
    }
    let current = expr.value(store::n(feed));
    let mut condition = if feed == 0 {
        format!(
            "attribute_exists({pk}) AND (attribute_not_exists({feed_name}) OR {feed_name} = {current})"
        )
    } else {
        format!("attribute_exists({pk}) AND {feed_name} = {current}")
    };
    for (name, max) in &update.within {
        let name = expr.name(name);
        let max = expr.value(store::n(max));
        condition.push_str(&format!(
            " AND (attribute_not_exists({name}) OR {name} <= {max})"
        ));
    }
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
    put_in(&app.config.table, item, condition, expr)
}

/// A put in `table`, as [`put_if`] makes one in the account table.
pub fn put_in(
    table: &str,
    item: Item,
    condition: Option<String>,
    expr: Expr,
) -> Result<TransactWriteItem> {
    let put = Put::builder()
        .table_name(table)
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
    update_if(
        app,
        key,
        expression,
        format!("attribute_exists({pk})"),
        expr,
    )
}

/// An update of the item with `key` on a condition whose names and values
/// are in `expr`.
pub fn update_if(
    app: &App,
    key: Item,
    expression: String,
    condition: String,
    expr: Expr,
) -> Result<TransactWriteItem> {
    update_in(&app.config.table, key, expression, condition, expr)
}

/// An update in `table`, as [`update_if`] makes one in the account table.
pub fn update_in(
    table: &str,
    key: Item,
    expression: String,
    condition: String,
    expr: Expr,
) -> Result<TransactWriteItem> {
    let update = Update::builder()
        .table_name(table)
        .set_key(Some(key))
        .update_expression(expression)
        .condition_expression(condition)
        .set_expression_attribute_names(expr.names())
        .set_expression_attribute_values(expr.values())
        .build()?;
    Ok(TransactWriteItem::builder().update(update).build())
}

/// The condition that no item has the key, or only one of a generation
/// before `generation`, which counts as none. An item without `gen` is of
/// generation 0.
pub fn vacant(expr: &mut Expr, generation: u64) -> String {
    let pk = expr.name("pk");
    let generation_name = expr.name("gen");
    let value = expr.value(store::n(generation));
    let unstamped = if generation > 0 {
        format!(" OR attribute_not_exists({generation_name})")
    } else {
        String::new()
    };
    format!("(attribute_not_exists({pk}) OR {generation_name} < {value}{unstamped})")
}

/// The condition that `META` is at `generation`.
pub fn generation_is(expr: &mut Expr, generation: u64) -> String {
    let pk = expr.name("pk");
    let condition = generation_attr_is(expr, "generation", generation);
    format!("attribute_exists({pk}) AND {condition}")
}

/// The condition that the number `name` is `value`, absent counting as 0.
pub fn generation_attr_is(expr: &mut Expr, name: &str, value: u64) -> String {
    let name = expr.name(name);
    let number = expr.value(store::n(value));
    if value == 0 {
        format!("(attribute_not_exists({name}) OR {name} = {number})")
    } else {
        format!("{name} = {number}")
    }
}

/// A put of `item` on the condition that its place is vacant.
pub fn put_new(app: &App, item: Item, generation: u64) -> Result<TransactWriteItem> {
    let mut expr = Expr::default();
    let condition = vacant(&mut expr, generation);
    put_if(app, item, Some(condition), expr)
}

/// A check that the device is registered.
pub fn device_exists(app: &App, account: &Id, device: &Id) -> Result<TransactWriteItem> {
    let mut expr = Expr::default();
    let pk = expr.name("pk");
    let check = ConditionCheck::builder()
        .table_name(&app.config.table)
        .set_key(Some(store::key(
            store::pk(account),
            store::device_sk(device),
        )))
        .condition_expression(format!("attribute_exists({pk})"))
        .set_expression_attribute_names(expr.names())
        .build()?;
    Ok(TransactWriteItem::builder().condition_check(check).build())
}

/// A check of the item with `key` on a condition whose names and values
/// are in `expr`.
pub fn check_if(app: &App, key: Item, condition: String, expr: Expr) -> Result<TransactWriteItem> {
    let check = ConditionCheck::builder()
        .table_name(&app.config.table)
        .set_key(Some(key))
        .condition_expression(condition)
        .set_expression_attribute_names(expr.names())
        .set_expression_attribute_values(expr.values())
        .build()?;
    Ok(TransactWriteItem::builder().condition_check(check).build())
}

/// A put of `item` on the condition that the item it replaces has
/// `version`, or that its place is vacant when `version` is 0.
pub fn put_at_version(
    app: &App,
    item: Item,
    version: u64,
    generation: u64,
) -> Result<TransactWriteItem> {
    let mut expr = Expr::default();
    let condition = if version == 0 {
        vacant(&mut expr, generation)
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
            FeedChange::Transcript {
                session: Id::from([5; 16]),
                removed: true,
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
    fn only_a_moved_feed_or_a_conflict_is_a_race() {
        let failed = Some("ConditionalCheckFailed");
        assert_eq!(classify([failed, None].into_iter()), Cancelled::Race);
        assert_eq!(classify([failed, failed].into_iter()), Cancelled::Race);
        assert_eq!(
            classify([None, Some("TransactionConflict")].into_iter()),
            Cancelled::Race
        );
        assert_eq!(
            classify([None, None, failed, failed].into_iter()),
            Cancelled::Condition(2)
        );
        assert_eq!(
            classify([None, Some("ValidationError")].into_iter()),
            Cancelled::Other
        );
    }

    #[test]
    fn a_put_under_a_generation_prefix_is_stamped() {
        let item = |sk: &str| {
            let put = Put::builder()
                .table_name("t")
                .set_item(Some(store::key("ACCOUNT#a", sk)))
                .build()
                .unwrap();
            let mut item = TransactWriteItem::builder().put(put).build();
            stamp(&mut item, 3);
            item.put.unwrap().item
        };
        assert_eq!(item("REC#note#a").num("gen").unwrap(), 3);
        assert_eq!(item("FEED#00000000000000000001").num("gen").unwrap(), 3);
        assert!(!item("DEVICE#a").contains_key("gen"));
        assert!(!item("RESET#00000000000000000003").contains_key("gen"));
    }

    #[test]
    fn an_empty_update_adds_nothing() {
        let update = MetaUpdate::default().add("records", 0);
        assert!(update.is_empty());
    }

    #[test]
    fn a_check_alone_is_not_empty() {
        let update = MetaUpdate::default().within("records", 10);
        assert!(!update.is_empty());
    }
}
