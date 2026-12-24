//! The notifications table's items as the design gives them, and whether
//! the service has notifications for an account.
//!
//! No account, device or event id is logged or put in an error.

use aws_sdk_dynamodb::types::{AttributeValue, TransactWriteItem};
use chord_account_wire::{
    Bytes, Id, NOTIFICATION_SECONDS, Notification, NotificationState, NotificationsCapability,
    NotificationsState,
};

use crate::App;
use crate::error::{ApiError, Result};
use crate::feed::{self, Cancelled};
use crate::queue::Message;
use crate::store::{self, Attrs, Expr, Item, malformed};

/// The `due_pk` of every item the inbox worker visits.
pub const DUE: &str = "DUE";
pub const EVENT_PREFIX: &str = "EVENT#";
pub const OUTBOX_PREFIX: &str = "OUTBOX#";
/// How long after an event was created its phones are still woken.
pub const WAKE_SECONDS: u64 = 15 * 60;
/// How long an `OUTBOX` item waits for the request that put it before the
/// inbox worker takes it.
const OUTBOX_SECONDS: u64 = 60;
/// DynamoDB's own expiry of an item comes this long after it is due.
const TTL_AFTER_DUE: u64 = 3600;
const MINUTE: u64 = 60;

pub fn event_key(account: &Id, event: &Id) -> Item {
    store::key(store::pk(account), format!("{EVENT_PREFIX}{event}"))
}

pub fn count_key(account: &Id) -> Item {
    store::key(store::pk(account), "COUNT")
}

/// The stop switch.
pub fn stop_key() -> Item {
    store::key("SENDER", "STOP")
}

/// The notifications table, or `404 not_found` from a service without one.
pub fn table(app: &App) -> Result<&str> {
    app.config
        .notifications
        .table
        .as_deref()
        .ok_or_else(not_available)
}

/// The answer while notifications are not on for the account, the same as
/// from a service without them.
pub fn not_available() -> ApiError {
    ApiError::not_found("This service has no notifications for the account.")
}

/// Whether events are created and phones register for the account, which
/// they also are while the stop switch is on.
pub fn is_on(app: &App, account: &Id) -> bool {
    let settings = &app.config.notifications;
    settings.table.is_some() && !settings.senders.is_empty() && settings.accounts.includes(account)
}

/// What `GET /v1/account` says of notifications: nothing, from a service
/// without them.
pub async fn capability(app: &App, account: &Id) -> Result<Option<NotificationsCapability>> {
    let Some(table) = &app.config.notifications.table else {
        return Ok(None);
    };
    let state = if !is_on(app, account) {
        NotificationsState::Off
    } else if is_stopped(
        store::batch_get_in(app, table, vec![stop_key()])
            .await?
            .first(),
    ) {
        NotificationsState::Paused
    } else {
        NotificationsState::On
    };
    Ok(Some(NotificationsCapability {
        state,
        senders: app.config.notifications.senders.clone(),
    }))
}

/// Whether the stop switch is on, given its item. Any value but 0 stops the
/// messages, so one written wrongly stops them too.
pub fn is_stopped(stop: Option<&Item>) -> bool {
    match stop.and_then(|item| item.get("stopped")) {
        None => false,
        Some(AttributeValue::N(value)) => value.parse() != Ok(0),
        Some(_) => true,
    }
}

/// Makes `item` one the inbox worker visits at `due`.
fn due_at(item: &mut Item, due: u64) {
    item.insert("due_pk".into(), store::s(DUE));
    item.insert("due".into(), store::n(due));
    item.insert("ttl".into(), store::n(due + TTL_AFTER_DUE));
}

fn state_name(state: NotificationState) -> &'static str {
    match state {
        NotificationState::Waiting => "waiting",
        NotificationState::Seen => "seen",
        NotificationState::Resolved => "resolved",
        NotificationState::Unknown => "unknown",
    }
}

/// An `EVENT` item.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredEvent {
    pub id: Id,
    pub host: Id,
    pub state: NotificationState,
    pub created: u64,
    pub expires: u64,
    /// The account's generation when it was created.
    pub generation: u64,
    /// The envelope, there while the event is waiting.
    pub sealed: Option<Bytes>,
}

impl StoredEvent {
    /// An event created now: waiting with its envelope, or resolved when it
    /// has none.
    pub fn new(id: Id, host: Id, generation: u64, now: u64, sealed: Option<Bytes>) -> Self {
        Self {
            id,
            host,
            state: if sealed.is_some() {
                NotificationState::Waiting
            } else {
                NotificationState::Resolved
            },
            created: now,
            expires: now + NOTIFICATION_SECONDS,
            generation,
            sealed,
        }
    }

    pub fn from_item(item: &Item) -> Result<Self> {
        Ok(Self {
            id: store::sk_rest(item, EVENT_PREFIX)?
                .parse()
                .map_err(|_| malformed("sk"))?,
            host: item.id("host")?,
            state: match item.str("state")? {
                "waiting" => NotificationState::Waiting,
                "seen" => NotificationState::Seen,
                "resolved" => NotificationState::Resolved,
                _ => return Err(malformed("state")),
            },
            created: item.num("created")?,
            expires: item.num("expires")?,
            generation: item.num("gen")?,
            sealed: item.opt_bytes("sealed")?.map(Bytes),
        })
    }

    pub fn to_item(&self, account: &Id) -> Item {
        let mut item = event_key(account, &self.id);
        item.insert("host".into(), store::s(self.host.to_string()));
        item.insert("state".into(), store::s(state_name(self.state)));
        item.insert("created".into(), store::n(self.created));
        item.insert("expires".into(), store::n(self.expires));
        item.insert("gen".into(), store::n(self.generation));
        if let Some(sealed) = &self.sealed {
            item.insert("sealed".into(), store::b(sealed.0.clone()));
        }
        due_at(&mut item, self.expires);
        item
    }

    /// The event without its envelope.
    pub fn to_wire(&self) -> Notification {
        Notification {
            id: self.id,
            host: self.host,
            state: self.state,
            created: self.created,
            expires: self.expires,
            sealed: None,
        }
    }

    /// Whether the event is of the account's `generation` and has not
    /// expired. One whose host is no longer registered is absent as well,
    /// which the account's devices tell.
    pub fn is_live(&self, generation: u64, now: u64) -> bool {
        self.generation >= generation && now < self.expires
    }

    /// Whether `state` is further on than the event's. A state never moves
    /// back.
    pub fn moves_to(&self, state: NotificationState) -> bool {
        let rank = |state| match state {
            NotificationState::Waiting => 0,
            NotificationState::Seen => 1,
            NotificationState::Resolved | NotificationState::Unknown => 2,
        };
        rank(state) > rank(self.state)
    }

    /// The condition that the item is still the event that was read.
    fn is_same(&self, expr: &mut Expr) -> String {
        let host = expr.name("host");
        let created = expr.name("created");
        let host_value = expr.value(store::s(self.host.to_string()));
        let created_value = expr.value(store::n(self.created));
        format!("({host} = {host_value} AND {created} = {created_value})")
    }

    /// The update that moves the event to `to` and removes its envelope, on
    /// the condition that it is still in the state it was read in.
    pub fn end(
        &self,
        table: &str,
        account: &Id,
        to: NotificationState,
    ) -> Result<TransactWriteItem> {
        let mut expr = Expr::default();
        let same = self.is_same(&mut expr);
        let state = expr.name("state");
        let sealed = expr.name("sealed");
        let from = expr.value(store::s(state_name(self.state)));
        let next = expr.value(store::s(state_name(to)));
        feed::update_in(
            table,
            event_key(account, &self.id),
            format!("SET {state} = {next} REMOVE {sealed}"),
            format!("{same} AND {state} = {from}"),
            expr,
        )
    }

    /// The put of a new event, on the condition that no item has its id or
    /// that the one there is still `absent`, which was read and is one the
    /// account does not hold. An absent event never comes back: its time,
    /// its generation and its host's removal stay as they are.
    pub fn put(
        &self,
        table: &str,
        account: &Id,
        absent: Option<&Self>,
    ) -> Result<TransactWriteItem> {
        let mut expr = Expr::default();
        let pk = expr.name("pk");
        let mut condition = format!("attribute_not_exists({pk})");
        if let Some(absent) = absent {
            condition = format!("{condition} OR {}", absent.is_same(&mut expr));
        }
        feed::put_in(table, self.to_item(account), Some(condition), expr)
    }
}

/// The put of the intent to wake the account's phones for `event`.
///
/// It is in the transaction that creates the event, so there is one exactly
/// when there is something to send. Whoever queues the event's messages
/// deletes it after; the inbox worker visits one that is still there after a
/// minute.
pub fn outbox_put(table: &str, account: &Id, event: &StoredEvent) -> Result<TransactWriteItem> {
    let mut item = outbox_key(account, &event.id);
    due_at(&mut item, event.created + OUTBOX_SECONDS);
    feed::put_in(table, item, None, Expr::default())
}

pub fn outbox_key(account: &Id, event: &Id) -> Item {
    store::key(store::pk(account), format!("{OUTBOX_PREFIX}{event}"))
}

/// Queues a message for each phone of the account that has a registration,
/// then deletes the event's `OUTBOX` item. The item goes only once every
/// message was taken, so a failure here leaves it for the inbox worker,
/// which queues them again: a phone can be woken twice, and none is missed.
///
/// A service without a queue has no sender, so nothing would take the
/// messages: it deletes the item alone.
pub async fn wake(app: &App, account: &Id, event: &Id) -> Result<()> {
    if app.queue.is_some() {
        let messages: Vec<Message> = registered_phones(app, account)
            .await?
            .into_iter()
            .map(|phone| Message {
                account: *account,
                event: *event,
                phone,
            })
            .collect();
        if !messages.is_empty() {
            app.queue.send(&messages).await?;
        }
    }
    app.db
        .delete_item()
        .table_name(table(app)?)
        .set_key(Some(outbox_key(account, event)))
        .send()
        .await?;
    Ok(())
}

/// The devices of the account whose item holds a push registration, read by
/// their keys alone.
async fn registered_phones(app: &App, account: &Id) -> Result<Vec<Id>> {
    let mut expr = Expr::default();
    let pk = expr.name("pk");
    let sk = expr.name("sk");
    let push = expr.name("push");
    let pk_value = expr.value(store::s(store::pk(account)));
    let device = expr.value(store::s("DEVICE#"));
    let mut phones = Vec::new();
    let mut start = None;
    loop {
        let output = app
            .db
            .query()
            .table_name(&app.config.table)
            .key_condition_expression(format!("{pk} = {pk_value} AND begins_with({sk}, {device})"))
            .filter_expression(format!("attribute_exists({push})"))
            .projection_expression(format!("{pk}, {sk}"))
            .set_expression_attribute_names(expr.names())
            .set_expression_attribute_values(expr.values())
            .set_exclusive_start_key(start)
            .consistent_read(true)
            .send()
            .await?;
        for item in output.items.unwrap_or_default() {
            phones.push(
                store::sk_rest(&item, "DEVICE#")?
                    .parse()
                    .map_err(|_| malformed("sk"))?,
            );
        }
        start = output.last_evaluated_key;
        if start.is_none() {
            return Ok(phones);
        }
    }
}

/// The `COUNT` item: the latest minute and UTC day in which the account
/// created an event, as numbers since 1970, and how many it created in each.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Count {
    minute: u64,
    minute_count: u64,
    day: u64,
    day_count: u64,
}

impl Count {
    pub fn from_item(item: &Item) -> Result<Self> {
        Self::from_attrs(item, "")
    }

    /// The count in the attributes of `item` whose names begin with `prefix`.
    pub fn from_attrs(item: &Item, prefix: &str) -> Result<Self> {
        let num = |name| item.num(&format!("{prefix}{name}"));
        Ok(Self {
            minute: num("minute")?,
            minute_count: num("minute_count")?,
            day: num("day")?,
            day_count: num("day_count")?,
        })
    }

    pub fn fields(&self) -> [(&'static str, u64); 4] {
        [
            ("minute", self.minute),
            ("minute_count", self.minute_count),
            ("day", self.day),
            ("day_count", self.day_count),
        ]
    }

    /// When the latest day ends, after which the count says nothing.
    pub fn day_ends(&self) -> u64 {
        (self.day + 1) * store::DAY
    }

    /// The count with one more event at `now`, or the seconds until there
    /// is room when the minute or the day is full. A clock behind the one
    /// that counted last counts in the latest minute and day, so no count is
    /// begun again.
    pub fn next(
        current: Option<&Self>,
        now: u64,
        per_minute: u64,
        per_day: u64,
    ) -> std::result::Result<Self, u64> {
        let mut next = Self {
            minute: now / MINUTE,
            minute_count: 0,
            day: now / store::DAY,
            day_count: 0,
        };
        if let Some(current) = current {
            if current.minute >= next.minute {
                (next.minute, next.minute_count) = (current.minute, current.minute_count);
            }
            if current.day >= next.day {
                (next.day, next.day_count) = (current.day, current.day_count);
            }
        }
        if next.day_count >= per_day {
            return Err((next.day + 1) * store::DAY - now);
        }
        if next.minute_count >= per_minute {
            return Err((next.minute + 1) * MINUTE - now);
        }
        next.minute_count += 1;
        next.day_count += 1;
        Ok(next)
    }

    /// The put of the count, on the condition that the item is as `read`.
    pub fn put(&self, table: &str, account: &Id, read: Option<&Self>) -> Result<TransactWriteItem> {
        let mut item = count_key(account);
        for (name, value) in self.fields() {
            item.insert(name.into(), store::n(value));
        }
        due_at(&mut item, self.day_ends());
        let mut expr = Expr::default();
        let condition = match read {
            None => format!("attribute_not_exists({})", expr.name("pk")),
            Some(read) => read
                .fields()
                .map(|(name, value)| {
                    let name = expr.name(name);
                    let value = expr.value(store::n(value));
                    format!("{name} = {value}")
                })
                .join(" AND "),
        };
        feed::put_in(table, item, Some(condition), expr)
    }
}

/// Runs a transaction. False when a condition in it failed or another write
/// held one of its items, so that what it was built from is read again.
pub async fn commit(app: &App, items: Vec<TransactWriteItem>) -> Result<bool> {
    let result = app
        .db
        .transact_write_items()
        .set_transact_items(Some(items))
        .send()
        .await;
    match result {
        Ok(_) => Ok(true),
        Err(error) => match feed::cancelled(&error) {
            Cancelled::Race | Cancelled::Condition(_) => Ok(false),
            Cancelled::Other => Err(error.into()),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: u64 = 1_800_000_000;

    #[test]
    fn an_event_reads_back() {
        let account = Id::from([1; 16]);
        let (id, host) = (Id::from([2; 16]), Id::from([3; 16]));
        let waiting = StoredEvent::new(id, host, 4, NOW, Some(Bytes(vec![1; 8])));
        let item = waiting.to_item(&account);
        assert_eq!(StoredEvent::from_item(&item).unwrap(), waiting);
        assert_eq!(item.num("due").unwrap(), NOW + 86_400);
        assert_eq!(item.num("ttl").unwrap(), NOW + 86_400 + 3_600);
        assert_eq!(waiting.to_wire().sealed, None);

        let ended = StoredEvent::new(id, host, 4, NOW, None);
        assert_eq!(ended.state, NotificationState::Resolved);
        let item = ended.to_item(&account);
        assert!(!item.contains_key("sealed"));
        assert_eq!(StoredEvent::from_item(&item).unwrap(), ended);
    }

    #[test]
    fn an_event_is_live_until_it_expires_or_the_account_is_reset() {
        let event = StoredEvent::new(Id::from([2; 16]), Id::from([3; 16]), 4, NOW, None);
        assert!(event.is_live(4, NOW + 86_399));
        assert!(!event.is_live(4, NOW + 86_400));
        assert!(!event.is_live(5, NOW));
    }

    #[test]
    fn a_state_moves_only_forward() {
        use NotificationState::{Resolved, Seen, Waiting};
        let mut event = StoredEvent::new(Id::from([2; 16]), Id::from([3; 16]), 0, NOW, None);
        for (from, to, moves) in [
            (Waiting, Seen, true),
            (Waiting, Resolved, true),
            (Seen, Resolved, true),
            (Seen, Seen, false),
            (Resolved, Seen, false),
            (Resolved, Resolved, false),
        ] {
            event.state = from;
            assert_eq!(event.moves_to(to), moves, "{from:?} to {to:?}");
        }
    }

    #[test]
    fn events_are_counted_by_the_minute_and_the_day() {
        // NOW is the start of a minute, eight hours into its day.
        let next = |count: Option<&Count>, now| Count::next(count, now, 2, 3);
        let one = next(None, NOW + 10).unwrap();
        let two = next(Some(&one), NOW + 59).unwrap();
        assert_eq!(next(Some(&two), NOW + 59), Err(1));
        let three = next(Some(&two), NOW + 60).unwrap();
        assert_eq!((three.minute_count, three.day_count), (1, 3));
        // The day is full, though the minute is not.
        assert_eq!(next(Some(&three), NOW + 60), Err(16 * 3_600 - 60));
        let tomorrow = next(Some(&three), NOW + 16 * 3_600).unwrap();
        assert_eq!((tomorrow.minute_count, tomorrow.day_count), (1, 1));
        // A clock that is behind begins no count again.
        assert_eq!(next(Some(&two), NOW - 1), Err(61));
    }

    #[test]
    fn any_value_but_zero_stops_the_messages() {
        let stop = |value| Item::from([("stopped".to_owned(), value)]);
        assert!(!is_stopped(None));
        assert!(!is_stopped(Some(&Item::new())));
        assert!(!is_stopped(Some(&stop(store::n(0)))));
        for value in [
            store::n(1),
            AttributeValue::N("0.5".into()),
            store::s("0"),
            AttributeValue::Bool(false),
        ] {
            assert!(is_stopped(Some(&stop(value.clone()))), "{value:?}");
        }
    }
}
