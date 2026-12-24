//! The messages table's items as the design gives them, and whether the
//! service takes messages for an account.
//!
//! A message is a `MESSAGE` item that says where it stands and, while the
//! computer has something to collect, a `MAIL` item with what that is. Until
//! every part of a message has arrived, an `ARRIVING` item holds what the
//! `MAIL` item will. The items change in one transaction. No account, device or message id is
//! logged or put in an error.

use std::time::Duration;

use aws_sdk_dynamodb::types::{AttributeValue, Delete, TransactWriteItem};
use chord_account_wire::{
    Bytes, HybridSignature, Id, MESSAGE_PARTS, MESSAGE_RECORD_SECONDS, Message, MessageState,
    MessagesCapability, MessagesState, Sha256,
};

use tokio::time::{Instant, timeout_at};

use crate::App;
use crate::error::{ApiError, Result};
use crate::feed;
use crate::notifications::{Count, DUE};
use crate::storage::{self, Object};
use crate::store::{self, Attrs, DAY, Expr, Item, malformed};

pub const MESSAGE_PREFIX: &str = "MESSAGE#";
const ARRIVING_PREFIX: &str = "ARRIVING#";
const COUNT: &str = "COUNT";
/// The least seconds between two looks for the parts of an arriving message.
const ARRIVING_LOOK: u64 = 60;
/// How long before an open message's time runs out nothing but its expiry is
/// begun, so that no write begun before can commit after it. It is more than
/// the 29 seconds a request may take and the 60 a run of the inbox worker
/// may, with room for clocks that differ.
const CLOSING: u64 = 75;
/// DynamoDB's own expiry of an item comes this long after its end.
const TTL_AFTER_END: u64 = 3600;
/// Begins the names of the attributes that count deposits sent again.
const AGAIN: &str = "again_";
/// The seconds after which a phone tries again while the mailbox is full.
const FULL_RETRY: u64 = 300;

pub fn message_key(account: &Id, message: &Id) -> Item {
    store::key(store::pk(account), format!("{MESSAGE_PREFIX}{message}"))
}

pub fn count_key(account: &Id) -> Item {
    store::key(store::pk(account), COUNT)
}

/// The start of the sort key of everything `computer` has to collect.
pub fn mail_prefix(computer: &Id) -> String {
    format!("MAIL#{computer}#")
}

/// The messages table, or `404 not_found` from a service without one.
pub fn table(app: &App) -> Result<&str> {
    app.config
        .messages
        .table
        .as_deref()
        .ok_or_else(not_available)
}

/// The answer while the mailbox is not on for the account, the same as from
/// a service without one.
pub fn not_available() -> ApiError {
    ApiError::not_found("This service has no mailbox for the account.")
}

/// Whether the service takes new messages for the account.
pub fn is_on(app: &App, account: &Id) -> bool {
    let settings = &app.config.messages;
    settings.table.is_some() && settings.accounts.includes(account)
}

/// What `GET /v1/account` says of messages: nothing, from a service without
/// a mailbox.
pub fn capability(app: &App, account: &Id) -> Option<MessagesCapability> {
    app.config.messages.table.as_ref()?;
    let state = if is_on(app, account) {
        MessagesState::On
    } else {
        MessagesState::Off
    };
    Some(MessagesCapability { state, parts: true })
}

fn state_name(state: MessageState) -> Result<&'static str> {
    Ok(match state {
        MessageState::Arriving => "arriving",
        MessageState::Waiting => "waiting",
        MessageState::Taken => "taken",
        MessageState::TakenBack => "taken_back",
        MessageState::Refused => "refused",
        MessageState::Expired => "expired",
        MessageState::Unknown => return Err(malformed("state")),
    })
}

/// A sealed part as the phone signed it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Part {
    pub sha256: Sha256,
    pub size: u64,
}

/// The bytes a part takes in an item: its SHA-256 and its size.
const PART_BYTES: usize = 40;

fn parts_attr(parts: &[Part]) -> AttributeValue {
    let bytes = parts
        .iter()
        .flat_map(|part| [&part.sha256.as_bytes()[..], &part.size.to_be_bytes()].concat())
        .collect::<Vec<u8>>();
    store::b(bytes)
}

fn parts_from(item: &Item) -> Result<Vec<Part>> {
    let bytes = item.opt_bytes("parts")?.unwrap_or_default();
    let (parts, rest) = bytes.as_chunks::<PART_BYTES>();
    if !rest.is_empty() {
        return Err(malformed("parts"));
    }
    parts
        .iter()
        .map(|part| {
            let (sha256, size) = part.split_at(32);
            Ok(Part {
                sha256: <[u8; 32]>::try_from(sha256)
                    .map_err(|_| malformed("parts"))?
                    .into(),
                size: u64::from_be_bytes(size.try_into().map_err(|_| malformed("parts"))?),
            })
        })
        .collect()
}

/// The parts of a message and where their objects are.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Parts {
    pub list: Vec<Part>,
    /// Ends the objects' keys, so that nothing tells them but the service.
    pub upload: String,
    /// When the last address given to put one no longer works.
    pub puts_until: u64,
    /// Those whose objects were seen, a bit for each from the lowest. An
    /// object stays as it was seen until the message ends.
    pub found: u64,
    /// When something last happened to them: the message was deposited,
    /// addresses were given or one was found.
    pub moved: u64,
}

const _: () = assert!(MESSAGE_PARTS <= u64::BITS as usize);

impl Parts {
    /// The objects, in the order of the parts, by their keys.
    pub fn objects(&self, account: &Id, message: &Id) -> Vec<(String, Object)> {
        self.list
            .iter()
            .zip(1..)
            .map(|(part, number)| {
                let object = Object {
                    size: part.size,
                    sha256: Some(*part.sha256.as_bytes()),
                };
                let key = storage::part_key(account, message, number, &self.upload);
                (key, object)
            })
            .collect()
    }

    pub fn is_found(&self, at: usize) -> bool {
        self.found & (1 << at) != 0
    }

    pub fn all_found(&self) -> bool {
        (0..self.list.len()).all(|at| self.is_found(at))
    }

    /// These parts with those marked that are there now. S3 is asked only
    /// for the ones that were not found before.
    pub async fn look(&self, app: &App, account: &Id, message: &Id, now: u64) -> Result<Self> {
        let (asked, objects): (Vec<usize>, Vec<_>) = self
            .objects(account, message)
            .into_iter()
            .enumerate()
            .filter(|(at, _)| !self.is_found(*at))
            .unzip();
        let held = app.storage.hold(objects).await?;
        let mut next = self.clone();
        for (at, _) in asked.iter().zip(held).filter(|(_, held)| *held) {
            next.found |= 1 << at;
        }
        if next.found != self.found {
            next.moved = now;
        }
        Ok(next)
    }

    /// When every PUT begun through one of the addresses has ended, so that
    /// a deletion then is the last one needed.
    pub fn settled(&self) -> u64 {
        self.puts_until.saturating_add(storage::PUT_SECONDS)
    }

    pub fn keys(&self, account: &Id, message: &Id) -> Vec<String> {
        let objects = self.objects(account, message);
        objects.into_iter().map(|(key, _)| key).collect()
    }
}

/// A `MESSAGE` item.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredMessage {
    pub id: Id,
    pub from: Id,
    pub to: Id,
    pub state: MessageState,
    pub written: u64,
    pub created: u64,
    /// When an open message runs out, and when an ended one is forgotten.
    pub expires: u64,
    /// The account's generation when it was created.
    pub generation: u64,
    /// The SHA-256 of the deposit's signed bytes, absent for a message that
    /// ended before it was deposited.
    pub digest: Option<Sha256>,
    /// The bytes of its envelope and its parts, which count towards the
    /// mailbox while it is open.
    pub size: u64,
    /// The sealed reason of a refused message.
    pub reason: Option<Bytes>,
    /// Whether it was asked back after it was taken.
    pub take_back: bool,
    /// Its parts, until their objects are gone.
    pub parts: Option<Parts>,
}

impl StoredMessage {
    pub fn from_item(item: &Item) -> Result<Self> {
        let list = parts_from(item)?;
        let parts = if list.is_empty() {
            None
        } else {
            Some(Parts {
                list,
                upload: item.str("upload")?.to_owned(),
                puts_until: item.num("puts_until")?,
                found: item.num("found")?,
                moved: item.num("moved")?,
            })
        };
        Ok(Self {
            id: store::sk_rest(item, MESSAGE_PREFIX)?
                .parse()
                .map_err(|_| malformed("sk"))?,
            from: item.id("from")?,
            to: item.id("to")?,
            state: match item.str("state")? {
                "arriving" => MessageState::Arriving,
                "waiting" => MessageState::Waiting,
                "taken" => MessageState::Taken,
                "taken_back" => MessageState::TakenBack,
                "refused" => MessageState::Refused,
                "expired" => MessageState::Expired,
                _ => return Err(malformed("state")),
            },
            written: item.num("written")?,
            created: item.num("created")?,
            expires: item.num("expires")?,
            generation: item.num("gen")?,
            digest: item.opt_fixed("digest")?,
            size: item.num("size")?,
            reason: item.opt_bytes("reason")?.map(Bytes),
            take_back: item.flag("take_back")?,
            parts,
        })
    }

    /// Whether the message has not ended: it arrives, or it waits.
    pub fn is_open(&self) -> bool {
        matches!(self.state, MessageState::Arriving | MessageState::Waiting)
    }

    /// When the inbox worker visits the message next: at its end, and while it
    /// is open every day until then. One that arrives is visited again after
    /// as long as nothing has happened to its parts, from a minute to a day.
    /// One that has ended is visited at once for its parts.
    fn due(&self, now: u64) -> u64 {
        if self.is_open() {
            let next = match &self.parts {
                Some(parts) if self.state == MessageState::Arriving => {
                    now.saturating_sub(parts.moved).clamp(ARRIVING_LOOK, DAY)
                }
                _ => DAY,
            };
            self.expires.min(now + next)
        } else if self.parts.is_some() {
            now
        } else {
            self.expires
        }
    }

    /// The item, which the inbox worker visits at `due`. DynamoDB's own
    /// expiry follows the end alone, so a worker that stands still loses no
    /// message.
    fn to_item(&self, account: &Id, due: u64) -> Result<Item> {
        let mut item = message_key(account, &self.id);
        item.insert("from".into(), store::s(self.from.to_string()));
        item.insert("to".into(), store::s(self.to.to_string()));
        item.insert("state".into(), store::s(state_name(self.state)?));
        item.insert("written".into(), store::n(self.written));
        item.insert("created".into(), store::n(self.created));
        item.insert("expires".into(), store::n(self.expires));
        item.insert("gen".into(), store::n(self.generation));
        item.insert("size".into(), store::n(self.size));
        if let Some(digest) = &self.digest {
            item.insert("digest".into(), store::b(digest.as_bytes().to_vec()));
        }
        if let Some(reason) = &self.reason {
            item.insert("reason".into(), store::b(reason.0.clone()));
        }
        if self.take_back {
            item.insert("take_back".into(), AttributeValue::Bool(true));
        }
        if let Some(parts) = &self.parts {
            item.insert("parts".into(), parts_attr(&parts.list));
            item.insert("upload".into(), store::s(&parts.upload));
            item.insert("puts_until".into(), store::n(parts.puts_until));
            item.insert("found".into(), store::n(parts.found));
            item.insert("moved".into(), store::n(parts.moved));
        }
        let end = if self.is_open() {
            self.expires.saturating_add(MESSAGE_RECORD_SECONDS)
        } else {
            self.expires
        };
        item.insert("due_pk".into(), store::s(DUE));
        item.insert("due".into(), store::n(due));
        item.insert("ttl".into(), store::n(end.saturating_add(TTL_AFTER_END)));
        Ok(item)
    }

    /// The message without its envelope and what goes with that.
    pub fn to_wire(&self) -> Message {
        Message {
            id: self.id,
            from: self.from,
            to: self.to,
            state: self.state,
            written: self.written,
            created: self.created,
            expires: self.expires,
            take_back: self.take_back,
            sealed: None,
            signature: None,
            parts: Vec::new(),
            part_sizes: Vec::new(),
            uploads: Vec::new(),
            reason: self.reason.clone(),
        }
    }

    /// The message as it is at `now`: one still open when its time ran out
    /// has expired, whether or not the worker has been to it.
    pub fn at(mut self, now: u64) -> Self {
        if self.is_open() && now >= self.expires {
            let ran_out = self.expires;
            self.end(MessageState::Expired, ran_out);
        }
        self
    }

    /// Whether the message is open and its time so near its end that all a
    /// request may still do is let it expire.
    pub fn is_closing(&self, now: u64) -> bool {
        self.is_open() && now.saturating_add(CLOSING) >= self.expires
    }

    /// The open message as `state` ends it at `now`, or as expired when its
    /// time is about to run out.
    pub fn ended(&self, state: MessageState, now: u64) -> Self {
        if self.is_closing(now) {
            return self.clone().at(self.expires);
        }
        let mut ended = self.clone();
        ended.end(state, now);
        ended
    }

    /// Ends the message at `now`. How it ended is kept at least until a copy
    /// of its deposit is too old to be taken, also when it was written ahead
    /// of the API's clock.
    pub fn end(&mut self, state: MessageState, now: u64) {
        self.state = state;
        self.expires = now.max(self.written).saturating_add(MESSAGE_RECORD_SECONDS);
    }

    /// The put of a new message, on the condition that no item has its id.
    pub fn put(&self, table: &str, account: &Id, now: u64) -> Result<TransactWriteItem> {
        let mut expr = Expr::default();
        let condition = format!("attribute_not_exists({})", expr.name("pk"));
        let item = self.to_item(account, self.due(now))?;
        feed::put_in(table, item, Some(condition), expr)
    }

    /// The put of this message in the place of `read`, on the condition that
    /// the item is still as it was read.
    pub fn replace(
        &self,
        table: &str,
        account: &Id,
        read: &Self,
        now: u64,
    ) -> Result<TransactWriteItem> {
        self.replace_until(table, account, read, self.due(now))
    }

    /// The same, with the worker's next visit at `due`.
    pub fn replace_until(
        &self,
        table: &str,
        account: &Id,
        read: &Self,
        due: u64,
    ) -> Result<TransactWriteItem> {
        let mut expr = Expr::default();
        let condition = read.is_same(&mut expr)?;
        feed::put_in(table, self.to_item(account, due)?, Some(condition), expr)
    }

    /// The delete of the message, on the same condition.
    pub fn delete(&self, table: &str, account: &Id) -> Result<TransactWriteItem> {
        let mut expr = Expr::default();
        let condition = self.is_same(&mut expr)?;
        let delete = Delete::builder()
            .table_name(table)
            .set_key(Some(message_key(account, &self.id)))
            .condition_expression(condition)
            .set_expression_attribute_names(expr.names())
            .set_expression_attribute_values(expr.values())
            .build()?;
        Ok(TransactWriteItem::builder().delete(delete).build())
    }

    fn is_same(&self, expr: &mut Expr) -> Result<String> {
        let state = expr.name("state");
        let created = expr.name("created");
        let state_value = expr.value(store::s(state_name(self.state)?));
        let created_value = expr.value(store::n(self.created));
        let take_back = expr.name("take_back");
        let take_back = if self.take_back {
            let yes = expr.value(AttributeValue::Bool(true));
            format!("{take_back} = {yes}")
        } else {
            format!("attribute_not_exists({take_back})")
        };
        let puts_until = expr.name("puts_until");
        let puts_until = match &self.parts {
            Some(parts) => {
                let read = expr.value(store::n(parts.puts_until));
                let moved = expr.name("moved");
                let moved_read = expr.value(store::n(parts.moved));
                format!("{puts_until} = {read} AND {moved} = {moved_read}")
            }
            None => format!("attribute_not_exists({puts_until})"),
        };
        Ok(format!(
            "{state} = {state_value} AND {created} = {created_value} AND {take_back} AND {puts_until}"
        ))
    }

    /// The key of what an arriving message holds for the computer.
    pub fn arriving_key(&self, account: &Id) -> Item {
        store::key(store::pk(account), format!("{ARRIVING_PREFIX}{}", self.id))
    }

    pub fn mail_key(&self, account: &Id) -> Item {
        store::key(
            store::pk(account),
            format!("{}{}", mail_prefix(&self.to), self.id),
        )
    }

    /// The put of what the computer collects: the envelope of an open
    /// message with its signature, or without one, that a message it took
    /// was asked back. That of an arriving message is kept where the computer
    /// does not look.
    pub fn put_mail(
        &self,
        table: &str,
        account: &Id,
        sealed: Option<(&Bytes, &HybridSignature)>,
    ) -> Result<TransactWriteItem> {
        let mut item = self.held_key(account);
        item.insert("from".into(), store::s(self.from.to_string()));
        item.insert("written".into(), store::n(self.written));
        item.insert("created".into(), store::n(self.created));
        item.insert("expires".into(), store::n(self.expires));
        item.insert("gen".into(), store::n(self.generation));
        item.insert(
            "ttl".into(),
            store::n(self.expires.saturating_add(TTL_AFTER_END)),
        );
        if let Some((sealed, signature)) = sealed {
            item.insert("sealed".into(), store::b(sealed.0.clone()));
            item.extend(store::signature_attrs("signature", signature));
            if let Some(parts) = &self.parts {
                item.insert("parts".into(), parts_attr(&parts.list));
            }
        }
        feed::put_in(table, item, None, Expr::default())
    }

    pub fn delete_mail(&self, table: &str, account: &Id) -> Result<TransactWriteItem> {
        let delete = Delete::builder()
            .table_name(table)
            .set_key(Some(self.held_key(account)))
            .build()?;
        Ok(TransactWriteItem::builder().delete(delete).build())
    }

    fn held_key(&self, account: &Id) -> Item {
        if self.state == MessageState::Arriving {
            self.arriving_key(account)
        } else {
            self.mail_key(account)
        }
    }

    /// The items that let the arriving message `self` wait in the place of
    /// `read`, now that all of its parts are there, and the message as it
    /// then is.
    pub fn arrive(
        &self,
        table: &str,
        account: &Id,
        read: &Self,
        sealed: (&Bytes, &HybridSignature),
        now: u64,
    ) -> Result<(Self, Vec<TransactWriteItem>)> {
        let waiting = Self {
            state: MessageState::Waiting,
            ..self.clone()
        };
        let items = vec![
            waiting.replace(table, account, read, now)?,
            waiting.put_mail(table, account, Some(sealed))?,
            self.delete_mail(table, account)?,
        ];
        Ok((waiting, items))
    }
}

/// The envelope and the signature in an `ARRIVING` item.
pub fn sealed_from_item(item: &Item) -> Result<(Bytes, HybridSignature)> {
    Ok((Bytes(item.bytes("sealed")?), item.signature("signature")?))
}

/// A `MAIL` item of `computer`'s as the computer reads it, with the
/// generation it is of.
pub fn mail_from_item(item: &Item, computer: &Id) -> Result<(Message, u64)> {
    let sealed = item.opt_bytes("sealed")?.map(Bytes);
    let waits = sealed.is_some();
    let parts = parts_from(item)?;
    let message = Message {
        id: store::sk_rest(item, &mail_prefix(computer))?
            .parse()
            .map_err(|_| malformed("sk"))?,
        from: item.id("from")?,
        to: *computer,
        state: if waits {
            MessageState::Waiting
        } else {
            MessageState::Taken
        },
        written: item.num("written")?,
        created: item.num("created")?,
        expires: item.num("expires")?,
        take_back: !waits,
        signature: waits.then(|| item.signature("signature")).transpose()?,
        sealed,
        parts: parts.iter().map(|part| part.sha256).collect(),
        part_sizes: parts.iter().map(|part| part.size).collect(),
        uploads: Vec::new(),
        reason: None,
    };
    Ok((message, item.num("gen")?))
}

/// The most an account's mailbox holds, and how fast it fills.
#[derive(Debug, Clone, Copy)]
pub struct Room {
    pub per_minute: u64,
    pub per_day: u64,
    pub waiting: u64,
    pub bytes: u64,
}

impl Room {
    pub fn of(app: &App) -> Self {
        let limits = &app.config.limits;
        Self {
            per_minute: limits.messages_per_minute,
            per_day: limits.messages_per_day,
            waiting: limits.messages_waiting,
            bytes: limits.message_bytes_waiting,
        }
    }
}

/// A device can keep depositing while another device removes it. Bound
/// the work spent on its mailbox across all attempts at the removal.
pub enum Recount {
    Until(Instant),
    Deferred,
    Absent,
}

impl Recount {
    pub fn new() -> Self {
        Self::Until(Instant::now() + Duration::from_secs(3))
    }

    /// Returns the index of the fallback update, whose only condition is
    /// that COUNT exists. A failed condition lets the removal omit it.
    pub async fn prepare<T>(
        &mut self,
        app: &App,
        account: &Id,
        generation: u64,
        attempt: u32,
        write: &mut feed::Write<T>,
    ) -> Result<Option<usize>> {
        let Some(table) = app.config.messages.table.as_deref() else {
            return Ok(None);
        };
        if write.resets || matches!(self, Self::Absent) {
            return Ok(None);
        }
        let removed: Vec<_> = write
            .changes
            .iter()
            .filter_map(|change| match change {
                feed::FeedChange::Device { id, removed: true } => Some(*id),
                _ => None,
            })
            .collect();
        if removed.is_empty() {
            return Ok(None);
        }
        if let Self::Until(deadline) = *self
            && attempt <= 3
            && Instant::now() < deadline
            && let Ok(Ok(item)) =
                timeout_at(deadline, release(app, table, account, generation, &removed)).await
        {
            write.guard_stale(item);
            return Ok(None);
        }
        *self = Self::Deferred;
        let index = write.items.len();
        let mut expr = Expr::default();
        write.guard_stale(feed::update_in(
            table,
            count_key(account),
            format!("REMOVE {}", expr.name("released")),
            format!("attribute_exists({})", expr.name("pk")),
            expr,
        )?);
        Ok(Some(index))
    }
}

/// Counts only the open messages between devices that will remain. A deposit
/// changes the rates, and a claim or expiry lowers the count. Either makes
/// the removal retry, even when the first deposit creates COUNT.
async fn release(
    app: &App,
    table: &str,
    account: &Id,
    generation: u64,
    removed: &[Id],
) -> Result<TransactWriteItem> {
    let key = count_key(account);
    let items = store::batch_get_in(app, table, vec![key.clone()]).await?;
    let Some(item) = items.first() else {
        // A conditional delete of an absent item guards the first deposit
        // using the API's existing permissions on this table.
        let check = Delete::builder()
            .table_name(table)
            .set_key(Some(key))
            .condition_expression("attribute_not_exists(pk)")
            .build()?;
        return Ok(TransactWriteItem::builder().delete(check).build());
    };
    let tally = Tally::from_item(item)?;
    let mut kept = Vec::new();
    if tally.generation == generation && tally.waiting > 0 {
        kept = store::load_device_ids(app, account).await?;
        kept.retain(|id| !removed.contains(id));
    }
    let (waiting, bytes) = if kept.len() >= 2 {
        remaining(app, table, account, generation, &kept).await?
    } else {
        (0, 0)
    };
    let mut expr = Expr::default();
    let condition = tally.unchanged(&mut expr);
    let update = format!(
        "SET {} = {}, {} = {}, {} = {}",
        expr.name("waiting"),
        expr.value(store::n(waiting)),
        expr.name("bytes"),
        expr.value(store::n(bytes)),
        expr.name("released"),
        expr.value(AttributeValue::Bool(true))
    );
    feed::update_in(table, key, update, condition, expr)
}

/// Reads message headers only. A filtered page can be empty and still
/// have another page after it.
async fn remaining(
    app: &App,
    table: &str,
    account: &Id,
    generation: u64,
    kept: &[Id],
) -> Result<(u64, u64)> {
    let mut waiting = 0;
    let mut bytes = 0_u64;
    let mut start = None;
    loop {
        let page = app
            .db
            .query()
            .table_name(table)
            .consistent_read(true)
            .key_condition_expression("pk = :pk AND begins_with(sk, :prefix)")
            .filter_expression("gen = :gen AND #state IN (:waiting, :arriving)")
            .projection_expression("#from, #to, #size")
            .expression_attribute_names("#state", "state")
            .expression_attribute_names("#from", "from")
            .expression_attribute_names("#to", "to")
            .expression_attribute_names("#size", "size")
            .expression_attribute_values(":pk", store::s(store::pk(account)))
            .expression_attribute_values(":prefix", store::s(MESSAGE_PREFIX))
            .expression_attribute_values(":gen", store::n(generation))
            .expression_attribute_values(":waiting", store::s("waiting"))
            .expression_attribute_values(":arriving", store::s("arriving"))
            .set_exclusive_start_key(start)
            .send()
            .await?;
        for item in page.items() {
            if kept.contains(&item.id("from")?) && kept.contains(&item.id("to")?) {
                waiting += 1;
                bytes = bytes
                    .checked_add(item.num("size")?)
                    .ok_or_else(|| malformed("size"))?;
            }
        }
        start = page.last_evaluated_key;
        if start.is_none() {
            break;
        }
    }
    Ok((waiting, bytes))
}

/// The `COUNT` item: the messages the account began in the latest minute and
/// UTC day, the deposits of arriving messages sent again in the latest that
/// had any, and the messages of its generation that wait, with their bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Tally {
    rate: Count,
    again: Option<Count>,
    /// True when removal itself returns the room of messages between devices.
    pub released: bool,
    generation: u64,
    pub waiting: u64,
    pub bytes: u64,
}

impl Tally {
    pub fn from_item(item: &Item) -> Result<Self> {
        Ok(Self {
            rate: Count::from_item(item)?,
            released: item.flag("released")?,
            again: item
                .contains_key(&format!("{AGAIN}minute"))
                .then(|| Count::from_attrs(item, AGAIN))
                .transpose()?,
            generation: item.num("gen")?,
            waiting: item.num("waiting")?,
            bytes: item.num("bytes")?,
        })
    }

    fn unchanged(&self, expr: &mut Expr) -> String {
        let released = expr.name("released");
        let marker = if self.released {
            format!("{released} = {}", expr.value(AttributeValue::Bool(true)))
        } else {
            format!("attribute_not_exists({released})")
        };
        self.rate
            .fields()
            .into_iter()
            .chain([
                ("gen", self.generation),
                ("waiting", self.waiting),
                ("bytes", self.bytes),
            ])
            .map(|(name, value)| format!("{} = {}", expr.name(name), expr.value(store::n(value))))
            .chain([marker])
            .collect::<Vec<_>>()
            .join(" AND ")
    }

    /// The write that counts one more message at `now`, with `size` the
    /// bytes it holds while it waits, or `None` for one that has ended. It
    /// is on the condition that nothing else was counted since `read` and
    /// that there is still room. A count of an earlier generation is of
    /// messages the account no longer holds.
    pub fn add(
        table: &str,
        account: &Id,
        read: Option<&Self>,
        generation: u64,
        now: u64,
        size: Option<u64>,
        room: Room,
    ) -> Result<TransactWriteItem> {
        let rate = read.map(|read| read.rate);
        let next = Count::next(rate.as_ref(), now, room.per_minute, room.per_day)
            .map_err(ApiError::rate_limited)?;
        let same_generation = read.filter(|read| read.generation == generation);
        let (waiting, bytes) = same_generation.map_or((0, 0), |read| (read.waiting, read.bytes));
        let (more, size) = (u64::from(size.is_some()), size.unwrap_or(0));
        if more > 0 && (waiting >= room.waiting || bytes.saturating_add(size) > room.bytes) {
            return Err(ApiError::rate_limited(FULL_RETRY));
        }

        let mut expr = Expr::default();
        let mut set = Vec::new();
        let mut conditions = Vec::new();
        for (name, value) in next.fields() {
            set.push(format!(
                "{} = {}",
                expr.name(name),
                expr.value(store::n(value))
            ));
        }
        match read {
            None => conditions.push(format!("attribute_not_exists({})", expr.name("pk"))),
            Some(read) => {
                for (name, value) in read.rate.fields() {
                    conditions.push(format!(
                        "{} = {}",
                        expr.name(name),
                        expr.value(store::n(value))
                    ));
                }
                conditions.push(feed::generation_attr_is(&mut expr, "gen", read.generation));
            }
        }
        let waiting_name = expr.name("waiting");
        let bytes_name = expr.name("bytes");
        let more = expr.value(store::n(more));
        let size_value = expr.value(store::n(size));
        let mut update = String::new();
        if same_generation.is_some() {
            // Messages end while others are counted, so these two are moved
            // and not written over.
            update = format!(" ADD {waiting_name} {more}, {bytes_name} {size_value}");
            if size > 0 {
                let most = expr.value(store::n(room.waiting));
                let most_bytes = expr.value(store::n(room.bytes - size));
                conditions.push(format!(
                    "{waiting_name} < {most} AND {bytes_name} <= {most_bytes}"
                ));
            }
        } else {
            set.push(format!(
                "{} = {}",
                expr.name("released"),
                expr.value(AttributeValue::Bool(true))
            ));
            set.push(format!("{waiting_name} = {more}"));
            set.push(format!("{bytes_name} = {size_value}"));
            let generation = expr.value(store::n(generation));
            set.push(format!("{} = {generation}", expr.name("gen")));
        }
        let due = expr.value(store::n(next.day_ends()));
        let all = expr.value(store::s(DUE));
        set.push(format!("{} = {due}", expr.name("due")));
        set.push(format!("{} = {all}", expr.name("due_pk")));
        feed::update_in(
            table,
            count_key(account),
            format!("SET {}{update}", set.join(", ")),
            conditions.join(" AND "),
            expr,
        )
    }

    /// The write that counts the deposit of an arriving message sent again,
    /// on the condition that no other was counted since `read`. Each has S3
    /// asked for parts, so past the rates of new messages it is refused with
    /// the seconds until there is room.
    pub fn add_repeat(
        table: &str,
        account: &Id,
        read: &Self,
        now: u64,
        room: Room,
    ) -> Result<TransactWriteItem> {
        let next = Count::next(read.again.as_ref(), now, room.per_minute, room.per_day)
            .map_err(ApiError::rate_limited)?;
        let mut expr = Expr::default();
        let mut set = Vec::new();
        for (name, value) in next.fields() {
            let name = expr.name(&format!("{AGAIN}{name}"));
            set.push(format!("{name} = {}", expr.value(store::n(value))));
        }
        let mut conditions = vec![format!("attribute_exists({})", expr.name("pk"))];
        match &read.again {
            None => {
                let minute = expr.name(&format!("{AGAIN}minute"));
                conditions.push(format!("attribute_not_exists({minute})"));
            }
            Some(again) => {
                for (name, value) in again.fields() {
                    let name = expr.name(&format!("{AGAIN}{name}"));
                    conditions.push(format!("{name} = {}", expr.value(store::n(value))));
                }
            }
        }
        feed::update_in(
            table,
            count_key(account),
            format!("SET {}", set.join(", ")),
            conditions.join(" AND "),
            expr,
        )
    }

    /// Whether the count, as read, can hold the waiting `message`.
    pub fn holds(&self, message: &StoredMessage) -> bool {
        self.generation == message.generation && self.waiting > 0 && self.bytes >= message.size
    }

    /// The write that takes a waiting `message` out of the count, on the
    /// condition that the count holds it.
    pub fn remove(
        table: &str,
        account: &Id,
        message: &StoredMessage,
        snapshot: Option<&Self>,
    ) -> Result<TransactWriteItem> {
        let mut expr = Expr::default();
        let waiting = expr.name("waiting");
        let bytes = expr.name("bytes");
        let one = expr.value(store::n(1));
        let size = expr.value(store::n(message.size));
        let less = expr.value(store::n(-1));
        let less_bytes = expr.value(store::n(format!("-{}", message.size)));
        let generation = feed::generation_attr_is(&mut expr, "gen", message.generation);
        // A worker can read the devices just before a removal returns the
        // room. Its expiry must not lower the remaining count again.
        let mut condition = format!("{generation} AND {waiting} >= {one} AND {bytes} >= {size}");
        if let Some(read) = snapshot {
            condition.push_str(" AND ");
            condition.push_str(&read.unchanged(&mut expr));
        }
        feed::update_in(
            table,
            count_key(account),
            format!("ADD {waiting} {less}, {bytes} {less_bytes}"),
            condition,
            expr,
        )
    }
}

/// The items that end the open message `read` as `ended`: its state, what
/// the computer had to collect and, when it is `counted`, its place in the
/// count.
pub fn end(
    table: &str,
    account: &Id,
    read: &StoredMessage,
    ended: &StoredMessage,
    counted: Option<TransactWriteItem>,
    now: u64,
) -> Result<Vec<TransactWriteItem>> {
    let mut items = vec![
        ended.replace(table, account, read, now)?,
        read.delete_mail(table, account)?,
    ];
    items.extend(counted);
    Ok(items)
}

/// The items that remove an open message the account no longer holds.
pub fn drop_waiting(
    table: &str,
    account: &Id,
    read: &StoredMessage,
    counted: Option<TransactWriteItem>,
) -> Result<Vec<TransactWriteItem>> {
    let mut items = vec![
        read.delete(table, account)?,
        read.delete_mail(table, account)?,
    ];
    items.extend(counted);
    Ok(items)
}

#[cfg(test)]
mod tests {
    use chord_account_wire::MESSAGE_SECONDS;

    use super::*;

    const NOW: u64 = 1_800_000_000;

    fn waiting() -> StoredMessage {
        StoredMessage {
            id: Id::from([9; 16]),
            from: Id::from([3; 16]),
            to: Id::from([2; 16]),
            state: MessageState::Waiting,
            written: NOW,
            created: NOW + 5,
            expires: NOW + MESSAGE_SECONDS,
            generation: 4,
            digest: Some(Sha256::from([7; 32])),
            size: 100,
            reason: None,
            take_back: false,
            parts: None,
        }
    }

    #[test]
    fn a_message_reads_back() {
        let account = Id::from([1; 16]);
        let message = waiting();
        let item = message.to_item(&account, message.due(NOW)).unwrap();
        assert_eq!(StoredMessage::from_item(&item).unwrap(), message);
        assert_eq!(item.num("due").unwrap(), NOW + DAY);
        assert_eq!(item.num("ttl").unwrap(), NOW + 33 * DAY + 3_600);
        // On its last day it is due when it runs out.
        let item = message
            .to_item(&account, message.due(NOW + 2 * DAY + 5))
            .unwrap();
        assert_eq!(item.num("due").unwrap(), NOW + 3 * DAY);

        let mut ended = StoredMessage {
            reason: Some(Bytes(vec![1; 8])),
            take_back: true,
            digest: None,
            ..message
        };
        ended.end(MessageState::Refused, NOW + 60);
        let item = ended.to_item(&account, ended.due(NOW + 60)).unwrap();
        assert_eq!(StoredMessage::from_item(&item).unwrap(), ended);
        assert_eq!(item.num("due").unwrap(), NOW + 60 + 30 * DAY);
        assert_eq!(item.num("ttl").unwrap(), NOW + 60 + 30 * DAY + 3_600);
    }

    #[test]
    fn a_message_with_parts_reads_back() {
        let account = Id::from([1; 16]);
        let part = |n: u8, size| Part {
            sha256: Sha256::from([n; 32]),
            size,
        };
        let message = StoredMessage {
            state: MessageState::Arriving,
            parts: Some(Parts {
                list: vec![part(1, 921_600), part(2, 45)],
                upload: "the-upload".into(),
                puts_until: NOW + 960,
                found: 0b10,
                moved: NOW,
            }),
            ..waiting()
        };
        let read_back = |message: &StoredMessage, now| {
            let item = message.to_item(&account, message.due(now)).unwrap();
            assert_eq!(&StoredMessage::from_item(&item).unwrap(), message);
            item.num("due").unwrap()
        };
        // Its parts are looked for less often the longer none arrives, and
        // no less than any open message is visited.
        assert_eq!(read_back(&message, NOW), NOW + 60);
        assert_eq!(read_back(&message, NOW + 60), NOW + 120);
        assert_eq!(read_back(&message, NOW + 960), NOW + 1_920);
        assert_eq!(read_back(&message, NOW + 2 * DAY - 9), NOW + 3 * DAY - 9);
        let late = NOW + MESSAGE_SECONDS - 30;
        assert_eq!(read_back(&message, late), NOW + MESSAGE_SECONDS);
        // Once it has ended its parts go at once.
        let ended = message.clone().at(NOW + MESSAGE_SECONDS);
        assert_eq!(ended.state, MessageState::Expired);
        assert_eq!(read_back(&ended, late), late);

        let mail = message.arriving_key(&account);
        assert!(mail.str("sk").unwrap().starts_with("ARRIVING#"));
        let keys = message.parts.as_ref().unwrap().keys(&account, &message.id);
        let id = message.id;
        assert_eq!(
            keys,
            [1, 2].map(|n| format!("m/{account}/{id}/{n}-the-upload"))
        );
    }

    #[test]
    fn a_message_waits_until_its_time_runs_out() {
        let ends = NOW + MESSAGE_SECONDS;
        assert_eq!(waiting().at(ends - 1), waiting());
        // Just before, all that is still begun is its expiry.
        assert!(!waiting().is_closing(ends - 76));
        assert!(waiting().is_closing(ends - 75));
        let taken = |now| waiting().ended(MessageState::Taken, now);
        assert_eq!(taken(ends - 76).state, MessageState::Taken);
        assert_eq!(taken(ends - 75), waiting().at(ends));
        assert!(!taken(ends - 75).is_closing(ends - 75));
        let expired = waiting().at(ends);
        assert_eq!(expired.state, MessageState::Expired);
        assert_eq!(expired.expires, ends + MESSAGE_RECORD_SECONDS);
        assert_eq!(expired.clone().at(ends + DAY), expired);
    }

    #[test]
    fn an_ended_message_outlives_its_deposit() {
        for written in [NOW - MESSAGE_SECONDS + 1, NOW, NOW + 100, NOW + DAY] {
            let read = StoredMessage {
                written,
                expires: NOW.min(written) + MESSAGE_SECONDS,
                ..waiting()
            };
            let mut taken = read.clone();
            taken.end(MessageState::Taken, NOW);
            assert_eq!(taken.expires, NOW.max(written) + MESSAGE_RECORD_SECONDS);
            for ended in [taken, read.at(NOW + MESSAGE_SECONDS)] {
                assert_ne!(ended.state, MessageState::Waiting);
                assert!(ended.expires >= written + MESSAGE_SECONDS);
            }
        }
    }

    /// The time a message waits is the one it was stored with.
    #[test]
    fn a_message_stored_with_a_longer_wait_runs_it_out() {
        let account = Id::from([1; 16]);
        let ends = NOW + 30 * DAY;
        let message = StoredMessage {
            expires: ends,
            ..waiting()
        };
        let late = NOW + 4 * DAY;
        assert_eq!(message.clone().at(late), message);
        let item = message.to_item(&account, message.due(late)).unwrap();
        assert_eq!(item.num("due").unwrap(), late + DAY);
        assert_eq!(item.num("ttl").unwrap(), NOW + 60 * DAY + 3_600);
        let expired = message.at(ends);
        assert_eq!(expired.state, MessageState::Expired);
        assert_eq!(expired.expires, ends + MESSAGE_RECORD_SECONDS);
    }
}
