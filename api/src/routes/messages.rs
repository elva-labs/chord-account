//! The mailbox: the messages a phone leaves for a computer.
//!
//! A phone deposits a message and takes it back by its signature alone. The
//! computer claims it before it gives it to anyone. Both are writes on the
//! message's own item in the state it was read in, so exactly one of them
//! wins and the other is answered by what is there.

use std::collections::HashSet;

use aws_sdk_dynamodb::types::TransactWriteItem;
use chord_account_wire::{
    ClaimMessage, DepositMessage, ErrorCode, HybridSignature, Id, MESSAGE_BYTES,
    MESSAGE_ENVELOPE_BYTES, MESSAGE_IDS, MESSAGE_PAGE_MESSAGES, MESSAGE_PART_BYTES, MESSAGE_PARTS,
    MESSAGE_SECONDS, Message, MessagePage, MessageState, PartUpload, REFUSAL_ENVELOPE_BYTES,
    RefuseMessage, Sha256, TakeBackMessage,
};
use sha2::Digest;

use super::Context;
use super::records::PAGE_BYTES;
use crate::App;
use crate::error::{ApiError, Result};
use crate::feed;
use crate::http::{Client, Request, Response};
use crate::messages::{self as mailbox, Part, Parts, Room, StoredMessage, Tally};
use crate::notifications::commit;
use crate::signing;
use crate::storage::{self, URL_SECONDS};
use crate::store::{self, Attrs, Collected, DAY, Expr, META, Meta, Range, StoredDevice, URL_DEAD};

const ATTEMPTS: u32 = 8;
/// The attempts that take the count to hold every waiting message. The two
/// are read one after the other, so a count can look behind once.
const TRUSTING_ATTEMPTS: u32 = 3;
/// The first byte of an envelope.
const ENVELOPE_VERSION: u8 = 1;
/// The bytes of an envelope around its ciphertext: its version, the epoch,
/// the nonce and the tag.
const ENVELOPE_OVERHEAD: usize = 45;
/// How far ahead of the API's clock a message may have been written.
const AHEAD: u64 = DAY;

/// Takes a message from the phone that signed it. A request sent again is
/// answered with the message as it is now. One with parts arrives until all
/// of them are there, and each answer until then has an address for every
/// part that is missing. Sent again while it arrives, it has S3 asked for
/// parts, so it counts towards a limit.
pub async fn deposit(app: &App, request: &Request) -> Result<Response> {
    let request: DepositMessage = request.json().map_err(|_| unreadable())?;
    let account = request.account_id;
    if !mailbox::is_on(app, &account) {
        return Err(mailbox::not_available());
    }
    let sealed = &request.sealed.0;
    if sealed.len() > MESSAGE_ENVELOPE_BYTES {
        return Err(ApiError::too_large(format!(
            "The envelope is over {MESSAGE_ENVELOPE_BYTES} bytes."
        )));
    }
    if sealed.len() < ENVELOPE_OVERHEAD || sealed.first() != Some(&ENVELOPE_VERSION) {
        return Err(ApiError::bad_request(format!(
            "The message is not an envelope of version {ENVELOPE_VERSION}."
        )));
    }
    let parts = parts_of(&request)?;
    let size = parts.iter().map(|part| part.size).sum::<u64>()
        + u64::try_from(sealed.len()).map_err(ApiError::internal)?;
    if size > MESSAGE_BYTES {
        return Err(ApiError::too_large(format!(
            "The message is over {MESSAGE_BYTES} bytes with its parts."
        )));
    }
    let signed = request.signing_bytes(&hash(sealed));
    let digest = hash(&signed);
    let named = Named {
        id: request.id,
        from: request.from,
        to: request.to,
        written: request.written,
    };
    let mut counted = false;
    for attempt in 1..=ATTEMPTS {
        let place = Place::read(app, &account, &named, attempt).await?;
        place.signed_by_phone(&signed, &request.signature)?;
        place.has_computer()?;
        if let Some(message) = place.held(&named)? {
            // One that ended before it was deposited has no digest.
            if message.digest.is_some_and(|held| held != digest) {
                return Err(id_in_use());
            }
            if message.state != MessageState::Arriving {
                return Response::json(201, &message.to_wire());
            }
            if message.is_closing(place.now) {
                let expired = message.ended(MessageState::Expired, place.now);
                if commit(app, place.end(app, &account, &message, &expired)?).await? {
                    return Response::json(201, &expired.to_wire());
                }
                continue;
            }
            if !counted {
                counted = place.count_repeat(app, &account).await?;
                if !counted {
                    continue;
                }
            }
            match resume(app, &account, &place, &message, &request).await? {
                Some(answer) => return Response::json(201, &answer),
                None => continue,
            }
        }
        if let Some(expired) = place.too_old(&named)? {
            return Response::json(201, &expired.to_wire());
        }
        if named
            .message(&place, MessageState::Waiting)
            .is_closing(place.now)
        {
            match place
                .record(app, &account, &named, MessageState::Expired)
                .await?
            {
                Some(message) => return Response::json(201, &message.to_wire()),
                None => continue,
            }
        }
        let (state, parts) = if parts.is_empty() {
            (MessageState::Waiting, None)
        } else {
            let parts = Parts {
                list: parts.clone(),
                upload: storage::upload_id()?,
                puts_until: place.now + URL_DEAD,
                found: 0,
                moved: place.now,
            };
            (MessageState::Arriving, Some(parts))
        };
        let message = StoredMessage {
            digest: Some(digest),
            size,
            parts,
            ..named.message(&place, state)
        };
        let table = mailbox::table(app)?;
        let mut items = place.begin(app, &account, &message, Some(size))?;
        items.push(message.put_mail(
            table,
            &account,
            Some((&request.sealed, &request.signature)),
        )?);
        if commit(app, items).await? {
            tracing::info!("message deposited");
            if message.state == MessageState::Arriving {
                let answer = with_uploads(app, &account, &message, place.now).await?;
                return Response::json(201, &answer);
            }
            place.hint(app, &account, &message.to).await;
            return Response::json(201, &message.to_wire());
        }
    }
    Err(contended())
}

/// The parts a deposit names, each with its size.
fn parts_of(request: &DepositMessage) -> Result<Vec<Part>> {
    let (hashes, sizes) = (&request.parts, &request.part_sizes);
    if hashes.len() != sizes.len() {
        return Err(ApiError::bad_request(
            "The message does not give one size for each part.",
        ));
    }
    if hashes.len() > MESSAGE_PARTS {
        return Err(ApiError::too_large(format!(
            "The message has over {MESSAGE_PARTS} parts."
        )));
    }
    if sizes.iter().any(|size| *size > MESSAGE_PART_BYTES) {
        return Err(ApiError::too_large(format!(
            "A part is over {MESSAGE_PART_BYTES} bytes."
        )));
    }
    if sizes.iter().any(|size| *size < ENVELOPE_OVERHEAD as u64) {
        return Err(ApiError::bad_request(
            "A part is too short for an envelope.",
        ));
    }
    Ok(hashes
        .iter()
        .zip(sizes)
        .map(|(sha256, size)| Part {
            sha256: *sha256,
            size: *size,
        })
        .collect())
}

/// Answers the deposit of an arriving message sent again: with addresses for
/// what is missing, or with the message as it waits once nothing is. `None`
/// when something the place was read with has changed.
async fn resume(
    app: &App,
    account: &Id,
    place: &Place,
    message: &StoredMessage,
    request: &DepositMessage,
) -> Result<Option<Message>> {
    let table = mailbox::table(app)?;
    let parts = message
        .parts
        .as_ref()
        .ok_or_else(|| store::malformed("parts"))?;
    let mut found = parts.look(app, account, &message.id, place.now).await?;
    let mut items = place.devices_exist(app, account, &Named::of(message))?;
    if found.all_found() {
        let next = StoredMessage {
            parts: Some(found),
            ..message.clone()
        };
        let sealed = (&request.sealed, &request.signature);
        let (waiting, arrive) = next.arrive(table, account, message, sealed, place.now)?;
        items.extend(arrive);
        if !commit(app, items).await? {
            return Ok(None);
        }
        tracing::info!("message arrived");
        place.hint(app, account, &waiting.to).await;
        return Ok(Some(waiting.to_wire()));
    }
    // The time the addresses work until is written before they are given, so
    // the parts are deleted once more after it.
    if place.now + URL_SECONDS > parts.puts_until {
        found.puts_until = place.now + URL_DEAD;
        found.moved = place.now;
    }
    let changed = found != *parts;
    let next = StoredMessage {
        parts: Some(found),
        ..message.clone()
    };
    if changed {
        items.push(next.replace(table, account, message, place.now)?);
        if !commit(app, items).await? {
            return Ok(None);
        }
    }
    Ok(Some(with_uploads(app, account, &next, place.now).await?))
}

/// The arriving message with an address for each of its parts that was not
/// found. They are signed as of `now`, the time its `puts_until` is reckoned
/// from.
async fn with_uploads(
    app: &App,
    account: &Id,
    message: &StoredMessage,
    now: u64,
) -> Result<Message> {
    let mut answer = message.to_wire();
    let parts = message
        .parts
        .as_ref()
        .ok_or_else(|| store::malformed("parts"))?;
    let objects = parts.objects(account, &message.id);
    for (at, (key, object)) in objects.into_iter().enumerate() {
        if parts.is_found(at) {
            continue;
        }
        let sha256 = object.sha256.ok_or_else(|| store::malformed("parts"))?;
        answer.uploads.push(PartUpload {
            part: u32::try_from(at + 1).map_err(ApiError::internal)?,
            upload: app
                .storage
                .presign_put(&key, object.size, &sha256, now)
                .await?,
        });
    }
    Ok(answer)
}

/// An address the computer a waiting message is for reads one of its parts
/// from.
pub async fn part(ctx: &Context<'_>, id: Id, number: &str) -> Result<Response> {
    let (app, account, now) = (ctx.app, ctx.account(), ctx.now());
    let number: usize = number.parse().map_err(|_| not_found())?;
    let key = vec![mailbox::message_key(&account, &id)];
    let items = store::batch_get_in(app, mailbox::table(app)?, key).await?;
    let item = items.first().ok_or_else(not_found)?;
    let message = StoredMessage::from_item(item)?.at(now);
    let devices = store::load_device_ids(app, &account).await?;
    if message.to != ctx.caller.device_id()
        || message.state != MessageState::Waiting
        || message.generation < ctx.caller.meta.generation
        || !devices.contains(&message.from)
    {
        return Err(not_found());
    }
    let keys = message.parts.map(|parts| parts.keys(&account, &id));
    let keys = keys.unwrap_or_default();
    let key = number
        .checked_sub(1)
        .and_then(|at| keys.get(at))
        .ok_or_else(not_found)?;
    let life = storage::PART_URL_SECONDS;
    Response::ok(&app.storage.presign_get(key, now, life).await?)
}

/// Takes a message back for the phone that wrote it. One the service has not
/// been given is recorded as taken back, so its deposit finds it ended. One
/// the computer has taken stays taken, and the computer is told it was asked
/// back.
pub async fn take_back(app: &App, request: &Request, id: Id) -> Result<Response> {
    let request: TakeBackMessage = request.json().map_err(|_| unreadable())?;
    let account = request.account_id;
    let table = mailbox::table(app)?;
    let signed = request.signing_bytes(&id);
    let named = Named {
        id,
        from: request.from,
        to: request.to,
        written: request.written,
    };
    for attempt in 1..=ATTEMPTS {
        let place = Place::read(app, &account, &named, attempt).await?;
        place.signed_by_phone(&signed, &request.signature)?;
        place.has_computer()?;
        let Some(message) = place.held(&named)? else {
            match place
                .record(app, &account, &named, MessageState::TakenBack)
                .await?
            {
                Some(message) => return Response::ok(&message.to_wire()),
                None => continue,
            }
        };
        let mut next = message.clone();
        let items = match message.state {
            MessageState::Arriving | MessageState::Waiting => {
                next = message.ended(MessageState::TakenBack, place.now);
                place.end(app, &account, &message, &next)?
            }
            MessageState::Taken if !message.take_back => {
                next.take_back = true;
                let mut items = place.devices_exist(app, &account, &named)?;
                items.push(next.replace(table, &account, &message, place.now)?);
                items.push(next.put_mail(table, &account, None)?);
                items
            }
            _ => return Response::ok(&message.to_wire()),
        };
        if commit(app, items).await? {
            if next.take_back {
                place.hint(app, &account, &next.to).await;
            }
            return Response::ok(&next.to_wire());
        }
    }
    Err(contended())
}

/// Takes a message for the computer it is for. One the service has not been
/// given is recorded as taken, so its deposit finds it so and it can't be
/// taken back. The parts of one that has some are deleted once it is taken,
/// so it stays as it is until the computer says that it has them.
pub async fn claim(ctx: &Context<'_>, id: Id) -> Result<Response> {
    let request: ClaimMessage = ctx.request.json()?;
    let (app, account) = (ctx.app, ctx.account());
    let table = mailbox::table(app)?;
    let named = Named {
        id,
        from: request.from,
        to: ctx.caller.device_id(),
        written: request.written,
    };
    for attempt in 1..=ATTEMPTS {
        let place = Place::read(app, &account, &named, attempt).await?;
        if place.computer.is_none() {
            return Err(feed::device_removed());
        }
        // Nothing of a phone that was removed is delivered.
        if place.phone.is_none() {
            return Err(not_found());
        }
        let Some(message) = place.held(&named)? else {
            match place
                .record(app, &account, &named, MessageState::Taken)
                .await?
            {
                Some(message) => return Response::ok(&message.to_wire()),
                None => continue,
            }
        };
        if !message.is_open() {
            // The answer says that the message was asked back, so it leaves
            // the computer's listing.
            if message.take_back {
                app.db
                    .delete_item()
                    .table_name(table)
                    .set_key(Some(message.mail_key(&account)))
                    .send()
                    .await?;
            }
            return Response::ok(&message.to_wire());
        }
        let taken = message.ended(MessageState::Taken, place.now);
        if message.parts.is_some() && !request.parts_read && taken.state == MessageState::Taken {
            return Response::ok(&message.to_wire());
        }
        if commit(app, place.end(app, &account, &message, &taken)?).await? {
            return Response::ok(&taken.to_wire());
        }
    }
    Err(contended())
}

/// Ends an open message its computer can't give to anyone.
pub async fn refuse(ctx: &Context<'_>, id: Id) -> Result<Response> {
    let request: RefuseMessage = ctx.request.json()?;
    if request.reason.0.len() != REFUSAL_ENVELOPE_BYTES
        || request.reason.0.first() != Some(&ENVELOPE_VERSION)
    {
        return Err(ApiError::bad_request(format!(
            "The reason is not {REFUSAL_ENVELOPE_BYTES} bytes of version {ENVELOPE_VERSION}."
        )));
    }
    let (app, account) = (ctx.app, ctx.account());
    let table = mailbox::table(app)?;
    let caller = ctx.caller.device_id();
    for attempt in 1..=ATTEMPTS {
        let key = vec![mailbox::message_key(&account, &id)];
        let items = store::batch_get_in(app, table, key).await?;
        let item = items.first().ok_or_else(not_found)?;
        let named = Named::of(&StoredMessage::from_item(item)?);
        if named.to != caller {
            return Err(not_found());
        }
        let place = Place::read(app, &account, &named, attempt).await?;
        if place.computer.is_none() {
            return Err(feed::device_removed());
        }
        if place.phone.is_none() {
            return Err(not_found());
        }
        let message = place
            .message
            .as_ref()
            .filter(|message| place.is_live(message))
            .ok_or_else(not_found)?;
        if !message.is_open() {
            return Response::ok(&message.to_wire());
        }
        let mut refused = message.ended(MessageState::Refused, place.now);
        if refused.state == MessageState::Refused {
            refused.reason = Some(request.reason.clone());
        }
        if commit(app, place.end(app, &account, message, &refused)?).await? {
            return Response::ok(&refused.to_wire());
        }
    }
    Err(contended())
}

/// What a computer has to collect, or how the messages a phone names stand.
pub async fn list(ctx: &Context<'_>) -> Result<Response> {
    if ctx.caller.claims.client == Client::Phone {
        return list_named(ctx).await;
    }
    let after = ctx
        .request
        .query("after")
        .map(str::parse::<Id>)
        .transpose()
        .map_err(|_| ApiError::bad_request("The message to list after is not an id."))?;
    let page = collectable(ctx, after, MESSAGE_PAGE_MESSAGES).await?;
    let next = match (&page.last_sk, page.more) {
        (Some(last), true) => Some(
            last.strip_prefix(&mailbox::mail_prefix(&ctx.caller.device_id()))
                .and_then(|id| id.parse().ok())
                .ok_or_else(|| store::malformed("sk"))?,
        ),
        _ => None,
    };
    Response::ok(&MessagePage {
        messages: page.values,
        next,
    })
}

/// Up to `max` of the messages the calling computer has to collect, from the
/// one after `after` on. Those with parts are left out for one that does not
/// say it collects them.
async fn collectable(
    ctx: &Context<'_>,
    after: Option<Id>,
    max: usize,
) -> Result<Collected<Message>> {
    let caller = ctx.caller.device_id();
    let prefix = mailbox::mail_prefix(&caller);
    let after = after.map(|id| format!("{prefix}{id}"));
    let account = ctx.account();
    let (generation, now) = (ctx.caller.meta.generation, ctx.now());
    let devices = store::load_device_ids(ctx.app, &account).await?;
    let device = ctx.caller.device()?;
    let collects_parts = device.collects_messages && device.collects_parts;
    store::collect_in(
        ctx.app,
        mailbox::table(ctx.app)?,
        &store::pk(&account),
        &Range::Prefix(prefix),
        after.as_deref(),
        max,
        PAGE_BYTES,
        |item| {
            let (message, held_in) = mailbox::mail_from_item(item, &caller)?;
            if held_in < generation || now >= message.expires || !devices.contains(&message.from) {
                return Ok(None);
            }
            if !message.parts.is_empty() && !collects_parts {
                return Ok(None);
            }
            // A signature is about 4,500 characters, and a part's checksum
            // and size at most 54.
            let weight = message
                .sealed
                .as_ref()
                .map_or(0, |sealed| sealed.0.len().div_ceil(3) * 4 + 4_608);
            let weight = weight + message.parts.len() * 54 + 256;
            Ok(Some((message, weight)))
        },
    )
    .await
}

/// Whether the caller is a computer with something to collect, which its
/// read of the feed tells it. A mailbox that can't be read has nothing to
/// tell, so it holds no feed up.
pub async fn has_mail(ctx: &Context<'_>) -> bool {
    if ctx.caller.claims.client == Client::Phone || !mailbox::is_on(ctx.app, &ctx.account()) {
        return false;
    }
    match any_collectable(ctx).await {
        Ok(any) => any,
        Err(_) => {
            tracing::warn!("a feed read could not say whether a message waits");
            false
        }
    }
}

async fn any_collectable(ctx: &Context<'_>) -> Result<bool> {
    // Most reads find nothing, and one query says so.
    let (page, _) = store::query_page_in(
        ctx.app,
        mailbox::table(ctx.app)?,
        &store::pk(&ctx.account()),
        &Range::Prefix(mailbox::mail_prefix(&ctx.caller.device_id())),
        None,
        Some(1),
        false,
    )
    .await?;
    if page.is_empty() {
        return Ok(false);
    }
    let page = collectable(ctx, None, 1).await?;
    // A page that ran out of items to read before it found one leaves it to
    // the listing.
    Ok(!page.values.is_empty() || page.more)
}

/// The messages of the calling phone's among those it names. One the account
/// does not hold is left out.
async fn list_named(ctx: &Context<'_>) -> Result<Response> {
    let ids = ctx
        .request
        .query("ids")
        .unwrap_or_default()
        .split(',')
        .map(str::parse::<Id>)
        .collect::<std::result::Result<HashSet<_>, _>>()
        .map_err(|_| ApiError::bad_request("The messages to list are not named by their ids."))?;
    if ids.len() > MESSAGE_IDS {
        return Err(ApiError::bad_request(format!(
            "At most {MESSAGE_IDS} messages are listed at once."
        )));
    }
    let account = ctx.account();
    let (generation, now) = (ctx.caller.meta.generation, ctx.now());
    let keys = ids
        .iter()
        .map(|id| mailbox::message_key(&account, id))
        .collect();
    let items = store::batch_get_in(ctx.app, mailbox::table(ctx.app)?, keys).await?;
    let devices = store::load_device_ids(ctx.app, &account).await?;
    let mut messages = Vec::new();
    for item in &items {
        let message = StoredMessage::from_item(item)?.at(now);
        if message.from == ctx.caller.device_id()
            && message.generation >= generation
            && now < message.expires
            && devices.contains(&message.to)
        {
            messages.push(message.to_wire());
        }
    }
    messages.sort_by_key(|message| message.id.to_string());
    Response::ok(&MessagePage {
        messages,
        next: None,
    })
}

/// A message as a request names it.
struct Named {
    id: Id,
    from: Id,
    to: Id,
    written: u64,
}

impl Named {
    fn of(message: &StoredMessage) -> Self {
        Self {
            id: message.id,
            from: message.from,
            to: message.to,
            written: message.written,
        }
    }

    /// The message begun in `state`. It expires by when it was written, and
    /// one written ahead of the API's clock by when it was begun.
    fn message(&self, place: &Place, state: MessageState) -> StoredMessage {
        StoredMessage {
            id: self.id,
            from: self.from,
            to: self.to,
            state,
            written: self.written,
            created: place.now,
            expires: self.written.min(place.now).saturating_add(MESSAGE_SECONDS),
            generation: place.generation,
            digest: None,
            size: 0,
            reason: None,
            take_back: false,
            parts: None,
        }
    }
}

/// The place of one message and what a write there depends on, as one
/// attempt read them.
struct Place {
    attempt: u32,
    now: u64,
    generation: u64,
    relay_blocked: bool,
    /// The phone that wrote the message, while it is one of the account's.
    phone: Option<StoredDevice>,
    /// The computer it is for, likewise.
    computer: Option<StoredDevice>,
    /// What is under the id, as it is now, whoever's it is.
    message: Option<StoredMessage>,
    tally: Option<Tally>,
}

impl Place {
    /// Reads the place. An attempt after the first waits.
    async fn read(app: &App, account: &Id, named: &Named, attempt: u32) -> Result<Self> {
        if attempt > 1 {
            store::backoff(attempt - 1).await?;
        }
        let now = app.clock.now();
        let pk = store::pk(account);
        let phone_sk = store::device_sk(&named.from);
        let revoked_sk = store::revoked_sk(&named.from);
        let computer_sk = store::device_sk(&named.to);
        let sks: HashSet<&str> = [META, &phone_sk, &revoked_sk, &computer_sk].into();
        let keys = sks.into_iter().map(|sk| store::key(&pk, sk)).collect();
        let items = store::batch_get(app, keys).await?;
        let find = |sk: &str| {
            items
                .iter()
                .find(|item| item.str("sk").is_ok_and(|found| found == sk))
        };
        // A deleted account's devices keep their items until the sweep
        // removes them.
        let meta = Meta::from_item(find(META).ok_or_else(feed::device_removed)?)?;
        let revoked = match find(&revoked_sk) {
            Some(revoked) => !revoked.expired(now)?,
            None => false,
        };
        let device = |sk: &str| find(sk).map(StoredDevice::from_item).transpose();
        let mut place = Self {
            attempt,
            now,
            generation: meta.generation,
            relay_blocked: meta.relay_blocked,
            phone: device(&phone_sk)?.filter(|device| !revoked && store::is_phone(device.platform)),
            computer: device(&computer_sk)?.filter(|device| !store::is_phone(device.platform)),
            message: None,
            tally: None,
        };
        let keys = vec![
            mailbox::message_key(account, &named.id),
            mailbox::count_key(account),
        ];
        for item in &store::batch_get_in(app, mailbox::table(app)?, keys).await? {
            if item.str("sk")?.starts_with(mailbox::MESSAGE_PREFIX) {
                place.message = Some(StoredMessage::from_item(item)?.at(now));
            } else {
                place.tally = Some(Tally::from_item(item)?);
            }
        }
        Ok(place)
    }

    /// Refuses a request the phone did not sign. A phone that is gone,
    /// removed or not a phone is answered the same.
    fn signed_by_phone(&self, signed: &[u8], signature: &HybridSignature) -> Result<()> {
        let phone = self.phone.as_ref().ok_or_else(feed::device_removed)?;
        if signing::verifies(&phone.dsk, signed, signature) {
            return Ok(());
        }
        Err(ApiError::new(
            ErrorCode::Unauthorized,
            "The request is not signed by the device.",
        ))
    }

    fn has_computer(&self) -> Result<()> {
        if self.computer.is_some() {
            return Ok(());
        }
        Err(ApiError::new(
            ErrorCode::RecipientGone,
            "The computer is not one of the account's.",
        ))
    }

    /// Whether the message is of the account as it is now, and not one that
    /// ended long enough ago to be forgotten.
    fn is_live(&self, message: &StoredMessage) -> bool {
        message.generation >= self.generation && self.now < message.expires
    }

    /// The message `named`, when the account holds it. Another message under
    /// its id is refused, and so is what an account that was reset left
    /// there.
    fn held(&self, named: &Named) -> Result<Option<StoredMessage>> {
        let Some(message) = &self.message else {
            return Ok(None);
        };
        if message.generation < self.generation
            || message.from != named.from
            || message.to != named.to
            || message.written != named.written
        {
            return Err(id_in_use());
        }
        Ok(self.is_live(message).then(|| message.clone()))
    }

    /// The answer to a message too old to be held, as one that expired, of
    /// which nothing is kept. One written further ahead than a clock can be
    /// wrong is refused.
    fn too_old(&self, named: &Named) -> Result<Option<StoredMessage>> {
        if named.written > self.now + AHEAD {
            let mut error = ApiError::clock_skew(self.now);
            error.body.message = "The message was written ahead of the server's time.".to_owned();
            return Err(error);
        }
        let expired = named.message(self, MessageState::Expired);
        Ok((self.now >= expired.expires).then_some(expired))
    }

    /// Records that a message the account does not hold has ended as
    /// `state`, for a deposit that comes later, or as expired when its time
    /// is about to run out. `None` when something the place was read with has
    /// changed.
    async fn record(
        &self,
        app: &App,
        account: &Id,
        named: &Named,
        state: MessageState,
    ) -> Result<Option<StoredMessage>> {
        if !mailbox::is_on(app, account) {
            return Err(not_found());
        }
        if let Some(expired) = self.too_old(named)? {
            return Ok(Some(expired));
        }
        let message = named
            .message(self, MessageState::Waiting)
            .ended(state, self.now);
        let items = self.begin(app, account, &message, None)?;
        Ok(commit(app, items).await?.then_some(message))
    }

    /// Counts the deposit of an arriving message sent again. False when the
    /// count has changed since the place was read.
    async fn count_repeat(&self, app: &App, account: &Id) -> Result<bool> {
        let table = mailbox::table(app)?;
        // The deposit made the count, and it stays while a message arrives.
        let Some(tally) = &self.tally else {
            return Ok(true);
        };
        let counted = Tally::add_repeat(table, account, tally, self.now, Room::of(app))
            .inspect_err(|error| {
                if error.body.error == ErrorCode::RateLimited {
                    tracing::info!("message refused by a limit");
                }
            })?;
        commit(app, vec![counted]).await
    }

    /// The items that put a new message and count it, with `size` its bytes
    /// when it is open.
    fn begin(
        &self,
        app: &App,
        account: &Id,
        message: &StoredMessage,
        size: Option<u64>,
    ) -> Result<Vec<TransactWriteItem>> {
        let table = mailbox::table(app)?;
        let counted = Tally::add(
            table,
            account,
            self.tally.as_ref(),
            self.generation,
            self.now,
            size,
            Room::of(app),
        )
        .inspect_err(|error| {
            if error.body.error == ErrorCode::RateLimited {
                tracing::info!("message refused by a limit");
            }
        })?;
        let mut expr = Expr::default();
        let same_generation = feed::generation_is(&mut expr, self.generation);
        let meta = store::key(store::pk(account), META);
        let mut items = vec![feed::check_if(app, meta, same_generation, expr)?];
        items.extend(self.devices_exist(app, account, &Named::of(message))?);
        items.push(message.put(table, account, self.now)?);
        items.push(counted);
        Ok(items)
    }

    /// The items that end an open message as `ended`.
    fn end(
        &self,
        app: &App,
        account: &Id,
        message: &StoredMessage,
        ended: &StoredMessage,
    ) -> Result<Vec<TransactWriteItem>> {
        // A message missing from the count still ends.
        let counted = self.attempt <= TRUSTING_ATTEMPTS
            || self.tally.is_some_and(|tally| tally.holds(message));
        let mut items = self.devices_exist(app, account, &Named::of(message))?;
        let table = mailbox::table(app)?;
        items.extend(mailbox::end(
            table,
            account,
            message,
            ended,
            counted
                .then(|| Tally::remove(table, account, message, None))
                .transpose()?,
            self.now,
        )?);
        Ok(items)
    }

    /// The checks that both devices are still the account's.
    fn devices_exist(
        &self,
        app: &App,
        account: &Id,
        named: &Named,
    ) -> Result<Vec<TransactWriteItem>> {
        Ok(vec![
            feed::device_exists(app, account, &named.from)?,
            feed::device_exists(app, account, &named.to)?,
        ])
    }

    /// Tells the computer over the relay that there is something to collect.
    async fn hint(&self, app: &App, account: &Id, computer: &Id) {
        if app.config.relay.on_for(account) && !self.relay_blocked {
            app.relay.mail(account, computer).await;
        }
    }
}

fn hash(bytes: &[u8]) -> Sha256 {
    let digest: [u8; 32] = sha2::Sha256::digest(bytes).into();
    Sha256::from(digest)
}

/// The refusal of a body that does not read, which quotes nothing of it.
fn unreadable() -> ApiError {
    ApiError::bad_request("The request's body is not one this endpoint takes.")
}

fn id_in_use() -> ApiError {
    ApiError::bad_request("The message's id is in use.")
}

fn not_found() -> ApiError {
    ApiError::not_found("There is no such message.")
}

fn contended() -> ApiError {
    ApiError::internal("a message kept changing while it was written")
}
