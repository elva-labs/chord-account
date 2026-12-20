//! The inbox: the events a computer creates and ends, and a phone reads.
//!
//! Every write is conditioned on what it read and is built again when that
//! changed, so of two requests that meet one wins and the other is answered
//! by what is there.

use chord_account_wire::{
    CreateNotification, Id, NOTIFICATION_ENVELOPE_BYTES, NOTIFICATION_PAGE_EVENTS, Notification,
    NotificationPage, NotificationState,
};

use super::Context;
use super::records::PAGE_BYTES;
use crate::error::{ApiError, Result};
use crate::feed;
use crate::http::{Client, Response};
use crate::notifications::{self as inbox, Count, EVENT_PREFIX, StoredEvent};
use crate::store::{self, Attrs, Expr, META, Meta, Range};

const ATTEMPTS: u32 = 8;
/// The first byte of an envelope.
const ENVELOPE_VERSION: u8 = 1;

/// Creates an event with the caller as its host. A request sent again is
/// answered with the event as it is now, and neither creates nor counts
/// anything.
pub async fn create(ctx: &Context<'_>) -> Result<Response> {
    if !inbox::is_on(ctx.app, &ctx.account()) {
        return Err(inbox::not_available());
    }
    let request: CreateNotification = ctx.request.json()?;
    if request.sealed.0.len() != NOTIFICATION_ENVELOPE_BYTES
        || request.sealed.0.first() != Some(&ENVELOPE_VERSION)
    {
        return Err(ApiError::bad_request(format!(
            "The envelope is not {NOTIFICATION_ENVELOPE_BYTES} bytes of version {ENVELOPE_VERSION}."
        )));
    }
    let host = ctx.caller.device_id();
    for attempt in 1..=ATTEMPTS {
        let place = Place::read(ctx, &request.id, attempt).await?;
        if let Some(event) = &place.held {
            // An event that ended has no envelope to compare.
            let same = event.host == host
                && event
                    .sealed
                    .as_ref()
                    .is_none_or(|sealed| *sealed == request.sealed);
            return if same {
                Response::json(201, &event.to_wire())
            } else {
                Err(ApiError::bad_request("The event's id is in use."))
            };
        }
        let sealed = Some(request.sealed.clone());
        let event = StoredEvent::new(request.id, host, place.generation, place.now, sealed);
        if place.put(ctx, &event).await? {
            tracing::info!("notification created");
            if place.wakes(&event) {
                // The event is taken whatever happens here: the inbox worker
                // queues what this leaves.
                if let Err(error) = inbox::wake(ctx.app, &ctx.account(), &event.id).await {
                    tracing::warn!(?error, "the messages were not queued");
                }
            }
            return Response::json(201, &event.to_wire());
        }
    }
    Err(contended())
}

/// The events the account holds, in the order of their ids as text.
pub async fn list(ctx: &Context<'_>) -> Result<Response> {
    let after = ctx
        .request
        .query("after")
        .map(str::parse::<Id>)
        .transpose()
        .map_err(|_| ApiError::bad_request("The event to list after is not an id."))?
        .map(|id| format!("{EVENT_PREFIX}{id}"));
    let account = ctx.account();
    let (generation, now) = (ctx.caller.meta.generation, ctx.now());
    let devices = store::load_device_ids(ctx.app, &account).await?;
    let page = store::collect_in(
        ctx.app,
        inbox::table(ctx.app)?,
        &store::pk(&account),
        &Range::Prefix(EVENT_PREFIX.to_owned()),
        after.as_deref(),
        NOTIFICATION_PAGE_EVENTS,
        PAGE_BYTES,
        |item| {
            let event = StoredEvent::from_item(item)?;
            if !event.is_live(generation, now) || !devices.contains(&event.host) {
                return Ok(None);
            }
            let event = with_envelope(event);
            let envelope = event.sealed.as_ref().map_or(0, |sealed| sealed.0.len());
            Ok(Some((event, envelope.div_ceil(3) * 4 + 256)))
        },
    )
    .await?;
    let next = match (&page.last_sk, page.more) {
        (Some(last), true) => Some(
            last.strip_prefix(EVENT_PREFIX)
                .and_then(|id| id.parse().ok())
                .ok_or_else(|| store::malformed("sk"))?,
        ),
        _ => None,
    };
    Response::ok(&NotificationPage {
        notifications: page.values,
        next,
    })
}

pub async fn get(ctx: &Context<'_>, id: Id) -> Result<Response> {
    let event = Place::read(ctx, &id, 1).await?.held.ok_or_else(not_found)?;
    Response::ok(&with_envelope(event))
}

/// Marks an event seen: any the account holds for a phone, and its own for a
/// computer.
pub async fn see(ctx: &Context<'_>, id: Id) -> Result<Response> {
    end(ctx, id, NotificationState::Seen).await
}

/// Marks an event of the calling computer's resolved. For an id the account
/// does not hold it puts an event that has ended, so a create under the id
/// that arrives later wakes nobody.
pub async fn resolve(ctx: &Context<'_>, id: Id) -> Result<Response> {
    end(ctx, id, NotificationState::Resolved).await
}

async fn end(ctx: &Context<'_>, id: Id, to: NotificationState) -> Result<Response> {
    let caller = ctx.caller.device_id();
    let account = ctx.account();
    let puts = to == NotificationState::Resolved && inbox::is_on(ctx.app, &account);
    for attempt in 1..=ATTEMPTS {
        let place = Place::read(ctx, &id, attempt).await?;
        let written = match &place.held {
            Some(event) => {
                if ctx.caller.claims.client != Client::Phone && event.host != caller {
                    return Err(not_found());
                }
                if !event.moves_to(to) {
                    return Ok(Response::no_content());
                }
                let items = vec![
                    feed::device_exists(ctx.app, &account, &caller)?,
                    event.end(inbox::table(ctx.app)?, &account, to)?,
                ];
                inbox::commit(ctx.app, items).await?
            }
            None if puts => {
                let event = StoredEvent::new(id, caller, place.generation, place.now, None);
                place.put(ctx, &event).await?
            }
            None => return Err(not_found()),
        };
        if written {
            return Ok(Response::no_content());
        }
    }
    Err(contended())
}

/// The place of one event and what a write there depends on, as one attempt
/// read them.
struct Place {
    now: u64,
    generation: u64,
    /// The event, when the account holds it.
    held: Option<StoredEvent>,
    /// What is under the id when the account does not hold it: one that has
    /// expired, is from before a reset or whose host was removed.
    absent: Option<StoredEvent>,
    count: Option<Count>,
    stopped: bool,
}

impl Place {
    /// Reads the place. An attempt after the first waits and reads the
    /// account and the caller's device again, since either may be what
    /// changed.
    async fn read(ctx: &Context<'_>, id: &Id, attempt: u32) -> Result<Self> {
        let table = inbox::table(ctx.app)?;
        let account = ctx.account();
        let generation = if attempt == 1 {
            ctx.caller.meta.generation
        } else {
            store::backoff(attempt - 1).await?;
            reread(ctx).await?
        };
        let keys = vec![
            inbox::event_key(&account, id),
            inbox::count_key(&account),
            inbox::stop_key(),
        ];
        let items = store::batch_get_in(ctx.app, table, keys).await?;
        let mut place = Self {
            now: ctx.now(),
            generation,
            held: None,
            absent: None,
            count: None,
            stopped: false,
        };
        for item in &items {
            match item.str("sk")? {
                "COUNT" => place.count = Some(Count::from_item(item)?),
                "STOP" => place.stopped = inbox::is_stopped(Some(item)),
                _ => {
                    let event = StoredEvent::from_item(item)?;
                    if event.is_live(generation, place.now)
                        && is_registered(ctx, &event.host).await?
                    {
                        place.held = Some(event);
                    } else {
                        place.absent = Some(event);
                    }
                }
            }
        }
        Ok(place)
    }

    /// Puts `event` here and counts it, with the intent to wake the phones
    /// when it waits and the messages are not stopped. False when something
    /// it was read with has changed.
    ///
    /// The messages themselves are queued after the transaction, and the
    /// `OUTBOX` item deleted once they are.
    async fn put(&self, ctx: &Context<'_>, event: &StoredEvent) -> Result<bool> {
        let table = inbox::table(ctx.app)?;
        let account = ctx.account();
        let limits = &ctx.app.config.limits;
        let count = Count::next(
            self.count.as_ref(),
            self.now,
            limits.notifications_per_minute,
            limits.notifications_per_day,
        )
        .map_err(|retry_after| {
            tracing::info!("notification refused by a limit");
            ApiError::rate_limited(retry_after)
        })?;
        let mut expr = Expr::default();
        let same_generation = feed::generation_is(&mut expr, self.generation);
        let meta = store::key(store::pk(&account), META);
        let mut items = vec![
            feed::check_if(ctx.app, meta, same_generation, expr)?,
            feed::device_exists(ctx.app, &account, &ctx.caller.device_id())?,
            event.put(table, &account, self.absent.as_ref())?,
            count.put(table, &account, self.count.as_ref())?,
        ];
        if self.wakes(event) {
            items.push(inbox::outbox_put(table, &account, event)?);
        }
        inbox::commit(ctx.app, items).await
    }

    /// Whether putting `event` here wakes the phones: it waits, and the
    /// messages are not stopped.
    fn wakes(&self, event: &StoredEvent) -> bool {
        event.state == NotificationState::Waiting && !self.stopped
    }
}

/// The account's generation as it is now, once the account is there and the
/// caller is still one of its devices.
async fn reread(ctx: &Context<'_>) -> Result<u64> {
    let pk = store::pk(&ctx.account());
    let device = store::device_sk(&ctx.caller.device_id());
    let items = store::batch_get(
        ctx.app,
        vec![store::key(&pk, META), store::key(&pk, &device)],
    )
    .await?;
    let find = |sk: &str| {
        items
            .iter()
            .find(|item| item.str("sk").is_ok_and(|found| found == sk))
    };
    let meta = find(META).ok_or_else(ApiError::unauthorized)?;
    if find(&device).is_none() {
        return Err(feed::device_removed());
    }
    Ok(Meta::from_item(meta)?.generation)
}

/// Whether the device is one of the account's. The caller was found to be
/// when the attempt began.
async fn is_registered(ctx: &Context<'_>, device: &Id) -> Result<bool> {
    if *device == ctx.caller.device_id() {
        return Ok(true);
    }
    let key = store::key(store::pk(&ctx.account()), store::device_sk(device));
    Ok(store::get(ctx.app, key).await?.is_some())
}

/// The event as a phone reads it, with its envelope while it is waiting.
fn with_envelope(event: StoredEvent) -> Notification {
    let wire = event.to_wire();
    Notification {
        sealed: event.sealed,
        ..wire
    }
}

fn not_found() -> ApiError {
    ApiError::not_found("There is no such event.")
}

fn contended() -> ApiError {
    ApiError::internal("an event kept changing while it was written")
}
