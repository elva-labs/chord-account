//! Phone pairings: the mailbox a desktop and a phone meet in. The desktop's
//! side takes its token and needs its registered device; the phone's side
//! takes none, and after its join proves itself by its poll secret.

use chord_account_wire::{
    AnswerPhonePairing, Id, JoinPhonePairing, OpenPhonePairing, PhonePairingOffer,
    PhonePairingSecret, PhonePairingState, RevealPhonePairing,
};
use sha2::Digest;

use super::keys::{check_certificate, device_limit, no_keys};
use super::{Context, LABEL_BYTES, VERSION_BYTES, check_size};
use crate::App;
use crate::error::{ApiError, Result};
use crate::feed::{self, Cancelled, FeedChange, MetaUpdate, Write};
use crate::http::{Request, Response};
use crate::rate;
use crate::store::{
    self, Attrs, Expr, KEYS, PHONE_PAIRING_KEPT, PHONE_PAIRING_OPEN, StoredDevice,
    StoredPhoneAnswer, StoredPhonePairing,
};

/// The most bytes of the sealed part of a phone's join.
const JOIN_SEAL_BYTES: usize = 4096;
/// The bytes of a sealed reveal.
const REVEAL_SEAL_BYTES: usize = 200;
/// The most bytes of the sealed answer to a phone.
const ANSWER_SEAL_BYTES: usize = 2048;

const ATTEMPTS: u32 = 8;

pub async fn open(ctx: &Context<'_>) -> Result<Response> {
    let request: OpenPhonePairing = ctx.request.json()?;
    let account = ctx.account();
    rate::count(
        ctx.app,
        &account,
        rate::PHONE_PAIRINGS,
        ctx.app.config.limits.phone_pairings_per_hour,
    )
    .await?;
    let now = ctx.now();
    let pairing = StoredPhonePairing {
        id: request.pairing_id,
        account,
        desktop: ctx.caller.device_id(),
        generation: ctx.caller.meta.generation,
        commitment: request.commitment,
        xwing: request.xwing,
        state: PhonePairingState::Open,
        created: now,
        join: None,
        reveal: None,
        answer: None,
        ttl: now + PHONE_PAIRING_OPEN + PHONE_PAIRING_KEPT,
    };
    for attempt in 1..=ATTEMPTS {
        if load(ctx.app, &pairing.id).await?.is_some() {
            return Err(ApiError::pairing_closed());
        }
        if commit(ctx.app, &pairing, None, Some(&pairing.desktop)).await? {
            return Response::json(201, &pairing.to_wire(now));
        }
        store::backoff(attempt).await?;
    }
    Err(contended())
}

/// The pairing, read by the desktop that opened it.
pub async fn get(ctx: &Context<'_>, id: Id) -> Result<Response> {
    Response::ok(&load_own(ctx, &id).await?.to_wire(ctx.now()))
}

pub async fn reveal(ctx: &Context<'_>, id: Id) -> Result<Response> {
    let request: RevealPhonePairing = ctx.request.json()?;
    if request.sealed.0.len() != REVEAL_SEAL_BYTES {
        return Err(ApiError::bad_request(format!(
            "The sealed reveal is {REVEAL_SEAL_BYTES} bytes."
        )));
    }
    let moved = move_own(ctx, id, async |pairing, now| {
        if pairing.reveal.as_ref() == Some(&request.sealed) {
            return Ok(Step::Repeated);
        }
        if pairing.state_at(now) != PhonePairingState::Joined {
            return Err(ApiError::pairing_closed());
        }
        pairing.reveal = Some(request.sealed.clone());
        pairing.enter(PhonePairingState::Revealed, now);
        Ok(Step::Moved)
    })
    .await?;
    Response::ok(&moved.to_wire(ctx.now()))
}

/// Takes the desktop's answer with the device to create, which is checked
/// as a registration is. Nothing is created until the phone finishes.
pub async fn answer(ctx: &Context<'_>, id: Id) -> Result<Response> {
    let mut request: AnswerPhonePairing = ctx.request.json()?;
    // A phone collects no messages, whatever is said of it.
    request.device.collects_messages = false;
    request.device.collects_parts = false;
    let device = &request.device;
    check_size(
        "The sealed answer",
        request.sealed.0.len(),
        ANSWER_SEAL_BYTES,
    )?;
    check_size("The label", device.label.0.len(), LABEL_BYTES)?;
    check_size(
        "The Chord version",
        device.chord_version.len(),
        VERSION_BYTES,
    )?;
    let moved = move_own(ctx, id, async |pairing, now| {
        if pairing
            .answer
            .as_ref()
            .is_some_and(|answer| answer.request == request)
        {
            return Ok(Step::Repeated);
        }
        if pairing.state_at(now) != PhonePairingState::Revealed {
            return Err(ApiError::pairing_closed());
        }
        let epoch = check_phone(ctx, &request, now).await?;
        pairing.generation = ctx.caller.meta.generation;
        pairing.answer = Some(StoredPhoneAnswer {
            request: request.clone(),
            epoch,
            at: now,
        });
        pairing.enter(PhonePairingState::Answered, now);
        Ok(Step::Moved)
    })
    .await?;
    Response::ok(&moved.to_wire(ctx.now()))
}

/// Ends the pairing, which then gives the phone its state and nothing else.
pub async fn cancel(ctx: &Context<'_>, id: Id) -> Result<Response> {
    let moved = move_own(ctx, id, async |pairing, now| {
        if matches!(
            pairing.state_at(now),
            PhonePairingState::Cancelled | PhonePairingState::Expired
        ) {
            return Err(ApiError::pairing_closed());
        }
        pairing.enter(PhonePairingState::Cancelled, now);
        Ok(Step::Moved)
    })
    .await?;
    Response::ok(&moved.to_wire(ctx.now()))
}

/// What a phone reads before it sends anything.
pub async fn offer(app: &App, id: Id) -> Result<Response> {
    let pairing = load(app, &id).await?.ok_or_else(not_found)?;
    if app.clock.now() >= pairing.expires() {
        return Err(not_found());
    }
    if pairing.state != PhonePairingState::Open {
        return Err(ApiError::pairing_closed());
    }
    Response::ok(&PhonePairingOffer {
        commitment: pairing.commitment,
        xwing: pairing.xwing,
        expires: pairing.expires(),
    })
}

/// Takes the pairing's one join.
pub async fn join(app: &App, request: &Request, id: Id) -> Result<Response> {
    let request: JoinPhonePairing = request.json()?;
    check_size("The sealed join", request.sealed.0.len(), JOIN_SEAL_BYTES)?;
    move_pairing(app, &id, None, async |pairing, now| {
        if pairing
            .join
            .as_ref()
            .is_some_and(|(taken, _)| *taken == request)
        {
            return Ok(Step::Repeated);
        }
        if pairing.state_at(now) != PhonePairingState::Open {
            return Err(ApiError::pairing_closed());
        }
        pairing.join = Some((request.clone(), now));
        pairing.enter(PhonePairingState::Joined, now);
        Ok(Step::Moved)
    })
    .await?;
    Ok(Response::no_content())
}

pub async fn poll(app: &App, request: &Request, id: Id) -> Result<Response> {
    let secret: PhonePairingSecret = request.json()?;
    let pairing = load_joined(app, &id, &secret).await?;
    Response::ok(&pairing.to_status(app.clock.now()))
}

/// Creates the phone's device and deletes the pairing in one transaction.
/// One that loses a condition is refused as closed, and the phone starts
/// again.
pub async fn finish(app: &App, request: &Request, id: Id) -> Result<Response> {
    let secret: PhonePairingSecret = request.json()?;
    let account = load_joined(app, &id, &secret).await?.account;
    let initial = store::load_meta(app, &account)
        .await?
        .ok_or_else(ApiError::unauthorized)?;
    let committed = feed::write(app, &account, &initial, async |meta| {
        let pairing = load_joined(app, &id, &secret).await?;
        let now = app.clock.now();
        let answer = match &pairing.answer {
            Some(answer)
                if pairing.state_at(now) == PhonePairingState::Answered
                    && pairing.generation == meta.generation =>
            {
                answer
            }
            _ => return Err(ApiError::pairing_closed()),
        };
        if meta.devices >= app.config.limits.devices {
            return Err(device_limit());
        }
        let mut device = StoredDevice::register(&answer.request.device, now);
        device.added_by = Some(pairing.desktop);

        let mut write = Write::new(());
        let mut expr = Expr::default();
        let state = expr.name("state");
        let answered = expr.value(store::s(store::phone_state_name(
            PhonePairingState::Answered,
        )));
        write.guard(
            feed::delete_if(
                app,
                store::phone_pairing_key(&id),
                Some(format!("{state} = {answered}")),
                expr,
            )?,
            ApiError::pairing_closed(),
        );
        let mut expr = Expr::default();
        let pk = expr.name("pk");
        write.guard(
            feed::put_if(
                app,
                device.to_item(&account),
                Some(format!("attribute_not_exists({pk})")),
                expr,
            )?,
            ApiError::pairing_closed(),
        );
        write.guard(
            feed::not_revoked(app, &account, &device.id, now)?,
            ApiError::pairing_closed(),
        );
        write.guard(
            feed::device_exists(app, &account, &pairing.desktop)?,
            ApiError::pairing_closed(),
        );
        let mut expr = Expr::default();
        let epoch = expr.name("epoch");
        let answered_at = expr.value(store::n(answer.epoch));
        write.guard(
            feed::check_if(
                app,
                store::key(store::pk(&account), KEYS),
                format!("{epoch} = {answered_at}"),
                expr,
            )?,
            ApiError::pairing_closed(),
        );
        write.meta = MetaUpdate::default()
            .add("devices", 1)
            .add("devices_version", 1);
        write.changes.push(FeedChange::Device {
            id: device.id,
            removed: false,
        });
        Ok(write.with(device))
    })
    .await?;
    Response::json(201, &committed.value.to_wire(account, true))
}

/// Checks the device an answer creates as a registration is checked, and
/// returns the account's newest epoch, whose key signed its certificate.
async fn check_phone(ctx: &Context<'_>, request: &AnswerPhonePairing, now: u64) -> Result<u32> {
    if !store::is_phone(request.device.platform) {
        return Err(ApiError::bad_request("The platform is android or ios."));
    }
    let account = ctx.account();
    let certificate = &request.device.certificate;
    let keys = store::load_keys(ctx.app, &account)
        .await?
        .ok_or_else(no_keys)?;
    check_certificate(&account, certificate, &keys.aspk)?;
    let pk = store::pk(&account);
    let revoked = store::revoked_sk(&certificate.device_id);
    let taken = store::batch_get(
        ctx.app,
        vec![
            store::key(&pk, store::device_sk(&certificate.device_id)),
            store::key(&pk, &revoked),
        ],
    )
    .await?;
    for item in &taken {
        if item.str("sk")? != revoked || !item.expired(now)? {
            return Err(ApiError::bad_request(
                "The device id is in use or was removed.",
            ));
        }
    }
    if ctx.caller.meta.devices >= ctx.app.config.limits.devices {
        return Err(device_limit());
    }
    Ok(keys.epoch())
}

/// What a request does to the pairing it read.
enum Step {
    /// It repeats the one the pairing took, and changes nothing.
    Repeated,
    Moved,
}

/// Moves a pairing the caller opened.
async fn move_own(
    ctx: &Context<'_>,
    id: Id,
    change: impl AsyncFnMut(&mut StoredPhonePairing, u64) -> Result<Step>,
) -> Result<StoredPhonePairing> {
    move_pairing(
        ctx.app,
        &id,
        Some((ctx.account(), ctx.caller.device_id())),
        change,
    )
    .await
}

/// Moves a pairing to the state `change` gives it, on the condition that it
/// is still in the one it was read in, and reads it again when it is not.
/// With `owner` the pairing must be one that device of that account opened,
/// and the device must still be registered.
async fn move_pairing(
    app: &App,
    id: &Id,
    owner: Option<(Id, Id)>,
    mut change: impl AsyncFnMut(&mut StoredPhonePairing, u64) -> Result<Step>,
) -> Result<StoredPhonePairing> {
    for attempt in 1..=ATTEMPTS {
        let mut pairing = load(app, id)
            .await?
            .filter(|pairing| owner.is_none_or(|owner| owner == (pairing.account, pairing.desktop)))
            .ok_or_else(not_found)?;
        let prior = pairing.state;
        match change(&mut pairing, app.clock.now()).await? {
            Step::Repeated => return Ok(pairing),
            Step::Moved => {
                let device = owner.as_ref().map(|(_, device)| device);
                if commit(app, &pairing, Some(prior), device).await? {
                    return Ok(pairing);
                }
            }
        }
        store::backoff(attempt).await?;
    }
    Err(contended())
}

/// Writes the pairing on the condition that the item is in `prior`, or that
/// its place is free when `prior` is `None`, and that `device`, when given,
/// is registered. False when the pairing changed since it was read.
async fn commit(
    app: &App,
    pairing: &StoredPhonePairing,
    prior: Option<PhonePairingState>,
    device: Option<&Id>,
) -> Result<bool> {
    let mut expr = Expr::default();
    let condition = match prior {
        Some(prior) => {
            let state = expr.name("state");
            let created = expr.name("created");
            let prior = expr.value(store::s(store::phone_state_name(prior)));
            let same = expr.value(store::n(pairing.created));
            format!("{state} = {prior} AND {created} = {same}")
        }
        None => {
            let pk = expr.name("pk");
            let ttl = expr.name("ttl");
            let now = expr.value(store::n(app.clock.now()));
            format!("attribute_not_exists({pk}) OR {ttl} <= {now}")
        }
    };
    let mut items = vec![feed::put_if(app, pairing.to_item(), Some(condition), expr)?];
    if let Some(device) = device {
        items.push(feed::device_exists(app, &pairing.account, device)?);
    }
    let result = app
        .db
        .transact_write_items()
        .set_transact_items(Some(items))
        .send()
        .await;
    match result {
        Ok(_) => Ok(true),
        Err(error) => match feed::cancelled(&error) {
            Cancelled::Race => Ok(false),
            Cancelled::Condition(_) => Err(feed::device_removed()),
            Cancelled::Other => Err(error.into()),
        },
    }
}

/// The pairing, unless its item's time has passed.
async fn load(app: &App, id: &Id) -> Result<Option<StoredPhonePairing>> {
    match store::get(app, store::phone_pairing_key(id)).await? {
        Some(item) if !item.expired(app.clock.now())? => {
            Ok(Some(StoredPhonePairing::from_item(&item)?))
        }
        _ => Ok(None),
    }
}

/// The pairing the caller opened. Another's reads as none.
async fn load_own(ctx: &Context<'_>, id: &Id) -> Result<StoredPhonePairing> {
    load(ctx.app, id)
        .await?
        .filter(|pairing| {
            pairing.account == ctx.account() && pairing.desktop == ctx.caller.device_id()
        })
        .ok_or_else(not_found)
}

/// The pairing whose join carried the hash of `secret`. One with another
/// join, or none, reads as none.
async fn load_joined(
    app: &App,
    id: &Id,
    secret: &PhonePairingSecret,
) -> Result<StoredPhonePairing> {
    let hash: [u8; 32] = sha2::Sha256::digest(secret.poll_secret.as_bytes()).into();
    load(app, id)
        .await?
        .filter(|pairing| {
            pairing
                .join
                .as_ref()
                .is_some_and(|(join, _)| *join.poll_hash.as_bytes() == hash)
        })
        .ok_or_else(not_found)
}

fn not_found() -> ApiError {
    ApiError::not_found("There is no such pairing.")
}

fn contended() -> ApiError {
    ApiError::internal("a phone pairing kept changing while it was written")
}
