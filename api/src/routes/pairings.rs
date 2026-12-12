//! Pairings: a new machine asks, a registered one answers or declines, and
//! the new machine reports how it ended.

use chord_account_wire::{
    AnswerPairing, DeclinePairing, FinishPairing, Id, PairingList, PairingOutcome, PairingState,
    StartPairing,
};

use super::{Context, SPAKE_BYTES, VERSION_BYTES, check_size};
use crate::error::{ApiError, Result};
use crate::feed::{self, FeedChange, MetaUpdate, Write};
use crate::http::Response;
use crate::rate;
use crate::removals;
use crate::store::{
    self, Attrs, DAY, Expr, Meta, PAIRING_OPEN, Range, StoredDevice, StoredPairing,
};

pub async fn start(ctx: &Context<'_>) -> Result<Response> {
    let request: StartPairing = ctx.request.json()?;
    check_size("The message", request.msg_a.0.len(), SPAKE_BYTES)?;
    check_size(
        "The Chord version",
        request.chord_version.len(),
        VERSION_BYTES,
    )?;
    let account = ctx.account();
    rate::count(
        ctx.app,
        &account,
        rate::PAIRINGS,
        ctx.app.config.limits.pairings_per_hour,
    )
    .await?;
    let now = ctx.now();
    let pairing = StoredPairing {
        id: request.pairing_id,
        joiner: ctx.caller.device_id(),
        platform: request.platform,
        chord_version: request.chord_version,
        msg_a: request.msg_a,
        xwing: request.xwing,
        msg_b: None,
        enc: None,
        sealed: None,
        approver: None,
        state: PairingState::Pending,
        created: now,
        ttl: now + PAIRING_OPEN + DAY,
    };
    feed::write(ctx.app, &account, &ctx.caller.meta, async |meta| {
        if load(ctx, &pairing.id, meta.generation).await?.is_some() {
            return Err(ApiError::pairing_closed());
        }
        // A pairing past its time counts as none until DynamoDB removes it.
        let mut expr = Expr::default();
        let vacant = feed::vacant(&mut expr, meta.generation);
        let ttl = expr.name("ttl");
        let now_value = expr.value(store::n(now));
        let mut write = Write::new(());
        write.guard(
            feed::put_if(
                ctx.app,
                pairing.to_item(&account),
                Some(format!("{vacant} OR {ttl} <= {now_value}")),
                expr,
            )?,
            ApiError::pairing_closed(),
        );
        write.changes.push(FeedChange::Pairing { id: pairing.id });
        Ok(write)
    })
    .await?;
    Response::json(201, &pairing.to_wire(now, &pairing.joiner))
}

/// The pairings still open.
pub async fn list(ctx: &Context<'_>) -> Result<Response> {
    let now = ctx.now();
    let viewer = ctx.caller.device_id();
    let items = store::query_all(
        ctx.app,
        &store::pk(&ctx.account()),
        &Range::Prefix("PAIRING#".into()),
        false,
    )
    .await?;
    let mut pairings = Vec::new();
    for item in &items {
        if !item.live(ctx.caller.meta.generation)? {
            continue;
        }
        let pairing = StoredPairing::from_item(item)?;
        if matches!(
            pairing.state_at(now),
            PairingState::Pending | PairingState::Answered
        ) {
            pairings.push(pairing.to_wire(now, &viewer));
        }
    }
    Response::ok(&PairingList { pairings })
}

/// A pairing, read by the device that started it or by a registered one.
pub async fn get(ctx: &Context<'_>, id: Id) -> Result<Response> {
    let viewer = ctx.caller.device_id();
    let pairing = load(ctx, &id, ctx.caller.meta.generation)
        .await?
        .ok_or_else(not_found)?;
    if pairing.joiner != viewer {
        ctx.caller.device()?;
    }
    Response::ok(&pairing.to_wire(ctx.now(), &viewer))
}

pub async fn answer(ctx: &Context<'_>, id: Id) -> Result<Response> {
    let request: AnswerPairing = ctx.request.json()?;
    check_size("The message", request.msg_b.0.len(), SPAKE_BYTES)?;
    let account = ctx.account();
    let approver = ctx.caller.device_id();
    let moved = move_pairing(ctx, id, &[PairingState::Pending], async |pairing, _| {
        pairing.msg_b = Some(request.msg_b.clone());
        pairing.enc = Some(request.enc);
        pairing.sealed = Some(request.sealed);
        pairing.approver = Some(approver);
        pairing.state = PairingState::Answered;
        let mut write = Write::new(());
        write.needs_device(ctx.app, &account, &approver)?;
        Ok(write)
    })
    .await?;
    Response::ok(&moved.to_wire(ctx.now(), &approver))
}

/// "Not me": ends the pairing and marks the joining device removed, whether
/// it has registered or not.
/// Declines a pairing and marks its joining device removed. A removal
/// statement in the body, which must remove the joining device, joins the
/// removal log in the same write.
pub async fn decline(ctx: &Context<'_>, id: Id) -> Result<Response> {
    let request: DeclinePairing = ctx.request.json_or_default()?;
    let statements = Vec::from_iter(request.removal);
    let account = ctx.account();
    let caller = ctx.caller.device_id();
    let now = ctx.now();
    let open = [PairingState::Pending, PairingState::Answered];
    let pk = store::pk(&account);
    let moved = move_pairing(ctx, id, &open, async |pairing, meta| {
        if statements
            .iter()
            .any(|statement| statement.removed != pairing.joiner)
        {
            return Err(ApiError::bad_request(
                "The removal is of another device than the pairing's.",
            ));
        }
        let joiner = store::key(&pk, store::device_sk(&pairing.joiner));
        let registered = store::get(ctx.app, joiner.clone()).await?.is_some();
        pairing.state = PairingState::Declined;
        pairing.ttl = now + DAY;
        let mut write = Write::new(());
        // A device that declines its own pairing is removed by this write.
        if pairing.joiner != caller {
            write.needs_device(ctx.app, &account, &caller)?;
        } else if !registered {
            return Err(feed::device_removed());
        }
        write.items.push(feed::put(
            ctx.app,
            store::revoked_item(&account, &pairing.joiner, now),
        )?);
        if registered {
            write.items.push(feed::delete_existing(ctx.app, joiner)?);
            write.meta = MetaUpdate::default()
                .add("devices", -1)
                .add("devices_version", 1);
            write.changes.push(FeedChange::Device {
                id: pairing.joiner,
                removed: true,
            });
        }
        if !statements.is_empty() {
            let by = store::get(ctx.app, store::key(&pk, store::device_sk(&caller)))
                .await?
                .ok_or_else(feed::device_removed)?;
            let by = StoredDevice::from_item(&by)?;
            let head = removals::check(&account, &meta.removals, &statements, &by)?;
            removals::add(
                &mut write,
                ctx.app,
                &account,
                meta.generation,
                &statements,
                &by,
                &head,
            )?;
        }
        Ok(write)
    })
    .await?;
    Response::ok(&moved.to_wire(now, &ctx.caller.device_id()))
}

pub async fn finish(ctx: &Context<'_>, id: Id) -> Result<Response> {
    let request: FinishPairing = ctx.request.json()?;
    let state = match request.outcome {
        PairingOutcome::Joined => PairingState::Joined,
        PairingOutcome::Mismatch => PairingState::Mismatch,
        PairingOutcome::Unknown => {
            return Err(ApiError::bad_request("The outcome is joined or mismatch."));
        }
    };
    let account = ctx.account();
    let caller = ctx.caller.device_id();
    if state == PairingState::Joined && ctx.caller.device.is_none() {
        return Err(ApiError::device_required());
    }
    let now = ctx.now();
    let moved = move_pairing(ctx, id, &[PairingState::Answered], async |pairing, _| {
        if pairing.joiner != caller {
            return Err(ApiError::pairing_closed());
        }
        pairing.state = state;
        pairing.ttl = now + DAY;
        let mut write = Write::new(());
        if state == PairingState::Joined {
            write.needs_device(ctx.app, &account, &caller)?;
        }
        Ok(write)
    })
    .await?;
    Response::ok(&moved.to_wire(now, &caller))
}

/// Moves a pairing from one of `from` to the state `change` gives it, with
/// the items `change` adds, in one write that puts a `pairing` change on the
/// feed. A pairing in no state of `from`, or past its ten minutes, is closed.
async fn move_pairing(
    ctx: &Context<'_>,
    id: Id,
    from: &[PairingState],
    mut change: impl AsyncFnMut(&mut StoredPairing, &Meta) -> Result<Write<()>>,
) -> Result<StoredPairing> {
    let account = ctx.account();
    let committed = feed::write(ctx.app, &account, &ctx.caller.meta, async |meta| {
        let mut pairing = load(ctx, &id, meta.generation)
            .await?
            .ok_or_else(not_found)?;
        let now = ctx.now();
        let prior = pairing.state;
        if !from.contains(&prior) || pairing.state_at(now) == PairingState::Expired {
            return Err(ApiError::pairing_closed());
        }
        let mut write = change(&mut pairing, meta).await?;
        let mut expr = Expr::default();
        let state = expr.name("state");
        let prior_value = expr.value(store::s(store::state_name(prior)));
        write.items.insert(
            0,
            feed::put_if(
                ctx.app,
                pairing.to_item(&account),
                Some(format!("{state} = {prior_value}")),
                expr,
            )?,
        );
        // The pairing's item goes first, so the others' refusals move by one.
        for (index, _) in &mut write.refusals {
            *index += 1;
        }
        write.refusals.push((0, ApiError::pairing_closed()));
        write.changes.insert(0, FeedChange::Pairing { id });
        Ok(write.with(pairing))
    })
    .await?;
    Ok(committed.value)
}

/// The pairing as the account's `generation` holds it, unless its time has
/// passed.
async fn load(ctx: &Context<'_>, id: &Id, generation: u64) -> Result<Option<StoredPairing>> {
    let now = ctx.now();
    match store::get(
        ctx.app,
        store::key(store::pk(&ctx.account()), store::pairing_sk(id)),
    )
    .await?
    {
        Some(item) if !item.expired(now)? && item.live(generation)? => {
            Ok(Some(StoredPairing::from_item(&item)?))
        }
        _ => Ok(None),
    }
}

fn not_found() -> ApiError {
    ApiError::not_found("There is no such pairing.")
}
