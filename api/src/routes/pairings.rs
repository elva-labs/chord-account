//! Pairings: a new machine asks, a registered one answers or declines, and
//! the new machine reports how it ended.

use aws_sdk_dynamodb::types::{ConditionCheck, TransactWriteItem};
use chord_account_wire::{
    AnswerPairing, FinishPairing, Id, PairingList, PairingOutcome, PairingState, StartPairing,
};

use super::Context;
use crate::error::{ApiError, Result};
use crate::feed::{self, FeedChange, MetaUpdate, Write};
use crate::http::Response;
use crate::rate;
use crate::store::{self, Attrs, DAY, Expr, PAIRING_OPEN, Range, StoredPairing};

pub async fn start(ctx: &Context<'_>) -> Result<Response> {
    let request: StartPairing = ctx.request.json()?;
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
        msg_b: None,
        sealed: None,
        approver: None,
        state: PairingState::Pending,
        created: now,
        ttl: now + PAIRING_OPEN + DAY,
    };
    feed::write(ctx.app, &account, &ctx.caller.meta, async |_| {
        if load(ctx, &pairing.id).await?.is_some() {
            return Err(ApiError::pairing_closed());
        }
        let mut write = Write::new(());
        write
            .items
            .push(feed::put_new(ctx.app, pairing.to_item(&account))?);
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
    let pairing = load(ctx, &id).await?.ok_or_else(not_found)?;
    if pairing.joiner != viewer {
        ctx.caller.device()?;
    }
    Response::ok(&pairing.to_wire(ctx.now(), &viewer))
}

pub async fn answer(ctx: &Context<'_>, id: Id) -> Result<Response> {
    let request: AnswerPairing = ctx.request.json()?;
    let approver = ctx.caller.device_id();
    let moved = move_pairing(ctx, id, &[PairingState::Pending], async |pairing| {
        pairing.msg_b = Some(request.msg_b.clone());
        pairing.sealed = Some(request.sealed.clone());
        pairing.approver = Some(approver);
        pairing.state = PairingState::Answered;
        Ok(Write::new(()))
    })
    .await?;
    Response::ok(&moved.to_wire(ctx.now(), &approver))
}

/// "Not me": ends the pairing and marks the joining device removed, whether
/// it has registered or not.
pub async fn decline(ctx: &Context<'_>, id: Id) -> Result<Response> {
    let account = ctx.account();
    let now = ctx.now();
    let open = [PairingState::Pending, PairingState::Answered];
    let pk = store::pk(&account);
    let moved = move_pairing(ctx, id, &open, async |pairing| {
        let joiner = store::key(&pk, store::device_sk(&pairing.joiner));
        let registered = store::get(ctx.app, joiner.clone()).await?.is_some();
        pairing.state = PairingState::Declined;
        pairing.ttl = now + DAY;
        let mut write = Write::new(());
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
    let caller = ctx.caller.device_id();
    if state == PairingState::Joined && ctx.caller.device.is_none() {
        return Err(ApiError::device_required());
    }
    let now = ctx.now();
    let moved = move_pairing(ctx, id, &[PairingState::Answered], async |pairing| {
        if pairing.joiner != caller {
            return Err(ApiError::pairing_closed());
        }
        pairing.state = state;
        pairing.ttl = now + DAY;
        let mut write = Write::new(());
        if state == PairingState::Joined {
            // The device is still registered when the pairing moves.
            let mut expr = Expr::default();
            let pk = expr.name("pk");
            write.items.push(
                TransactWriteItem::builder()
                    .condition_check(
                        ConditionCheck::builder()
                            .table_name(&ctx.app.config.table)
                            .set_key(Some(store::key(
                                store::pk(&ctx.account()),
                                store::device_sk(&caller),
                            )))
                            .condition_expression(format!("attribute_exists({pk})"))
                            .set_expression_attribute_names(expr.names())
                            .build()?,
                    )
                    .build(),
            );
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
    mut change: impl AsyncFnMut(&mut StoredPairing) -> Result<Write<()>>,
) -> Result<StoredPairing> {
    let account = ctx.account();
    let committed = feed::write(ctx.app, &account, &ctx.caller.meta, async |_| {
        let mut pairing = load(ctx, &id).await?.ok_or_else(not_found)?;
        let now = ctx.now();
        let prior = pairing.state;
        if !from.contains(&prior) || pairing.state_at(now) == PairingState::Expired {
            return Err(ApiError::pairing_closed());
        }
        let mut write = change(&mut pairing).await?;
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
        write.changes.insert(0, FeedChange::Pairing { id });
        Ok(Write {
            value: pairing,
            items: write.items,
            meta: write.meta,
            changes: write.changes,
        })
    })
    .await?;
    Ok(committed.value)
}

async fn load(ctx: &Context<'_>, id: &Id) -> Result<Option<StoredPairing>> {
    let now = ctx.now();
    match store::get(
        ctx.app,
        store::key(store::pk(&ctx.account()), store::pairing_sk(id)),
    )
    .await?
    {
        Some(item) if !item.expired(now)? => Ok(Some(StoredPairing::from_item(&item)?)),
        _ => Ok(None),
    }
}

fn not_found() -> ApiError {
    ApiError::not_found("There is no such pairing.")
}
