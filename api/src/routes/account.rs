//! The account: its usage and settings, signing out everywhere, a reset and
//! the deletion.

use std::collections::HashSet;

use aws_sdk_dynamodb::types::{AttributeValue, Delete, Put, TransactWriteItem};
use chord_account_wire::Id;
use chord_account_wire::{Account, AccountSettings, ErrorCode, SignOutEverywhere, Usage};

use super::Context;
use crate::error::{ApiError, Result};
use crate::feed::{self, FeedChange, MetaUpdate, Write};
use crate::http::Response;
use crate::messages;
use crate::notifications;
use crate::rate;
use crate::removals;
use crate::storage::PUT_SECONDS;
use crate::store::{self, Expr, KEYS, LINK, META, PURGE, SWEEP, StoredDevice};

/// A deletion needs a sign-in at most this old.
const SIGN_IN_AGE: u64 = 600;

pub async fn get(ctx: &Context<'_>) -> Result<Response> {
    let meta = &ctx.caller.meta;
    Response::ok(&Account {
        id: ctx.account(),
        created: meta.created,
        terms_version: meta.terms_version.clone(),
        terms_accepted: meta.terms_at,
        usage: Usage {
            records: meta.records,
            record_bytes: meta.record_bytes,
            storage_bytes: meta.transcript_bytes,
            assets: meta.assets,
            asset_bytes: meta.asset_bytes,
            devices: meta.devices,
        },
        limits: ctx.app.config.limits.to_wire(),
        settings: meta.settings.clone(),
        feed: meta.feed,
        notifications: notifications::capability(ctx.app, &ctx.account()).await?,
        messages: messages::capability(ctx.app, &ctx.account()),
    })
}

pub async fn put_settings(ctx: &Context<'_>) -> Result<Response> {
    let settings: AccountSettings = ctx.request.json()?;
    let account = ctx.account();
    let caller = ctx.caller.device_id();
    let committed = feed::write(ctx.app, &account, &ctx.caller.meta, async |_| {
        let mut write = Write::new(settings.clone());
        write.needs_device(ctx.app, &account, &caller)?;
        write.meta = MetaUpdate::default().set("settings", store::settings_attr(&settings));
        write.changes.push(FeedChange::Account);
        Ok(write)
    })
    .await?;
    Response::ok(&committed.value)
}

/// Removes every device and refuses every token issued before now. Removal
/// statements in the body, one for each device, join the removal log in the
/// same write.
pub async fn sign_out_everywhere(ctx: &Context<'_>) -> Result<Response> {
    let request: SignOutEverywhere = ctx.request.json_or_default()?;
    let statements = request.removals;
    let mut named = HashSet::new();
    if !statements
        .iter()
        .all(|statement| named.insert(statement.removed))
    {
        return Err(ApiError::bad_request("A device is removed twice."));
    }
    let account = ctx.account();
    let now = ctx.now();
    let caller = ctx.caller.device_id();
    let committed = feed::write(ctx.app, &account, &ctx.caller.meta, async |meta| {
        let (mut write, removed) = remove_devices(ctx, None).await?;
        if !removed.contains(&caller) {
            return Err(feed::device_removed());
        }
        write.meta = write.meta.set("signed_out_at", store::n(now));
        if !statements.is_empty() {
            if removed.len() != named.len() || !removed.iter().all(|id| named.contains(id)) {
                return Err(ApiError::new(
                    ErrorCode::DevicesChanged,
                    "The devices changed since they were read.",
                ));
            }
            let by = store::get(
                ctx.app,
                store::key(store::pk(&account), store::device_sk(&caller)),
            )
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
        Ok(write.with(removed))
    })
    .await?;
    ctx.app.relay.end(&committed.value).await;
    Ok(Response::no_content())
}

/// A write that removes every device and marks each removed but `spare`,
/// and the devices it removes.
async fn remove_devices(ctx: &Context<'_>, spare: Option<Id>) -> Result<(Write<()>, Vec<Id>)> {
    let account = ctx.account();
    let now = ctx.now();
    let devices = store::load_device_ids(ctx.app, &account).await?;
    let mut write = Write::new(());
    for device in &devices {
        write.items.push(feed::delete_existing(
            ctx.app,
            store::key(store::pk(&account), store::device_sk(device)),
        )?);
        if spare != Some(*device) {
            write.items.push(feed::put(
                ctx.app,
                store::revoked_item(&account, device, now),
            )?);
        }
        write.changes.push(FeedChange::Device {
            id: *device,
            removed: true,
        });
    }
    write.meta = MetaUpdate::default()
        .add("devices", -(devices.len() as i64))
        .add("devices_version", 1);
    Ok((write, devices))
}

/// Empties the account in one write: the devices and the keys go, the
/// counters return to zero, and the account moves to its next generation, so
/// everything it held reads as absent and is left to the sweep under a
/// `RESET` marker. The account, its link, its counters of this hour and its
/// marks of removed devices stay. The caller's device is removed and not
/// marked, so the machine goes on as the account's first.
pub async fn reset(ctx: &Context<'_>) -> Result<Response> {
    let account = ctx.account();
    let caller = ctx.caller.device_id();
    let now = ctx.now();
    rate::count(
        ctx.app,
        &account,
        rate::RESETS,
        ctx.app.config.limits.resets_per_hour,
    )
    .await?;
    let committed = feed::write(ctx.app, &account, &ctx.caller.meta, async |meta| {
        let (write, removed) = remove_devices(ctx, Some(caller)).await?;
        let mut write = write.with(removed);
        let pk = store::pk(&account);
        write
            .items
            .push(feed::delete(ctx.app, store::key(&pk, KEYS))?);
        let generation = meta.generation + 1;
        let mut marker = store::key(&pk, store::reset_sk(generation));
        marker.insert("gen".into(), store::n(generation));
        marker.insert("sweep_pk".into(), store::s(SWEEP));
        marker.insert("sweep_due".into(), store::n(now + store::URL_DEAD));
        write.items.push(feed::put(ctx.app, marker)?);
        let zero = || store::n(0);
        write.meta = write
            .meta
            .set("records", zero())
            .set("record_bytes", zero())
            .set("transcript_bytes", zero())
            .set("assets", zero())
            .set("asset_bytes", zero())
            .set("schemas", AttributeValue::M(Default::default()))
            .set("removals", zero())
            .remove("removals_head")
            // The account's change is the first the feed holds after it.
            .set("feed_floor", store::n(meta.feed + 1))
            .add("generation", 1);
        write.changes = vec![FeedChange::Account];
        write.resets = true;
        Ok(write)
    })
    .await?;
    tracing::info!(feed = committed.feed, "account reset");
    // The caller's device is removed too, and registers again.
    ctx.app.relay.end(&committed.value).await;
    Ok(Response::no_content())
}

/// Deletes the link, the account and its keys at once, and queues the rest
/// for the sweep.
pub async fn delete(ctx: &Context<'_>) -> Result<Response> {
    if ctx.caller.claims.auth_time + SIGN_IN_AGE < ctx.now() {
        return Err(ApiError::new(
            ErrorCode::SignInRequired,
            "Deleting the account needs a sign-in from the last ten minutes.",
        ));
    }
    let account = ctx.account();
    let app = ctx.app;
    let github_hash = &ctx.caller.meta.github_hash;
    // Deletions are counted per GitHub user, since each one lets the next
    // sign-in create an account.
    if !github_hash.is_empty() {
        rate::count_at(
            app,
            store::link_pk(github_hash),
            rate::DELETES,
            app.config.limits.deletions_per_hour,
        )
        .await?;
    }
    let table = &app.config.table;
    let pk = store::pk(&account);

    let mut expr = Expr::default();
    let pk_name = expr.name("pk");
    let mut items = vec![
        TransactWriteItem::builder()
            .delete(
                Delete::builder()
                    .table_name(table)
                    .set_key(Some(store::key(&pk, META)))
                    .condition_expression(format!("attribute_exists({pk_name})"))
                    .set_expression_attribute_names(expr.names())
                    .build()?,
            )
            .build(),
    ];
    items.push(feed::delete(app, store::key(&pk, KEYS))?);
    if !github_hash.is_empty() {
        items.push(feed::delete(
            app,
            store::key(store::link_pk(github_hash), LINK),
        )?);
    }
    let mut purge = store::key(store::purge_pk(&account), PURGE);
    purge.insert("sweep_pk".into(), store::s(SWEEP));
    let dead = ctx.now() + store::URL_DEAD;
    purge.insert("sweep_due".into(), store::n(dead));
    purge.insert("until".into(), store::n(dead + PUT_SECONDS));
    items.push(
        TransactWriteItem::builder()
            .put(
                Put::builder()
                    .table_name(table)
                    .set_item(Some(purge))
                    .build()?,
            )
            .build(),
    );
    app.db
        .transact_write_items()
        .set_transact_items(Some(items))
        .send()
        .await?;
    // The devices' items stay until the sweep removes them, so they are
    // read once the deletion has committed.
    match store::load_device_ids(app, &account).await {
        Ok(devices) => app.relay.end(&devices).await,
        Err(_) => tracing::warn!("the deleted account's devices could not be read"),
    }
    Ok(Response::no_content())
}
