//! Assets: the listing, beginning and committing one, downloading and
//! deleting it.

use chord_account_wire::{AssetList, BeginAsset, ErrorCode, Id};

use super::Context;
use super::transcripts::{sha256, still_begun};
use crate::App;
use crate::error::{ApiError, Result};
use crate::feed::{self, MetaUpdate, Write};
use crate::http::Response;
use crate::rate;
use crate::storage;
use crate::store::{self, Attrs, DAY, Expr, Item, Range, StoredAsset};

/// The account's committed assets.
pub async fn list(ctx: &Context<'_>) -> Result<Response> {
    let generation = ctx.caller.meta.generation;
    let items = store::query_all(
        ctx.app,
        &store::pk(&ctx.account()),
        &Range::Prefix("ASSET#".to_owned()),
        false,
    )
    .await?;
    let mut assets = Vec::new();
    for item in &items {
        if item.live(generation)? {
            let asset = StoredAsset::from_item(item)?;
            if asset.committed.is_some() {
                assets.push(asset.to_wire());
            }
        }
    }
    Response::ok(&AssetList { assets })
}

/// A URL to download a committed asset.
pub async fn get(ctx: &Context<'_>, id: Id) -> Result<Response> {
    let asset = load(ctx.app, &ctx.account(), id, ctx.caller.meta.generation)
        .await?
        .filter(|asset| asset.committed.is_some())
        .ok_or_else(not_found)?;
    Response::ok(
        &ctx.app
            .storage
            .presign_get(&asset.object, ctx.now(), storage::URL_SECONDS)
            .await?,
    )
}

/// Begins an asset and answers with the URL to put its object to. Beginning
/// it again with the same size, SHA-256 and epoch gives the same upload
/// another day; beginning it with others replaces the upload.
pub async fn begin(ctx: &Context<'_>) -> Result<Response> {
    let request: BeginAsset = ctx.request.json()?;
    let sha256 = sha256(&request.sha256)?;
    let app = ctx.app;
    let limits = &app.config.limits;
    if request.size == 0 {
        return Err(ApiError::bad_request("An asset is at least one byte."));
    }
    if request.size > limits.asset_bytes {
        return Err(ApiError::too_large(format!(
            "An asset is at most {} bytes.",
            limits.asset_bytes
        )));
    }
    let account = ctx.account();
    rate::count(app, &account, rate::SEGMENTS, limits.segments_per_hour).await?;
    let now = ctx.now();
    let caller = ctx.caller.device_id();
    let id = request.id;
    let upload = storage::upload_id()?;
    let object = storage::asset_key(&account.to_string(), &id.to_string(), &upload);
    let sk = store::asset_sk(&id);
    let committed = feed::write(app, &account, &ctx.caller.meta, async |meta| {
        let generation = meta.generation;
        let current = store::get(app, store::key(store::pk(&account), &sk)).await?;
        let mut write = Write::new((object.clone(), request.size, sha256));
        let asset = StoredAsset {
            id,
            size: request.size,
            sha256,
            epoch: request.epoch,
            upload: upload.clone(),
            object: object.clone(),
            begun: now,
            committed: None,
        };
        let (condition, expr) = match &current {
            Some(item) if item.live(generation)? => {
                let begun = StoredAsset::from_item(item)?;
                if begun.committed.is_some() {
                    return Err(ApiError::new(
                        ErrorCode::VersionConflict,
                        "The asset is committed, and an asset does not change.",
                    ));
                }
                let mut expr = Expr::default();
                let condition = still_begun(&mut expr, &begun.upload);
                if (begun.size, begun.sha256, begun.epoch)
                    == (asset.size, asset.sha256, asset.epoch)
                {
                    // The upload already begun gets a new URL, so it is
                    // begun now and has another day.
                    let again = StoredAsset {
                        begun: now,
                        ..begun
                    };
                    write.guard_stale(feed::put_if(
                        app,
                        again.to_item(&account),
                        Some(condition),
                        expr,
                    )?);
                    write.items.push(feed::put(
                        app,
                        store::upload_item(
                            &account,
                            &again.upload,
                            &again.object,
                            &sk,
                            now,
                            now + DAY,
                        ),
                    )?);
                    write.needs_device(app, &account, &caller)?;
                    return Ok(write.with((again.object, again.size, again.sha256)));
                }
                write.items.push(feed::put(
                    app,
                    store::upload_item(
                        &account,
                        &begun.upload,
                        &begun.object,
                        &sk,
                        begun.begun,
                        store::after_url(now, begun.begun),
                    ),
                )?);
                (condition, expr)
            }
            other => {
                if meta.assets >= limits.assets {
                    return Err(ApiError::quota_exceeded(format!(
                        "An account holds at most {} assets.",
                        limits.assets
                    )));
                }
                // An item of an earlier generation is written over, and its
                // object left to the sweep.
                if let Some(old) = other {
                    replaced(app, &account, old, &sk, now, &mut write)?;
                }
                let mut expr = Expr::default();
                (feed::vacant(&mut expr, generation), expr)
            }
        };
        if meta.asset_bytes + request.size > limits.total_asset_bytes {
            return Err(ApiError::quota_exceeded(format!(
                "The assets of an account hold at most {} bytes.",
                limits.total_asset_bytes
            )));
        }
        write.guard_stale(feed::put_if(
            app,
            asset.to_item(&account),
            Some(condition),
            expr,
        )?);
        write.items.push(feed::put(
            app,
            store::upload_item(&account, &upload, &object, &sk, now, now + DAY),
        )?);
        write.needs_device(app, &account, &caller)?;
        Ok(write)
    })
    .await?;
    let (object, size, sha256) = committed.value;
    Response::ok(&app.storage.presign_put(&object, size, &sha256, now).await?)
}

/// Commits an asset once its object is in the store with the size and
/// SHA-256 it was begun with. Committing a committed asset changes nothing.
pub async fn commit(ctx: &Context<'_>, id: Id) -> Result<Response> {
    let app = ctx.app;
    let account = ctx.account();
    let now = ctx.now();
    let caller = ctx.caller.device_id();
    let limits = &app.config.limits;
    let begun = load(app, &account, id, ctx.caller.meta.generation)
        .await?
        .ok_or_else(not_found)?;
    if begun.committed.is_none() {
        let object = app
            .storage
            .head(&begun.object)
            .await?
            .ok_or_else(|| ApiError::bad_request("The asset has not been uploaded."))?;
        if object.size != begun.size || object.sha256 != Some(begun.sha256) {
            return Err(ApiError::bad_request(
                "The uploaded asset does not have the size and SHA-256 it was begun with.",
            ));
        }
    }
    let committed = feed::write(app, &account, &ctx.caller.meta, async |meta| {
        let asset = load(app, &account, id, meta.generation)
            .await?
            .filter(|asset| asset.upload == begun.upload)
            .ok_or_else(begun_again)?;
        if asset.committed.is_some() {
            return Ok(Write::new(asset));
        }
        if meta.assets >= limits.assets {
            return Err(ApiError::quota_exceeded(format!(
                "An account holds at most {} assets.",
                limits.assets
            )));
        }
        if meta.asset_bytes + asset.size > limits.total_asset_bytes {
            return Err(ApiError::quota_exceeded(format!(
                "The assets of an account hold at most {} bytes.",
                limits.total_asset_bytes
            )));
        }
        let done = StoredAsset {
            committed: Some(now),
            ..asset.clone()
        };
        let mut write = Write::new(done.clone());
        let mut expr = Expr::default();
        let condition = still_begun(&mut expr, &asset.upload);
        write.guard(
            feed::put_if(app, done.to_item(&account), Some(condition), expr)?,
            begun_again(),
        );
        write.items.push(feed::delete(
            app,
            store::key(store::pk(&account), store::upload_sk(&asset.upload)),
        )?);
        write.needs_device(app, &account, &caller)?;
        write.meta = MetaUpdate::default()
            .add("assets", 1)
            .add("asset_bytes", asset.size as i64)
            .within("assets", i64::from(limits.assets) - 1)
            .within(
                "asset_bytes",
                limits.total_asset_bytes as i64 - asset.size as i64,
            );
        Ok(write)
    })
    .await?;
    Response::ok(&committed.value.to_wire())
}

/// Deletes an asset, begun or committed, and leaves its object to the
/// sweep.
pub async fn delete(ctx: &Context<'_>, id: Id) -> Result<Response> {
    let app = ctx.app;
    let account = ctx.account();
    let now = ctx.now();
    let caller = ctx.caller.device_id();
    rate::count(
        app,
        &account,
        rate::WRITES,
        app.config.limits.writes_per_hour,
    )
    .await?;
    let sk = store::asset_sk(&id);
    feed::write(app, &account, &ctx.caller.meta, async |meta| {
        let asset = load(app, &account, id, meta.generation)
            .await?
            .ok_or_else(not_found)?;
        let mut write = Write::new(());
        let mut expr = Expr::default();
        let upload = expr.name("upload");
        let value = expr.value(store::s(&asset.upload));
        write.guard_stale(feed::delete_if(
            app,
            store::key(store::pk(&account), &sk),
            Some(format!("{upload} = {value}")),
            expr,
        )?);
        write.items.push(feed::put(
            app,
            store::upload_item(
                &account,
                &asset.upload,
                &asset.object,
                &sk,
                asset.begun,
                store::after_url(now, asset.begun),
            ),
        )?);
        write.needs_device(app, &account, &caller)?;
        if asset.committed.is_some() {
            write.meta = MetaUpdate::default()
                .add("assets", -1)
                .add("asset_bytes", -(asset.size as i64));
        }
        Ok(write)
    })
    .await?;
    Ok(Response::no_content())
}

/// Hands the object of an item an earlier generation left to the sweep.
fn replaced(
    app: &App,
    account: &Id,
    old: &Item,
    sk: &str,
    now: u64,
    write: &mut Write<impl Sized>,
) -> Result<()> {
    if let (Ok(upload), Ok(object)) = (old.str("upload"), old.str("object")) {
        let begun = old.opt_num("begun")?.unwrap_or(now);
        write.items.push(feed::put(
            app,
            store::upload_item(
                account,
                upload,
                object,
                sk,
                begun,
                store::after_url(now, begun),
            ),
        )?);
    }
    Ok(())
}

async fn load(app: &App, account: &Id, id: Id, generation: u64) -> Result<Option<StoredAsset>> {
    let item = store::get(app, store::key(store::pk(account), store::asset_sk(&id))).await?;
    match item {
        Some(item) if item.live(generation)? => Ok(Some(StoredAsset::from_item(&item)?)),
        _ => Ok(None),
    }
}

fn begun_again() -> ApiError {
    ApiError::new(
        ErrorCode::VersionConflict,
        "The asset was begun again or deleted since its upload began.",
    )
}

fn not_found() -> ApiError {
    ApiError::not_found("There is no such asset.")
}
