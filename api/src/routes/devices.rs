//! The account's devices.

use aws_sdk_dynamodb::operation::update_item::UpdateItemError;
use aws_sdk_dynamodb::types::{AttributeValue, ReturnValue};
use chord_account_wire::{
    DeviceList, ErrorCode, Id, RegisterDevice, RemovalPage, RemoveDevice, UpdateDevice,
};

use super::keys::{check_registration, device_limit};
use super::{Context, LABEL_BYTES, VERSION_BYTES, check_size};
use crate::auth;
use crate::error::{ApiError, Result};
use crate::feed::{self, FeedChange, MetaUpdate, Write};
use crate::http::Response;
use crate::rate;
use crate::removals;
use crate::store::{self, Attrs, Expr, Range, StoredDevice};

/// The most statements in a page of the removal log.
const REMOVAL_PAGE: usize = 100;
/// A statement's weight in a page, roughly: its signature and its removing
/// device's certificate in JSON.
const REMOVAL_BYTES: usize = 14 << 10;

pub async fn list(ctx: &Context<'_>) -> Result<Response> {
    let account = ctx.account();
    let caller = ctx.caller.device_id();
    let devices = store::load_devices(ctx.app, &account).await?;
    Response::ok(&DeviceList {
        devices: devices
            .iter()
            .map(|device| device.to_wire(account, device.id == caller))
            .collect(),
        version: ctx.caller.meta.devices_version,
        removals: ctx.caller.meta.removals,
        rotation_device_proof: ctx
            .app
            .config
            .advertise_rotation_device_proof
            .then_some(true),
    })
}

/// The removal log after `after`, in order, each statement with its
/// removing device's certificate.
pub async fn list_removals(ctx: &Context<'_>) -> Result<Response> {
    let after = match ctx.request.query_number("after")? {
        None => 0,
        Some(after) => u32::try_from(after)
            .map_err(|_| ApiError::bad_request("The removal log is not that long."))?,
    };
    let limit = match ctx.request.query_number("limit")? {
        None => REMOVAL_PAGE,
        Some(0) => return Err(ApiError::bad_request("The limit is at least 1.")),
        Some(limit) => usize::try_from(limit)
            .unwrap_or(REMOVAL_PAGE)
            .min(REMOVAL_PAGE),
    };
    let account = ctx.account();
    let generation = ctx.caller.meta.generation;
    let after_sk = (after > 0).then(|| store::removal_sk(after));
    let page = store::collect(
        ctx.app,
        &store::pk(&account),
        &Range::Prefix("REMOVAL#".to_owned()),
        after_sk.as_deref(),
        limit,
        super::records::PAGE_BYTES,
        |item| {
            if !item.live(generation)? {
                return Ok(None);
            }
            Ok(Some((
                store::removal_from_item(account, item)?,
                REMOVAL_BYTES,
            )))
        },
    )
    .await?;
    let next = match (&page.last_sk, page.more) {
        (Some(last), true) => Some(
            last.strip_prefix("REMOVAL#")
                .and_then(|seq| seq.parse().ok())
                .ok_or_else(|| ApiError::internal("a REMOVAL item's key is malformed"))?,
        ),
        _ => None,
    };
    Response::ok(&RemovalPage {
        removals: page.values,
        next,
    })
}

/// Registers the caller's device with a certificate signed by the account's
/// key. A device that registers again keeps its sealed key and its place,
/// and counts as writing its label, which one sign-in could otherwise do
/// without end.
pub async fn register(ctx: &Context<'_>) -> Result<Response> {
    let registration: RegisterDevice = ctx.request.json()?;
    check_size("The label", registration.label.0.len(), LABEL_BYTES)?;
    check_size(
        "The Chord version",
        registration.chord_version.len(),
        VERSION_BYTES,
    )?;
    let account = ctx.account();
    let device = StoredDevice::register(&registration, ctx.now());
    let committed = feed::write(ctx.app, &account, &ctx.caller.meta, async |meta| {
        // The keys are read with each attempt, so a certificate under a key
        // a rotation replaced meanwhile is refused.
        let keys = store::load_keys(ctx.app, &account)
            .await?
            .ok_or_else(|| ApiError::new(ErrorCode::NoKeys, "The account has no keys yet."))?;
        check_registration(ctx, &registration, &keys.aspk)?;
        let existing = store::get(
            ctx.app,
            store::key(store::pk(&account), store::device_sk(&device.id)),
        )
        .await?
        .map(|item| StoredDevice::from_item(&item))
        .transpose()?;
        // A removal or a sign-out everywhere that commits while the request
        // is under way wins over it.
        if ctx.caller.claims.auth_time < meta.signed_out_at {
            return Err(auth::signed_out());
        }
        let mut registered = device.clone();
        let mut write = Write::new(());
        write.not_revoked(ctx.app, &account, &device.id, ctx.now())?;
        match &existing {
            Some(existing) => {
                registered.sealed = existing.sealed.clone();
                registered.registered = existing.registered;
                count_label(ctx, &mut write)?;
                write.meta = MetaUpdate::default().add("devices_version", 1);
            }
            None => {
                if meta.devices >= ctx.app.config.limits.devices {
                    return Err(device_limit());
                }
                write.meta = MetaUpdate::default()
                    .add("devices", 1)
                    .add("devices_version", 1);
            }
        }
        write
            .items
            .push(feed::put(ctx.app, registered.to_item(&account))?);
        write.changes.push(FeedChange::Device {
            id: registered.id,
            removed: false,
        });
        Ok(write.with(registered))
    })
    .await?;
    Response::json(201, &committed.value.to_wire(account, true))
}

/// Writes the label of any of the account's devices, or the Chord version of
/// the caller's own and whether it collects messages and their parts. A label is a change
/// other devices show, so it moves the devices version and the feed. Whether
/// a computer collects messages decides what a phone leaves for it, so a
/// change of it moves the feed. A Chord version alone changes nothing they
/// act on and moves neither.
pub async fn update(ctx: &Context<'_>, device: Id) -> Result<Response> {
    let update: UpdateDevice = ctx.request.json()?;
    let own = device == ctx.caller.device_id();
    if let Some(version) = &update.chord_version {
        check_size("The Chord version", version.len(), VERSION_BYTES)?;
    }
    if let Some(label) = &update.label {
        check_size("The label", label.0.len(), LABEL_BYTES)?;
    }
    let more_than_label = update.chord_version.is_some()
        || update.collects_messages.is_some()
        || update.collects_parts.is_some();
    if !own && (more_than_label || update.label.is_none()) {
        return Err(ApiError::bad_request(
            "The label is all that can be changed of another device.",
        ));
    }
    let marks = more_than_label.then(|| Marks::said_by(&update));
    let mut updated = None;
    if update.label.is_none()
        && let (Some(version), Some(marks)) = (&update.chord_version, marks)
    {
        let caller = ctx.caller.device()?;
        let marks = marks.of(caller);
        if marks == Marks::held_by(caller) {
            updated = report_version(ctx, version, marks).await?;
        }
    }
    let updated = match updated {
        Some(updated) => updated,
        None => write_shown(ctx, &device, &update, marks).await?,
    };
    Response::ok(&updated.to_wire(ctx.account(), own))
}

/// What a computer collects.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Marks {
    messages: bool,
    parts: bool,
}

impl Marks {
    /// What a device says of itself. A Chord that reports its version and
    /// nothing of messages does not collect them, and one that does not
    /// collect messages collects no parts.
    fn said_by(update: &UpdateDevice) -> Self {
        let messages = update.collects_messages == Some(true);
        let parts = messages && update.collects_parts == Some(true);
        Self { messages, parts }
    }

    fn held_by(device: &StoredDevice) -> Self {
        Self {
            messages: device.collects_messages,
            parts: device.collects_parts,
        }
    }

    /// The marks as `device` may have them: a phone never has any.
    fn of(self, device: &StoredDevice) -> Self {
        let computer = !store::is_phone(device.platform);
        Self {
            messages: self.messages && computer,
            parts: self.parts && computer,
        }
    }
}

/// The update expression that writes the fields given.
fn set_fields(update: &UpdateDevice, marks: Option<Marks>) -> (String, Expr) {
    let mut expr = Expr::default();
    let mut sets = Vec::new();
    if let Some(version) = &update.chord_version {
        let name = expr.name("chord_version");
        let value = expr.value(store::s(version));
        sets.push(format!("{name} = {value}"));
    }
    if let Some(label) = &update.label {
        let name = expr.name("label");
        let value = expr.value(store::b(label.0.clone()));
        sets.push(format!("{name} = {value}"));
    }
    if let Some(Marks { messages, parts }) = marks {
        for (name, mark) in [("collects_messages", messages), ("collects_parts", parts)] {
            let name = expr.name(name);
            let value = expr.value(AttributeValue::Bool(mark));
            sets.push(format!("{name} = {value}"));
        }
    }
    (format!("SET {}", sets.join(", ")), expr)
}

/// Counts a label, or a computer that begins to collect messages, in the
/// write that makes it.
fn count_label<T>(ctx: &Context<'_>, write: &mut Write<T>) -> Result<()> {
    rate::count_in(
        write,
        ctx.app,
        &ctx.account(),
        rate::LABELS,
        ctx.app.config.limits.labels_per_hour,
    )
}

/// Writes an update that the other devices show or act on, within the hourly
/// limit unless all it does is clear the mark of a computer that collects
/// messages or their parts. What changes is told from the device as each
/// attempt reads it, since a write between the two moves the feed when it
/// changes a mark. The device is looked up in the caller's account, so one of
/// another account is not found.
async fn write_shown(
    ctx: &Context<'_>,
    device: &Id,
    update: &UpdateDevice,
    marks: Option<Marks>,
) -> Result<StoredDevice> {
    let account = ctx.account();
    let caller = ctx.caller.device_id();
    let gone = || {
        if *device == caller {
            feed::device_removed()
        } else {
            ApiError::not_found("There is no such device.")
        }
    };
    let committed = feed::write(ctx.app, &account, &ctx.caller.meta, async |_| {
        let key = store::key(store::pk(&account), store::device_sk(device));
        let item = store::get(ctx.app, key.clone()).await?.ok_or_else(gone)?;
        let mut updated = StoredDevice::from_item(&item)?;
        let held = Marks::held_by(&updated);
        let marks = marks
            .map(|marks| marks.of(&updated))
            .filter(|marks| *marks != held);
        let begins = marks.is_some_and(|marks| {
            (marks.messages && !held.messages) || (marks.parts && !held.parts)
        });
        let counts = update.label.is_some() || begins;
        let shown = counts || marks.is_some();
        if !shown && update.chord_version.is_none() {
            return Ok(Write::new(updated));
        }
        if let Some(version) = &update.chord_version {
            updated.chord_version.clone_from(version);
        }
        if let Some(label) = &update.label {
            updated.label.clone_from(label);
        }
        if let Some(marks) = marks {
            updated.collects_messages = marks.messages;
            updated.collects_parts = marks.parts;
        }
        let mut write = Write::new(updated);
        if *device != caller {
            write.needs_device(ctx.app, &account, &caller)?;
        }
        // The mark is cleared only after it was set, which counts, so a
        // computer that stops collecting can always say so.
        if counts {
            count_label(ctx, &mut write)?;
        }
        let (expression, expr) = set_fields(update, marks);
        write.guard(
            feed::update_existing(ctx.app, key, expression, expr)?,
            gone(),
        );
        // A new account key is made from a list confirmed by name, so it is
        // a name that makes the list another.
        let renamed = i64::from(update.label.is_some());
        write.meta = MetaUpdate::default().add("devices_version", renamed);
        if shown {
            write.changes.push(FeedChange::Device {
                id: *device,
                removed: false,
            });
        }
        Ok(write)
    })
    .await?;
    Ok(committed.value)
}

/// Writes the Chord version the caller's device runs, while the device has
/// the `marks` said with it. `None` when it is gone or has others by now.
async fn report_version(
    ctx: &Context<'_>,
    version: &str,
    marks: Marks,
) -> Result<Option<StoredDevice>> {
    let mut expr = Expr::default();
    let name = expr.name("chord_version");
    let expression = format!("SET {name} = {}", expr.value(store::s(version)));
    let mut conditions = vec![format!("attribute_exists({})", expr.name("pk"))];
    let yes = expr.value(AttributeValue::Bool(true));
    for (name, mark) in [
        ("collects_messages", marks.messages),
        ("collects_parts", marks.parts),
    ] {
        let name = expr.name(name);
        conditions.push(if mark {
            format!("{name} = {yes}")
        } else {
            format!("(attribute_not_exists({name}) OR {name} <> {yes})")
        });
    }
    let result = ctx
        .app
        .db
        .update_item()
        .table_name(&ctx.app.config.table)
        .set_key(Some(store::key(
            store::pk(&ctx.account()),
            store::device_sk(&ctx.caller.device_id()),
        )))
        .update_expression(expression)
        .condition_expression(conditions.join(" AND "))
        .set_expression_attribute_names(expr.names())
        .set_expression_attribute_values(expr.values())
        .return_values(ReturnValue::AllNew)
        .send()
        .await;
    match result {
        Ok(output) => {
            let item = output
                .attributes
                .ok_or_else(|| ApiError::internal("the update returned no device"))?;
            StoredDevice::from_item(&item).map(Some)
        }
        Err(error)
            if matches!(
                error.as_service_error(),
                Some(UpdateItemError::ConditionalCheckFailedException(_))
            ) =>
        {
            Ok(None)
        }
        Err(error) => Err(error.into()),
    }
}

/// Removes a device and marks it removed, so its tokens stop working. A
/// removal statement in the body joins the removal log in the same write.
/// A device that is not registered, because it was removed or never
/// finished registering, is answered as not found, unless the body carries
/// a statement of its removal by the caller: that statement joins the log
/// under the same checks, within an hourly limit, and the device is marked
/// removed again.
pub async fn remove(ctx: &Context<'_>, device: Id) -> Result<Response> {
    let request: RemoveDevice = ctx.request.json_or_default()?;
    let account = ctx.account();
    let caller = ctx.caller.device_id();
    let statements = Vec::from_iter(request.removal);
    if statements
        .iter()
        .any(|statement| statement.removed != device)
    {
        return Err(ApiError::bad_request(
            "The removal is of another device than the one removed.",
        ));
    }
    feed::write(ctx.app, &account, &ctx.caller.meta, async |meta| {
        let pk = store::pk(&account);
        let key = store::key(&pk, store::device_sk(&device));
        let registered = store::get(ctx.app, key.clone()).await?;
        if device == caller && registered.is_none() {
            return Err(feed::device_removed());
        }
        if registered.is_none() && statements.is_empty() {
            return Err(ApiError::not_found("There is no such device."));
        }
        let mut write = Write::new(());
        let by = if device == caller {
            registered.clone()
        } else {
            write.needs_device(ctx.app, &account, &caller)?;
            if statements.is_empty() {
                None
            } else {
                store::get(ctx.app, store::key(&pk, store::device_sk(&caller))).await?
            }
        };
        write.items.push(feed::put(
            ctx.app,
            store::revoked_item(&account, &device, ctx.now()),
        )?);
        if registered.is_some() {
            // IoT takes a bare client id, so a signed statement alone cannot
            // end a connection. Only end a device this write deletes.
            write.ends.push(device);
            write.items.push(feed::delete_existing(ctx.app, key)?);
            write.meta = MetaUpdate::default()
                .add("devices", -1)
                .add("devices_version", 1);
        }
        write.changes.push(FeedChange::Device {
            id: device,
            removed: true,
        });
        if !statements.is_empty() {
            // A statement for any id verifies, and the log is never trimmed,
            // so those for devices that are not registered are limited.
            if registered.is_none() {
                rate::count_in(
                    &mut write,
                    ctx.app,
                    &account,
                    rate::UNREGISTERED_REMOVALS,
                    ctx.app.config.limits.unregistered_removals_per_hour,
                )?;
            }
            let by = StoredDevice::from_item(&by.ok_or_else(feed::device_removed)?)?;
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
    Ok(Response::no_content())
}
