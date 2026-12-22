//! A phone's push registration, kept in its own device item, so it is
//! replaced by the next and goes with the device.

use std::collections::HashMap;

use aws_sdk_dynamodb::operation::update_item::UpdateItemError;
use aws_sdk_dynamodb::types::AttributeValue;
use chord_account_wire::{
    NotificationsCapability, NotificationsState, PUSH_ADDRESS_BYTES, PushRegistered,
    PushRegistration,
};
use serde_json::Value;

use super::{Context, check_size};
use crate::error::{ApiError, Result};
use crate::feed::{self, Write};
use crate::http::Response;
use crate::notifications;
use crate::rate;
use crate::store::{self, Attrs, DAY, Expr, Item};

/// A phone registers again when its last registration is this old.
const REFRESH: u64 = 30 * DAY;

/// The `push` attribute of a `DEVICE` item.
#[derive(Clone)]
struct StoredRegistration {
    provider: String,
    environment: String,
    address_version: u32,
    address: String,
    /// When the phone first registered this address.
    registered: u64,
    /// When it last registered it.
    refreshed: u64,
}

impl StoredRegistration {
    fn new(registration: PushRegistration, now: u64) -> Result<Self> {
        Ok(Self {
            provider: name(registration.provider)?,
            environment: name(registration.environment)?,
            address_version: registration.address_version,
            address: registration.address,
            registered: now,
            refreshed: now,
        })
    }

    fn from_map(map: &Item) -> Result<Self> {
        Ok(Self {
            provider: map.str("provider")?.to_owned(),
            environment: map.str("environment")?.to_owned(),
            address_version: map.small("address_version")?,
            address: map.str("address")?.to_owned(),
            registered: map.num("registered")?,
            refreshed: map.num("refreshed")?,
        })
    }

    fn to_attr(&self) -> AttributeValue {
        AttributeValue::M(HashMap::from([
            ("provider".to_owned(), store::s(&self.provider)),
            ("environment".to_owned(), store::s(&self.environment)),
            ("address_version".to_owned(), store::n(self.address_version)),
            ("address".to_owned(), store::s(&self.address)),
            ("registered".to_owned(), store::n(self.registered)),
            ("refreshed".to_owned(), store::n(self.refreshed)),
        ]))
    }

    /// Whether the two reach the phone at the same place.
    fn is_same_place(&self, other: &Self) -> bool {
        self.provider == other.provider
            && self.environment == other.environment
            && self.address_version == other.address_version
            && self.address == other.address
    }

    fn to_wire(&self) -> PushRegistered {
        PushRegistered {
            registered: self.registered,
            refresh_by: self.refreshed + REFRESH,
        }
    }
}

/// An enum's name as the wire writes it.
fn name(value: impl serde::Serialize) -> Result<String> {
    match serde_json::to_value(value).map_err(ApiError::internal)? {
        Value::String(name) => Ok(name),
        _ => Err(ApiError::internal("a push registration has no name")),
    }
}

/// Sets the calling phone's registration. One that is already held and was
/// refreshed within a day is answered as it is, and is not counted.
pub async fn register(ctx: &Context<'_>) -> Result<Response> {
    let account = ctx.account();
    if !notifications::is_on(ctx.app, &account) {
        return Err(notifications::not_available());
    }
    // A deserialization error can quote the address.
    let registration: PushRegistration = serde_json::from_slice(&ctx.request.body)
        .map_err(|_| ApiError::bad_request("Invalid push registration."))?;
    check_size(
        "The address",
        registration.address.len(),
        PUSH_ADDRESS_BYTES,
    )?;
    let capability = NotificationsCapability {
        state: NotificationsState::On,
        senders: ctx.app.config.notifications.senders.clone(),
    };
    if registration.address.is_empty() || !capability.takes(&registration) {
        return Err(ApiError::bad_request(
            "This service has no sender for the registration.",
        ));
    }
    let now = ctx.now();
    let phone = ctx.caller.device_id();
    let wanted = StoredRegistration::new(registration, now)?;
    let key = store::key(store::pk(&account), store::device_sk(&phone));
    let committed = feed::write(ctx.app, &account, &ctx.caller.meta, async |_| {
        let device = store::get(ctx.app, key.clone())
            .await?
            .ok_or_else(feed::device_removed)?;
        let mut next = wanted.clone();
        if let Some(held) = device.opt_map("push")? {
            let held = StoredRegistration::from_map(held)?;
            if held.is_same_place(&next) {
                if now < held.refreshed + DAY {
                    return Ok(Write::new(held));
                }
                next.registered = held.registered;
            }
        }
        let mut expr = Expr::default();
        let push = expr.name("push");
        let value = expr.value(next.to_attr());
        let mut write = Write::new(next);
        write.guard(
            feed::update_existing(ctx.app, key.clone(), format!("SET {push} = {value}"), expr)?,
            feed::device_removed(),
        );
        rate::count_in(
            &mut write,
            ctx.app,
            &account,
            &rate::push(&phone),
            ctx.app.config.limits.push_registrations_per_hour,
        )?;
        Ok(write)
    })
    .await?;
    Response::ok(&committed.value.to_wire())
}

/// Removes the calling phone's registration, whether it has one or not.
pub async fn unregister(ctx: &Context<'_>) -> Result<Response> {
    let mut expr = Expr::default();
    let pk = expr.name("pk");
    let push = expr.name("push");
    let result = ctx
        .app
        .db
        .update_item()
        .table_name(&ctx.app.config.table)
        .set_key(Some(store::key(
            store::pk(&ctx.account()),
            store::device_sk(&ctx.caller.device_id()),
        )))
        .update_expression(format!("REMOVE {push}"))
        .condition_expression(format!("attribute_exists({pk})"))
        .set_expression_attribute_names(expr.names())
        .send()
        .await;
    match result {
        Ok(_) => Ok(Response::no_content()),
        Err(error)
            if matches!(
                error.as_service_error(),
                Some(UpdateItemError::ConditionalCheckFailedException(_))
            ) =>
        {
            Err(feed::device_removed())
        }
        Err(error) => Err(error.into()),
    }
}
