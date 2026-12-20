//! The checks every request's token passes after the JWT authorizer's: the
//! account exists, it was not signed out everywhere since the sign-in, and
//! the device was not removed.

use chord_account_wire::{ErrorCode, Id};

use crate::App;
use crate::error::{ApiError, Result};
use crate::feed;
use crate::http::Claims;
use crate::store::{self, Attrs, Expr, Item, META, Meta, StoredDevice};

/// Last seen is written at most once an hour, and at once when the
/// request's Chord version is not the one stored.
const LAST_SEEN_EVERY: u64 = 3600;

/// Who is calling, as the table knows them when the request began.
#[derive(Debug, Clone)]
pub struct Caller {
    pub claims: Claims,
    pub meta: Meta,
    /// The caller's device, when it is registered.
    pub device: Option<StoredDevice>,
}

impl Caller {
    pub fn account(&self) -> Id {
        self.claims.sub
    }

    pub fn device_id(&self) -> Id {
        self.claims.did
    }

    /// The caller's device, or `403 device_required`.
    pub fn device(&self) -> Result<&StoredDevice> {
        self.device.as_ref().ok_or_else(ApiError::device_required)
    }
}

/// Checks the token against the table. `chord_version` is the version the
/// request reported, which the caller's device record comes to hold.
pub async fn authenticate(app: &App, claims: Claims, chord_version: &str) -> Result<Caller> {
    let now = app.clock.now();
    let pk = store::pk(&claims.sub);
    let items = store::batch_get(
        app,
        vec![
            store::key(&pk, META),
            store::key(&pk, store::revoked_sk(&claims.did)),
            store::key(&pk, store::device_sk(&claims.did)),
        ],
    )
    .await?;
    let find = |sk: &str| -> Option<&Item> {
        items
            .iter()
            .find(|item| item.str("sk").is_ok_and(|found| found == sk))
    };
    let meta = find(META)
        .map(Meta::from_item)
        .transpose()?
        .ok_or_else(ApiError::unauthorized)?;
    if claims.auth_time < meta.signed_out_at {
        return Err(signed_out());
    }
    if let Some(revoked) = find(&store::revoked_sk(&claims.did))
        && !revoked.expired(now)?
    {
        return Err(feed::device_removed());
    }
    let mut device = find(&store::device_sk(&claims.did))
        .map(StoredDevice::from_item)
        .transpose()?;
    if let Some(device) = &mut device
        && (now >= device.last_seen + LAST_SEEN_EVERY || device.chord_version != chord_version)
    {
        touch(app, &claims, now, chord_version).await;
        device.last_seen = now;
        device.chord_version = chord_version.to_owned();
    }
    Ok(Caller {
        claims,
        meta,
        device,
    })
}

/// The answer to a token from a sign-in that a sign-out everywhere came
/// after.
pub fn signed_out() -> ApiError {
    ApiError::new(
        ErrorCode::SignedOut,
        "The account was signed out everywhere after this sign-in.",
    )
}

/// Writes the device's last seen and the Chord version its request carried.
/// A failure is logged and the request goes on, since both are only shown.
async fn touch(app: &App, claims: &Claims, now: u64, chord_version: &str) {
    let mut expr = Expr::default();
    let pk = expr.name("pk");
    let last_seen = expr.name("last_seen");
    let version = expr.name("chord_version");
    let value = expr.value(store::n(now));
    let reported = expr.value(store::s(chord_version));
    let result = app
        .db
        .update_item()
        .table_name(&app.config.table)
        .set_key(Some(store::key(
            store::pk(&claims.sub),
            store::device_sk(&claims.did),
        )))
        .update_expression(format!("SET {last_seen} = {value}, {version} = {reported}"))
        .condition_expression(format!("attribute_exists({pk})"))
        .set_expression_attribute_names(expr.names())
        .set_expression_attribute_values(expr.values())
        .send()
        .await;
    if let Err(error) = result {
        tracing::warn!(
            error = %aws_sdk_dynamodb::error::DisplayErrorContext(error),
            "last seen and version were not written"
        );
    }
}
