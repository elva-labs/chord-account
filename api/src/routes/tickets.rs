//! Device tickets: a phone proves its device signing key and gets a ticket
//! the issuer takes once for an access token.

use chord_account_wire::{DeviceTicket, ErrorCode, Fixed, RequestDeviceTicket, Sha256};
use sha2::Digest;

use crate::App;
use crate::error::{ApiError, Result};
use crate::feed::{self, Cancelled};
use crate::http::{Request, Response};
use crate::signing;
use crate::store::{self, Attrs, Expr, META, StoredDevice, TICKET_TTL};

/// How far a request's time may be from the API's.
const CLOCK_SKEW: u64 = 120;

const ATTEMPTS: u32 = 8;

pub async fn create(app: &App, request: &Request) -> Result<Response> {
    let request: RequestDeviceTicket = request.json()?;
    let pk = store::pk(&request.account_id);
    let device_key = store::key(&pk, store::device_sk(&request.device_id));
    let revoked_sk = store::revoked_sk(&request.device_id);
    for attempt in 1..=ATTEMPTS {
        let now = app.clock.now();
        let items = store::batch_get(
            app,
            vec![
                store::key(&pk, META),
                device_key.clone(),
                store::key(&pk, &revoked_sk),
            ],
        )
        .await?;
        let mut account = false;
        let mut device = None;
        for item in &items {
            let sk = item.str("sk")?;
            if sk == META {
                account = true;
            } else if sk != revoked_sk {
                device = Some(item);
            } else if !item.expired(now)? {
                return Err(feed::device_removed());
            }
        }
        // A deleted account's devices keep their items until the sweep
        // removes them.
        if !account {
            return Err(feed::device_removed());
        }
        // A device that is gone, removed or not a phone is answered the same.
        let item = device.ok_or_else(feed::device_removed)?;
        let device = StoredDevice::from_item(item)?;
        if !store::is_phone(device.platform) {
            return Err(feed::device_removed());
        }
        if !signing::verifies(&device.dsk, &request.signing_bytes(), &request.signature) {
            return Err(ApiError::new(
                ErrorCode::Unauthorized,
                "The request is not signed by the device.",
            ));
        }
        if request.time.abs_diff(now) > CLOCK_SKEW {
            return Err(ApiError::clock_skew(now));
        }
        if item
            .opt_num("ticket_time")?
            .is_some_and(|last| request.time <= last)
        {
            return Err(ApiError::new(
                ErrorCode::TimeReused,
                "The time is not later than the last one taken from this device.",
            ));
        }
        if let Some(ticket) = draw(app, &request, now).await? {
            return Response::ok(&ticket);
        }
        store::backoff(attempt).await?;
    }
    Err(ApiError::internal(
        "a device kept changing while its ticket was written",
    ))
}

/// Draws a ticket and keeps it in one transaction with the request's time.
/// `None` when the device was removed, or a later time was taken from it,
/// since it was read.
async fn draw(app: &App, request: &RequestDeviceTicket, now: u64) -> Result<Option<DeviceTicket>> {
    let mut ticket = [0; 32];
    getrandom::fill(&mut ticket).map_err(ApiError::internal)?;
    let digest: [u8; 32] = sha2::Sha256::digest(ticket).into();
    let hash: Sha256 = Fixed::from(digest);

    let mut expr = Expr::default();
    let pk = expr.name("pk");
    let ticket_time = expr.name("ticket_time");
    let time = expr.value(store::n(request.time));
    let items = vec![
        feed::update_if(
            app,
            store::key(
                store::pk(&request.account_id),
                store::device_sk(&request.device_id),
            ),
            format!("SET {ticket_time} = {time}"),
            format!(
                "attribute_exists({pk}) AND (attribute_not_exists({ticket_time}) OR {ticket_time} < {time})"
            ),
            expr,
        )?,
        feed::put(
            app,
            store::ticket_item(&hash, &request.account_id, &request.device_id, now),
        )?,
    ];
    let result = app
        .db
        .transact_write_items()
        .set_transact_items(Some(items))
        .send()
        .await;
    match result {
        Ok(_) => Ok(Some(DeviceTicket {
            ticket: Fixed::from(ticket),
            expires: now + TICKET_TTL,
        })),
        Err(error) => match feed::cancelled(&error) {
            Cancelled::Race => Ok(None),
            Cancelled::Condition(_) | Cancelled::Other => Err(error.into()),
        },
    }
}
