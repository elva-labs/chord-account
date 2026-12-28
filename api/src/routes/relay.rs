//! Where and how a device connects to the relay, and whether it may.

use chord_account_wire::{
    ErrorCode, MAX_BYTES_PER_SECOND, MAX_FRAME_BYTES, MAX_PUBLISHES_PER_SECOND, RELAY_PORT,
    RelayConfig, RelayState, TOPIC_PREFIX, WEBSOCKET_PATH,
};

use super::Context;
use crate::admission;
use crate::error::{ApiError, Result};
use crate::http::Response;
use crate::version;

pub async fn get(ctx: &Context<'_>) -> Result<Response> {
    let settings = &ctx.app.config.relay;
    let state = if !settings.on_for(&ctx.account()) {
        RelayState::Off
    } else if ctx.caller.meta.relay_blocked {
        RelayState::Blocked
    } else if !version::at_least(&ctx.chord_version, &settings.min_version) {
        RelayState::UpgradeRequired
    } else {
        RelayState::On
    };
    let host = if state == RelayState::On {
        let (_, host) = admission::destination(ctx.app, &ctx.account())
            .await
            .map_err(|error| ApiError::internal(error.reason()))?;
        host
    } else {
        &settings.host
    };
    let ticket = match &ctx.app.tickets {
        Some(tickets) if state == RelayState::On => {
            let ticket = tickets.issue(&ctx.caller.claims, ctx.now()).await;
            if ticket.is_none() && tickets.required {
                let mut error = ApiError::new(
                    ErrorCode::RelayUnavailable,
                    "A relay ticket is temporarily unavailable. Retry relay discovery.",
                );
                error.body.retry_after = Some(crate::relay_secret::RETRY_SECONDS);
                return Err(error);
            }
            if ticket.is_none() {
                tracing::warn!("chord_relay_ticket_fallback");
            }
            ticket
        }
        _ => None,
    };
    Response::ok(&RelayConfig {
        ticket,
        state,
        host: host.to_owned(),
        port: RELAY_PORT,
        websocket_path: WEBSOCKET_PATH.to_owned(),
        authorizer: settings.authorizer.clone(),
        topic_prefix: TOPIC_PREFIX.to_owned(),
        max_publishes_per_second: MAX_PUBLISHES_PER_SECOND,
        max_bytes_per_second: MAX_BYTES_PER_SECOND,
        max_frame_bytes: u32::try_from(MAX_FRAME_BYTES).map_err(ApiError::internal)?,
        min_chord_version: settings.min_version.clone(),
    })
}
