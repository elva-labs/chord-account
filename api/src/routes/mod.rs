//! The checks every request passes, in order, and the endpoint it is
//! routed to.

mod account;
mod assets;
mod changes;
mod devices;
mod history;
mod keys;
mod pairings;
mod records;
mod relay;
pub(crate) mod transcripts;

use chord_account_wire::{CHORD_VERSION_HEADER, Id};

use crate::App;
use crate::auth::{self, Caller};
use crate::config::REQUEST_BYTES;
use crate::error::{ApiError, Result};
use crate::http::{Request, Response, same_secret};
use crate::version;

/// What a request gives every endpoint beyond its body.
pub struct Context<'a> {
    pub app: &'a App,
    pub request: &'a Request,
    pub caller: Caller,
    /// The `Chord-Version` the request carries.
    pub chord_version: String,
}

impl Context<'_> {
    pub fn now(&self) -> u64 {
        self.app.clock.now()
    }

    pub fn account(&self) -> Id {
        self.caller.account()
    }
}

/// The most bytes of a device's label, an envelope of 64 bytes of padded
/// name.
pub const LABEL_BYTES: usize = 1024;
/// The most bytes of a Chord version in a body.
pub const VERSION_BYTES: usize = 64;
/// The most bytes of a SPAKE2 message, which is 33.
pub const SPAKE_BYTES: usize = 64;

/// Refuses a field of `len` bytes that may hold `max`.
pub fn check_size(what: &str, len: usize, max: usize) -> Result<()> {
    if len > max {
        return Err(ApiError::too_large(format!("{what} is over {max} bytes.")));
    }
    Ok(())
}

/// Whether an endpoint needs the caller's device to be registered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Needs {
    Device,
    Token,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Endpoint {
    GetAccount,
    PutSettings,
    SignOutEverywhere,
    Reset,
    DeleteAccount,
    GetKeys,
    PutKeys,
    RotateKeys,
    SealedKey,
    ListDevices,
    ListRemovals,
    RegisterDevice,
    UpdateDevice,
    RemoveMe,
    RemoveDevice,
    ListRecords,
    GetRecord,
    PutRecord,
    ListHistory,
    GetHistory,
    Changes,
    StartPairing,
    ListPairings,
    GetPairing,
    AnswerPairing,
    DeclinePairing,
    FinishPairing,
    ListTranscripts,
    GetTranscript,
    DeleteTranscript,
    EvictTranscripts,
    BeginSegment,
    CommitSegment,
    GetSegment,
    ListAssets,
    BeginAsset,
    CommitAsset,
    GetAsset,
    DeleteAsset,
    GetRelay,
}

impl Endpoint {
    fn needs(self) -> Needs {
        match self {
            Self::GetAccount
            | Self::Reset
            | Self::GetKeys
            | Self::PutKeys
            | Self::RegisterDevice
            | Self::StartPairing
            | Self::GetPairing
            | Self::FinishPairing => Needs::Token,
            _ => Needs::Device,
        }
    }

    /// Whether the endpoint takes a token issued to `chord-remote`, which
    /// neither resets nor deletes the account, nor makes its keys.
    fn takes_remote(self) -> bool {
        !matches!(self, Self::Reset | Self::DeleteAccount | Self::PutKeys)
    }
}

/// The endpoint for a method and the path's segments after `/v1/`.
fn route(method: &str, segments: &[&str]) -> Option<Endpoint> {
    use Endpoint::*;
    Some(match (method, segments) {
        ("GET", ["account"]) => GetAccount,
        ("DELETE", ["account"]) => DeleteAccount,
        ("PUT", ["account", "settings"]) => PutSettings,
        ("POST", ["account", "sign-out-everywhere"]) => SignOutEverywhere,
        ("POST", ["account", "reset"]) => Reset,
        ("GET", ["account", "keys"]) => GetKeys,
        ("PUT", ["account", "keys"]) => PutKeys,
        ("POST", ["account", "keys", "rotate"]) => RotateKeys,
        ("GET", ["devices"]) => ListDevices,
        ("GET", ["devices", "removals"]) => ListRemovals,
        ("POST", ["devices"]) => RegisterDevice,
        ("PATCH", ["devices", "me"]) => UpdateDevice,
        ("DELETE", ["devices", "me"]) => RemoveMe,
        ("GET", ["devices", "me", "sealed-key"]) => SealedKey,
        ("DELETE", ["devices", _]) => RemoveDevice,
        ("GET", ["records"]) => ListRecords,
        ("GET", ["records", _, _]) => GetRecord,
        ("PUT", ["records", _, _]) => PutRecord,
        ("GET", ["history"]) => ListHistory,
        ("GET", ["history", _, _, _]) => GetHistory,
        ("GET", ["changes"]) => Changes,
        ("POST", ["pairings"]) => StartPairing,
        ("GET", ["pairings"]) => ListPairings,
        ("GET", ["pairings", _]) => GetPairing,
        ("POST", ["pairings", _, "answer"]) => AnswerPairing,
        ("POST", ["pairings", _, "decline"]) => DeclinePairing,
        ("POST", ["pairings", _, "finish"]) => FinishPairing,
        ("GET", ["transcripts"]) => ListTranscripts,
        ("POST", ["transcripts", "evict"]) => EvictTranscripts,
        ("GET", ["transcripts", _]) => GetTranscript,
        ("DELETE", ["transcripts", _]) => DeleteTranscript,
        ("POST", ["transcripts", _, "segments"]) => BeginSegment,
        ("POST", ["transcripts", _, "segments", _, "commit"]) => CommitSegment,
        ("GET", ["transcripts", _, "segments", _]) => GetSegment,
        ("GET", ["assets"]) => ListAssets,
        ("POST", ["assets"]) => BeginAsset,
        ("POST", ["assets", _, "commit"]) => CommitAsset,
        ("GET", ["assets", _]) => GetAsset,
        ("DELETE", ["assets", _]) => DeleteAsset,
        ("GET", ["relay"]) => GetRelay,
        _ => return None,
    })
}

/// Answers a request, every refusal included.
pub async fn serve(app: &App, request: &Request) -> Response {
    match answer(app, request).await {
        Ok(response) => response,
        Err(error) => Response::error(&error),
    }
}

async fn answer(app: &App, request: &Request) -> Result<Response> {
    let secret = request.header("x-chord-origin-secret").unwrap_or_default();
    if !same_secret(secret, &app.config.origin_secret) {
        return Err(ApiError::unauthorized());
    }
    let chord_version = request
        .header(&CHORD_VERSION_HEADER.to_ascii_lowercase())
        .filter(|value| version::parse(value).is_some())
        .ok_or_else(|| {
            ApiError::bad_request(format!(
                "{CHORD_VERSION_HEADER} is missing or is not a version."
            ))
        })?
        .to_owned();
    if !version::at_least(&chord_version, &app.config.min_version) {
        return Err(ApiError::upgrade_required(&app.config.min_version));
    }
    if request.body.len() > REQUEST_BYTES {
        return Err(ApiError::too_large("The request body is over 1 MiB."));
    }
    let segments = request
        .path
        .strip_prefix("/v1/")
        .map(|rest| rest.trim_end_matches('/').split('/').collect::<Vec<_>>())
        .unwrap_or_default();
    let endpoint = route(&request.method, &segments)
        .ok_or_else(|| ApiError::not_found("There is no such endpoint."))?;
    let caller = auth::authenticate(app, request.claims()?).await?;
    if caller.claims.remote && !endpoint.takes_remote() {
        return Err(ApiError::client_not_allowed());
    }
    if endpoint.needs() == Needs::Device {
        caller.device()?;
    }
    let context = Context {
        app,
        request,
        caller,
        chord_version,
    };
    let path = &segments[..];
    use Endpoint::*;
    match endpoint {
        GetAccount => account::get(&context),
        PutSettings => account::put_settings(&context).await,
        SignOutEverywhere => account::sign_out_everywhere(&context).await,
        Reset => account::reset(&context).await,
        DeleteAccount => account::delete(&context).await,
        GetKeys => keys::get(&context).await,
        PutKeys => keys::create(&context).await,
        RotateKeys => keys::rotate(&context).await,
        SealedKey => keys::sealed_key(&context),
        ListDevices => devices::list(&context).await,
        ListRemovals => devices::list_removals(&context).await,
        RegisterDevice => devices::register(&context).await,
        UpdateDevice => devices::update_me(&context).await,
        RemoveMe => devices::remove(&context, context.caller.device_id()).await,
        RemoveDevice => devices::remove(&context, parse_id(path[1])?).await,
        ListRecords => records::list(&context).await,
        GetRecord => records::get(&context, path[1], path[2]).await,
        PutRecord => records::put(&context, path[1], path[2]).await,
        ListHistory => history::list(&context).await,
        GetHistory => history::get(&context, path[1], path[2], path[3]).await,
        Changes => changes::get(&context).await,
        StartPairing => pairings::start(&context).await,
        ListPairings => pairings::list(&context).await,
        GetPairing => pairings::get(&context, parse_id(path[1])?).await,
        AnswerPairing => pairings::answer(&context, parse_id(path[1])?).await,
        DeclinePairing => pairings::decline(&context, parse_id(path[1])?).await,
        FinishPairing => pairings::finish(&context, parse_id(path[1])?).await,
        ListTranscripts => transcripts::list(&context).await,
        GetTranscript => transcripts::get(&context, parse_id(path[1])?).await,
        DeleteTranscript => transcripts::delete(&context, parse_id(path[1])?).await,
        EvictTranscripts => transcripts::evict(&context).await,
        BeginSegment => transcripts::begin(&context, parse_id(path[1])?).await,
        CommitSegment => {
            transcripts::commit(&context, parse_id(path[1])?, parse_number(path[3])?).await
        }
        GetSegment => {
            transcripts::get_segment(&context, parse_id(path[1])?, parse_number(path[3])?).await
        }
        ListAssets => assets::list(&context).await,
        BeginAsset => assets::begin(&context).await,
        CommitAsset => assets::commit(&context, parse_id(path[1])?).await,
        GetAsset => assets::get(&context, parse_id(path[1])?).await,
        DeleteAsset => assets::delete(&context, parse_id(path[1])?).await,
        GetRelay => relay::get(&context),
    }
}

/// An id in the path. One that does not parse names nothing.
fn parse_id(segment: &str) -> Result<Id> {
    segment
        .parse()
        .map_err(|_| ApiError::not_found("There is no such item."))
}

/// A segment's number in the path. One that does not parse names nothing.
fn parse_number(segment: &str) -> Result<u32> {
    segment
        .parse()
        .map_err(|_| ApiError::not_found("There is no such item."))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paths_route_to_their_endpoints() {
        assert_eq!(route("GET", &["account"]), Some(Endpoint::GetAccount));
        assert_eq!(
            route("GET", &["devices", "me", "sealed-key"]),
            Some(Endpoint::SealedKey)
        );
        assert_eq!(
            route("DELETE", &["devices", "me"]),
            Some(Endpoint::RemoveMe)
        );
        assert_eq!(
            route("DELETE", &["devices", "AAAAAAAAAAAAAAAAAAAAAA"]),
            Some(Endpoint::RemoveDevice)
        );
        assert_eq!(
            route("POST", &["transcripts", "s", "segments"]),
            Some(Endpoint::BeginSegment)
        );
        assert_eq!(
            route("POST", &["transcripts", "evict"]),
            Some(Endpoint::EvictTranscripts)
        );
        assert_eq!(
            route("POST", &["transcripts", "s", "segments", "3", "commit"]),
            Some(Endpoint::CommitSegment)
        );
        assert_eq!(
            route("POST", &["assets", "a", "commit"]),
            Some(Endpoint::CommitAsset)
        );
        assert_eq!(
            route("GET", &["devices", "removals"]),
            Some(Endpoint::ListRemovals)
        );
        assert_eq!(route("GET", &["relay"]), Some(Endpoint::GetRelay));
        assert_eq!(route("PUT", &["assets", "a"]), None);
        assert_eq!(route("PATCH", &["account"]), None);
        assert_eq!(route("GET", &["records", "note"]), None);
        assert_eq!(route("DELETE", &["records", "note", "x"]), None);
    }

    #[test]
    fn endpoints_need_a_device_as_the_design_lists() {
        for endpoint in [
            Endpoint::GetAccount,
            Endpoint::Reset,
            Endpoint::GetKeys,
            Endpoint::PutKeys,
            Endpoint::RegisterDevice,
            Endpoint::StartPairing,
            Endpoint::GetPairing,
            Endpoint::FinishPairing,
        ] {
            assert_eq!(endpoint.needs(), Needs::Token, "{endpoint:?}");
        }
        for endpoint in [
            Endpoint::DeleteAccount,
            Endpoint::RotateKeys,
            Endpoint::ListRemovals,
            Endpoint::ListRecords,
            Endpoint::Changes,
            Endpoint::AnswerPairing,
            Endpoint::ListTranscripts,
            Endpoint::BeginSegment,
            Endpoint::CommitSegment,
            Endpoint::EvictTranscripts,
            Endpoint::BeginAsset,
            Endpoint::DeleteAsset,
            Endpoint::GetRelay,
        ] {
            assert_eq!(endpoint.needs(), Needs::Device, "{endpoint:?}");
        }
    }

    #[test]
    fn a_segment_number_that_does_not_parse_names_nothing() {
        assert_eq!(parse_number("12").unwrap(), 12);
        for segment in ["", "-1", "1.5", "x", "4294967296"] {
            assert_eq!(
                parse_number(segment).unwrap_err().status(),
                404,
                "{segment}"
            );
        }
    }
}
