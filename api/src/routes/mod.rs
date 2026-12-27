//! The checks every request passes, in order, and the endpoint it is
//! routed to.

mod account;
mod assets;
mod changes;
mod devices;
mod history;
mod keys;
mod messages;
mod notifications;
mod pairings;
mod phone_pairings;
mod push;
mod records;
mod relay;
mod tickets;
pub(crate) mod transcripts;

use chord_account_wire::{CHORD_VERSION_HEADER, Id};

use crate::App;
use crate::auth::{self, Caller};
use crate::config::{DEPOSIT_REQUEST_BYTES, OPEN_REQUEST_BYTES, REQUEST_BYTES};
use crate::error::{ApiError, Result};
use crate::http::{Client, Request, Response, same_secret};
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

/// What an endpoint needs of its caller.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Needs {
    /// A token of a registered device.
    Device,
    Token,
    /// No token. API Gateway checks none on these routes, and one that comes
    /// with the request is not read.
    Nothing,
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
    UpdateMe,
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
    OpenPhonePairing,
    GetPhonePairing,
    RevealPhonePairing,
    AnswerPhonePairing,
    CancelPhonePairing,
    OfferPhonePairing,
    JoinPhonePairing,
    PollPhonePairing,
    FinishPhonePairing,
    CreateTicket,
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
    PutPushRegistration,
    DeletePushRegistration,
    CreateNotification,
    ListNotifications,
    GetNotification,
    SeeNotification,
    ResolveNotification,
    DepositMessage,
    TakeBackMessage,
    ListMessages,
    ClaimMessage,
    RefuseMessage,
    DownloadPart,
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
            Self::OfferPhonePairing
            | Self::JoinPhonePairing
            | Self::PollPhonePairing
            | Self::FinishPhonePairing
            | Self::CreateTicket
            | Self::DepositMessage
            | Self::TakeBackMessage => Needs::Nothing,
            _ => Needs::Device,
        }
    }

    /// Whether the endpoint refuses a token issued to `client`. A phone is
    /// added by `chord-desktop` alone, so opening a phone pairing is refused
    /// to a client the API does not know too. So are the notification
    /// and message endpoints, each of which names the clients that may call
    /// it.
    fn refuses(self, client: Client) -> bool {
        match client {
            Client::Desktop => self.is_for_phones(),
            Client::Remote => {
                self.is_for_phones()
                    || matches!(
                        self,
                        Self::Reset | Self::DeleteAccount | Self::PutKeys | Self::OpenPhonePairing
                    )
            }
            Client::Phone => matches!(
                self,
                Self::Reset
                    | Self::DeleteAccount
                    | Self::PutKeys
                    | Self::RotateKeys
                    | Self::RegisterDevice
                    | Self::OpenPhonePairing
                    | Self::CreateNotification
                    | Self::ResolveNotification
                    | Self::ClaimMessage
                    | Self::RefuseMessage
                    | Self::DownloadPart
            ),
            Client::Other => {
                self.is_for_phones()
                    || matches!(
                        self,
                        Self::OpenPhonePairing
                            | Self::CreateNotification
                            | Self::SeeNotification
                            | Self::ResolveNotification
                            | Self::ListMessages
                            | Self::ClaimMessage
                            | Self::RefuseMessage
                            | Self::DownloadPart
                    )
            }
        }
    }

    /// Whether only a phone calls the endpoint.
    fn is_for_phones(self) -> bool {
        matches!(
            self,
            Self::PutPushRegistration
                | Self::DeletePushRegistration
                | Self::ListNotifications
                | Self::GetNotification
        )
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
        ("PATCH", ["devices", "me"]) => UpdateMe,
        ("PATCH", ["devices", _]) => UpdateDevice,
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
        ("POST", ["phone-pairings"]) => OpenPhonePairing,
        ("GET", ["phone-pairings", _]) => GetPhonePairing,
        ("POST", ["phone-pairings", _, "reveal"]) => RevealPhonePairing,
        ("POST", ["phone-pairings", _, "answer"]) => AnswerPhonePairing,
        ("POST", ["phone-pairings", _, "cancel"]) => CancelPhonePairing,
        ("GET", ["phone-pairings", _, "offer"]) => OfferPhonePairing,
        ("POST", ["phone-pairings", _, "join"]) => JoinPhonePairing,
        ("POST", ["phone-pairings", _, "poll"]) => PollPhonePairing,
        ("POST", ["phone-pairings", _, "finish"]) => FinishPhonePairing,
        ("POST", ["device-tickets"]) => CreateTicket,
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
        ("PUT", ["push", "registration"]) => PutPushRegistration,
        ("DELETE", ["push", "registration"]) => DeletePushRegistration,
        ("POST", ["notifications"]) => CreateNotification,
        ("GET", ["notifications"]) => ListNotifications,
        ("GET", ["notifications", _]) => GetNotification,
        ("POST", ["notifications", _, "seen"]) => SeeNotification,
        ("POST", ["notifications", _, "resolve"]) => ResolveNotification,
        ("POST", ["messages"]) => DepositMessage,
        ("GET", ["messages"]) => ListMessages,
        ("POST", ["messages", _, "take-back"]) => TakeBackMessage,
        ("POST", ["messages", _, "claim"]) => ClaimMessage,
        ("POST", ["messages", _, "refuse"]) => RefuseMessage,
        ("GET", ["messages", _, "parts", _]) => DownloadPart,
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
    if endpoint.needs() == Needs::Nothing {
        return answer_open(app, request, endpoint, &segments).await;
    }
    let caller = auth::authenticate(app, request.claims()?).await?;
    if endpoint.refuses(caller.claims.client) {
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
        GetAccount => account::get(&context).await,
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
        UpdateMe => devices::update(&context, context.caller.device_id()).await,
        UpdateDevice => devices::update(&context, parse_id(path[1])?).await,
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
        OpenPhonePairing => phone_pairings::open(&context).await,
        GetPhonePairing => phone_pairings::get(&context, parse_id(path[1])?).await,
        RevealPhonePairing => phone_pairings::reveal(&context, parse_id(path[1])?).await,
        AnswerPhonePairing => phone_pairings::answer(&context, parse_id(path[1])?).await,
        CancelPhonePairing => phone_pairings::cancel(&context, parse_id(path[1])?).await,
        OfferPhonePairing | JoinPhonePairing | PollPhonePairing | FinishPhonePairing
        | CreateTicket | DepositMessage | TakeBackMessage => {
            Err(ApiError::internal("a route without a token took one"))
        }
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
        GetRelay => relay::get(&context).await,
        PutPushRegistration => push::register(&context).await,
        DeletePushRegistration => push::unregister(&context).await,
        CreateNotification => notifications::create(&context).await,
        ListNotifications => notifications::list(&context).await,
        GetNotification => notifications::get(&context, parse_id(path[1])?).await,
        SeeNotification => notifications::see(&context, parse_id(path[1])?).await,
        ResolveNotification => notifications::resolve(&context, parse_id(path[1])?).await,
        ListMessages => messages::list(&context).await,
        ClaimMessage => messages::claim(&context, parse_id(path[1])?).await,
        RefuseMessage => messages::refuse(&context, parse_id(path[1])?).await,
        DownloadPart => messages::part(&context, parse_id(path[1])?, path[3]).await,
    }
}

/// Answers a request on a route that takes no token.
async fn answer_open(
    app: &App,
    request: &Request,
    endpoint: Endpoint,
    path: &[&str],
) -> Result<Response> {
    let most = match endpoint {
        Endpoint::DepositMessage => DEPOSIT_REQUEST_BYTES,
        _ => OPEN_REQUEST_BYTES,
    };
    if request.body.len() > most {
        return Err(ApiError::too_large(format!(
            "The request body is over {} KiB.",
            most >> 10
        )));
    }
    match endpoint {
        Endpoint::OfferPhonePairing => phone_pairings::offer(app, parse_id(path[1])?).await,
        Endpoint::JoinPhonePairing => phone_pairings::join(app, request, parse_id(path[1])?).await,
        Endpoint::PollPhonePairing => phone_pairings::poll(app, request, parse_id(path[1])?).await,
        Endpoint::FinishPhonePairing => {
            phone_pairings::finish(app, request, parse_id(path[1])?).await
        }
        Endpoint::CreateTicket => tickets::create(app, request).await,
        Endpoint::DepositMessage => messages::deposit(app, request).await,
        Endpoint::TakeBackMessage => messages::take_back(app, request, parse_id(path[1])?).await,
        _ => Err(ApiError::unauthorized()),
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
        assert_eq!(route("PATCH", &["devices", "me"]), Some(Endpoint::UpdateMe));
        assert_eq!(
            route("PATCH", &["devices", "AAAAAAAAAAAAAAAAAAAAAA"]),
            Some(Endpoint::UpdateDevice)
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
        assert_eq!(
            route("POST", &["notifications", "n", "seen"]),
            Some(Endpoint::SeeNotification)
        );
        assert_eq!(route("GET", &["push", "registration"]), None);
        assert_eq!(
            route("POST", &["messages", "m", "take-back"]),
            Some(Endpoint::TakeBackMessage)
        );
        assert_eq!(route("GET", &["messages", "m"]), None);
        assert_eq!(route("PUT", &["messages", "m", "parts", "0"]), None);
        assert_eq!(route("POST", &["notifications", "n", "claim"]), None);
        assert_eq!(
            route("GET", &["phone-pairings", "p", "offer"]),
            Some(Endpoint::OfferPhonePairing)
        );
        assert_eq!(route("POST", &["phone-pairings", "p", "offer"]), None);
        assert_eq!(route("GET", &["phone-pairings"]), None);
        assert_eq!(route("GET", &["device-tickets"]), None);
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
            Endpoint::UpdateMe,
            Endpoint::UpdateDevice,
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
            Endpoint::OpenPhonePairing,
            Endpoint::GetPhonePairing,
            Endpoint::RevealPhonePairing,
            Endpoint::AnswerPhonePairing,
            Endpoint::CancelPhonePairing,
            Endpoint::PutPushRegistration,
            Endpoint::DeletePushRegistration,
            Endpoint::CreateNotification,
            Endpoint::ListNotifications,
            Endpoint::GetNotification,
            Endpoint::SeeNotification,
            Endpoint::ResolveNotification,
            Endpoint::ListMessages,
            Endpoint::ClaimMessage,
            Endpoint::RefuseMessage,
            Endpoint::DownloadPart,
        ] {
            assert_eq!(endpoint.needs(), Needs::Device, "{endpoint:?}");
        }
        for endpoint in [
            Endpoint::OfferPhonePairing,
            Endpoint::JoinPhonePairing,
            Endpoint::PollPhonePairing,
            Endpoint::FinishPhonePairing,
            Endpoint::CreateTicket,
            Endpoint::DepositMessage,
            Endpoint::TakeBackMessage,
        ] {
            assert_eq!(endpoint.needs(), Needs::Nothing, "{endpoint:?}");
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
