use std::fmt;

use serde::{Deserialize, Serialize};

use crate::{Bytes, Id};

/// The bytes of every notification's envelope, no more and no fewer.
pub const NOTIFICATION_ENVELOPE_BYTES: usize = 4096;

/// The bytes of the padded plaintext in that envelope: the JSON of a
/// [`NotificationContent`], a byte `0x80`, and zero bytes.
pub const NOTIFICATION_PADDED_BYTES: usize = 4051;

/// How long the API keeps an event, in seconds.
pub const NOTIFICATION_SECONDS: u64 = 24 * 60 * 60;

/// The [`NotificationContent::version`] this crate describes.
pub const NOTIFICATION_CONTENT_VERSION: u32 = 1;

/// The most events in a [`NotificationPage`].
pub const NOTIFICATION_PAGE_EVENTS: usize = 200;

/// The most bytes of a session's token or a request's id in a
/// [`NotificationContent`].
pub const NOTIFICATION_TOKEN_BYTES: usize = 256;

/// The most bytes of a [`NotificationContent::title`].
pub const NOTIFICATION_TITLE_BYTES: usize = 256;

/// The most bytes of a [`NotificationContent::text`].
pub const NOTIFICATION_TEXT_BYTES: usize = 640;

/// The most bytes of a [`PushRegistration::address`].
pub const PUSH_ADDRESS_BYTES: usize = 1024;

/// The [`PushRegistration::address_version`] of an FCM registration token.
pub const FCM_REGISTRATION_TOKEN: u32 = 1;

/// The [`PushRegistration::address_version`] reserved for a Firebase
/// installation id. No sender takes it.
pub const FCM_INSTALLATION_ID: u32 = 2;

/// The [`PushRegistration::address_version`] of an APNs device token.
pub const APNS_DEVICE_TOKEN: u32 = 1;

/// What the service has of notifications, in [`crate::Account`]. A service
/// from before notifications sends none, and a Chord then creates no events
/// and registers no phone.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NotificationsCapability {
    pub state: NotificationsState,
    /// What the service sends to.
    #[serde(default)]
    pub senders: Vec<PushSender>,
}

impl NotificationsCapability {
    /// Whether a host may create events and a phone may register. A paused
    /// service takes both, and sends nothing until it is on again.
    pub fn is_available(&self) -> bool {
        matches!(
            self.state,
            NotificationsState::On | NotificationsState::Paused
        )
    }

    /// Whether the service takes `registration`. APNs needs the token's
    /// own environment and a device token written as hexadecimal bytes.
    pub fn takes(&self, registration: &PushRegistration) -> bool {
        self.is_available()
            && registration.matches_provider()
            && self.senders.iter().any(|sender| {
                sender.provider == registration.provider
                    && sender.environment == registration.environment
                    && sender
                        .address_versions
                        .contains(&registration.address_version)
            })
    }
}

/// Whether the service has notifications. A Chord reads a state it does not
/// know as [`NotificationsState::Off`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NotificationsState {
    On,
    /// Events are taken and read, and no phone is woken.
    Paused,
    /// Notifications are not on for the account.
    Off,
    #[serde(other)]
    Unknown,
}

/// One push service, and environment of it, that the service sends to.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PushSender {
    pub provider: PushProvider,
    pub environment: PushEnvironment,
    /// The forms of address it takes.
    #[serde(default)]
    pub address_versions: Vec<u32>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PushProvider {
    /// Firebase Cloud Messaging.
    Fcm,
    /// Apple Push Notification service.
    Apns,
    #[serde(other)]
    Unknown,
}

/// The push environment the app registered with. For APNs the signed
/// app's `aps-environment` entitlement determines this independently of
/// the account service's stage.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PushEnvironment {
    /// The development Firebase project.
    Dev,
    /// The APNs development environment.
    Sandbox,
    /// The production Firebase project or APNs production environment.
    Production,
    #[serde(other)]
    Unknown,
}

/// `PUT /v1/push/registration`, made by a phone for itself. It replaces the
/// registration the phone had.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PushRegistration {
    pub provider: PushProvider,
    pub environment: PushEnvironment,
    /// What the address is for this provider, such as
    /// [`FCM_REGISTRATION_TOKEN`] or [`APNS_DEVICE_TOKEN`].
    pub address_version: u32,
    /// The opaque FCM address or the APNs device token as two hexadecimal
    /// digits per byte, at most [`PUSH_ADDRESS_BYTES`] in either case.
    pub address: String,
}

impl PushRegistration {
    fn matches_provider(&self) -> bool {
        use PushEnvironment::{Dev, Production, Sandbox};

        match (self.provider, self.environment) {
            (PushProvider::Fcm, Dev | Production) => true,
            (PushProvider::Apns, Sandbox | Production) => {
                self.address_version == APNS_DEVICE_TOKEN
                    && !self.address.is_empty()
                    && self.address.len() <= PUSH_ADDRESS_BYTES
                    && self.address.len().is_multiple_of(2)
                    && self.address.bytes().all(|b| b.is_ascii_hexdigit())
            }
            _ => false,
        }
    }
}

/// The address is where the phone is reached, so it is not printed.
impl fmt::Debug for PushRegistration {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Self {
            provider,
            environment,
            address_version,
            address: _,
        } = self;
        f.debug_struct("PushRegistration")
            .field("provider", provider)
            .field("environment", environment)
            .field("address_version", address_version)
            .field("address", &"..")
            .finish()
    }
}

/// The answer to `PUT /v1/push/registration`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PushRegistered {
    pub registered: u64,
    /// When the phone registers again at the latest, though its address has
    /// not changed.
    pub refresh_by: u64,
}

/// `POST /v1/notifications`, made by the machine that runs the session. The
/// API takes the machine from the token and the times from its own clock. A
/// machine that has no answer sends the same bytes again, since an envelope
/// sealed again is another one, which the API refuses under the same id.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreateNotification {
    /// The event's id. A request sent again under it makes no second event.
    pub id: Id,
    /// A padded [`NotificationContent`] as an envelope under the epoch key,
    /// exactly [`NOTIFICATION_ENVELOPE_BYTES`].
    pub sealed: Bytes,
}

/// An event as the API holds it: the answer to creating one, to
/// `GET /v1/notifications/<id>`, and an entry of the listing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Notification {
    pub id: Id,
    /// The device that created it, which the envelope is bound to.
    pub host: Id,
    pub state: NotificationState,
    /// When the API took it, and when it removes it.
    pub created: u64,
    pub expires: u64,
    /// The envelope. Present to a phone while the event is waiting, and
    /// absent from the answer to creating it. An event whose id was resolved
    /// before it was created never has one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sealed: Option<Bytes>,
}

/// Where an event stands. It only moves down this list, and a phone shows
/// nothing for an event in a state it does not know.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NotificationState {
    /// Nobody has seen it.
    Waiting,
    /// The person has seen it on one of the account's devices.
    Seen,
    /// Nothing waits for the person any more.
    Resolved,
    #[serde(other)]
    Unknown,
}

/// `GET /v1/notifications?after=<event id>`: at most
/// [`NOTIFICATION_PAGE_EVENTS`] events, in the order of their ids as text.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NotificationPage {
    #[serde(default)]
    pub notifications: Vec<Notification>,
    /// The `after` of the next page, which is the id of this page's last
    /// event. Absent on the last page.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next: Option<Id>,
}

/// The part of a [`NotificationContent`] that is the same in every version.
/// A reader reads it first, and reads the rest only of a version it knows.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct NotificationContentVersion {
    pub version: u32,
}

/// What an event is about, sealed in its envelope: the plaintext's JSON,
/// before padding. The API never sees it.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NotificationContent {
    /// [`NOTIFICATION_CONTENT_VERSION`]. It goes up only when a reader of
    /// the version before would misread the content.
    pub version: u32,
    pub kind: NotificationKind,
    /// The device that runs the session.
    pub host: Id,
    /// The id of the project's record.
    pub project: String,
    /// The session's token, at most [`NOTIFICATION_TOKEN_BYTES`].
    pub session: String,
    /// The token of the session in which the person answers, when it is
    /// another one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub conversation: Option<String>,
    /// For [`NotificationKind::Finished`], the time of the turn that ended by
    /// the host's clock, in milliseconds. Absent for a question or a
    /// permission, whose turn has not ended: what was seen of a session's
    /// turns says nothing of its requests.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub turn: Option<u64>,
    /// The request's id on the host, for a question or a permission, at most
    /// [`NOTIFICATION_TOKEN_BYTES`]. Absent for a finished turn.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request: Option<String>,
    /// The session's title, at most [`NOTIFICATION_TITLE_BYTES`], and empty
    /// for a session without one.
    pub title: String,
    /// What the session waits for in one line, at most
    /// [`NOTIFICATION_TEXT_BYTES`]. Absent when there is none, or when no
    /// phone that wants the event wants the line.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
    /// When the host created the event, and when it is no longer shown.
    pub created: u64,
    pub expires: u64,
}

/// The content names a session and can quote a command, so only what says
/// nothing of it is printed.
impl fmt::Debug for NotificationContent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NotificationContent")
            .field("version", &self.version)
            .field("created", &self.created)
            .field("expires", &self.expires)
            .finish_non_exhaustive()
    }
}

/// Why a session waits for the person. A phone shows the generic
/// notification for a kind it does not know.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NotificationKind {
    Question,
    Permission,
    /// A turn the person started or answered has ended.
    Finished,
    #[serde(other)]
    Unknown,
}
