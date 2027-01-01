//! The requests, responses and records Chord and the account's sync API
//! exchange. Both sides use these types, so their serialized form is the
//! contract between them and is pinned by the tests.
//!
//! Every field added to a type is optional or has a default, and unknown
//! fields are ignored, so an older Chord and a newer API still talk. Enums
//! read a value they do not know as their `Unknown` variant, except
//! [`PermissionChoice`], where one makes the content it is in unreadable.
//!
//! Version 0.2.0 is the one exception, made before the account's 1.0 launch
//! while it had no users: it changed pinned forms and added required fields
//! under `/v1`, and an older Chord is refused by the API's minimum Chord
//! version. From the launch on, the rule above holds without exception.

mod account;
mod bytes;
mod changes;
mod devices;
mod error;
mod hybrid;
mod keys;
mod messages;
mod notifications;
mod pairings;
mod phone_pairings;
mod records;
mod relay;
mod removals;
mod sessions;
mod signing;
mod tickets;
mod transcripts;

pub use account::{Account, AccountSettings, Limits, Usage};
pub use bytes::{Bytes, Fixed, Id, Key, ParseFixedError, Signature};
pub use changes::{Change, Changes};
pub use devices::{Device, DeviceCertificate, DeviceList, Platform, RegisterDevice, UpdateDevice};
pub use error::{ErrorBody, ErrorCode};
pub use hybrid::{
    Encapsulated, ExchangeKey, HybridSignature, MlDsa65PublicKey, MlDsa65Signature,
    SigningPublicKey,
};
pub use keys::{
    AccountKeys, CreateKeys, Keyring, OlderKey, RotateKeys, RotationDeviceProof, RotationStatement,
    SealedAccountKey, SealedKeyFor,
};
pub use messages::{
    AnswerGiven, ClaimMessage, DepositMessage, MESSAGE_BYTES, MESSAGE_CONTENT_VERSION,
    MESSAGE_ENVELOPE_BYTES, MESSAGE_IDS, MESSAGE_IMAGES_VERSION, MESSAGE_PAGE_MESSAGES,
    MESSAGE_PART_BYTES, MESSAGE_PART_CONTENT_BYTES, MESSAGE_PARTS, MESSAGE_RECORD_SECONDS,
    MESSAGE_SECONDS, Message, MessageAnswer, MessageContent, MessageContentVersion, MessageImage,
    MessageKind, MessagePage, MessageState, MessagesCapability, MessagesState, PartUpload,
    PermissionChoice, REFUSAL_ENVELOPE_BYTES, REFUSAL_PADDED_BYTES, RefusalContent, RefusalReason,
    RefuseMessage, TakeBackMessage,
};
pub use notifications::{
    APNS_DEVICE_TOKEN, CreateNotification, FCM_INSTALLATION_ID, FCM_REGISTRATION_TOKEN,
    NOTIFICATION_CONTENT_VERSION, NOTIFICATION_ENVELOPE_BYTES, NOTIFICATION_PADDED_BYTES,
    NOTIFICATION_PAGE_EVENTS, NOTIFICATION_SECONDS, NOTIFICATION_TEXT_BYTES,
    NOTIFICATION_TITLE_BYTES, NOTIFICATION_TOKEN_BYTES, Notification, NotificationContent,
    NotificationContentVersion, NotificationKind, NotificationPage, NotificationState,
    NotificationsCapability, NotificationsState, PUSH_ADDRESS_BYTES, PushEnvironment, PushProvider,
    PushRegistered, PushRegistration, PushSender,
};
pub use pairings::{
    AnswerPairing, FinishPairing, Pairing, PairingList, PairingOutcome, PairingState, StartPairing,
};
pub use phone_pairings::{
    AnswerPhonePairing, JoinPhonePairing, OpenPhonePairing, PhonePairing, PhonePairingAnswer,
    PhonePairingOffer, PhonePairingSecret, PhonePairingState, PhonePairingStatus,
    RevealPhonePairing,
};
pub use records::{
    HistoryEntry, HistoryList, HistoryReason, PutRecord, Record, RecordPage, TOMBSTONE_BYTES,
    WriteResult, is_valid_kind, is_valid_record_id,
};
pub use relay::{
    ALPN, CloseReason, Compression, DataRecord, FRAME_HEADER_BYTES, FRAME_VERSION, FrameError,
    FrameHeader, FrameKind, KEEP_ALIVE_SECONDS, MAX_BYTES_PER_SECOND, MAX_FRAME_BYTES,
    MAX_FRAME_RECORDS_BYTES, MAX_PUBLISHES_PER_SECOND, MAX_RECORD_BYTES, NO_SESSION, Purpose,
    RECORD_HEADER_BYTES, RELAY_PORT, RecordType, Records, RelayConfig, RelayState, TOPIC_PREFIX,
    Topic, TruncatedRecord, WEBSOCKET_PATH, all_filter, device_filter, here_flags, read_records,
    write_record,
};
pub use removals::{
    DeclinePairing, RemovalHead, RemovalPage, RemovalStatement, RemoveDevice, Sha256,
    SignOutEverywhere,
};
pub use sessions::SessionGit;
pub use tickets::{DeviceTicket, RequestDeviceTicket};
pub use transcripts::{
    Asset, AssetList, BeginAsset, BeginSegment, CommitResult, Download, EvictResult,
    EvictTranscripts, Segment, Transcript, TranscriptList, TranscriptPage, Upload,
};

/// The path prefix of every endpoint this crate describes.
pub const API_VERSION: &str = "v1";

/// The header every request carries with the version of the Chord sending it.
pub const CHORD_VERSION_HEADER: &str = "Chord-Version";

/// The record id of a kind with one record per account.
pub const SINGLETON_ID: &str = "main";

/// Reads a field that is there, so that `null` is not taken for its absence.
fn present<'de, D: serde::Deserializer<'de>, T: serde::Deserialize<'de>>(
    deserializer: D,
) -> Result<Option<T>, D::Error> {
    T::deserialize(deserializer).map(Some)
}
