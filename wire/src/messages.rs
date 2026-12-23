use std::fmt;

use serde::{Deserialize, Serialize};

use crate::signing::Signed;
use crate::{Bytes, HybridSignature, Id, Sha256};

/// How long a message waits for its computer, in seconds.
pub const MESSAGE_SECONDS: u64 = 30 * 24 * 60 * 60;

/// The most bytes of a message's envelope.
pub const MESSAGE_ENVELOPE_BYTES: usize = 64 * 1024;

/// The bytes of every refusal's envelope, no more and no fewer.
pub const REFUSAL_ENVELOPE_BYTES: usize = 512;

/// The bytes of the padded plaintext in that envelope: the JSON of a
/// [`RefusalContent`], a byte `0x80`, and zero bytes.
pub const REFUSAL_PADDED_BYTES: usize = 467;

/// The most messages in a [`MessagePage`].
pub const MESSAGE_PAGE_MESSAGES: usize = 200;

/// The most ids a phone names in one `GET /v1/messages?ids=`.
pub const MESSAGE_IDS: usize = 100;

/// The [`MessageContent::version`] and [`RefusalContent::version`] this
/// crate describes.
pub const MESSAGE_CONTENT_VERSION: u32 = 1;

/// What the service has of messages, in [`crate::Account`]. A service
/// without a mailbox sends none, and a phone then deposits nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct MessagesCapability {
    pub state: MessagesState,
}

/// Whether the service takes messages. A Chord reads a state it does not
/// know as [`MessagesState::Off`]. In every state a message the service
/// holds can be collected, refused and taken back.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MessagesState {
    On,
    /// The service takes no message for now, and a phone keeps its own and
    /// tries again.
    Paused,
    /// The mailbox is not on for the account.
    Off,
    #[serde(other)]
    Unknown,
}

/// `POST /v1/messages`, made without a token by the phone that wrote the
/// message. The signature is the permission, so the request can be made
/// ready when the message is written and sent at any time in its life. A
/// phone without an answer sends the same bytes again.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DepositMessage {
    pub account_id: Id,
    pub id: Id,
    /// The phone that wrote it.
    pub from: Id,
    /// The computer it is sealed for.
    pub to: Id,
    /// When it was written, by the phone's clock.
    pub written: u64,
    /// A padded [`MessageContent`] as an envelope under the epoch key, at
    /// most [`MESSAGE_ENVELOPE_BYTES`].
    pub sealed: Bytes,
    /// The SHA-256 of each sealed part that belongs to the message.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub parts: Vec<Sha256>,
    /// By both halves of the phone's signing key, over
    /// [`DepositMessage::signing_bytes`].
    pub signature: HybridSignature,
}

impl DepositMessage {
    /// The bytes the signature is over, given the SHA-256 of `sealed`.
    pub fn signing_bytes(&self, envelope: &Sha256) -> Vec<u8> {
        sent_bytes(
            &self.account_id,
            &self.id,
            &self.from,
            &self.to,
            self.written,
            envelope,
            &self.parts,
        )
    }
}

fn sent_bytes(
    account_id: &Id,
    id: &Id,
    from: &Id,
    to: &Id,
    written: u64,
    envelope: &Sha256,
    parts: &[Sha256],
) -> Vec<u8> {
    let count = u32::try_from(parts.len()).expect("a message has under 4 billion parts");
    parts
        .iter()
        .fold(
            Signed::default()
                .lp(b"chord message sent v1")
                .lp(account_id.as_bytes())
                .lp(id.as_bytes())
                .lp(from.as_bytes())
                .lp(to.as_bytes())
                .u64(written)
                .raw(envelope.as_bytes())
                .u32(count),
            |signed, part| signed.raw(part.as_bytes()),
        )
        .finish()
}

/// `POST /v1/messages/<id>/take-back`, made without a token by the phone
/// that wrote the message. It holds everything the service needs to end a
/// message it has not been given yet.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TakeBackMessage {
    pub account_id: Id,
    pub from: Id,
    pub to: Id,
    /// The message's own `written`.
    pub written: u64,
    /// By both halves of the phone's signing key, over
    /// [`TakeBackMessage::signing_bytes`].
    pub signature: HybridSignature,
}

impl TakeBackMessage {
    /// The bytes the signature is over, for the message `id`.
    pub fn signing_bytes(&self, id: &Id) -> Vec<u8> {
        Signed::default()
            .lp(b"chord message taken back v1")
            .lp(self.account_id.as_bytes())
            .lp(id.as_bytes())
            .lp(self.from.as_bytes())
            .lp(self.to.as_bytes())
            .u64(self.written)
            .finish()
    }
}

/// `POST /v1/messages/<id>/claim`, made by the computer the message is for
/// before it gives the message to anyone. The answer's state says who won:
/// [`MessageState::Taken`] is the computer's, now or from an earlier claim.
///
/// A message that reached the computer directly can be claimed before its
/// deposit, and the deposit then finds it taken.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClaimMessage {
    pub from: Id,
    /// The message's own `written`.
    pub written: u64,
}

/// `POST /v1/messages/<id>/refuse`, made by the computer the message is for
/// when it can't be given to anyone.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RefuseMessage {
    /// A padded [`RefusalContent`] as an envelope under the epoch key,
    /// exactly [`REFUSAL_ENVELOPE_BYTES`].
    pub reason: Bytes,
}

/// A message as the API holds it: the answer to every request about one,
/// and an entry of the listing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Message {
    pub id: Id,
    pub from: Id,
    pub to: Id,
    pub state: MessageState,
    pub written: u64,
    /// When the API first heard of it, and when it stops keeping it.
    pub created: u64,
    pub expires: u64,
    /// Whether the phone asked for a message back that the computer had
    /// already taken.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub take_back: bool,
    /// The envelope and the phone's signature. Present in a computer's
    /// listing while the message waits.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sealed: Option<Bytes>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<HybridSignature>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub parts: Vec<Sha256>,
    /// The [`RefuseMessage::reason`] of a refused message.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<Bytes>,
}

impl Message {
    /// The bytes [`Message::signature`] is over, given the SHA-256 of
    /// [`Message::sealed`] and the account the computer belongs to.
    pub fn signing_bytes(&self, account_id: &Id, envelope: &Sha256) -> Vec<u8> {
        sent_bytes(
            account_id,
            &self.id,
            &self.from,
            &self.to,
            self.written,
            envelope,
            &self.parts,
        )
    }
}

/// Where a message stands. It starts as arriving or waiting, and each of
/// the others is an end it never leaves.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MessageState {
    /// The API has the message and not yet all of its parts.
    Arriving,
    /// The API has all of it, and the computer has not collected it.
    Waiting,
    /// The computer has it.
    Taken,
    /// The phone took it back before the computer had it.
    TakenBack,
    /// The computer could not give it to anyone.
    Refused,
    /// Its time ran out before the computer collected it.
    Expired,
    #[serde(other)]
    Unknown,
}

/// `GET /v1/messages`. A computer gets the messages to it that wait and the
/// taken ones asked back, at most [`MESSAGE_PAGE_MESSAGES`] in the order of
/// their ids as text, and the next with `?after=<message id>`. A phone names
/// its messages with `?ids=<id>,<id>`, at most [`MESSAGE_IDS`], and gets
/// those the API holds.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MessagePage {
    #[serde(default)]
    pub messages: Vec<Message>,
    /// The `after` of the next page. Absent on the last page.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next: Option<Id>,
}

/// The part of a [`MessageContent`] or [`RefusalContent`] that is the same
/// in every version. A reader reads it first, and reads the rest only of a
/// version it knows.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct MessageContentVersion {
    pub version: u32,
}

/// What a message says, sealed in its envelope: the plaintext's JSON,
/// before padding. The API never sees it.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MessageContent {
    /// [`MESSAGE_CONTENT_VERSION`]. It goes up only when a reader of the
    /// version before would misread the content.
    pub version: u32,
    pub kind: MessageKind,
    /// The id of the session it is written to.
    pub session: String,
    /// The words.
    pub text: String,
    /// The phone's local time when it was written, in RFC 3339 with its
    /// offset. The signed `written` is the time that counts.
    pub at: String,
    /// The message before it from the same phone to the same session,
    /// absent for the first.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub after: Option<Id>,
}

/// The content is what the person wrote, so only what says nothing of it is
/// printed.
impl fmt::Debug for MessageContent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MessageContent")
            .field("version", &self.version)
            .finish_non_exhaustive()
    }
}

/// What a message is. A computer refuses a kind it does not know.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MessageKind {
    /// Words for the session's agent.
    Message,
    /// An answer to one of its questions or requests.
    Answer,
    #[serde(other)]
    Unknown,
}

/// Why a computer refused a message, sealed in [`RefuseMessage::reason`]:
/// the plaintext's JSON, before padding.
#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(from = "ReadRefusal")]
pub struct RefusalContent {
    /// [`MESSAGE_CONTENT_VERSION`].
    pub version: u32,
    pub reason: RefusalReason,
    /// The device the session went to. Only with
    /// [`RefusalReason::SessionMoved`]: beside any other reason it is read
    /// as absent. Absent also when the computer can't tell.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub moved_to: Option<Id>,
}

/// A [`RefusalContent`] as it is written, before `moved_to` is held to its
/// reason.
#[derive(Deserialize)]
struct ReadRefusal {
    version: u32,
    reason: RefusalReason,
    #[serde(default)]
    moved_to: Option<Id>,
}

impl From<ReadRefusal> for RefusalContent {
    fn from(read: ReadRefusal) -> Self {
        Self {
            version: read.version,
            reason: read.reason,
            moved_to: read
                .moved_to
                .filter(|_| read.reason == RefusalReason::SessionMoved),
        }
    }
}

/// The reason says something of the message, so it is not printed.
impl fmt::Debug for RefusalContent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RefusalContent")
            .field("version", &self.version)
            .finish_non_exhaustive()
    }
}

/// A phone shows a reason it does not know as a message that was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RefusalReason {
    /// The session is no longer on the computer.
    SessionGone,
    /// The session is on another of the account's machines, which
    /// [`RefusalContent::moved_to`] names.
    SessionMoved,
    /// The message or a part of it could not be read.
    Unreadable,
    #[serde(other)]
    Unknown,
}
