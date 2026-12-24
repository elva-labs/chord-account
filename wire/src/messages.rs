use std::fmt;

use serde::{Deserialize, Deserializer, Serialize};

use crate::signing::Signed;
use crate::{Bytes, HybridSignature, Id, Sha256, Upload};

/// How long after it was written a message can be collected, in seconds,
/// whether or not the API holds it. One whose `written` is ahead of the
/// API's clock at its deposit has this long from the deposit.
pub const MESSAGE_SECONDS: u64 = 3 * 24 * 60 * 60;

/// How long the API keeps how a message ended, without its envelope, in
/// seconds. It is no shorter than [`MESSAGE_SECONDS`], so a copy of the
/// deposit finds the message ended until it is too old to be taken.
pub const MESSAGE_RECORD_SECONDS: u64 = 30 * 24 * 60 * 60;
const _: () = assert!(MESSAGE_RECORD_SECONDS >= MESSAGE_SECONDS);

/// The most bytes of a message's envelope.
pub const MESSAGE_ENVELOPE_BYTES: usize = 64 * 1024;

/// The most parts of a message.
pub const MESSAGE_PARTS: usize = 64;

/// The most bytes of one sealed part.
pub const MESSAGE_PART_BYTES: u64 = 900 * 1024;

/// The most bytes of an image in one part. Its padded length is 917,504
/// bytes, the longest Padmé length whose envelope is within
/// [`MESSAGE_PART_BYTES`].
pub const MESSAGE_PART_CONTENT_BYTES: usize = 917_503;

/// The most bytes of a message's envelope and its sealed parts together.
pub const MESSAGE_BYTES: u64 = 32 * 1024 * 1024;

/// The bytes of every refusal's envelope, no more and no fewer.
pub const REFUSAL_ENVELOPE_BYTES: usize = 512;

/// The bytes of the padded plaintext in that envelope: the JSON of a
/// [`RefusalContent`], a byte `0x80`, and zero bytes.
pub const REFUSAL_PADDED_BYTES: usize = 467;

/// The most messages in a [`MessagePage`].
pub const MESSAGE_PAGE_MESSAGES: usize = 200;

/// The most ids a phone names in one `GET /v1/messages?ids=`.
pub const MESSAGE_IDS: usize = 100;

/// The [`MessageContent::version`] of a message without images, and the
/// [`RefusalContent::version`].
pub const MESSAGE_CONTENT_VERSION: u32 = 1;

/// The [`MessageContent::version`] of a message with images. A reader that
/// knows only [`MESSAGE_CONTENT_VERSION`] refuses it, where it would
/// otherwise give the words to the agent without them.
pub const MESSAGE_IMAGES_VERSION: u32 = 2;

/// What the service has of messages, in [`crate::Account`]. A service
/// without a mailbox sends none, and a phone then deposits nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct MessagesCapability {
    pub state: MessagesState,
    /// Whether the service takes messages with parts. A phone deposits none
    /// with a service that does not say so.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub parts: bool,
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
///
/// The answer to a message with parts is [`MessageState::Arriving`] with an
/// address for each part the service does not have, in [`Message::uploads`].
/// The same bytes sent again are answered with new addresses for what is
/// still missing, and with [`MessageState::Waiting`] once nothing is.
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
    /// The SHA-256 of each sealed part that belongs to the message, at most
    /// [`MESSAGE_PARTS`]. The first is part 1.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub parts: Vec<Sha256>,
    /// The bytes of each sealed part, in the order of `parts` and as many,
    /// each at most [`MESSAGE_PART_BYTES`].
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub part_sizes: Vec<u64>,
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
            &self.part_sizes,
        )
    }
}

/// The bytes a phone signs of a message. A reader that knows only the first
/// form, of a message without the sizes of its parts, finds the signature of
/// the second to be of something else.
#[allow(clippy::too_many_arguments)]
fn sent_bytes(
    account_id: &Id,
    id: &Id,
    from: &Id,
    to: &Id,
    written: u64,
    envelope: &Sha256,
    parts: &[Sha256],
    part_sizes: &[u64],
) -> Vec<u8> {
    let count = u32::try_from(parts.len()).expect("a message has under 4 billion parts");
    let label: &[u8] = if part_sizes.is_empty() {
        b"chord message sent v1"
    } else {
        b"chord message sent v2"
    };
    let signed = Signed::default()
        .lp(label)
        .lp(account_id.as_bytes())
        .lp(id.as_bytes())
        .lp(from.as_bytes())
        .lp(to.as_bytes())
        .u64(written)
        .raw(envelope.as_bytes())
        .u32(count);
    let signed = parts
        .iter()
        .fold(signed, |signed, part| signed.raw(part.as_bytes()));
    part_sizes
        .iter()
        .fold(signed, |signed, size| signed.u64(*size))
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
///
/// A claim takes a message with parts only when it says that the computer
/// has them. The parts are deleted with the claim, so a computer reads them
/// all and writes them to its own disk first. Without `parts_read` the
/// message stays as it is, which the answer's state says.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClaimMessage {
    pub from: Id,
    /// The message's own `written`.
    pub written: u64,
    /// Whether the computer has every part of the message on its own disk.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub parts_read: bool,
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
    /// The SHA-256 and the bytes of each part, as the phone signed them, there
    /// with the envelope.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub parts: Vec<Sha256>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub part_sizes: Vec<u64>,
    /// Where the phone puts the parts the API does not have, in the answer to
    /// the deposit of an arriving message.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub uploads: Vec<PartUpload>,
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
            &self.part_sizes,
        )
    }
}

/// The address one part of a message is put to. Whoever has it can put those
/// very bytes and nothing else, without a token or a key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PartUpload {
    /// The part's number, from 1.
    pub part: u32,
    pub upload: Upload,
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
///
/// `GET /v1/messages/<id>/parts/<n>` answers the computer that a waiting
/// message is for with a [`crate::Download`] of its part `n`, from 1.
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
///
/// Reading fails where `kind`, `text` and `answer` do not belong together:
/// an answer without its body or with words in `text`, and anything else
/// with an answer's body. It fails too for images in anything but a message
/// of [`MESSAGE_IMAGES_VERSION`] or later, and for an image without a part.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "ReadMessage")]
pub struct MessageContent {
    /// [`MESSAGE_CONTENT_VERSION`], or [`MESSAGE_IMAGES_VERSION`] with
    /// images. It goes up only when a reader of the version before would
    /// misread the content.
    pub version: u32,
    pub kind: MessageKind,
    /// The id of the session it is written to.
    pub session: String,
    /// The words. Empty with [`MessageKind::Answer`].
    pub text: String,
    /// The phone's local time when it was written, in RFC 3339 with its
    /// offset. The signed `written` is the time that counts.
    pub at: String,
    /// The message before it from the same phone to the same session,
    /// absent for the first.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub after: Option<Id>,
    /// What is answered and how. There with [`MessageKind::Answer`] and with
    /// no other kind.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub answer: Option<MessageAnswer>,
    /// The images, in the order the person put them. The first has the
    /// message's first parts, the next those that follow, and together they
    /// have every part.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub images: Vec<MessageImage>,
}

/// A [`MessageContent`] as it is written, before its body is held to its
/// kind.
#[derive(Deserialize)]
struct ReadMessage {
    version: u32,
    kind: MessageKind,
    session: String,
    text: String,
    at: String,
    #[serde(default)]
    after: Option<Id>,
    #[serde(default)]
    answer: Option<MessageAnswer>,
    #[serde(default)]
    images: Vec<MessageImage>,
}

impl TryFrom<ReadMessage> for MessageContent {
    type Error = &'static str;

    fn try_from(read: ReadMessage) -> Result<Self, Self::Error> {
        match (read.kind, &read.answer) {
            (MessageKind::Answer, None) => return Err("an answer without its body"),
            (MessageKind::Answer, Some(_)) if !read.text.is_empty() => {
                return Err("an answer with text");
            }
            (MessageKind::Message | MessageKind::Unknown, Some(_)) => {
                return Err("an answer's body in a message of another kind");
            }
            _ => {}
        }
        if !read.images.is_empty()
            && (read.kind != MessageKind::Message || read.version < MESSAGE_IMAGES_VERSION)
        {
            return Err("images in a message that can have none");
        }
        if read.images.iter().any(|image| image.parts == 0) {
            return Err("an image without a part");
        }
        Ok(Self {
            version: read.version,
            kind: read.kind,
            session: read.session,
            text: read.text,
            at: read.at,
            after: read.after,
            answer: read.answer,
            images: read.images,
        })
    }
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

/// An image of a message. Its bytes are in its parts, cut at
/// [`MESSAGE_PART_CONTENT_BYTES`] at the most, each padded and sealed as an
/// envelope of its own.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MessageImage {
    /// Its media type, such as `image/png`.
    pub media_type: String,
    /// Its bytes, which its parts hold together once opened and unpadded.
    pub size: u64,
    /// How many parts it has.
    pub parts: u32,
}

/// Nothing of the image is printed, as of [`MessageContent`].
impl fmt::Debug for MessageImage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MessageImage").finish_non_exhaustive()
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

/// The body of a [`MessageKind::Answer`]: which request it answers, and what
/// the person gave it. The computer uses it only while that very request is
/// open.
///
/// Reading fails unless it holds either a permission's `choice` or a
/// question's `answers`, and not both.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "ReadAnswer")]
pub struct MessageAnswer {
    /// The request's id. A restored request can have the id of another in
    /// the same run.
    pub request: String,
    /// The run it was asked in.
    pub run: String,
    /// The instance of the computer's Chord it was asked in.
    pub instance: String,
    /// The mark the computer made for this one time the request was put. It
    /// means nothing to the phone, which gives it back as it got it.
    pub asked: String,
    #[serde(flatten)]
    pub given: AnswerGiven,
}

/// What the person gave the request. Its fields are written among those of
/// [`MessageAnswer`], which is what reads them.
#[derive(Clone, PartialEq, Eq, Serialize)]
#[serde(untagged)]
pub enum AnswerGiven {
    /// To a permission request.
    Permission {
        choice: PermissionChoice,
        /// The person's words to the agent.
        #[serde(skip_serializing_if = "Option::is_none")]
        message: Option<String>,
    },
    /// To a question.
    Question {
        /// What was picked or written, one list for each part of the
        /// question. `None` declines it, and is written as `null`.
        answers: Option<Vec<Vec<String>>>,
    },
}

/// A [`MessageAnswer`] as it is written, before it is known to be one of the
/// two.
#[derive(Deserialize)]
struct ReadAnswer {
    request: String,
    run: String,
    instance: String,
    asked: String,
    #[serde(default, deserialize_with = "present")]
    choice: Option<PermissionChoice>,
    #[serde(default)]
    message: Option<String>,
    /// The outer `None` is a field that is not there, which declines
    /// nothing.
    #[serde(default, deserialize_with = "present")]
    answers: Option<Option<Vec<Vec<String>>>>,
}

/// Reads a field that is there, so that `null` is not taken for its absence.
fn present<'de, D: Deserializer<'de>, T: Deserialize<'de>>(
    deserializer: D,
) -> Result<Option<T>, D::Error> {
    T::deserialize(deserializer).map(Some)
}

impl TryFrom<ReadAnswer> for MessageAnswer {
    type Error = &'static str;

    fn try_from(read: ReadAnswer) -> Result<Self, Self::Error> {
        let given = match (read.choice, read.message, read.answers) {
            (Some(choice), message, None) => AnswerGiven::Permission { choice, message },
            (None, None, Some(answers)) => AnswerGiven::Question { answers },
            _ => return Err("an answer that is not one of a choice and replies"),
        };
        Ok(Self {
            request: read.request,
            run: read.run,
            instance: read.instance,
            asked: read.asked,
            given,
        })
    }
}

/// Nothing of the answer is printed, as of [`MessageContent`].
impl fmt::Debug for MessageAnswer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MessageAnswer").finish_non_exhaustive()
    }
}

/// Nothing of the answer is printed, as of [`MessageContent`].
impl fmt::Debug for AnswerGiven {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AnswerGiven").finish_non_exhaustive()
    }
}

/// An answer to a permission request, named as Chord names it in its own
/// protocol. The set is closed: a choice this crate does not know makes the
/// whole content unreadable, so that it can't pass for one that allows
/// something.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum PermissionChoice {
    /// This call only.
    Allow,
    /// This call, and what the offer remembers while the session lives.
    AllowSession,
    /// This call, and what the offer remembers from now on.
    AllowAlways,
    /// Not this call. The turn goes on.
    Deny,
    /// Not this call, and the turn stops.
    Cancel,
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
    /// The request the message answers is no longer open.
    RequestOver,
    /// The message or a part of it could not be read.
    Unreadable,
    #[serde(other)]
    Unknown,
}
