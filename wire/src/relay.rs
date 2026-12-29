//! The relay: what `GET /v1/relay` answers, the MQTT topics, and the frames
//! and records devices send each other through it. Sealing, signing and the
//! handshake are cryptography and are not here; this is the layout around
//! them.

use std::fmt;

use serde::{Deserialize, Serialize};

use crate::{Fixed, Id};

/// `GET /v1/relay`: where and how a device connects to the relay. Every field
/// is present whatever the state, apart from `authorizer` and `ticket`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayConfig {
    pub state: RelayState,
    /// The host a device connects to, `relay.<domain>`.
    pub host: String,
    pub port: u16,
    /// The path of MQTT over WebSockets on the same host and port.
    pub websocket_path: String,
    /// The authorizer a device names when it connects. Absent when the
    /// host's default authorizer applies.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authorizer: Option<String>,
    /// The topics' first two levels, [`TOPIC_PREFIX`].
    pub topic_prefix: String,
    /// The most publishes a connection makes in a second.
    pub max_publishes_per_second: u32,
    /// The most bytes a connection publishes in a second.
    pub max_bytes_per_second: u32,
    /// The most bytes in one frame.
    pub max_frame_bytes: u32,
    /// The oldest Chord the relay accepts.
    pub min_chord_version: String,
    /// The MQTT password for this connection only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ticket: Option<String>,
}

/// Whether a device may use the relay. A Chord reads a state it does not
/// know as the relay being unavailable.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RelayState {
    On,
    /// The relay is not on for the account.
    Off,
    /// The account is cut off from the relay.
    Blocked,
    /// The request's `Chord-Version` is below the relay's minimum.
    UpgradeRequired,
    #[serde(other)]
    Unknown,
}

/// The first two levels of every topic.
pub const TOPIC_PREFIX: &str = "chord/v1";

/// The port a device connects to, for MQTT on TLS and over WebSockets alike.
pub const RELAY_PORT: u16 = 443;

/// The path of MQTT over WebSockets.
pub const WEBSOCKET_PATH: &str = "/mqtt";

/// The ALPN protocol of MQTT on TLS.
pub const ALPN: &str = "mqtt";

/// The keep-alive a device connects with, in seconds.
pub const KEEP_ALIVE_SECONDS: u16 = 60;

/// The most publishes a connection makes in a second.
pub const MAX_PUBLISHES_PER_SECOND: u32 = 80;

/// The most bytes a connection publishes in a second.
pub const MAX_BYTES_PER_SECOND: u32 = 409_600;

/// The most bytes in one frame, header included.
pub const MAX_FRAME_BYTES: usize = 122_880;

/// The level that stands for every device of the account.
const ALL: &str = "all";

/// The level that stands for the API as a sender.
const SERVER: &str = "server";

/// A topic a frame is published to. Its last level says who sent it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Topic {
    /// `chord/v1/<account>/<to>/<from>`: a frame from one device to another.
    Device { account: Id, to: Id, from: Id },
    /// `chord/v1/<account>/all/<from>`: a frame to every device of the
    /// account.
    All { account: Id, from: Id },
    /// `chord/v1/<account>/all/server`: a nudge from the API.
    Server { account: Id },
    /// `chord/v1/<account>/<to>/server`: a nudge from the API to one device.
    ServerTo { account: Id, to: Id },
}

impl Topic {
    /// Reads a topic, or `None` when it is not one of the relay's.
    pub fn parse(topic: &str) -> Option<Self> {
        let rest = topic.strip_prefix(TOPIC_PREFIX)?.strip_prefix('/')?;
        let mut levels = rest.split('/');
        let (account, to, from) = (levels.next()?, levels.next()?, levels.next()?);
        if levels.next().is_some() {
            return None;
        }
        let account = account.parse().ok()?;
        match (to, from) {
            (ALL, SERVER) => Some(Self::Server { account }),
            (ALL, from) => Some(Self::All {
                account,
                from: from.parse().ok()?,
            }),
            (to, SERVER) => Some(Self::ServerTo {
                account,
                to: to.parse().ok()?,
            }),
            (to, from) => Some(Self::Device {
                account,
                to: to.parse().ok()?,
                from: from.parse().ok()?,
            }),
        }
    }

    pub fn account(&self) -> Id {
        match *self {
            Self::Device { account, .. }
            | Self::All { account, .. }
            | Self::Server { account }
            | Self::ServerTo { account, .. } => account,
        }
    }

    /// The device that sent the frame, `None` for the API.
    pub fn from(&self) -> Option<Id> {
        match *self {
            Self::Device { from, .. } | Self::All { from, .. } => Some(from),
            Self::Server { .. } | Self::ServerTo { .. } => None,
        }
    }
}

impl fmt::Display for Topic {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Device { account, to, from } => write!(f, "{TOPIC_PREFIX}/{account}/{to}/{from}"),
            Self::All { account, from } => write!(f, "{TOPIC_PREFIX}/{account}/{ALL}/{from}"),
            Self::Server { account } => write!(f, "{TOPIC_PREFIX}/{account}/{ALL}/{SERVER}"),
            Self::ServerTo { account, to } => {
                write!(f, "{TOPIC_PREFIX}/{account}/{to}/{SERVER}")
            }
        }
    }
}

/// The filter a device subscribes to for the frames sent to it alone.
pub fn device_filter(account: &Id, device: &Id) -> String {
    format!("{TOPIC_PREFIX}/{account}/{device}/+")
}

/// The filter a device subscribes to for the frames sent to every device.
pub fn all_filter(account: &Id) -> String {
    format!("{TOPIC_PREFIX}/{account}/{ALL}/+")
}

/// The frame version this crate reads and writes.
pub const FRAME_VERSION: u8 = 1;

/// The bytes of a frame's header.
pub const FRAME_HEADER_BYTES: usize = 26;

/// The session id of a frame that belongs to no session: `here`, `gone`,
/// `feed` and `mail`.
pub const NO_SESSION: Id = Fixed([0; 16]);

/// What a frame is. A device drops a frame of a kind it does not know.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FrameKind {
    /// A device is connected, and what it is.
    Here,
    /// A client opens a session with a host.
    Open,
    /// The host accepts it.
    Accept,
    /// Sealed records of a session.
    Data,
    /// A session ends.
    Close,
    /// The device's will: its connection ended.
    Gone,
    /// The account's feed moved on.
    Feed,
    /// A message waits for the device in the account. The frame is its
    /// header alone, and a hint only: the device asks the API.
    Mail,
    Unknown(u8),
}

impl From<u8> for FrameKind {
    fn from(byte: u8) -> Self {
        match byte {
            1 => Self::Here,
            2 => Self::Open,
            3 => Self::Accept,
            4 => Self::Data,
            5 => Self::Close,
            6 => Self::Gone,
            7 => Self::Feed,
            8 => Self::Mail,
            other => Self::Unknown(other),
        }
    }
}

impl From<FrameKind> for u8 {
    fn from(kind: FrameKind) -> Self {
        match kind {
            FrameKind::Here => 1,
            FrameKind::Open => 2,
            FrameKind::Accept => 3,
            FrameKind::Data => 4,
            FrameKind::Close => 5,
            FrameKind::Gone => 6,
            FrameKind::Feed => 7,
            FrameKind::Mail => 8,
            FrameKind::Unknown(byte) => byte,
        }
    }
}

/// The first 26 bytes of every frame:
/// `version (u8) || kind (u8) || session id (16 bytes) || counter (u64)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FrameHeader {
    pub kind: FrameKind,
    /// [`NO_SESSION`] for a frame that belongs to no session.
    pub session: Id,
    /// The connection's number for `here` and `gone`, the feed position for
    /// `feed`, 0 for `mail`, and the frame's place in its direction of the
    /// session for the rest.
    pub counter: u64,
}

impl FrameHeader {
    pub fn to_bytes(&self) -> [u8; FRAME_HEADER_BYTES] {
        let mut bytes = [0; FRAME_HEADER_BYTES];
        bytes[0] = FRAME_VERSION;
        bytes[1] = self.kind.into();
        bytes[2..18].copy_from_slice(self.session.as_bytes());
        bytes[18..].copy_from_slice(&self.counter.to_be_bytes());
        bytes
    }

    /// The frame of this header and `body`, refused when it would be larger
    /// than [`MAX_FRAME_BYTES`].
    pub fn frame(&self, body: &[u8]) -> Result<Vec<u8>, FrameError> {
        let len = FRAME_HEADER_BYTES + body.len();
        if len > MAX_FRAME_BYTES {
            return Err(FrameError::TooLarge);
        }
        let mut frame = Vec::with_capacity(len);
        frame.extend_from_slice(&self.to_bytes());
        frame.extend_from_slice(body);
        Ok(frame)
    }

    /// Reads a frame's header and returns it with the body. A kind this
    /// crate does not know reads as [`FrameKind::Unknown`]; a version it does
    /// not know is refused, since the layout after it may differ.
    pub fn parse(frame: &[u8]) -> Result<(Self, &[u8]), FrameError> {
        if frame.len() > MAX_FRAME_BYTES {
            return Err(FrameError::TooLarge);
        }
        let (header, body) = frame
            .split_first_chunk::<FRAME_HEADER_BYTES>()
            .ok_or(FrameError::TooShort)?;
        if header[0] != FRAME_VERSION {
            return Err(FrameError::UnknownVersion(header[0]));
        }
        let mut session = [0; 16];
        session.copy_from_slice(&header[2..18]);
        let mut counter = [0; 8];
        counter.copy_from_slice(&header[18..]);
        let header = Self {
            kind: header[1].into(),
            session: Fixed(session),
            counter: u64::from_be_bytes(counter),
        };
        Ok((header, body))
    }
}

/// A frame that cannot be written or read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FrameError {
    /// Shorter than a header.
    TooShort,
    /// Larger than [`MAX_FRAME_BYTES`].
    TooLarge,
    /// A frame version other than [`FRAME_VERSION`].
    UnknownVersion(u8),
}

impl fmt::Display for FrameError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooShort => write!(f, "a frame is at least {FRAME_HEADER_BYTES} bytes"),
            Self::TooLarge => write!(f, "a frame is at most {MAX_FRAME_BYTES} bytes"),
            Self::UnknownVersion(version) => write!(f, "frame version {version} is not known"),
        }
    }
}

impl std::error::Error for FrameError {}

/// The bits of a `here` frame's flags. Bits not named here are 0 when sent
/// and ignored when read.
pub mod here_flags {
    /// The device lets itself be opened.
    pub const OPENABLE: u8 = 1 << 0;
    /// The device asks every other device to answer with its own `here`.
    pub const ANSWER: u8 = 1 << 1;
}

/// What an `open` frame opens a session for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Purpose {
    /// A session of Chord's protocol.
    Session,
    /// A check of record versions against another machine.
    Check,
    Unknown(u8),
}

impl From<u8> for Purpose {
    fn from(byte: u8) -> Self {
        match byte {
            1 => Self::Session,
            2 => Self::Check,
            other => Self::Unknown(other),
        }
    }
}

impl From<Purpose> for u8 {
    fn from(purpose: Purpose) -> Self {
        match purpose {
            Purpose::Session => 1,
            Purpose::Check => 2,
            Purpose::Unknown(byte) => byte,
        }
    }
}

/// Why a session closed. A reason a device does not know reads as
/// [`CloseReason::Done`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CloseReason {
    Done,
    /// The device may not open this host, or no longer may.
    NotAllowed,
    HandshakeFailed,
    /// A gap in the counters did not fill.
    Gap,
    /// A record, a frame or its decompressed records were too large.
    TooLarge,
    /// The session reached its frames or its day.
    Expired,
    /// The host's Chord is quitting.
    Quitting,
    /// The device was removed.
    Removed,
    /// A frame's records could not be read.
    Unreadable,
}

impl From<u8> for CloseReason {
    fn from(byte: u8) -> Self {
        match byte {
            2 => Self::NotAllowed,
            3 => Self::HandshakeFailed,
            4 => Self::Gap,
            5 => Self::TooLarge,
            6 => Self::Expired,
            7 => Self::Quitting,
            8 => Self::Removed,
            9 => Self::Unreadable,
            _ => Self::Done,
        }
    }
}

impl From<CloseReason> for u8 {
    fn from(reason: CloseReason) -> Self {
        match reason {
            CloseReason::Done => 1,
            CloseReason::NotAllowed => 2,
            CloseReason::HandshakeFailed => 3,
            CloseReason::Gap => 4,
            CloseReason::TooLarge => 5,
            CloseReason::Expired => 6,
            CloseReason::Quitting => 7,
            CloseReason::Removed => 8,
            CloseReason::Unreadable => 9,
        }
    }
}

/// How the records of a `data` frame's plaintext are written, its first
/// byte. Any other byte makes the frame unreadable.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Compression {
    None,
    /// One zstd frame of the records.
    Zstd,
}

impl Compression {
    pub fn from_byte(byte: u8) -> Option<Self> {
        match byte {
            0 => Some(Self::None),
            1 => Some(Self::Zstd),
            _ => None,
        }
    }

    pub fn to_byte(self) -> u8 {
        match self {
            Self::None => 0,
            Self::Zstd => 1,
        }
    }
}

/// The most bytes of records in one `data` frame before compression.
pub const MAX_FRAME_RECORDS_BYTES: usize = 1 << 20;

/// The most bytes in one record joined from its parts, type and length
/// included.
pub const MAX_RECORD_BYTES: usize = 16 << 20;

/// The bytes before a record's own: `type (u8) || length (u32)`.
pub const RECORD_HEADER_BYTES: usize = 5;

/// The type of a record in a `data` frame. A receiver skips a record of a
/// type it does not know.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RecordType {
    /// One line of Chord's protocol, UTF-8 JSON without its newline.
    Line,
    /// A terminal's output: `lp(terminal id) || offset (u64) || bytes`.
    TerminalOutput,
    /// A part of a record too large for one frame; the next part follows.
    Part,
    /// The last part of such a record.
    LastPart,
    /// A direct connection ask or offer inside a sealed session.
    Direct,
    Unknown(u8),
}

impl From<u8> for RecordType {
    fn from(byte: u8) -> Self {
        match byte {
            1 => Self::Line,
            2 => Self::TerminalOutput,
            3 => Self::Part,
            4 => Self::LastPart,
            5 => Self::Direct,
            other => Self::Unknown(other),
        }
    }
}

impl From<RecordType> for u8 {
    fn from(kind: RecordType) -> Self {
        match kind {
            RecordType::Line => 1,
            RecordType::TerminalOutput => 2,
            RecordType::Part => 3,
            RecordType::LastPart => 4,
            RecordType::Direct => 5,
            RecordType::Unknown(byte) => byte,
        }
    }
}

/// Appends a record, `type (u8) || length (u32) || bytes`, to `out`.
pub fn write_record(out: &mut Vec<u8>, kind: RecordType, bytes: &[u8]) {
    let len = u32::try_from(bytes.len()).expect("a record is under 4 GiB");
    out.push(kind.into());
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(bytes);
}

/// The records of a `data` frame's plaintext, after the compression byte
/// and decompressed. Reading stops at the first record whose header or
/// length runs past the end, which makes the frame unreadable.
pub fn read_records(records: &[u8]) -> Records<'_> {
    Records { rest: records }
}

/// One record of a `data` frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DataRecord<'a> {
    pub kind: RecordType,
    pub bytes: &'a [u8],
}

/// The iterator [`read_records`] returns.
#[derive(Debug, Clone)]
pub struct Records<'a> {
    rest: &'a [u8],
}

/// A record runs past the end of the records.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TruncatedRecord;

impl fmt::Display for TruncatedRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a record runs past the end of the records")
    }
}

impl std::error::Error for TruncatedRecord {}

impl<'a> Iterator for Records<'a> {
    type Item = Result<DataRecord<'a>, TruncatedRecord>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.rest.is_empty() {
            return None;
        }
        match read_record(self.rest) {
            Ok((record, rest)) => {
                self.rest = rest;
                Some(Ok(record))
            }
            Err(error) => {
                self.rest = &[];
                Some(Err(error))
            }
        }
    }
}

fn read_record(records: &[u8]) -> Result<(DataRecord<'_>, &[u8]), TruncatedRecord> {
    let (header, rest) = records
        .split_first_chunk::<RECORD_HEADER_BYTES>()
        .ok_or(TruncatedRecord)?;
    let mut len = [0; 4];
    len.copy_from_slice(&header[1..]);
    let len = usize::try_from(u32::from_be_bytes(len)).map_err(|_| TruncatedRecord)?;
    if len > rest.len() {
        return Err(TruncatedRecord);
    }
    let (bytes, rest) = rest.split_at(len);
    let record = DataRecord {
        kind: header[0].into(),
        bytes,
    };
    Ok((record, rest))
}
