//! MQTT 5 subset. All variable fields borrow a complete, bounded packet.
use chord_account_wire::{
    FrameHeader, FrameKind, Id, NO_SESSION, Topic, all_filter, device_filter,
};

pub const CONNECT_LIMIT: usize = 16384;
pub const LIMIT: usize = 131072;

pub struct Connect<'a> {
    pub device: Id,
    pub account: Id,
    pub version: &'a str,
    pub password: &'a str,
    pub will: FrameHeader,
}

struct Fields<'a>(&'a [u8]);
impl<'a> Fields<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        self.0.split_off(..n)
    }
    fn byte(&mut self) -> Option<u8> {
        self.0.split_off_first().copied()
    }
    fn short(&mut self) -> Option<u16> {
        Some(u16::from_be_bytes(self.take(2)?.try_into().ok()?))
    }
    fn id(&mut self) -> Option<u16> {
        let id = self.short()?;
        (id != 0).then_some(id)
    }
    fn field(&mut self) -> Option<&'a [u8]> {
        let n = self.short()?;
        self.take(n.into())
    }
    fn text(&mut self) -> Option<&'a str> {
        let s = std::str::from_utf8(self.field()?).ok()?;
        (!s.contains('\0')).then_some(s)
    }
}

fn topic(name: &str) -> Option<Topic> {
    // Bound base64 decoding of each level before calling the wire parser.
    if name.len() > 77 || name.split('/').any(|level| level.len() > 22) {
        return None;
    }
    Topic::parse(name)
}

pub fn connect(body: &[u8]) -> Option<Connect<'_>> {
    let mut f = Fields(body);
    // Clean Start, username, password and non-retained QoS 1 will.
    if f.take(10)? != b"\0\x04MQTT\x05\xce\0\x3c" {
        return None;
    }
    let n = f.byte()?;
    let mut props = Fields(f.take(n.into())?);
    let mut expiry = false;
    let mut maximum = false;
    while let Some(key) = props.byte() {
        let value = props.take(4)?;
        match key {
            0x11 if !expiry && value == [0; 4] => expiry = true,
            0x27 if !maximum && value == 245760u32.to_be_bytes() => maximum = true,
            _ => return None,
        }
    }
    if !maximum {
        return None;
    }
    let client = f.text()?;
    if client.len() != 22 {
        return None;
    }
    let device = client.parse().ok()?;
    if f.byte()? != 0 {
        return None;
    }
    let Topic::All { account, from } = topic(f.text()?)? else {
        return None;
    };
    let (will, rest) = FrameHeader::parse(f.field()?).ok()?;
    if from != device
        || will.kind != FrameKind::Gone
        || will.session != NO_SESSION
        || !rest.is_empty()
    {
        return None;
    }
    let version = f.text()?.strip_prefix("?v=")?;
    let password = f.text()?;
    if version.is_empty() || version.contains('&') || password.is_empty() || !f.0.is_empty() {
        return None;
    }
    Some(Connect {
        device,
        account,
        version,
        password,
        will,
    })
}

#[derive(Debug, PartialEq)]
pub enum Packet<'a> {
    Ping,
    Disconnect {
        will: bool,
    },
    Ack(u16),
    Subscribe(u16, Option<bool>),
    Publish {
        id: Option<u16>,
        topic: Option<Topic>,
        frame: &'a [u8],
    },
}

pub fn decode(first: u8, body: &[u8], account: Id, device: Id) -> Option<Packet<'_>> {
    let mut f = Fields(body);
    Some(match first {
        0xc0 if body.is_empty() => Packet::Ping,
        0xe0 if matches!(body, [] | [0 | 4] | [0 | 4, 0]) => Packet::Disconnect {
            will: body.first() == Some(&4),
        },
        0x40 => {
            let id = f.id()?;
            if !matches!(f.0, [] | [0 | 16] | [0 | 16, 0]) {
                return None;
            }
            Packet::Ack(id)
        }
        0x82 => {
            let id = f.id()?;
            let filter = if f.byte()? == 0 {
                let s = f.text()?;
                if f.0 != [1] {
                    None
                } else if s == all_filter(&account) {
                    Some(true)
                } else if s == device_filter(&account, &device) {
                    Some(false)
                } else {
                    None
                }
            } else {
                None
            };
            Packet::Subscribe(id, filter)
        }
        0x30..=0x33 | 0x3a | 0x3b => {
            let name = f.text()?;
            let id = if first & 2 != 0 { Some(f.id()?) } else { None };
            let properties = f.byte()?;
            let frame = f.0;
            let topic = topic(name).filter(|t| {
                if first & 1 != 0
                    || properties != 0
                    || t.account() != account
                    || t.from() != Some(device)
                {
                    return false;
                }
                let Ok((header, _)) = FrameHeader::parse(frame) else {
                    return false;
                };
                matches!(
                    (header.kind, id.is_some()),
                    (FrameKind::Here | FrameKind::Open | FrameKind::Accept, true)
                        | (FrameKind::Data | FrameKind::Close, false)
                )
            });
            Packet::Publish { id, topic, frame }
        }
        _ => return None,
    })
}

pub fn connack(reason: u8) -> Vec<u8> {
    if reason != 0 {
        return vec![0x20, 3, 0, reason, 0];
    }
    vec![
        0x20, 19, 0, 0, 16, 0x24, 1, 0x21, 0, 100, 0x27, 0, 2, 0, 0, 0x25, 0, 0x2a, 0, 0x29, 0,
    ]
}
pub fn ack(kind: u8, id: u16, reason: u8) -> Vec<u8> {
    let [a, b] = id.to_be_bytes();
    if kind == 0x90 {
        vec![kind, 4, a, b, 0, reason]
    } else {
        vec![kind, 3, a, b, reason]
    }
}

/// The payload follows this prefix without a second copy.
pub fn prefix(topic: Topic, len: usize, id: Option<u16>) -> Vec<u8> {
    let name = topic.to_string();
    let mut n = 3 + name.len() + len + 2 * usize::from(id.is_some());
    let mut bytes = vec![if id.is_some() { 0x32 } else { 0x30 }];
    while n >= 128 {
        bytes.push(n as u8 | 128);
        n >>= 7
    }
    bytes.push(n as u8);
    bytes.extend((name.len() as u16).to_be_bytes());
    bytes.extend(name.as_bytes());
    if let Some(id) = id {
        bytes.extend(id.to_be_bytes())
    }
    bytes.push(0);
    bytes
}
