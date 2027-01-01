use serde::{Deserialize, Serialize};

use crate::signing::Signed;
use crate::{Bytes, ExchangeKey, HybridSignature, Id, RemovalHead, SigningPublicKey};

/// A device's keys, signed by the account signing key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceCertificate {
    pub account_id: Id,
    pub device_id: Id,
    /// The device signing key.
    pub dsk: SigningPublicKey,
    /// The device exchange key.
    pub dxk: ExchangeKey,
    pub created: u64,
    /// By both halves of the account signing key, over
    /// [`DeviceCertificate::signing_bytes`].
    pub signature: HybridSignature,
}

impl DeviceCertificate {
    /// The bytes the signature is over.
    pub fn signing_bytes(&self) -> Vec<u8> {
        Signed::default()
            .lp(b"chord device v2")
            .lp(self.account_id.as_bytes())
            .lp(self.device_id.as_bytes())
            .signing_key(&self.dsk)
            .raw(self.dxk.as_bytes())
            .u64(self.created)
            .finish()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Platform {
    Macos,
    Linux,
    Windows,
    Android,
    Ios,
    #[serde(other)]
    Unknown,
}

/// `POST /v1/devices`. The certificate's device id is the `did` of the
/// token making the request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegisterDevice {
    pub certificate: DeviceCertificate,
    pub platform: Platform,
    pub chord_version: String,
    /// The device's name, as an envelope under the epoch key.
    pub label: Bytes,
    /// Whether the computer collects the messages phones leave for it.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub collects_messages: bool,
    /// Whether it also collects those with parts.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub collects_parts: bool,
}

/// `PATCH /v1/devices/me` and `PATCH /v1/devices/<id>`. Absent fields stay
/// as they are. Of another device than the caller's, only the label can be
/// changed.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct UpdateDevice {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub chord_version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub label: Option<Bytes>,
    /// Whether the computer collects the messages phones leave for it.
    /// Absent beside a `chord_version`, it does not: that version says
    /// nothing of messages.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub collects_messages: Option<bool>,
    /// Whether it also collects those with parts. Absent beside a
    /// `chord_version` or a `collects_messages`, it does not.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub collects_parts: Option<bool>,
}

/// A registered device.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Device {
    pub id: Id,
    pub certificate: DeviceCertificate,
    pub platform: Platform,
    pub chord_version: String,
    pub label: Bytes,
    pub registered: u64,
    pub last_seen: u64,
    /// Whether this is the device making the request.
    #[serde(default)]
    pub current: bool,
    /// For a phone, the desktop that added it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub added_by: Option<Id>,
    /// Whether the computer collects the messages phones leave for it. A
    /// phone leaves none for a device without this.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub collects_messages: bool,
    /// Whether it also collects those with parts. A phone leaves none with
    /// parts for a device without this.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub collects_parts: bool,
}

/// `GET /v1/devices`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceList {
    #[serde(default)]
    pub devices: Vec<Device>,
    /// Goes up each time a device registers, devices are removed, a label is
    /// written or the keys are rotated.
    #[serde(default)]
    pub version: u64,
    /// The head of the account's removal log.
    #[serde(default)]
    pub removals: RemovalHead,
    /// Every serving instance can keep and return rotation proofs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rotation_device_proof: Option<bool>,
}
