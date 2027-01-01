//! The account table's items as the design gives them: their keys, their
//! attributes, and the reads and batches over them.

use std::collections::HashMap;
use std::fmt::Display;
use std::time::Duration;

use aws_sdk_dynamodb::primitives::Blob;
use aws_sdk_dynamodb::types::{AttributeValue, KeysAndAttributes};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chord_account_wire::{
    AccountSettings, AnswerPhonePairing, Asset, Bytes, Device, DeviceCertificate, Encapsulated,
    ExchangeKey, Fixed, HistoryEntry, HistoryReason, HybridSignature, Id, JoinPhonePairing,
    Keyring, OlderKey, Pairing, PairingState, PhonePairing, PhonePairingAnswer, PhonePairingState,
    PhonePairingStatus, Platform, Record, RegisterDevice, RemovalHead, RemovalStatement,
    RotationDeviceProof, RotationStatement, SealedAccountKey, Segment, Sha256, SigningPublicKey,
    Transcript,
};

use crate::App;
use crate::error::{ApiError, Result};

pub type Item = HashMap<String, AttributeValue>;

pub const DAY: u64 = 86_400;
/// The `sweep_pk` of every item the sweep visits.
pub const SWEEP: &str = "SWEEP";
/// How long after a URL to put an object was issued the object may still
/// arrive: the URL's life and a minute for a PUT under way.
pub const URL_DEAD: u64 = crate::storage::URL_SECONDS + 60;
pub const META: &str = "META";
pub const KEYS: &str = "KEYS";
pub const LINK: &str = "LINK";
pub const PURGE: &str = "PURGE";
pub const PHONE_PAIRING: &str = "PHONEPAIRING";
pub const TICKET: &str = "TICKET";
/// A `REVOKED` item outlives every refresh token of the device by a day.
pub const REVOKED_TTL: u64 = 31 * DAY;
pub const HISTORY_TTL: u64 = 30 * DAY;
pub const FEED_TTL: u64 = 90 * DAY;
/// A deleted record is removed by the sweep this long after its deletion.
pub const TOMBSTONE_AGE: u64 = 90 * DAY;

/// The sort key prefixes of the items a reset leaves to the sweep. Each
/// carries `gen`, the account's generation when it was written.
pub const GENERATION_PREFIXES: [&str; 9] = [
    "REC#",
    "HIST#",
    "FEED#",
    "ROTATION#",
    "REMOVAL#",
    "PAIRING#",
    "TRANSCRIPT#",
    "SEG#",
    "ASSET#",
];

pub fn pk(account: &Id) -> String {
    format!("ACCOUNT#{account}")
}

/// A number in a sort key, zero-padded to 20 digits so it sorts.
pub fn pad(number: u64) -> String {
    format!("{number:020}")
}

pub fn device_sk(device: &Id) -> String {
    format!("DEVICE#{device}")
}

pub fn revoked_sk(device: &Id) -> String {
    format!("REVOKED#{device}")
}

pub fn record_sk(kind: &str, id: &str) -> String {
    format!("REC#{kind}#{id}")
}

pub fn history_sk(kind: &str, id: &str, version: u64) -> String {
    format!("HIST#{kind}#{id}#{}", pad(version))
}

pub fn feed_sk(position: u64) -> String {
    format!("FEED#{}", pad(position))
}

pub fn rotation_sk(to_epoch: u32) -> String {
    format!("ROTATION#{}", pad(u64::from(to_epoch)))
}

pub fn removal_sk(seq: u32) -> String {
    format!("REMOVAL#{}", pad(u64::from(seq)))
}

pub fn pairing_sk(pairing: &Id) -> String {
    format!("PAIRING#{pairing}")
}

pub fn phone_pairing_key(pairing: &Id) -> Item {
    key(format!("PHONEPAIRING#{pairing}"), PHONE_PAIRING)
}

pub fn reset_sk(generation: u64) -> String {
    format!("RESET#{}", pad(generation))
}

pub fn rate_sk(counter: &str, hour: u64) -> String {
    format!("RATE#{counter}#{}", pad(hour))
}

pub fn link_pk(github_hash: &str) -> String {
    format!("GITHUB#{github_hash}")
}

pub fn purge_pk(account: &Id) -> String {
    format!("PURGE#{account}")
}

pub fn key(pk: impl Into<String>, sk: impl Into<String>) -> Item {
    HashMap::from([("pk".to_owned(), s(pk)), ("sk".to_owned(), s(sk))])
}

pub fn s(value: impl Into<String>) -> AttributeValue {
    AttributeValue::S(value.into())
}

pub fn n(value: impl Display) -> AttributeValue {
    AttributeValue::N(value.to_string())
}

pub fn b(value: impl Into<Vec<u8>>) -> AttributeValue {
    AttributeValue::B(Blob::new(value))
}

/// The two attributes a hybrid key or signature is stored as: the Ed25519
/// half under `name` and the ML-DSA-65 half under `name` with `_ml_dsa`
/// after it.
fn hybrid_attrs(name: &str, ed25519: &[u8], ml_dsa_65: &[u8]) -> [(String, AttributeValue); 2] {
    [
        (name.to_owned(), b(ed25519.to_vec())),
        (format!("{name}_ml_dsa"), b(ml_dsa_65.to_vec())),
    ]
}

pub fn signing_key_attrs(name: &str, key: &SigningPublicKey) -> [(String, AttributeValue); 2] {
    hybrid_attrs(name, key.ed25519.as_bytes(), key.ml_dsa_65.as_bytes())
}

pub fn signature_attrs(name: &str, signature: &HybridSignature) -> [(String, AttributeValue); 2] {
    hybrid_attrs(
        name,
        signature.ed25519.as_bytes(),
        signature.ml_dsa_65.as_bytes(),
    )
}

pub fn malformed(name: &str) -> ApiError {
    ApiError::internal(format!("an item's {name} is missing or malformed"))
}

/// Typed reads of an item's attributes. A malformed attribute is the
/// server's failure.
pub trait Attrs {
    fn attr(&self, name: &str) -> Option<&AttributeValue>;

    fn str(&self, name: &str) -> Result<&str> {
        self.opt_str(name)?.ok_or_else(|| malformed(name))
    }

    fn opt_str(&self, name: &str) -> Result<Option<&str>> {
        match self.attr(name) {
            None => Ok(None),
            Some(AttributeValue::S(value)) => Ok(Some(value)),
            Some(_) => Err(malformed(name)),
        }
    }

    fn opt_num(&self, name: &str) -> Result<Option<u64>> {
        match self.attr(name) {
            None => Ok(None),
            Some(AttributeValue::N(value)) => value.parse().map(Some).map_err(|_| malformed(name)),
            Some(_) => Err(malformed(name)),
        }
    }

    /// A number, 0 when it is absent.
    fn num(&self, name: &str) -> Result<u64> {
        Ok(self.opt_num(name)?.unwrap_or(0))
    }

    fn small(&self, name: &str) -> Result<u32> {
        u32::try_from(self.num(name)?).map_err(|_| malformed(name))
    }

    fn opt_bytes(&self, name: &str) -> Result<Option<Vec<u8>>> {
        match self.attr(name) {
            None => Ok(None),
            Some(AttributeValue::B(value)) => Ok(Some(value.as_ref().to_vec())),
            Some(_) => Err(malformed(name)),
        }
    }

    fn bytes(&self, name: &str) -> Result<Vec<u8>> {
        self.opt_bytes(name)?.ok_or_else(|| malformed(name))
    }

    fn fixed<const N: usize>(&self, name: &str) -> Result<Fixed<N>> {
        let bytes: [u8; N] = self.bytes(name)?.try_into().map_err(|_| malformed(name))?;
        Ok(Fixed::from(bytes))
    }

    fn opt_fixed<const N: usize>(&self, name: &str) -> Result<Option<Fixed<N>>> {
        self.opt_bytes(name)?
            .map(|bytes| {
                let bytes: [u8; N] = bytes.try_into().map_err(|_| malformed(name))?;
                Ok(Fixed::from(bytes))
            })
            .transpose()
    }

    /// A hybrid signing key, its Ed25519 half under `name` and its ML-DSA-65
    /// half under `name` with `_ml_dsa` after it.
    fn signing_key(&self, name: &str) -> Result<SigningPublicKey> {
        Ok(SigningPublicKey {
            ed25519: self.fixed(name)?,
            ml_dsa_65: self.fixed(&format!("{name}_ml_dsa"))?,
        })
    }

    /// A hybrid signature, stored as [`Attrs::signing_key`] stores a key.
    fn signature(&self, name: &str) -> Result<HybridSignature> {
        Ok(HybridSignature {
            ed25519: self.fixed(name)?,
            ml_dsa_65: self.fixed(&format!("{name}_ml_dsa"))?,
        })
    }

    fn id(&self, name: &str) -> Result<Id> {
        self.str(name)?.parse().map_err(|_| malformed(name))
    }

    fn opt_id(&self, name: &str) -> Result<Option<Id>> {
        self.opt_str(name)?
            .map(|text| text.parse().map_err(|_| malformed(name)))
            .transpose()
    }

    /// A boolean, false when it is absent.
    fn flag(&self, name: &str) -> Result<bool> {
        match self.attr(name) {
            None => Ok(false),
            Some(AttributeValue::Bool(value)) => Ok(*value),
            Some(_) => Err(malformed(name)),
        }
    }

    fn opt_map(&self, name: &str) -> Result<Option<&Item>> {
        match self.attr(name) {
            None => Ok(None),
            Some(AttributeValue::M(value)) => Ok(Some(value)),
            Some(_) => Err(malformed(name)),
        }
    }

    fn list(&self, name: &str) -> Result<&[AttributeValue]> {
        match self.attr(name) {
            None => Ok(&[]),
            Some(AttributeValue::L(value)) => Ok(value),
            Some(_) => Err(malformed(name)),
        }
    }

    /// Whether the item has a `ttl` that has passed. Reads of items that
    /// expire ignore those that have, since DynamoDB removes them late.
    fn expired(&self, now: u64) -> Result<bool> {
        Ok(self.opt_num("ttl")?.is_some_and(|ttl| ttl <= now))
    }

    /// Whether the item was written in `generation`. One of an earlier
    /// generation is what a reset left for the sweep, and reads as absent.
    fn live(&self, generation: u64) -> Result<bool> {
        Ok(self.opt_num("gen")?.unwrap_or(0) >= generation)
    }
}

impl Attrs for Item {
    fn attr(&self, name: &str) -> Option<&AttributeValue> {
        self.get(name)
    }
}

/// The part of an item's sort key after `prefix`.
pub fn sk_rest<'a>(item: &'a Item, prefix: &str) -> Result<&'a str> {
    item.str("sk")?
        .strip_prefix(prefix)
        .ok_or_else(|| malformed("sk"))
}

/// Attribute names and values for an expression, each under a placeholder,
/// so no attribute collides with a reserved word.
#[derive(Debug, Default)]
pub struct Expr {
    pub names: HashMap<String, String>,
    pub values: HashMap<String, AttributeValue>,
}

impl Expr {
    pub fn name(&mut self, name: &str) -> String {
        let placeholder = format!("#{name}");
        self.names.insert(placeholder.clone(), name.to_owned());
        placeholder
    }

    pub fn value(&mut self, value: AttributeValue) -> String {
        let placeholder = format!(":v{}", self.values.len());
        self.values.insert(placeholder.clone(), value);
        placeholder
    }

    pub fn names(&self) -> Option<HashMap<String, String>> {
        (!self.names.is_empty()).then(|| self.names.clone())
    }

    pub fn values(&self) -> Option<HashMap<String, AttributeValue>> {
        (!self.values.is_empty()).then(|| self.values.clone())
    }
}

fn platform_name(platform: Platform) -> String {
    match serde_json::to_value(platform) {
        Ok(serde_json::Value::String(name)) => name,
        _ => "unknown".to_owned(),
    }
}

fn platform_from(name: &str) -> Platform {
    serde_json::from_value(serde_json::Value::String(name.to_owned())).unwrap_or(Platform::Unknown)
}

/// Whether the platform is a phone's. Only a phone pairing registers one,
/// and only one gets device tickets.
pub fn is_phone(platform: Platform) -> bool {
    matches!(platform, Platform::Android | Platform::Ios)
}

/// The `META` item.
#[derive(Debug, Clone, Default)]
pub struct Meta {
    pub created: u64,
    pub github_hash: String,
    pub terms_version: String,
    pub terms_at: u64,
    pub signed_out_at: u64,
    pub feed: u64,
    pub feed_floor: u64,
    /// The resets the account has had.
    pub generation: u64,
    pub devices_version: u64,
    pub schemas: HashMap<String, u32>,
    pub records: u64,
    pub record_bytes: u64,
    pub transcript_bytes: u64,
    pub assets: u32,
    pub asset_bytes: u64,
    pub devices: u32,
    /// The head of the removal log.
    pub removals: RemovalHead,
    pub settings: AccountSettings,
    /// The last object key the daily search for unnamed objects reached,
    /// absent when the next search starts from the first.
    pub orphans_after: Option<String>,
    /// Whether the account is cut off from the relay, which only the
    /// workflow that blocks an account writes.
    pub relay_blocked: bool,
}

/// Whether `META`'s `relay_blocked` cuts the account off from the relay. It
/// is absent or 0 for an account that is not, and 1 for one that is. Any
/// other value is logged and counts as a block, so that a block written
/// wrongly still holds, and the account's other requests are not refused for
/// it.
pub fn relay_blocked(item: &Item) -> bool {
    match item.get("relay_blocked") {
        None => false,
        Some(AttributeValue::N(value)) => match value.parse::<u64>() {
            Ok(0) => false,
            Ok(1) => true,
            _ => malformed_block(),
        },
        Some(_) => malformed_block(),
    }
}

fn malformed_block() -> bool {
    tracing::error!(
        "an account's relay_blocked is neither 0 nor 1, so the relay counts as blocked for it"
    );
    true
}

impl Meta {
    pub fn from_item(item: &Item) -> Result<Self> {
        let mut schemas = HashMap::new();
        if let Some(map) = item.opt_map("schemas")? {
            for kind in map.keys() {
                schemas.insert(kind.clone(), map.small(kind)?);
            }
        }
        let settings = match item.opt_map("settings")? {
            None => AccountSettings::default(),
            Some(map) => AccountSettings {
                transcript_retention_days: map
                    .opt_num("transcript_retention_days")?
                    .map(|days| u32::try_from(days).map_err(|_| malformed("settings")))
                    .transpose()?,
            },
        };
        Ok(Self {
            created: item.num("created")?,
            github_hash: item.opt_str("github_hash")?.unwrap_or_default().to_owned(),
            terms_version: item
                .opt_str("terms_version")?
                .unwrap_or_default()
                .to_owned(),
            terms_at: item.opt_num("terms_at")?.unwrap_or(0),
            signed_out_at: item.num("signed_out_at")?,
            feed: item.num("feed")?,
            feed_floor: item.num("feed_floor")?,
            generation: item.num("generation")?,
            devices_version: item.num("devices_version")?,
            schemas,
            records: item.num("records")?,
            record_bytes: item.num("record_bytes")?,
            transcript_bytes: item.num("transcript_bytes")?,
            assets: item.small("assets")?,
            asset_bytes: item.num("asset_bytes")?,
            devices: item.small("devices")?,
            removals: RemovalHead {
                seq: item.opt_num("removals")?.map_or(Ok(0), |seq| {
                    u32::try_from(seq).map_err(|_| malformed("removals"))
                })?,
                hash: item
                    .opt_fixed("removals_head")?
                    .unwrap_or(RemovalHead::EMPTY.hash),
            },
            settings,
            orphans_after: item.opt_str("orphans_after")?.map(str::to_owned),
            relay_blocked: relay_blocked(item),
        })
    }

    /// The highest schema written of `kind`, 0 when none is.
    pub fn schema(&self, kind: &str) -> u32 {
        self.schemas.get(kind).copied().unwrap_or(0)
    }
}

pub fn schemas_attr(schemas: &HashMap<String, u32>) -> AttributeValue {
    AttributeValue::M(
        schemas
            .iter()
            .map(|(kind, schema)| (kind.clone(), n(schema)))
            .collect(),
    )
}

pub fn settings_attr(settings: &AccountSettings) -> AttributeValue {
    let mut map = HashMap::new();
    if let Some(days) = settings.transcript_retention_days {
        map.insert("transcript_retention_days".to_owned(), n(days));
    }
    AttributeValue::M(map)
}

/// A `DEVICE` item.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredDevice {
    pub id: Id,
    pub dsk: SigningPublicKey,
    pub dxk: ExchangeKey,
    pub created: u64,
    pub signature: HybridSignature,
    pub platform: Platform,
    pub chord_version: String,
    pub label: Bytes,
    pub registered: u64,
    pub last_seen: u64,
    pub sealed: Option<SealedAccountKey>,
    /// For a phone, the desktop that added it.
    pub added_by: Option<Id>,
    /// Whether the computer collects messages. Never set of a phone.
    pub collects_messages: bool,
    /// Whether it also collects those with parts. Never set without
    /// `collects_messages`.
    pub collects_parts: bool,
}

impl StoredDevice {
    pub fn register(registration: &RegisterDevice, now: u64) -> Self {
        let certificate = &registration.certificate;
        let collects = registration.collects_messages && !is_phone(registration.platform);
        Self {
            id: certificate.device_id,
            dsk: certificate.dsk.clone(),
            dxk: certificate.dxk,
            created: certificate.created,
            signature: certificate.signature.clone(),
            platform: registration.platform,
            chord_version: registration.chord_version.clone(),
            label: registration.label.clone(),
            registered: now,
            last_seen: now,
            sealed: None,
            added_by: None,
            collects_messages: collects,
            collects_parts: collects && registration.collects_parts,
        }
    }

    pub fn from_item(item: &Item) -> Result<Self> {
        let sealed = match item.opt_map("sealed")? {
            None => None,
            Some(map) => Some(SealedAccountKey {
                epoch: map.small("epoch")?,
                enc: map.fixed("enc")?,
                ciphertext: map.fixed("key")?,
            }),
        };
        Ok(Self {
            id: sk_rest(item, "DEVICE#")?
                .parse()
                .map_err(|_| malformed("sk"))?,
            dsk: item.signing_key("dsk")?,
            dxk: item.fixed("dxk")?,
            created: item.num("created")?,
            signature: item.signature("signature")?,
            platform: platform_from(item.str("platform")?),
            chord_version: item.str("chord_version")?.to_owned(),
            label: Bytes(item.opt_bytes("label")?.unwrap_or_default()),
            registered: item.num("registered")?,
            last_seen: item.num("last_seen")?,
            sealed,
            added_by: item.opt_fixed("added_by")?,
            collects_messages: item.flag("collects_messages")?,
            collects_parts: item.flag("collects_parts")?,
        })
    }

    pub fn to_item(&self, account: &Id) -> Item {
        let mut item = key(pk(account), device_sk(&self.id));
        item.extend(signing_key_attrs("dsk", &self.dsk));
        item.insert("dxk".into(), b(self.dxk.as_bytes().to_vec()));
        item.insert("created".into(), n(self.created));
        item.extend(signature_attrs("signature", &self.signature));
        item.insert("platform".into(), s(platform_name(self.platform)));
        item.insert("chord_version".into(), s(&self.chord_version));
        item.insert("label".into(), b(self.label.0.clone()));
        item.insert("registered".into(), n(self.registered));
        item.insert("last_seen".into(), n(self.last_seen));
        if let Some(sealed) = &self.sealed {
            item.insert("sealed".into(), sealed_attr(sealed));
        }
        if let Some(added_by) = &self.added_by {
            item.insert("added_by".into(), b(added_by.as_bytes().to_vec()));
        }
        if self.collects_messages {
            item.insert("collects_messages".into(), AttributeValue::Bool(true));
        }
        if self.collects_parts {
            item.insert("collects_parts".into(), AttributeValue::Bool(true));
        }
        item
    }

    pub fn certificate(&self, account: Id) -> DeviceCertificate {
        DeviceCertificate {
            account_id: account,
            device_id: self.id,
            dsk: self.dsk.clone(),
            dxk: self.dxk,
            created: self.created,
            signature: self.signature.clone(),
        }
    }

    pub fn to_wire(&self, account: Id, current: bool) -> Device {
        Device {
            id: self.id,
            certificate: self.certificate(account),
            platform: self.platform,
            chord_version: self.chord_version.clone(),
            label: self.label.clone(),
            registered: self.registered,
            last_seen: self.last_seen,
            current,
            added_by: self.added_by,
            collects_messages: self.collects_messages,
            collects_parts: self.collects_parts,
        }
    }
}

pub fn sealed_attr(sealed: &SealedAccountKey) -> AttributeValue {
    AttributeValue::M(HashMap::from([
        ("epoch".to_owned(), n(sealed.epoch)),
        ("enc".to_owned(), b(sealed.enc.as_bytes().to_vec())),
        ("key".to_owned(), b(sealed.ciphertext.as_bytes().to_vec())),
    ]))
}

pub fn revoked_item(account: &Id, device: &Id, now: u64) -> Item {
    let mut item = key(pk(account), revoked_sk(device));
    item.insert("removed_at".into(), n(now));
    item.insert("ttl".into(), n(now + REVOKED_TTL));
    item
}

/// The `KEYS` item: the ASPK and the keyring, whose latest epoch is the
/// account's.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredKeys {
    pub aspk: SigningPublicKey,
    pub keyring: Keyring,
}

impl StoredKeys {
    pub fn from_item(item: &Item) -> Result<Self> {
        let mut older = Vec::new();
        for entry in item.list("older")? {
            let AttributeValue::M(entry) = entry else {
                return Err(malformed("older"));
            };
            older.push(OlderKey {
                epoch: entry.small("epoch")?,
                wrapped: Bytes(entry.bytes("wrapped")?),
            });
        }
        Ok(Self {
            aspk: item.signing_key("aspk")?,
            keyring: Keyring {
                latest: item.small("epoch")?,
                wrapped: Bytes(item.bytes("wrapped")?),
                older,
            },
        })
    }

    pub fn to_item(&self, account: &Id) -> Item {
        let mut item = key(pk(account), KEYS);
        item.extend(signing_key_attrs("aspk", &self.aspk));
        item.insert("epoch".into(), n(self.keyring.latest));
        item.insert("wrapped".into(), b(self.keyring.wrapped.0.clone()));
        item.insert(
            "older".into(),
            AttributeValue::L(
                self.keyring
                    .older
                    .iter()
                    .map(|older| {
                        AttributeValue::M(HashMap::from([
                            ("epoch".to_owned(), n(older.epoch)),
                            ("wrapped".to_owned(), b(older.wrapped.0.clone())),
                        ]))
                    })
                    .collect(),
            ),
        );
        item
    }

    pub fn epoch(&self) -> u32 {
        self.keyring.latest
    }
}

pub fn rotation_item(account: &Id, statement: &RotationStatement) -> Item {
    let mut item = key(pk(account), rotation_sk(statement.to_epoch));
    item.insert("from_epoch".into(), n(statement.from_epoch));
    item.insert("to_epoch".into(), n(statement.to_epoch));
    item.extend(signing_key_attrs("aspk", &statement.aspk));
    item.insert("created".into(), n(statement.created));
    item.extend(signature_attrs("signature", &statement.signature));
    if let Some(proof) = &statement.device_proof {
        let mut map = Item::from([("device_id".into(), s(proof.device_id.to_string()))]);
        map.extend(signature_attrs("signature", &proof.signature));
        item.insert("device_proof".into(), AttributeValue::M(map));
    }
    item
}

pub fn rotation_from_item(account: Id, item: &Item) -> Result<RotationStatement> {
    Ok(RotationStatement {
        account_id: account,
        from_epoch: item.small("from_epoch")?,
        to_epoch: item.small("to_epoch")?,
        aspk: item.signing_key("aspk")?,
        created: item.num("created")?,
        signature: item.signature("signature")?,
        device_proof: item
            .opt_map("device_proof")?
            .map(|map| -> Result<_> {
                Ok(RotationDeviceProof {
                    device_id: map.id("device_id")?,
                    signature: map.signature("signature")?,
                })
            })
            .transpose()?,
    })
}

/// A `REMOVAL` item: the statement, and the certificate of the device that
/// made it as its `DEVICE` item held it, each attribute under its name with
/// `by_` before it.
pub fn removal_item(account: &Id, statement: &RemovalStatement, by: &StoredDevice) -> Item {
    let mut item = key(pk(account), removal_sk(statement.seq));
    item.insert("previous".into(), b(statement.previous.as_bytes().to_vec()));
    item.insert("removed".into(), s(statement.removed.to_string()));
    item.insert("by".into(), s(statement.by.to_string()));
    item.insert("created".into(), n(statement.created));
    item.extend(signature_attrs("signature", &statement.signature));
    item.extend(signing_key_attrs("by_dsk", &by.dsk));
    item.insert("by_dxk".into(), b(by.dxk.as_bytes().to_vec()));
    item.insert("by_created".into(), n(by.created));
    item.extend(signature_attrs("by_signature", &by.signature));
    item
}

/// The statement a `REMOVAL` item holds, with its removing device's
/// certificate.
pub fn removal_from_item(account: Id, item: &Item) -> Result<RemovalStatement> {
    let seq = sk_rest(item, "REMOVAL#")?
        .parse::<u32>()
        .map_err(|_| malformed("sk"))?;
    let by = item.id("by")?;
    Ok(RemovalStatement {
        seq,
        previous: item.fixed("previous")?,
        removed: item.id("removed")?,
        by,
        created: item.num("created")?,
        signature: item.signature("signature")?,
        by_certificate: Some(DeviceCertificate {
            account_id: account,
            device_id: by,
            dsk: item.signing_key("by_dsk")?,
            dxk: item.fixed("by_dxk")?,
            created: item.num("by_created")?,
            signature: item.signature("by_signature")?,
        }),
    })
}

/// A `REC` item. A deleted record keeps its item until the sweep removes it,
/// with its tombstone as its body, or without a body when it was deleted
/// without one.
pub fn record_item(account: &Id, record: &Record) -> Item {
    let mut item = key(pk(account), record_sk(&record.kind, &record.id));
    item.insert("version".into(), n(record.version));
    item.insert("schema".into(), n(record.schema));
    item.insert("updated".into(), n(record.updated));
    item.insert("updated_by".into(), s(record.updated_by.to_string()));
    item.insert("chord_version".into(), s(&record.chord_version));
    item.insert("size".into(), n(record.size));
    item.insert("deleted".into(), AttributeValue::Bool(record.deleted));
    if let Some(body) = &record.body {
        item.insert("body".into(), b(body.0.clone()));
    }
    if record.deleted {
        item.insert("sweep_pk".into(), s(SWEEP));
        item.insert("sweep_due".into(), n(record.updated + TOMBSTONE_AGE));
    }
    item
}

pub fn record_from_item(item: &Item) -> Result<Record> {
    let (kind, id) = sk_rest(item, "REC#")?
        .split_once('#')
        .ok_or_else(|| malformed("sk"))?;
    Ok(Record {
        kind: kind.to_owned(),
        id: id.to_owned(),
        version: item.num("version")?,
        schema: item.small("schema")?,
        updated: item.num("updated")?,
        updated_by: item.id("updated_by")?,
        chord_version: item
            .opt_str("chord_version")?
            .unwrap_or_default()
            .to_owned(),
        size: item.num("size")?,
        deleted: item.flag("deleted")?,
        body: item.opt_bytes("body")?.map(Bytes),
    })
}

/// The bytes a record takes in a response, roughly: its body as base64 and
/// its other fields.
pub fn record_weight(record: &Record) -> usize {
    let body = record.body.as_ref().map_or(0, |body| body.0.len());
    body.div_ceil(3) * 4 + 256
}

fn reason_name(reason: HistoryReason) -> &'static str {
    match reason {
        HistoryReason::Deleted => "deleted",
        HistoryReason::Replaced | HistoryReason::Unknown => "replaced",
    }
}

/// A `HIST` item: the version `record` as it was before it was replaced or
/// deleted at `at`.
pub fn history_item(account: &Id, record: &Record, reason: HistoryReason, at: u64) -> Item {
    let mut item = record_item(account, record);
    item.insert(
        "sk".into(),
        s(history_sk(&record.kind, &record.id, record.version)),
    );
    item.remove("deleted");
    item.remove("sweep_pk");
    item.remove("sweep_due");
    item.insert("reason".into(), s(reason_name(reason)));
    item.insert("at".into(), n(at));
    item.insert("ttl".into(), n(at + HISTORY_TTL));
    item
}

fn history_names(item: &Item) -> Result<(String, String, u64)> {
    let rest = sk_rest(item, "HIST#")?;
    let mut parts = rest.split('#');
    match (parts.next(), parts.next(), parts.next(), parts.next()) {
        (Some(kind), Some(id), Some(version), None) => Ok((
            kind.to_owned(),
            id.to_owned(),
            version.parse().map_err(|_| malformed("sk"))?,
        )),
        _ => Err(malformed("sk")),
    }
}

pub fn history_entry(item: &Item) -> Result<HistoryEntry> {
    let (kind, id, version) = history_names(item)?;
    let reason = match item.str("reason")? {
        "deleted" => HistoryReason::Deleted,
        "replaced" => HistoryReason::Replaced,
        _ => HistoryReason::Unknown,
    };
    Ok(HistoryEntry {
        kind,
        id,
        version,
        schema: item.small("schema")?,
        updated_by: item.opt_id("updated_by")?,
        reason,
        at: item.num("at")?,
        expires: item.num("ttl")?,
    })
}

pub fn history_record(item: &Item) -> Result<Record> {
    let (kind, id, version) = history_names(item)?;
    Ok(Record {
        kind,
        id,
        version,
        schema: item.small("schema")?,
        updated: item.num("updated")?,
        updated_by: item.id("updated_by")?,
        chord_version: item
            .opt_str("chord_version")?
            .unwrap_or_default()
            .to_owned(),
        size: item.num("size")?,
        deleted: false,
        body: item.opt_bytes("body")?.map(Bytes),
    })
}

/// A pairing stays open ten minutes.
pub const PAIRING_OPEN: u64 = 600;

/// A `PAIRING` item.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredPairing {
    pub id: Id,
    pub joiner: Id,
    pub platform: Platform,
    pub chord_version: String,
    pub msg_a: Bytes,
    /// The joiner's ephemeral X-Wing public key.
    pub xwing: ExchangeKey,
    pub msg_b: Option<Bytes>,
    /// The approver's encapsulation to `xwing`.
    pub enc: Option<Encapsulated>,
    pub sealed: Option<Fixed<56>>,
    pub approver: Option<Id>,
    /// The stored state, never `expired`, which is read from the time.
    pub state: PairingState,
    pub created: u64,
    pub ttl: u64,
}

pub fn state_name(state: PairingState) -> &'static str {
    match state {
        PairingState::Pending => "pending",
        PairingState::Answered => "answered",
        PairingState::Declined => "declined",
        PairingState::Joined => "joined",
        PairingState::Mismatch => "mismatch",
        PairingState::Expired => "expired",
        PairingState::Unknown => "unknown",
    }
}

impl StoredPairing {
    pub fn from_item(item: &Item) -> Result<Self> {
        let state = match item.str("state")? {
            "pending" => PairingState::Pending,
            "answered" => PairingState::Answered,
            "declined" => PairingState::Declined,
            "joined" => PairingState::Joined,
            "mismatch" => PairingState::Mismatch,
            "expired" => PairingState::Expired,
            _ => PairingState::Unknown,
        };
        let msg_b = item.opt_bytes("msg_b")?.map(Bytes);
        let enc = item.opt_fixed("enc")?;
        let sealed = item.opt_fixed("sealed")?;
        let approver = item.opt_id("approver")?;
        // A pairing past its answer holds the whole answer, so a joiner is
        // never shown part of one.
        let answered = matches!(
            state,
            PairingState::Answered | PairingState::Joined | PairingState::Mismatch
        );
        if answered && (msg_b.is_none() || enc.is_none() || sealed.is_none() || approver.is_none())
        {
            return Err(malformed("an answered pairing's answer"));
        }
        Ok(Self {
            id: sk_rest(item, "PAIRING#")?
                .parse()
                .map_err(|_| malformed("sk"))?,
            joiner: item.id("joiner")?,
            platform: platform_from(item.str("platform")?),
            chord_version: item.str("chord_version")?.to_owned(),
            msg_a: Bytes(item.bytes("msg_a")?),
            xwing: item.fixed("xwing")?,
            msg_b,
            enc,
            sealed,
            approver,
            state,
            created: item.num("created")?,
            ttl: item.num("ttl")?,
        })
    }

    pub fn to_item(&self, account: &Id) -> Item {
        let mut item = key(pk(account), pairing_sk(&self.id));
        item.insert("joiner".into(), s(self.joiner.to_string()));
        item.insert("platform".into(), s(platform_name(self.platform)));
        item.insert("chord_version".into(), s(&self.chord_version));
        item.insert("msg_a".into(), b(self.msg_a.0.clone()));
        item.insert("xwing".into(), b(self.xwing.as_bytes().to_vec()));
        if let Some(msg_b) = &self.msg_b {
            item.insert("msg_b".into(), b(msg_b.0.clone()));
        }
        if let Some(enc) = &self.enc {
            item.insert("enc".into(), b(enc.as_bytes().to_vec()));
        }
        if let Some(sealed) = &self.sealed {
            item.insert("sealed".into(), b(sealed.as_bytes().to_vec()));
        }
        if let Some(approver) = &self.approver {
            item.insert("approver".into(), s(approver.to_string()));
        }
        item.insert("state".into(), s(state_name(self.state)));
        item.insert("created".into(), n(self.created));
        item.insert("ttl".into(), n(self.ttl));
        item
    }

    pub fn expires(&self) -> u64 {
        self.created + PAIRING_OPEN
    }

    /// The state as of `now`: an open pairing past its ten minutes is
    /// expired.
    pub fn state_at(&self, now: u64) -> PairingState {
        match self.state {
            PairingState::Pending | PairingState::Answered if now >= self.expires() => {
                PairingState::Expired
            }
            state => state,
        }
    }

    /// The pairing as `viewer` sees it: only the device that started it sees
    /// the answer, which is `msg_b`, `enc` and `sealed`.
    pub fn to_wire(&self, now: u64, viewer: &Id) -> Pairing {
        let joiner = *viewer == self.joiner;
        Pairing {
            id: self.id,
            state: self.state_at(now),
            joiner_device_id: self.joiner,
            platform: self.platform,
            chord_version: self.chord_version.clone(),
            msg_a: self.msg_a.clone(),
            xwing: self.xwing,
            created: self.created,
            expires: self.expires(),
            approver_device_id: self.approver,
            msg_b: self.msg_b.clone().filter(|_| joiner),
            enc: self.enc.filter(|_| joiner),
            sealed: self.sealed.filter(|_| joiner),
        }
    }
}

/// How long an open phone pairing waits for a phone.
pub const PHONE_PAIRING_OPEN: u64 = 5 * 60;
/// How long after the join the desktop may answer.
pub const PHONE_PAIRING_JOINED: u64 = 5 * 60;
/// How long after the answer the phone may finish.
pub const PHONE_PAIRING_ANSWERED: u64 = 10 * 60;
/// How long a phone pairing is kept after its `expires`.
pub const PHONE_PAIRING_KEPT: u64 = 3600;

/// A `PHONEPAIRING` item.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredPhonePairing {
    pub id: Id,
    pub account: Id,
    /// The desktop that opened it.
    pub desktop: Id,
    /// The account's generation at the open and, once answered, at the
    /// answer.
    pub generation: u64,
    pub commitment: Sha256,
    /// The desktop's one-time X-Wing public key.
    pub xwing: ExchangeKey,
    /// The stored state, never `expired`, which is read from the time.
    pub state: PhonePairingState,
    pub created: u64,
    /// The join, and when it came.
    pub join: Option<(JoinPhonePairing, u64)>,
    pub reveal: Option<Bytes>,
    pub answer: Option<StoredPhoneAnswer>,
    pub ttl: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredPhoneAnswer {
    pub request: AnswerPhonePairing,
    /// The account's newest epoch at the answer.
    pub epoch: u32,
    pub at: u64,
}

pub fn phone_state_name(state: PhonePairingState) -> &'static str {
    match state {
        PhonePairingState::Open => "open",
        PhonePairingState::Joined => "joined",
        PhonePairingState::Revealed => "revealed",
        PhonePairingState::Answered => "answered",
        PhonePairingState::Cancelled => "cancelled",
        PhonePairingState::Expired => "expired",
        PhonePairingState::Unknown => "unknown",
    }
}

impl StoredPhonePairing {
    pub fn from_item(item: &Item) -> Result<Self> {
        let account = item.id("account_id")?;
        let state = match item.str("state")? {
            "open" => PhonePairingState::Open,
            "joined" => PhonePairingState::Joined,
            "revealed" => PhonePairingState::Revealed,
            "answered" => PhonePairingState::Answered,
            "cancelled" => PhonePairingState::Cancelled,
            _ => return Err(malformed("state")),
        };
        let join = item
            .opt_map("join")?
            .map(|join| -> Result<_> {
                Ok((
                    JoinPhonePairing {
                        xwing: join.fixed("xwing")?,
                        enc: join.fixed("enc")?,
                        poll_hash: join.fixed("poll_hash")?,
                        sealed: Bytes(join.bytes("sealed")?),
                    },
                    join.num("at")?,
                ))
            })
            .transpose()?;
        let reveal = item.opt_bytes("reveal")?.map(Bytes);
        let answer = item
            .opt_map("answer")?
            .map(|answer| -> Result<_> {
                Ok(StoredPhoneAnswer {
                    request: AnswerPhonePairing {
                        enc: answer.fixed("enc")?,
                        sealed: Bytes(answer.bytes("sealed")?),
                        device: registration_from(
                            account,
                            answer
                                .opt_map("device")?
                                .ok_or_else(|| malformed("device"))?,
                        )?,
                    },
                    epoch: answer.small("epoch")?,
                    at: answer.num("at")?,
                })
            })
            .transpose()?;
        // Each state holds everything the states before it brought, so no
        // side is shown part of it.
        let whole = match state {
            PhonePairingState::Joined => join.is_some(),
            PhonePairingState::Revealed => join.is_some() && reveal.is_some(),
            PhonePairingState::Answered => join.is_some() && reveal.is_some() && answer.is_some(),
            _ => true,
        };
        if !whole {
            return Err(malformed("a phone pairing's messages"));
        }
        Ok(Self {
            id: item
                .str("pk")?
                .strip_prefix("PHONEPAIRING#")
                .and_then(|id| id.parse().ok())
                .ok_or_else(|| malformed("pk"))?,
            account,
            desktop: item.id("device_id")?,
            generation: item.num("gen")?,
            commitment: item.fixed("commitment")?,
            xwing: item.fixed("xwing")?,
            state,
            created: item.num("created")?,
            join,
            reveal,
            answer,
            ttl: item.num("ttl")?,
        })
    }

    pub fn to_item(&self) -> Item {
        let mut item = phone_pairing_key(&self.id);
        item.insert("account_id".into(), s(self.account.to_string()));
        item.insert("device_id".into(), s(self.desktop.to_string()));
        item.insert("gen".into(), n(self.generation));
        item.insert("commitment".into(), b(self.commitment.as_bytes().to_vec()));
        item.insert("xwing".into(), b(self.xwing.as_bytes().to_vec()));
        item.insert("state".into(), s(phone_state_name(self.state)));
        item.insert("created".into(), n(self.created));
        if let Some((join, at)) = &self.join {
            item.insert(
                "join".into(),
                AttributeValue::M(HashMap::from([
                    ("xwing".to_owned(), b(join.xwing.as_bytes().to_vec())),
                    ("enc".to_owned(), b(join.enc.as_bytes().to_vec())),
                    (
                        "poll_hash".to_owned(),
                        b(join.poll_hash.as_bytes().to_vec()),
                    ),
                    ("sealed".to_owned(), b(join.sealed.0.clone())),
                    ("at".to_owned(), n(at)),
                ])),
            );
        }
        if let Some(reveal) = &self.reveal {
            item.insert("reveal".into(), b(reveal.0.clone()));
        }
        if let Some(answer) = &self.answer {
            let request = &answer.request;
            item.insert(
                "answer".into(),
                AttributeValue::M(HashMap::from([
                    ("enc".to_owned(), b(request.enc.as_bytes().to_vec())),
                    ("sealed".to_owned(), b(request.sealed.0.clone())),
                    ("device".to_owned(), registration_attr(&request.device)),
                    ("epoch".to_owned(), n(answer.epoch)),
                    ("at".to_owned(), n(answer.at)),
                ])),
            );
        }
        item.insert("ttl".into(), n(self.ttl));
        item
    }

    /// Moves the pairing to `state`, as of `now`, and its `ttl` with it.
    pub fn enter(&mut self, state: PhonePairingState, now: u64) {
        self.state = state;
        let expires = if state == PhonePairingState::Cancelled {
            now
        } else {
            self.expires()
        };
        self.ttl = expires + PHONE_PAIRING_KEPT;
    }

    /// When the time of the state the pairing is in runs out: for a
    /// cancelled one, when it was cancelled.
    pub fn expires(&self) -> u64 {
        match (self.state, &self.join, &self.answer) {
            (PhonePairingState::Joined | PhonePairingState::Revealed, Some((_, at)), _) => {
                at + PHONE_PAIRING_JOINED
            }
            (PhonePairingState::Answered, _, Some(answer)) => answer.at + PHONE_PAIRING_ANSWERED,
            (PhonePairingState::Open, _, _) => self.created + PHONE_PAIRING_OPEN,
            _ => self.ttl.saturating_sub(PHONE_PAIRING_KEPT),
        }
    }

    /// The state as of `now`: one whose time has passed is expired, unless
    /// the pairing was cancelled.
    pub fn state_at(&self, now: u64) -> PhonePairingState {
        if self.state != PhonePairingState::Cancelled && now >= self.expires() {
            PhonePairingState::Expired
        } else {
            self.state
        }
    }

    /// The pairing as the desktop that opened it reads it.
    pub fn to_wire(&self, now: u64) -> PhonePairing {
        PhonePairing {
            id: self.id,
            state: self.state_at(now),
            created: self.created,
            expires: self.expires(),
            join: self.join.as_ref().map(|(join, _)| join.clone()),
        }
    }

    /// The pairing as the phone that joined it reads it. One that was
    /// cancelled or has expired gives its state and neither the reveal nor
    /// the answer.
    pub fn to_status(&self, now: u64) -> PhonePairingStatus {
        let state = self.state_at(now);
        let revealed = matches!(
            state,
            PhonePairingState::Revealed | PhonePairingState::Answered
        );
        let answered = state == PhonePairingState::Answered;
        PhonePairingStatus {
            state,
            expires: self.expires(),
            reveal: self.reveal.clone().filter(|_| revealed),
            answer: self
                .answer
                .as_ref()
                .filter(|_| answered)
                .map(|answer| PhonePairingAnswer {
                    enc: answer.request.enc,
                    sealed: answer.request.sealed.clone(),
                    certificate: answer.request.device.certificate.clone(),
                }),
        }
    }
}

/// The device a phone pairing's finish creates, its attributes named as a
/// `DEVICE` item names them. The certificate's account is the pairing's.
fn registration_attr(device: &RegisterDevice) -> AttributeValue {
    let certificate = &device.certificate;
    let mut map = HashMap::from([
        ("id".to_owned(), s(certificate.device_id.to_string())),
        ("dxk".to_owned(), b(certificate.dxk.as_bytes().to_vec())),
        ("created".to_owned(), n(certificate.created)),
        ("platform".to_owned(), s(platform_name(device.platform))),
        ("chord_version".to_owned(), s(&device.chord_version)),
        ("label".to_owned(), b(device.label.0.clone())),
    ]);
    map.extend(signing_key_attrs("dsk", &certificate.dsk));
    map.extend(signature_attrs("signature", &certificate.signature));
    AttributeValue::M(map)
}

fn registration_from(account: Id, map: &Item) -> Result<RegisterDevice> {
    Ok(RegisterDevice {
        certificate: DeviceCertificate {
            account_id: account,
            device_id: map.id("id")?,
            dsk: map.signing_key("dsk")?,
            dxk: map.fixed("dxk")?,
            created: map.num("created")?,
            signature: map.signature("signature")?,
        },
        platform: platform_from(map.str("platform")?),
        chord_version: map.str("chord_version")?.to_owned(),
        label: Bytes(map.bytes("label")?),
        collects_messages: false,
        collects_parts: false,
    })
}

/// How long a device ticket works.
pub const TICKET_TTL: u64 = 60;

/// A `TICKET` item, under the SHA-256 of the ticket, which the issuer reads
/// and deletes.
pub fn ticket_item(hash: &Sha256, account: &Id, device: &Id, now: u64) -> Item {
    let mut item = key(format!("TICKET#{hash}"), TICKET);
    item.insert("account_id".into(), s(account.to_string()));
    item.insert("device_id".into(), s(device.to_string()));
    item.insert("created".into(), n(now));
    item.insert("ttl".into(), n(now + TICKET_TTL));
    item
}

pub fn transcript_sk(session: &Id) -> String {
    format!("TRANSCRIPT#{session}")
}

/// The sort key of segment `seq` in the `life` of a session's transcript.
/// Each removal of the transcript begins a new life, so segments left by an
/// earlier one sort below every segment of the current one.
pub fn seg_sk(session: &Id, life: u64, seq: u32) -> String {
    format!("SEG#{session}#{}#{}", pad(life), pad(u64::from(seq)))
}

pub fn seg_prefix(session: &Id) -> String {
    format!("SEG#{session}#")
}

pub fn trim_sk(session: &Id) -> String {
    format!("TRIM#{session}")
}

/// A `TRIM` item: the sweep is to remove the segments of the session's
/// earlier lives and those below its first, from `due` on.
pub fn trim_item(account: &Id, session: &Id, due: u64) -> Item {
    let mut item = key(pk(account), trim_sk(session));
    item.insert("sweep_pk".into(), s(SWEEP));
    item.insert("sweep_due".into(), n(due));
    item
}

/// The `sweep_pk` under which the account's transcripts that are not
/// removed are indexed in `generation`.
pub fn held_pk(account: &Id, generation: u64) -> String {
    format!("HELD#{account}#{generation}")
}

pub fn upload_sk(upload: &str) -> String {
    format!("UPLOAD#{upload}")
}

pub fn asset_sk(asset: &Id) -> String {
    format!("ASSET#{asset}")
}

/// A `TRANSCRIPT` item: the run of committed segments that is the session's
/// transcript, from `first` to `last` of the current `life`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredTranscript {
    pub session: Id,
    pub life: u64,
    /// The first segment of the newest complete base, or 1.
    pub first: u32,
    /// The last committed segment, 0 when there is none.
    pub last: u32,
    /// The ciphertext of the segments from `first` to `last`.
    pub bytes: u64,
    pub last_upload: u64,
    pub removed_at: Option<u64>,
    /// Raised by every write of the item, which is conditioned on it.
    pub rev: u64,
    /// The first segment of a base whose last segment is not yet committed.
    pub open_base: Option<u32>,
    /// The ciphertext of that base's segments committed so far.
    pub base_bytes: u64,
}

impl StoredTranscript {
    /// The transcript of a session that has none, in `life`.
    pub fn empty(session: Id, life: u64) -> Self {
        Self {
            session,
            life,
            first: 1,
            last: 0,
            bytes: 0,
            last_upload: 0,
            removed_at: None,
            rev: 0,
            open_base: None,
            base_bytes: 0,
        }
    }

    pub fn from_item(item: &Item) -> Result<Self> {
        Ok(Self {
            session: sk_rest(item, "TRANSCRIPT#")?
                .parse()
                .map_err(|_| malformed("sk"))?,
            life: item.opt_num("life")?.unwrap_or(0),
            first: item.small("first")?,
            last: item.small("last")?,
            bytes: item.num("bytes")?,
            last_upload: item.num("last_upload")?,
            removed_at: item.opt_num("removed_at")?,
            rev: item.num("rev")?,
            open_base: item
                .opt_num("open_base")?
                .map(|seq| u32::try_from(seq).map_err(|_| malformed("open_base")))
                .transpose()?,
            base_bytes: item.opt_num("base_bytes")?.unwrap_or(0),
        })
    }

    /// The item as `generation` writes it. One that is not removed is in
    /// the `sweep` index under [`held_pk`], ordered by its last upload.
    pub fn to_item(&self, account: &Id, generation: u64) -> Item {
        let mut item = key(pk(account), transcript_sk(&self.session));
        item.insert("life".into(), n(self.life));
        item.insert("first".into(), n(self.first));
        item.insert("last".into(), n(self.last));
        item.insert("bytes".into(), n(self.bytes));
        item.insert("last_upload".into(), n(self.last_upload));
        item.insert("rev".into(), n(self.rev));
        if let Some(removed_at) = self.removed_at {
            item.insert("removed_at".into(), n(removed_at));
        }
        if let Some(open_base) = self.open_base {
            item.insert("open_base".into(), n(open_base));
            item.insert("base_bytes".into(), n(self.base_bytes));
        }
        if self.removed_at.is_none() {
            item.insert("sweep_pk".into(), s(held_pk(account, generation)));
            item.insert("sweep_due".into(), n(self.last_upload));
        }
        item
    }

    pub fn segment_count(&self) -> u32 {
        (self.last + 1).saturating_sub(self.first)
    }

    pub fn to_wire(&self, segments: Vec<Segment>) -> Transcript {
        Transcript {
            session_id: self.session,
            bytes: self.bytes,
            segment_count: self.segment_count(),
            last_upload: self.last_upload,
            removed_at: self.removed_at,
            segments,
        }
    }
}

/// A `SEG` item, begun or committed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredSegment {
    pub session: Id,
    pub life: u64,
    pub seq: u32,
    pub size: u64,
    pub sha256: [u8; 32],
    pub epoch: u32,
    pub base: bool,
    pub more: bool,
    pub upload: String,
    /// The object's key in the bucket.
    pub object: String,
    pub begun: u64,
    /// When it was committed, `None` while it is begun.
    pub committed: Option<u64>,
}

impl StoredSegment {
    pub fn from_item(item: &Item) -> Result<Self> {
        let rest = sk_rest(item, "SEG#")?;
        let mut parts = rest.split('#');
        let (Some(session), Some(life), Some(seq), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err(malformed("sk"));
        };
        Ok(Self {
            session: session.parse().map_err(|_| malformed("sk"))?,
            life: life.parse().map_err(|_| malformed("sk"))?,
            seq: seq.parse().map_err(|_| malformed("sk"))?,
            size: item.num("size")?,
            sha256: sha256_from(item)?,
            epoch: item.small("epoch")?,
            base: item.flag("base")?,
            more: item.flag("more")?,
            upload: item.str("upload")?.to_owned(),
            object: item.str("object")?.to_owned(),
            begun: item.num("begun")?,
            committed: committed_from(item)?,
        })
    }

    pub fn sk(&self) -> String {
        seg_sk(&self.session, self.life, self.seq)
    }

    pub fn to_item(&self, account: &Id) -> Item {
        let mut item = key(pk(account), self.sk());
        item.insert("size".into(), n(self.size));
        item.insert("sha256".into(), b(self.sha256.to_vec()));
        item.insert("epoch".into(), n(self.epoch));
        item.insert("base".into(), AttributeValue::Bool(self.base));
        item.insert("more".into(), AttributeValue::Bool(self.more));
        item.insert("upload".into(), s(&self.upload));
        item.insert("object".into(), s(&self.object));
        item.insert("begun".into(), n(self.begun));
        insert_state(&mut item, self.committed);
        item
    }

    pub fn to_wire(&self) -> Segment {
        Segment {
            seq: self.seq,
            size: self.size,
            sha256: Bytes(self.sha256.to_vec()),
            epoch: self.epoch,
            base: self.base,
            more: self.more,
            committed: self.committed.unwrap_or(0),
        }
    }
}

/// An `ASSET` item, begun or committed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredAsset {
    pub id: Id,
    pub size: u64,
    pub sha256: [u8; 32],
    pub epoch: u32,
    pub upload: String,
    pub object: String,
    pub begun: u64,
    pub committed: Option<u64>,
}

impl StoredAsset {
    pub fn from_item(item: &Item) -> Result<Self> {
        Ok(Self {
            id: sk_rest(item, "ASSET#")?
                .parse()
                .map_err(|_| malformed("sk"))?,
            size: item.num("size")?,
            sha256: sha256_from(item)?,
            epoch: item.small("epoch")?,
            upload: item.str("upload")?.to_owned(),
            object: item.str("object")?.to_owned(),
            begun: item.num("begun")?,
            committed: committed_from(item)?,
        })
    }

    pub fn to_item(&self, account: &Id) -> Item {
        let mut item = key(pk(account), asset_sk(&self.id));
        item.insert("size".into(), n(self.size));
        item.insert("sha256".into(), b(self.sha256.to_vec()));
        item.insert("epoch".into(), n(self.epoch));
        item.insert("upload".into(), s(&self.upload));
        item.insert("object".into(), s(&self.object));
        item.insert("begun".into(), n(self.begun));
        insert_state(&mut item, self.committed);
        item
    }

    pub fn to_wire(&self) -> Asset {
        Asset {
            id: self.id,
            size: self.size,
            sha256: Bytes(self.sha256.to_vec()),
            epoch: self.epoch,
            committed: self.committed.unwrap_or(0),
        }
    }
}

fn sha256_from(item: &Item) -> Result<[u8; 32]> {
    <[u8; 32]>::try_from(item.bytes("sha256")?).map_err(|_| malformed("sha256"))
}

fn committed_from(item: &Item) -> Result<Option<u64>> {
    match item.str("state")? {
        "begun" => Ok(None),
        "committed" => item.num("committed").map(Some),
        _ => Err(malformed("state")),
    }
}

fn insert_state(item: &mut Item, committed: Option<u64>) {
    match committed {
        None => {
            item.insert("state".into(), s("begun"));
        }
        Some(at) => {
            item.insert("state".into(), s("committed"));
            item.insert("committed".into(), n(at));
        }
    }
}

/// An `UPLOAD` item: an object the sweep deletes at `due` unless the item
/// with sort key `owner` names it as committed by then. `begun` is when the
/// last URL to put the object was issued.
pub fn upload_item(
    account: &Id,
    upload: &str,
    object: &str,
    owner: &str,
    begun: u64,
    due: u64,
) -> Item {
    let mut item = key(pk(account), upload_sk(upload));
    item.insert("object".into(), s(object));
    item.insert("owner".into(), s(owner));
    item.insert("begun".into(), n(begun));
    item.insert("sweep_pk".into(), s(SWEEP));
    item.insert("sweep_due".into(), n(due));
    item
}

/// When the sweep may take what an upload begun at `begun` left: now, or
/// once the upload's URL is dead.
pub fn after_url(now: u64, begun: u64) -> u64 {
    now.max(begun + URL_DEAD)
}

/// The sort keys a query reads.
#[derive(Debug, Clone)]
pub enum Range {
    /// Every item of the partition.
    All,
    /// Those that begin with the prefix, which ends in `#`.
    Prefix(String),
    /// Those between the two, both included.
    Between(String, String),
}

/// One page of a query of the account table, read strongly consistent.
pub async fn query_page(
    app: &App,
    pk: &str,
    range: &Range,
    start: Option<Item>,
    limit: Option<i32>,
    keys_only: bool,
) -> Result<(Vec<Item>, Option<Item>)> {
    query_page_in(app, &app.config.table, pk, range, start, limit, keys_only).await
}

/// One page of a query of `table`, read strongly consistent.
pub async fn query_page_in(
    app: &App,
    table: &str,
    pk: &str,
    range: &Range,
    start: Option<Item>,
    limit: Option<i32>,
    keys_only: bool,
) -> Result<(Vec<Item>, Option<Item>)> {
    let mut expr = Expr::default();
    let pk_name = expr.name("pk");
    let sk_name = expr.name("sk");
    let pk_value = expr.value(s(pk));
    let condition = match range {
        Range::All => format!("{pk_name} = {pk_value}"),
        Range::Prefix(prefix) => {
            let prefix = expr.value(s(prefix));
            format!("{pk_name} = {pk_value} AND begins_with({sk_name}, {prefix})")
        }
        Range::Between(low, high) => {
            let low = expr.value(s(low));
            let high = expr.value(s(high));
            format!("{pk_name} = {pk_value} AND {sk_name} BETWEEN {low} AND {high}")
        }
    };
    let mut query = app
        .db
        .query()
        .table_name(table)
        .key_condition_expression(condition)
        .set_expression_attribute_names(expr.names())
        .set_expression_attribute_values(expr.values())
        .consistent_read(true)
        .set_exclusive_start_key(start)
        .set_limit(limit);
    if keys_only {
        query = query.projection_expression(format!("{pk_name}, {sk_name}"));
    }
    let output = query.send().await?;
    Ok((output.items.unwrap_or_default(), output.last_evaluated_key))
}

/// Every item in the range.
pub async fn query_all(app: &App, pk: &str, range: &Range, keys_only: bool) -> Result<Vec<Item>> {
    let mut items = Vec::new();
    let mut start = None;
    loop {
        let (page, next) = query_page(app, pk, range, start, None, keys_only).await?;
        items.extend(page);
        match next {
            Some(next) => start = Some(next),
            None => return Ok(items),
        }
    }
}

/// A page of values read from a range, cut by count and by bytes.
#[derive(Debug)]
pub struct Collected<T> {
    pub values: Vec<T>,
    /// The sort key of the last item read, the place the next page starts
    /// after.
    pub last_sk: Option<String>,
    pub more: bool,
}

/// The queries one page of a listing makes at most. A query returns up to
/// 1 MB, so this bounds the bytes a page reads.
const READ_QUERIES: usize = 32;

/// A page of the account table, read as [`collect_in`] reads one.
pub async fn collect<T>(
    app: &App,
    pk: &str,
    range: &Range,
    after_sk: Option<&str>,
    max_items: usize,
    max_bytes: usize,
    read: impl FnMut(&Item) -> Result<Option<(T, usize)>>,
) -> Result<Collected<T>> {
    let table = &app.config.table;
    collect_in(app, table, pk, range, after_sk, max_items, max_bytes, read).await
}

/// Reads the range after `after_sk` into up to `max_items` values and about
/// `max_bytes`. `read` turns an item into a value and its weight, or skips it
/// with `None`. A page reads at most the configured number of items and
/// `READ_QUERIES` queries, skipped items included, and stops there with
/// `more` set, so it can hold fewer values than asked for, or none, while
/// `last_sk` still moves on.
#[allow(clippy::too_many_arguments)]
pub async fn collect_in<T>(
    app: &App,
    table: &str,
    pk: &str,
    range: &Range,
    after_sk: Option<&str>,
    max_items: usize,
    max_bytes: usize,
    mut read: impl FnMut(&Item) -> Result<Option<(T, usize)>>,
) -> Result<Collected<T>> {
    let mut collected = Collected {
        values: Vec::new(),
        last_sk: None,
        more: false,
    };
    let budget = app.config.read_items.max(1);
    let mut bytes = 0;
    let mut items_read = 0;
    let mut queries = 0;
    let mut skipped = false;
    let mut start = after_sk.map(|sk| key(pk, sk));
    loop {
        // One item past the page tells whether another page follows, since
        // a query that stops at its limit always returns a next key. Once
        // items have been skipped, a query asks for all the budget leaves.
        let wanted = max_items.saturating_sub(collected.values.len()).max(1) + 1;
        let left = budget - items_read;
        let limit = if skipped { left } else { wanted.min(left) };
        let limit = i32::try_from(limit).unwrap_or(i32::MAX);
        let (page, next) = query_page_in(app, table, pk, range, start, Some(limit), false).await?;
        queries += 1;
        let count = page.len();
        for (index, item) in page.iter().enumerate() {
            let sk = item.str("sk")?.to_owned();
            match read(item)? {
                Some((value, weight)) => {
                    if !collected.values.is_empty() && bytes + weight > max_bytes {
                        collected.more = true;
                        return Ok(collected);
                    }
                    bytes += weight;
                    collected.values.push(value);
                }
                None => skipped = true,
            }
            collected.last_sk = Some(sk);
            items_read += 1;
            if collected.values.len() >= max_items || items_read >= budget {
                collected.more = index + 1 < count || next.is_some();
                return Ok(collected);
            }
        }
        match next {
            Some(_) if queries >= READ_QUERIES && collected.last_sk.is_some() => {
                collected.more = true;
                return Ok(collected);
            }
            Some(next) => start = Some(next),
            None => return Ok(collected),
        }
    }
}

/// Reads the account table's items with these keys, strongly consistent, in
/// no order.
pub async fn batch_get(app: &App, keys: Vec<Item>) -> Result<Vec<Item>> {
    batch_get_in(app, &app.config.table, keys).await
}

/// Reads the items of `table` with these keys, strongly consistent, in no
/// order.
pub async fn batch_get_in(app: &App, table: &str, keys: Vec<Item>) -> Result<Vec<Item>> {
    let mut items = Vec::new();
    for chunk in keys.chunks(100) {
        let mut pending = Some(
            KeysAndAttributes::builder()
                .set_keys(Some(chunk.to_vec()))
                .consistent_read(true)
                .build()?,
        );
        let mut attempt = 0;
        while let Some(request) = pending.take() {
            let output = app
                .db
                .batch_get_item()
                .request_items(table, request)
                .send()
                .await?;
            if let Some(mut responses) = output.responses {
                items.extend(responses.remove(table).unwrap_or_default());
            }
            pending = output
                .unprocessed_keys
                .and_then(|mut unprocessed| unprocessed.remove(table))
                .filter(|left| !left.keys.is_empty());
            if pending.is_some() {
                attempt += 1;
                backoff(attempt).await?;
            }
        }
    }
    Ok(items)
}

/// Reads `keys` of `table`, and of each item only `attributes`, strongly
/// consistent.
pub async fn batch_get_attributes(
    app: &App,
    table: &str,
    keys: Vec<Item>,
    attributes: &[&str],
) -> Result<Vec<Item>> {
    let names: HashMap<String, String> = attributes
        .iter()
        .map(|name| (format!("#{name}"), (*name).to_owned()))
        .collect();
    let projection = attributes
        .iter()
        .map(|name| format!("#{name}"))
        .collect::<Vec<_>>()
        .join(", ");
    let mut pending = Some(
        KeysAndAttributes::builder()
            .set_keys(Some(keys))
            .projection_expression(projection)
            .set_expression_attribute_names(Some(names))
            .consistent_read(true)
            .build()?,
    );
    let mut items = Vec::new();
    let mut attempt = 0;
    while let Some(request) = pending.take() {
        let output = app
            .db
            .batch_get_item()
            .request_items(table, request)
            .send()
            .await?;
        if let Some(mut responses) = output.responses {
            items.extend(responses.remove(table).unwrap_or_default());
        }
        pending = output
            .unprocessed_keys
            .and_then(|mut unprocessed| unprocessed.remove(table))
            .filter(|left| !left.keys.is_empty());
        if pending.is_some() {
            attempt += 1;
            backoff(attempt).await?;
        }
    }
    Ok(items)
}

/// Waits before a retry, longer each time, and gives up after ten.
pub async fn backoff(attempt: u32) -> Result<()> {
    if attempt > 10 {
        return Err(ApiError::internal("DynamoDB kept refusing a batch"));
    }
    tokio::time::sleep(Duration::from_millis(20 << attempt.min(6))).await;
    Ok(())
}

pub async fn get(app: &App, key: Item) -> Result<Option<Item>> {
    let output = app
        .db
        .get_item()
        .table_name(&app.config.table)
        .set_key(Some(key))
        .consistent_read(true)
        .send()
        .await?;
    Ok(output.item)
}

pub async fn load_meta(app: &App, account: &Id) -> Result<Option<Meta>> {
    get(app, key(pk(account), META))
        .await?
        .map(|item| Meta::from_item(&item))
        .transpose()
}

pub async fn load_keys(app: &App, account: &Id) -> Result<Option<StoredKeys>> {
    get(app, key(pk(account), KEYS))
        .await?
        .map(|item| StoredKeys::from_item(&item))
        .transpose()
}

pub async fn load_devices(app: &App, account: &Id) -> Result<Vec<StoredDevice>> {
    query_all(
        app,
        &pk(account),
        &Range::Prefix("DEVICE#".to_owned()),
        false,
    )
    .await?
    .iter()
    .map(StoredDevice::from_item)
    .collect()
}

/// The ids of the account's registered devices, read from the items' keys
/// alone.
pub async fn load_device_ids(app: &App, account: &Id) -> Result<Vec<Id>> {
    query_all(
        app,
        &pk(account),
        &Range::Prefix("DEVICE#".to_owned()),
        true,
    )
    .await?
    .iter()
    .map(|item| {
        sk_rest(item, "DEVICE#")?
            .parse()
            .map_err(|_| malformed("sk"))
    })
    .collect()
}

/// A page's cursor: the sort key it ends at, opaque to Chord.
pub fn encode_cursor(text: &str) -> String {
    URL_SAFE_NO_PAD.encode(text)
}

pub fn decode_cursor(cursor: &str) -> Result<String> {
    URL_SAFE_NO_PAD
        .decode(cursor)
        .ok()
        .and_then(|bytes| String::from_utf8(bytes).ok())
        .ok_or_else(|| ApiError::bad_request("The cursor is not valid."))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(deleted: bool) -> Record {
        Record {
            kind: "note".into(),
            id: "a-1".into(),
            version: 3,
            schema: 2,
            updated: 1_700_000_000,
            updated_by: Id::from([5; 16]),
            chord_version: "1.2.0".into(),
            size: 4,
            deleted,
            body: (!deleted).then(|| Bytes(vec![1, 2, 3, 4])),
        }
    }

    #[test]
    fn numbers_in_sort_keys_sort() {
        assert_eq!(feed_sk(7), "FEED#00000000000000000007");
        assert!(feed_sk(9) < feed_sk(10));
        assert_eq!(
            history_sk("note", "a", 12),
            "HIST#note#a#00000000000000000012"
        );
    }

    #[test]
    fn a_record_reads_back() {
        let account = Id::from([1; 16]);
        let item = record_item(&account, &record(false));
        assert_eq!(item.str("sk").unwrap(), "REC#note#a-1");
        assert!(!item.contains_key("sweep_pk"));
        assert_eq!(record_from_item(&item).unwrap(), record(false));
        let tombstone = record_item(&account, &record(true));
        assert_eq!(tombstone.str("sweep_pk").unwrap(), SWEEP);
        assert_eq!(
            tombstone.num("sweep_due").unwrap(),
            1_700_000_000 + 90 * DAY
        );
        assert_eq!(record_from_item(&tombstone).unwrap(), record(true));
    }

    #[test]
    fn a_history_item_reads_back() {
        let account = Id::from([1; 16]);
        let item = history_item(
            &account,
            &record(false),
            HistoryReason::Deleted,
            1_800_000_000,
        );
        assert_eq!(item.str("sk").unwrap(), history_sk("note", "a-1", 3));
        assert!(!item.contains_key("deleted"));
        let entry = history_entry(&item).unwrap();
        assert_eq!(entry.reason, HistoryReason::Deleted);
        assert_eq!(entry.expires, 1_800_000_000 + 30 * DAY);
        assert_eq!(entry.updated_by, Some(Id::from([5; 16])));
        assert_eq!(history_record(&item).unwrap(), record(false));
    }

    #[test]
    fn a_phone_pairing_reads_back_in_every_state() {
        let account = Id::from([1; 16]);
        let mut pairing = StoredPhonePairing {
            id: Id::from([2; 16]),
            account,
            desktop: Id::from([3; 16]),
            generation: 4,
            commitment: Fixed::from([5; 32]),
            xwing: Fixed::from([6; 1216]),
            state: PhonePairingState::Open,
            created: 1000,
            join: None,
            reveal: None,
            answer: None,
            ttl: 0,
        };
        let check = |pairing: &StoredPhonePairing, expires: u64| {
            let item = pairing.to_item();
            assert_eq!(&StoredPhonePairing::from_item(&item).unwrap(), pairing);
            assert_eq!(pairing.expires(), expires);
            assert_eq!(pairing.ttl, expires + 3600);
            assert_eq!(pairing.state_at(expires - 1), pairing.state);
        };
        pairing.enter(PhonePairingState::Open, 1000);
        check(&pairing, 1300);
        assert_eq!(pairing.state_at(1300), PhonePairingState::Expired);

        let join = JoinPhonePairing {
            xwing: Fixed::from([7; 1216]),
            enc: Fixed::from([8; 1120]),
            poll_hash: Fixed::from([9; 32]),
            sealed: Bytes(vec![10; 50]),
        };
        pairing.join = Some((join, 1200));
        pairing.enter(PhonePairingState::Joined, 1200);
        check(&pairing, 1500);
        assert_eq!(pairing.state_at(1500), PhonePairingState::Expired);

        pairing.reveal = Some(Bytes(vec![11; 200]));
        pairing.enter(PhonePairingState::Revealed, 1400);
        check(&pairing, 1500);

        pairing.answer = Some(StoredPhoneAnswer {
            request: AnswerPhonePairing {
                enc: Fixed::from([12; 1120]),
                sealed: Bytes(vec![13; 60]),
                device: RegisterDevice {
                    certificate: DeviceCertificate {
                        account_id: account,
                        device_id: Id::from([14; 16]),
                        dsk: SigningPublicKey {
                            ed25519: Fixed::from([15; 32]),
                            ml_dsa_65: Fixed::from([16; 1952]),
                        },
                        dxk: Fixed::from([17; 1216]),
                        created: 1450,
                        signature: HybridSignature {
                            ed25519: Fixed::from([18; 64]),
                            ml_dsa_65: Fixed::from([19; 3309]),
                        },
                    },
                    platform: Platform::Ios,
                    chord_version: "1.0.0".into(),
                    label: Bytes(vec![20]),
                    collects_messages: false,
                    collects_parts: false,
                },
            },
            epoch: 2,
            at: 1450,
        });
        pairing.enter(PhonePairingState::Answered, 1450);
        check(&pairing, 2050);

        // A cancelled pairing ends when it is cancelled and stays cancelled.
        pairing.enter(PhonePairingState::Cancelled, 1600);
        check(&pairing, 1600);
        assert_eq!(pairing.state_at(9999), PhonePairingState::Cancelled);

        // An answered pairing that lost a part of its messages is malformed.
        pairing.state = PhonePairingState::Answered;
        for part in ["join", "reveal", "answer"] {
            let mut item = pairing.to_item();
            item.remove(part);
            assert!(StoredPhonePairing::from_item(&item).is_err(), "{part}");
        }
    }

    #[test]
    fn a_device_reads_back() {
        let device = StoredDevice {
            id: Id::from([2; 16]),
            dsk: SigningPublicKey {
                ed25519: Fixed::from([3; 32]),
                ml_dsa_65: Fixed::from([13; 1952]),
            },
            dxk: Fixed::from([4; 1216]),
            created: 10,
            signature: HybridSignature {
                ed25519: Fixed::from([6; 64]),
                ml_dsa_65: Fixed::from([16; 3309]),
            },
            platform: Platform::Linux,
            chord_version: "1.0.0".into(),
            label: Bytes(vec![9]),
            registered: 11,
            last_seen: 12,
            sealed: Some(SealedAccountKey {
                epoch: 2,
                enc: Fixed::from([7; 1120]),
                ciphertext: Fixed::from([8; 32]),
            }),
            added_by: Some(Id::from([5; 16])),
            collects_messages: true,
            collects_parts: true,
        };
        let item = device.to_item(&Id::from([1; 16]));
        assert_eq!(item.str("platform").unwrap(), "linux");
        assert_eq!(item.bytes("dsk_ml_dsa").unwrap(), vec![13; 1952]);
        assert_eq!(item.bytes("signature_ml_dsa").unwrap(), vec![16; 3309]);
        assert_eq!(StoredDevice::from_item(&item).unwrap(), device);
    }

    #[test]
    fn keys_read_back() {
        let keys = StoredKeys {
            aspk: SigningPublicKey {
                ed25519: Fixed::from([1; 32]),
                ml_dsa_65: Fixed::from([11; 1952]),
            },
            keyring: Keyring {
                latest: 3,
                wrapped: Bytes(vec![1]),
                older: vec![OlderKey {
                    epoch: 2,
                    wrapped: Bytes(vec![2]),
                }],
            },
        };
        assert_eq!(
            StoredKeys::from_item(&keys.to_item(&Id::from([1; 16]))).unwrap(),
            keys
        );
    }

    #[test]
    fn a_pairing_expires_after_ten_minutes_and_hides_its_answer() {
        let joiner = Id::from([3; 16]);
        let pairing = StoredPairing {
            id: Id::from([2; 16]),
            joiner,
            platform: Platform::Macos,
            chord_version: "1.0.0".into(),
            msg_a: Bytes(vec![1]),
            xwing: Fixed::from([5; 1216]),
            msg_b: Some(Bytes(vec![2])),
            enc: Some(Fixed::from([6; 1120])),
            sealed: Some(Fixed::from([3; 56])),
            approver: Some(Id::from([4; 16])),
            state: PairingState::Answered,
            created: 1000,
            ttl: 1000 + 600 + DAY,
        };
        assert_eq!(
            StoredPairing::from_item(&pairing.to_item(&Id::from([1; 16]))).unwrap(),
            pairing
        );
        assert_eq!(pairing.state_at(1599), PairingState::Answered);
        assert_eq!(pairing.state_at(1600), PairingState::Expired);
        let seen = pairing.to_wire(1100, &Id::from([4; 16]));
        assert_eq!(seen.xwing, Fixed::from([5; 1216]));
        assert_eq!((seen.msg_b, seen.enc, seen.sealed), (None, None, None));
        let seen = pairing.to_wire(1100, &joiner);
        assert_eq!(seen.msg_b, Some(Bytes(vec![2])));
        assert_eq!(seen.enc, Some(Fixed::from([6; 1120])));
        assert_eq!(seen.sealed, Some(Fixed::from([3; 56])));
    }

    #[test]
    fn an_answered_pairing_without_its_whole_answer_does_not_read() {
        let pairing = StoredPairing {
            id: Id::from([2; 16]),
            joiner: Id::from([3; 16]),
            platform: Platform::Macos,
            chord_version: "1.0.0".into(),
            msg_a: Bytes(vec![1]),
            xwing: Fixed::from([5; 1216]),
            msg_b: Some(Bytes(vec![2])),
            enc: Some(Fixed::from([6; 1120])),
            sealed: Some(Fixed::from([3; 56])),
            approver: Some(Id::from([4; 16])),
            state: PairingState::Answered,
            created: 1000,
            ttl: 1000 + 600 + DAY,
        };
        let item = pairing.to_item(&Id::from([1; 16]));
        for state in ["answered", "joined", "mismatch"] {
            for missing in ["msg_b", "enc", "sealed", "approver"] {
                let mut item = item.clone();
                item.insert("state".into(), s(state));
                item.remove(missing);
                assert!(
                    StoredPairing::from_item(&item).is_err(),
                    "{state} without {missing}"
                );
            }
        }
        let mut pending = item.clone();
        pending.insert("state".into(), s("pending"));
        for missing in ["msg_b", "enc", "sealed", "approver"] {
            pending.remove(missing);
        }
        assert!(StoredPairing::from_item(&pending).is_ok());
    }

    #[test]
    fn a_cursor_reads_back() {
        let cursor = encode_cursor("REC#note#a");
        assert_eq!(decode_cursor(&cursor).unwrap(), "REC#note#a");
        assert!(decode_cursor("!!").is_err());
    }

    #[test]
    fn a_malformed_relay_block_counts_as_a_block() {
        let meta = |value: Option<AttributeValue>| {
            let mut item = key("ACCOUNT#a", META);
            item.insert("signed_out_at".into(), n(0));
            if let Some(value) = value {
                item.insert("relay_blocked".into(), value);
            }
            Meta::from_item(&item).expect("META reads whatever relay_blocked holds")
        };
        assert!(!meta(None).relay_blocked);
        assert!(!meta(Some(n(0))).relay_blocked);
        assert!(meta(Some(n(1))).relay_blocked);
        for malformed in [
            AttributeValue::N("2".into()),
            AttributeValue::N("1.5".into()),
            AttributeValue::N("yes".into()),
            AttributeValue::S("1".into()),
            AttributeValue::Bool(true),
        ] {
            assert!(meta(Some(malformed.clone())).relay_blocked, "{malformed:?}");
        }
    }
}
