//! The function's settings, read from the environment the CDK app gives it.

use std::collections::HashSet;

use chord_account_wire::{
    FCM_REGISTRATION_TOKEN, Id, Limits, PushEnvironment, PushProvider, PushSender,
};

/// The per-account limits, with the design's values when a variable is unset.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountLimits {
    pub records: u64,
    pub record_bytes: u64,
    pub total_record_bytes: u64,
    pub storage_bytes: u64,
    pub segment_bytes: u64,
    pub assets: u32,
    pub asset_bytes: u64,
    pub total_asset_bytes: u64,
    pub devices: u32,
    pub writes_per_hour: u64,
    pub segments_per_hour: u64,
    pub pairings_per_hour: u64,
    pub phone_pairings_per_hour: u64,
    /// Device labels written, by a rename, under a new epoch or by a device
    /// that registers again.
    pub labels_per_hour: u64,
    pub rotations_per_hour: u64,
    pub resets_per_hour: u64,
    /// Removal statements taken for devices that are not registered.
    pub unregistered_removals_per_hour: u64,
    /// Account deletions an hour, counted per GitHub user.
    pub deletions_per_hour: u64,
    /// Notification events created.
    pub notifications_per_minute: u64,
    pub notifications_per_day: u64,
    /// Changes of a push registration an hour, counted per phone.
    pub push_registrations_per_hour: u64,
    /// Messages begun, by a deposit or by a claim or take-back that came
    /// before it.
    pub messages_per_minute: u64,
    pub messages_per_day: u64,
    /// Messages waiting for their computers, and the bytes of their
    /// envelopes.
    pub messages_waiting: u64,
    pub message_bytes_waiting: u64,
}

impl Default for AccountLimits {
    fn default() -> Self {
        Self {
            records: 1_000_000,
            record_bytes: 256 * 1024,
            total_record_bytes: 4 << 30,
            storage_bytes: 1 << 30,
            segment_bytes: 16 << 20,
            assets: 32,
            asset_bytes: 8 << 20,
            total_asset_bytes: 256 << 20,
            devices: 20,
            writes_per_hour: 1_200,
            segments_per_hour: 240,
            pairings_per_hour: 5,
            phone_pairings_per_hour: 10,
            labels_per_hour: 120,
            rotations_per_hour: 5,
            resets_per_hour: 2,
            unregistered_removals_per_hour: 2,
            deletions_per_hour: 2,
            notifications_per_minute: 10,
            notifications_per_day: 500,
            push_registrations_per_hour: 10,
            messages_per_minute: 30,
            messages_per_day: 2_000,
            messages_waiting: 500,
            message_bytes_waiting: 256 << 20,
        }
    }
}

impl AccountLimits {
    /// The limits as `GET /v1/account` reports them.
    pub fn to_wire(&self) -> Limits {
        Limits {
            records: self.records,
            record_bytes: self.record_bytes,
            total_record_bytes: self.total_record_bytes,
            storage_bytes: self.storage_bytes,
            segment_bytes: self.segment_bytes,
            assets: self.assets,
            asset_bytes: self.asset_bytes,
            devices: self.devices,
        }
    }
}

/// The most devices an account may be allowed. Signing out everywhere with a
/// removal statement for each device writes four items for each in one
/// transaction, which holds 100.
pub const MAX_DEVICES: u32 = 24;

/// A request body is at most 1 MiB.
pub const REQUEST_BYTES: usize = 1 << 20;

/// A request body on a route that takes no token is at most 16 KiB.
pub const OPEN_REQUEST_BYTES: usize = 16 << 10;

/// The body of a message's deposit, the one larger request without a token,
/// is at most 96 KiB: its envelope in base64url and its signature.
pub const DEPOSIT_REQUEST_BYTES: usize = 96 << 10;

/// The items one page of a listing reads at most.
pub const READ_ITEMS: usize = 4_000;

/// Which accounts a part of the service is on for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Accounts {
    Every,
    Listed(HashSet<Id>),
}

impl Accounts {
    pub fn includes(&self, account: &Id) -> bool {
        match self {
            Self::Every => true,
            Self::Listed(accounts) => accounts.contains(account),
        }
    }
}

/// The relay's settings. A deployment without a relay leaves `host` and
/// `data_endpoint` unset, and the relay is then off for every account.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelaySettings {
    /// `relay.<domain>`, which `GET /v1/relay` names.
    pub host: String,
    /// Set only on stages that enable the relay switch.
    pub own_host: Option<String>,
    /// The authorizer a device names when it connects, when the host has
    /// no default one.
    pub authorizer: Option<String>,
    /// The oldest Chord the relay accepts, apart from the API's minimum.
    pub min_version: String,
    pub accounts: Accounts,
    /// The AWS account's IoT data endpoint, which `DeleteConnection` is
    /// sent to.
    pub data_endpoint: Option<String>,
    /// The issuer's URL, with its trailing slash, as the `iss` claim holds
    /// it. The relay's authorizer reads its key set and checks tokens
    /// against it, and refuses every connection without it.
    pub issuer: Option<String>,
    /// `arn:<partition>:iot:<region>:<account>`, which the authorizer's
    /// policies are written under. The authorizer refuses every connection
    /// without it.
    pub iot_arn: Option<String>,
}

impl RelaySettings {
    /// Whether the relay is on for `account`, apart from a block.
    pub fn on_for(&self, account: &Id) -> bool {
        !self.host.is_empty() && self.accounts.includes(account)
    }
}

/// The notifications' settings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NotificationSettings {
    /// The notifications table. A service without one has no notifications,
    /// and `GET /v1/account` says nothing of them.
    pub table: Option<String>,
    /// The accounts they are on for.
    pub accounts: Accounts,
    /// What the service sends to, which are the registrations it takes.
    pub senders: Vec<PushSender>,
    /// The URL of the queue messages to phones are put on. A service without
    /// one has no sender and queues nothing.
    pub queue: Option<String>,
}

/// The mailbox's settings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MessageSettings {
    /// The messages table. A service without one has no mailbox, and
    /// `GET /v1/account` says nothing of it.
    pub table: Option<String>,
    /// The accounts it is on for.
    pub accounts: Accounts,
}

#[derive(Debug, Clone)]
pub struct Config {
    /// The value CloudFront sends in `x-chord-origin-secret`. A request is
    /// refused when it is empty.
    pub origin_secret: String,
    pub table: String,
    pub bucket: String,
    pub min_version: String,
    pub limits: AccountLimits,
    /// The items one page of a listing reads at most, those it skips
    /// included.
    pub read_items: usize,
    pub relay: RelaySettings,
    pub notifications: NotificationSettings,
    pub messages: MessageSettings,
}

#[derive(Debug)]
pub struct ConfigError(pub String);

impl std::fmt::Display for ConfigError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for ConfigError {}

impl Config {
    pub fn from_env() -> Result<Self, ConfigError> {
        Self::from_lookup(|name| std::env::var(name).ok())
    }

    /// Reads the settings through `lookup`, which returns a variable's value.
    pub fn from_lookup(lookup: impl Fn(&str) -> Option<String>) -> Result<Self, ConfigError> {
        let defaults = AccountLimits::default();
        let number = |name: &str, default: u64| -> Result<u64, ConfigError> {
            match lookup(name).filter(|value| !value.is_empty()) {
                None => Ok(default),
                Some(value) => value
                    .parse()
                    .map_err(|_| ConfigError(format!("{name} is not a whole number: {value}"))),
            }
        };
        let small = |name: &str, default: u32| -> Result<u32, ConfigError> {
            let value = number(name, u64::from(default))?;
            u32::try_from(value).map_err(|_| ConfigError(format!("{name} is too large: {value}")))
        };
        let limits = AccountLimits {
            records: number("CHORD_LIMIT_RECORDS", defaults.records)?,
            record_bytes: number("CHORD_LIMIT_RECORD_BYTES", defaults.record_bytes)?,
            total_record_bytes: number(
                "CHORD_LIMIT_TOTAL_RECORD_BYTES",
                defaults.total_record_bytes,
            )?,
            storage_bytes: number("CHORD_LIMIT_STORAGE_BYTES", defaults.storage_bytes)?,
            segment_bytes: number("CHORD_LIMIT_SEGMENT_BYTES", defaults.segment_bytes)?,
            assets: small("CHORD_LIMIT_ASSETS", defaults.assets)?,
            asset_bytes: number("CHORD_LIMIT_ASSET_BYTES", defaults.asset_bytes)?,
            total_asset_bytes: number("CHORD_LIMIT_TOTAL_ASSET_BYTES", defaults.total_asset_bytes)?,
            devices: small("CHORD_LIMIT_DEVICES", defaults.devices)?,
            writes_per_hour: number("CHORD_LIMIT_WRITES_PER_HOUR", defaults.writes_per_hour)?,
            segments_per_hour: number("CHORD_LIMIT_SEGMENTS_PER_HOUR", defaults.segments_per_hour)?,
            pairings_per_hour: number("CHORD_LIMIT_PAIRINGS_PER_HOUR", defaults.pairings_per_hour)?,
            phone_pairings_per_hour: number(
                "CHORD_LIMIT_PHONE_PAIRINGS_PER_HOUR",
                defaults.phone_pairings_per_hour,
            )?,
            labels_per_hour: number("CHORD_LIMIT_LABELS_PER_HOUR", defaults.labels_per_hour)?,
            rotations_per_hour: number(
                "CHORD_LIMIT_ROTATIONS_PER_HOUR",
                defaults.rotations_per_hour,
            )?,
            resets_per_hour: number("CHORD_LIMIT_RESETS_PER_HOUR", defaults.resets_per_hour)?,
            unregistered_removals_per_hour: number(
                "CHORD_LIMIT_UNREGISTERED_REMOVALS_PER_HOUR",
                defaults.unregistered_removals_per_hour,
            )?,
            deletions_per_hour: number(
                "CHORD_LIMIT_DELETIONS_PER_HOUR",
                defaults.deletions_per_hour,
            )?,
            notifications_per_minute: number(
                "CHORD_LIMIT_NOTIFICATIONS_PER_MINUTE",
                defaults.notifications_per_minute,
            )?,
            notifications_per_day: number(
                "CHORD_LIMIT_NOTIFICATIONS_PER_DAY",
                defaults.notifications_per_day,
            )?,
            push_registrations_per_hour: number(
                "CHORD_LIMIT_PUSH_REGISTRATIONS_PER_HOUR",
                defaults.push_registrations_per_hour,
            )?,
            messages_per_minute: number(
                "CHORD_LIMIT_MESSAGES_PER_MINUTE",
                defaults.messages_per_minute,
            )?,
            messages_per_day: number("CHORD_LIMIT_MESSAGES_PER_DAY", defaults.messages_per_day)?,
            messages_waiting: number("CHORD_LIMIT_MESSAGES_WAITING", defaults.messages_waiting)?,
            message_bytes_waiting: number(
                "CHORD_LIMIT_MESSAGE_BYTES_WAITING",
                defaults.message_bytes_waiting,
            )?,
        };
        if limits.devices > MAX_DEVICES {
            return Err(ConfigError(format!(
                "CHORD_LIMIT_DEVICES is over {MAX_DEVICES}: {}",
                limits.devices
            )));
        }
        let min_version = lookup("CHORD_MIN_VERSION")
            .filter(|value| !value.is_empty())
            .unwrap_or_else(|| "0.0.0".to_owned());
        if crate::version::parse(&min_version).is_none() {
            return Err(ConfigError(format!(
                "CHORD_MIN_VERSION is not a version: {min_version}"
            )));
        }
        let relay = relay_settings(&lookup)?;
        let table = lookup("CHORD_ACCOUNT_TABLE")
            .filter(|value| !value.is_empty())
            .ok_or_else(|| ConfigError("CHORD_ACCOUNT_TABLE is not set".to_owned()))?;
        Ok(Self {
            origin_secret: lookup("CHORD_ORIGIN_SECRET").unwrap_or_default(),
            table,
            bucket: lookup("CHORD_BUCKET").unwrap_or_default(),
            min_version,
            limits,
            read_items: READ_ITEMS,
            relay,
            notifications: notification_settings(&lookup),
            messages: MessageSettings {
                table: lookup("CHORD_MESSAGES_TABLE").filter(|value| !value.is_empty()),
                accounts: accounts(&lookup, "CHORD_MESSAGES_ACCOUNTS"),
            },
        })
    }
}

/// The accounts `name` lists: `*` for every account, or account ids
/// separated by commas; unset, none. A value that does not read lists none,
/// so a mistake in it turns the part off rather than on, and leaves sync
/// running.
fn accounts(lookup: &impl Fn(&str) -> Option<String>, name: &str) -> Accounts {
    let none = Accounts::Listed(HashSet::new());
    match lookup(name).as_deref().map(str::trim) {
        None | Some("") => none,
        Some("*") => Accounts::Every,
        Some(value) => value
            .split(',')
            .map(str::trim)
            .filter(|id| !id.is_empty())
            .map(str::parse)
            .collect::<Result<_, _>>()
            .map(Accounts::Listed)
            .unwrap_or_else(|_| {
                tracing::error!(
                    name,
                    "a list of accounts is not `*` or account ids, so it lists none"
                );
                none
            }),
    }
}

/// The notifications' settings. `CHORD_NOTIFICATIONS_ENVIRONMENT` names the
/// Firebase project the service has a sender for, `dev` or `production`.
/// The APNs entries depend on secret metadata checked at startup.
fn notification_settings(lookup: &impl Fn(&str) -> Option<String>) -> NotificationSettings {
    let set = |name: &str| lookup(name).filter(|value| !value.is_empty());
    let environment = match set("CHORD_NOTIFICATIONS_ENVIRONMENT").as_deref() {
        None => None,
        Some("dev") => Some(PushEnvironment::Dev),
        Some("production") => Some(PushEnvironment::Production),
        Some(_) => {
            tracing::error!(
                "CHORD_NOTIFICATIONS_ENVIRONMENT is not dev or production, so no Android phone registers"
            );
            None
        }
    };
    NotificationSettings {
        table: set("CHORD_NOTIFICATIONS_TABLE"),
        accounts: accounts(lookup, "CHORD_NOTIFICATIONS_ACCOUNTS"),
        senders: environment
            .map(|environment| PushSender {
                provider: PushProvider::Fcm,
                environment,
                address_versions: vec![FCM_REGISTRATION_TOKEN],
            })
            .into_iter()
            .collect(),
        queue: set("CHORD_NOTIFICATIONS_QUEUE"),
    }
}

/// The relay's settings.
fn relay_settings(lookup: &impl Fn(&str) -> Option<String>) -> Result<RelaySettings, ConfigError> {
    let set = |name: &str| lookup(name).filter(|value| !value.trim().is_empty());
    let min_version = set("CHORD_RELAY_MIN_VERSION").unwrap_or_else(|| "0.0.0".to_owned());
    if crate::version::parse(&min_version).is_none() {
        return Err(ConfigError(format!(
            "CHORD_RELAY_MIN_VERSION is not a version: {min_version}"
        )));
    }
    let data_endpoint = set("CHORD_RELAY_DATA_ENDPOINT").filter(|endpoint| {
        let host = is_host(endpoint);
        if !host {
            tracing::error!(
                "CHORD_RELAY_DATA_ENDPOINT is not a host name, so no relay connection is ended"
            );
        }
        host
    });
    let mut enrolled = accounts(lookup, "CHORD_RELAY_ACCOUNTS");
    // The full synthetic list exceeds Lambda's environment size limit.
    if set("CHORD_RELAY_LOAD_STAGE").as_deref() == Some("dev")
        && set("CHORD_RELAY_OWN_HOST").is_some()
        && let Accounts::Listed(list) = &mut enrolled
    {
        for n in 0u16..1000 {
            let mut id = [0; 16];
            id[..14].copy_from_slice(b"chord-load-dev");
            id[14..].copy_from_slice(&n.to_be_bytes());
            list.insert(id.into());
        }
    }
    Ok(RelaySettings {
        host: set("CHORD_RELAY_HOST").unwrap_or_default(),
        own_host: set("CHORD_RELAY_OWN_HOST"),
        authorizer: set("CHORD_RELAY_AUTHORIZER"),
        min_version,
        accounts: enrolled,
        data_endpoint,
        issuer: set("CHORD_ISSUER"),
        iot_arn: set("CHORD_RELAY_IOT_ARN"),
    })
}

/// Whether `value` is a bare DNS host name, with no scheme, port or path.
fn is_host(value: &str) -> bool {
    value.len() <= 253
        && value.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn config(vars: &[(&str, &str)]) -> Result<Config, ConfigError> {
        let vars: HashMap<String, String> = vars
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect();
        Config::from_lookup(|name| vars.get(name).cloned())
    }

    #[test]
    fn only_the_dev_relay_enrols_the_load_pairs() {
        for (stage, own, expected) in [("dev", "link", 1000), ("prod", "link", 0), ("dev", "", 0)] {
            let settings = relay_settings(&|name| match name {
                "CHORD_RELAY_LOAD_STAGE" => Some(stage.to_owned()),
                "CHORD_RELAY_OWN_HOST" => Some(own.to_owned()),
                _ => None,
            })
            .unwrap();
            let Accounts::Listed(ids) = settings.accounts else {
                panic!()
            };
            assert_eq!(ids.len(), expected);
        }
    }

    #[test]
    fn unset_limits_take_the_design_values() {
        let config = config(&[("CHORD_ACCOUNT_TABLE", "t")]).unwrap();
        assert_eq!(config.limits, AccountLimits::default());
        assert_eq!(config.limits.total_record_bytes, 4_294_967_296);
        assert_eq!(config.limits.total_asset_bytes, 268_435_456);
        assert_eq!(config.limits.phone_pairings_per_hour, 10);
        assert_eq!(config.limits.labels_per_hour, 120);
        assert_eq!(config.limits.resets_per_hour, 2);
        assert_eq!(config.limits.unregistered_removals_per_hour, 2);
        assert_eq!(config.limits.deletions_per_hour, 2);
        assert_eq!(config.limits.notifications_per_minute, 10);
        assert_eq!(config.limits.notifications_per_day, 500);
        assert_eq!(config.limits.push_registrations_per_hour, 10);
        assert_eq!(config.limits.messages_per_minute, 30);
        assert_eq!(config.limits.messages_per_day, 2_000);
        assert_eq!(config.limits.messages_waiting, 500);
        assert_eq!(config.limits.message_bytes_waiting, 268_435_456);
        assert_eq!(config.read_items, 4_000);
        assert_eq!(config.min_version, "0.0.0");
        assert_eq!(config.origin_secret, "");
    }

    #[test]
    fn set_limits_are_read() {
        let config = config(&[
            ("CHORD_ACCOUNT_TABLE", "t"),
            ("CHORD_LIMIT_RECORDS", "7"),
            ("CHORD_LIMIT_DEVICES", "3"),
            ("CHORD_LIMIT_PAIRINGS_PER_HOUR", "2"),
            ("CHORD_LIMIT_PHONE_PAIRINGS_PER_HOUR", "6"),
            ("CHORD_LIMIT_LABELS_PER_HOUR", "8"),
            ("CHORD_LIMIT_ROTATIONS_PER_HOUR", "4"),
            ("CHORD_LIMIT_RESETS_PER_HOUR", "9"),
            ("CHORD_LIMIT_DELETIONS_PER_HOUR", "3"),
            ("CHORD_LIMIT_UNREGISTERED_REMOVALS_PER_HOUR", "6"),
            ("CHORD_LIMIT_NOTIFICATIONS_PER_MINUTE", "11"),
            ("CHORD_LIMIT_NOTIFICATIONS_PER_DAY", "12"),
            ("CHORD_LIMIT_PUSH_REGISTRATIONS_PER_HOUR", "13"),
            ("CHORD_LIMIT_MESSAGES_PER_MINUTE", "14"),
            ("CHORD_LIMIT_MESSAGES_PER_DAY", "15"),
            ("CHORD_LIMIT_MESSAGES_WAITING", "16"),
            ("CHORD_LIMIT_MESSAGE_BYTES_WAITING", "17"),
            ("CHORD_MIN_VERSION", "1.4.0"),
        ])
        .unwrap();
        assert_eq!(config.limits.records, 7);
        assert_eq!(config.limits.devices, 3);
        assert_eq!(config.limits.pairings_per_hour, 2);
        assert_eq!(config.limits.phone_pairings_per_hour, 6);
        assert_eq!(config.limits.labels_per_hour, 8);
        assert_eq!(config.limits.rotations_per_hour, 4);
        assert_eq!(config.limits.resets_per_hour, 9);
        assert_eq!(config.limits.deletions_per_hour, 3);
        assert_eq!(config.limits.unregistered_removals_per_hour, 6);
        assert_eq!(config.limits.notifications_per_minute, 11);
        assert_eq!(config.limits.notifications_per_day, 12);
        assert_eq!(config.limits.push_registrations_per_hour, 13);
        assert_eq!(config.limits.messages_per_minute, 14);
        assert_eq!(config.limits.messages_per_day, 15);
        assert_eq!(config.limits.messages_waiting, 16);
        assert_eq!(config.limits.message_bytes_waiting, 17);
        assert_eq!(config.min_version, "1.4.0");
    }

    #[test]
    fn a_bad_value_is_an_error() {
        assert!(
            config(&[
                ("CHORD_ACCOUNT_TABLE", "t"),
                ("CHORD_LIMIT_RECORDS", "many")
            ])
            .is_err()
        );
        assert!(config(&[("CHORD_ACCOUNT_TABLE", "t"), ("CHORD_MIN_VERSION", "new")]).is_err());
        assert!(config(&[]).is_err());
    }

    #[test]
    fn the_relay_is_off_until_it_is_set_up() {
        let relay = config(&[("CHORD_ACCOUNT_TABLE", "t")]).unwrap().relay;
        let account = Id::from([1; 16]);
        assert_eq!(relay.host, "");
        assert_eq!(relay.authorizer, None);
        assert_eq!(relay.min_version, "0.0.0");
        assert_eq!(relay.accounts, Accounts::Listed(HashSet::new()));
        assert_eq!(relay.data_endpoint, None);
        assert!(!relay.on_for(&account));
    }

    #[test]
    fn the_relay_is_on_for_the_accounts_it_lists() {
        let listed = Id::from([1; 16]);
        let other = Id::from([2; 16]);
        let accounts = format!(" {listed} ,{},", Id::from([3; 16]));
        let relay = config(&[
            ("CHORD_ACCOUNT_TABLE", "t"),
            ("CHORD_RELAY_HOST", "relay.example.com"),
            ("CHORD_RELAY_ACCOUNTS", &accounts),
            ("CHORD_RELAY_MIN_VERSION", "1.2.0"),
            (
                "CHORD_RELAY_DATA_ENDPOINT",
                "a1-ats.iot.eu-north-1.amazonaws.com",
            ),
        ])
        .unwrap()
        .relay;
        assert!(relay.on_for(&listed));
        assert!(!relay.on_for(&other));
        assert_eq!(relay.min_version, "1.2.0");
        assert_eq!(
            relay.data_endpoint.as_deref(),
            Some("a1-ats.iot.eu-north-1.amazonaws.com")
        );

        let every = config(&[
            ("CHORD_ACCOUNT_TABLE", "t"),
            ("CHORD_RELAY_HOST", "relay.example.com"),
            ("CHORD_RELAY_ACCOUNTS", "*"),
        ])
        .unwrap()
        .relay;
        assert!(every.on_for(&other));

        let no_host = config(&[("CHORD_ACCOUNT_TABLE", "t"), ("CHORD_RELAY_ACCOUNTS", "*")])
            .unwrap()
            .relay;
        assert!(!no_host.on_for(&other));
    }

    #[test]
    fn a_relay_list_that_does_not_read_is_off() {
        let account = Id::from([1; 16]);
        for accounts in [
            "not-an-id".to_owned(),
            format!("{account},not-an-id"),
            format!("*,{account}"),
            "**".to_owned(),
            " , ".to_owned(),
            ",".to_owned(),
        ] {
            let relay = config(&[
                ("CHORD_ACCOUNT_TABLE", "t"),
                ("CHORD_RELAY_HOST", "relay.example.com"),
                ("CHORD_RELAY_ACCOUNTS", &accounts),
            ])
            .unwrap()
            .relay;
            assert_eq!(
                relay.accounts,
                Accounts::Listed(HashSet::new()),
                "{accounts:?}"
            );
            assert!(!relay.on_for(&account), "{accounts:?}");
        }
    }

    #[test]
    fn notifications_are_off_until_they_are_set_up() {
        let account = Id::from([1; 16]);
        let read = |vars: &[(&str, &str)]| {
            let vars = [&[("CHORD_ACCOUNT_TABLE", "t")], vars].concat();
            config(&vars).unwrap().notifications
        };
        let unset = read(&[]);
        assert_eq!(unset.table, None);
        assert!(!unset.accounts.includes(&account));
        assert_eq!(unset.senders, Vec::new());

        let set = read(&[
            ("CHORD_NOTIFICATIONS_TABLE", "n"),
            ("CHORD_NOTIFICATIONS_ACCOUNTS", "*"),
            ("CHORD_NOTIFICATIONS_ENVIRONMENT", "production"),
        ]);
        assert_eq!(set.table.as_deref(), Some("n"));
        assert!(set.accounts.includes(&account));
        assert_eq!(
            set.senders,
            vec![PushSender {
                provider: PushProvider::Fcm,
                environment: PushEnvironment::Production,
                address_versions: vec![FCM_REGISTRATION_TOKEN],
            }]
        );

        let mistaken = read(&[
            ("CHORD_NOTIFICATIONS_ACCOUNTS", "everyone"),
            ("CHORD_NOTIFICATIONS_ENVIRONMENT", "prod"),
        ]);
        assert!(!mistaken.accounts.includes(&account));
        assert_eq!(mistaken.senders, Vec::new());
    }

    #[test]
    fn the_mailbox_is_off_until_it_is_set_up() {
        let account = Id::from([1; 16]);
        let read = |vars: &[(&str, &str)]| {
            let vars = [&[("CHORD_ACCOUNT_TABLE", "t")], vars].concat();
            config(&vars).unwrap().messages
        };
        let unset = read(&[("CHORD_MESSAGES_TABLE", "")]);
        assert_eq!(unset.table, None);
        assert!(!unset.accounts.includes(&account));

        let off = read(&[("CHORD_MESSAGES_TABLE", "m")]);
        assert_eq!(off.table.as_deref(), Some("m"));
        assert!(!off.accounts.includes(&account));
        assert!(
            read(&[("CHORD_MESSAGES_ACCOUNTS", "*")])
                .accounts
                .includes(&account)
        );
    }

    #[test]
    fn the_data_endpoint_is_a_host_name() {
        for endpoint in [
            "https://a1-ats.iot.eu-north-1.amazonaws.com",
            "a1-ats.iot.eu-north-1.amazonaws.com:443",
            "a1-ats.iot.eu-north-1.amazonaws.com/",
            "a1..amazonaws.com",
        ] {
            let relay = config(&[
                ("CHORD_ACCOUNT_TABLE", "t"),
                ("CHORD_RELAY_DATA_ENDPOINT", endpoint),
            ])
            .unwrap()
            .relay;
            assert_eq!(relay.data_endpoint, None, "{endpoint}");
        }
    }

    #[test]
    fn a_bad_relay_version_is_an_error() {
        assert!(
            config(&[
                ("CHORD_ACCOUNT_TABLE", "t"),
                ("CHORD_RELAY_MIN_VERSION", "soon")
            ])
            .is_err()
        );
    }

    #[test]
    fn the_device_limit_is_what_one_transaction_removes() {
        let devices =
            |value| config(&[("CHORD_ACCOUNT_TABLE", "t"), ("CHORD_LIMIT_DEVICES", value)]);
        assert_eq!(devices("24").unwrap().limits.devices, 24);
        assert!(devices("25").is_err());
    }
}
