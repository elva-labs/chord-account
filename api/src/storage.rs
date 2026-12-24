//! Where segments, assets and the parts of messages are held: the bucket, or a map in memory that
//! stands in for it in tests.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, UNIX_EPOCH};

use aws_sdk_s3::error::SdkError;
use aws_sdk_s3::presigning::PresigningConfig;
use aws_sdk_s3::types::{ChecksumMode, Delete, ObjectIdentifier};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use chord_account_wire::{Download, Id, Upload};
use tokio::task::JoinSet;

use crate::error::{ApiError, Result};

/// How long a presigned URL lives, but for one to read a part of a message.
pub const URL_SECONDS: u64 = 15 * 60;

/// How long a URL to read a part of a message lives. It works on after the
/// message was taken back or its time ran out, so it lives only as long as a
/// slow computer needs to begin the download. S3 lets one that has begun
/// finish.
pub const PART_URL_SECONDS: u64 = 2 * 60;

/// How long after its URL expired a PUT may still end. S3 checks a URL when
/// the PUT begins, and in an hour the largest part of a message arrives at
/// 256 bytes a second.
pub const PUT_SECONDS: u64 = 60 * 60;

/// The most keys one `DeleteObjects` takes.
pub const DELETE_KEYS: usize = 1_000;

/// What the store says of an object.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Object {
    pub size: u64,
    /// Absent when the object was put without a SHA-256 checksum.
    pub sha256: Option<[u8; 32]>,
}

/// What asking for an object came to.
enum Look {
    Found(Object),
    Missing,
    Refused,
}

/// One page of the keys under a prefix, in order.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Listing {
    pub keys: Vec<String>,
    /// The last key of the page when more follow.
    pub next: Option<String>,
}

#[derive(Debug, Clone)]
pub enum Storage {
    S3 {
        client: aws_sdk_s3::Client,
        bucket: String,
    },
    Memory(Memory),
}

/// Objects by key. URLs are `memory:<method>:<key>` and are never fetched; a
/// test puts an object with [`Memory::put`] as a machine would through the
/// URL. It stands for the bucket's contents only: it enforces no signed
/// length, checksum or expiry, never refuses with 403, never fails part of a
/// `DeleteObjects`, and lists what it holds at once, so tests that use it do
/// not cover those.
#[derive(Debug, Clone, Default)]
pub struct Memory {
    objects: Arc<Mutex<BTreeMap<String, Object>>>,
    looks: Arc<AtomicUsize>,
}

impl Memory {
    pub fn put(&self, key: &str, object: Object) {
        self.objects().insert(key.to_owned(), object);
    }

    pub fn keys(&self) -> Vec<String> {
        self.objects().keys().cloned().collect()
    }

    /// How many times it was asked for an object.
    pub fn looks(&self) -> usize {
        self.looks.load(Ordering::SeqCst)
    }

    fn objects(&self) -> std::sync::MutexGuard<'_, BTreeMap<String, Object>> {
        self.objects.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl Storage {
    /// A PUT that S3 accepts only with this length and SHA-256, and the
    /// headers that go with it. It is signed as of `now`, so it expires
    /// exactly [`URL_SECONDS`] later, however long the request has run.
    pub async fn presign_put(
        &self,
        key: &str,
        size: u64,
        sha256: &[u8; 32],
        now: u64,
    ) -> Result<Upload> {
        let checksum = STANDARD.encode(sha256);
        let expires = now + URL_SECONDS;
        match self {
            Self::S3 { client, bucket } => {
                let request = client
                    .put_object()
                    .bucket(bucket)
                    .key(key)
                    .content_length(i64::try_from(size).map_err(ApiError::internal)?)
                    .checksum_sha256(checksum)
                    .presigned(presigning(now, URL_SECONDS)?)
                    .await?;
                Ok(Upload {
                    url: request.uri().to_owned(),
                    headers: request
                        .headers()
                        .map(|(name, value)| (name.to_owned(), value.to_owned()))
                        .collect(),
                    expires,
                })
            }
            Self::Memory(_) => Ok(Upload {
                url: format!("memory:put:{key}"),
                headers: BTreeMap::from([
                    ("content-length".to_owned(), size.to_string()),
                    ("x-amz-checksum-sha256".to_owned(), checksum),
                ]),
                expires,
            }),
        }
    }

    /// A GET signed as of `now` that S3 lets begin for `life` seconds.
    pub async fn presign_get(&self, key: &str, now: u64, life: u64) -> Result<Download> {
        let expires = now + life;
        match self {
            Self::S3 { client, bucket } => {
                let request = client
                    .get_object()
                    .bucket(bucket)
                    .key(key)
                    .presigned(presigning(now, life)?)
                    .await?;
                Ok(Download {
                    url: request.uri().to_owned(),
                    expires,
                })
            }
            Self::Memory(_) => Ok(Download {
                url: format!("memory:get:{key}"),
                expires,
            }),
        }
    }

    /// The object's size and checksum, or `None` when there is none. A
    /// refusal is logged without the key, which names the account.
    pub async fn head(&self, key: &str) -> Result<Option<Object>> {
        Ok(match self.look(key).await? {
            Look::Found(object) => Some(object),
            Look::Missing => None,
            Look::Refused => {
                tracing::warn!("S3 refused to read an object, read as missing");
                None
            }
        })
    }

    /// Which of `objects` are there with the size and checksum given beside
    /// their keys, in their order. That some are not is what the asker wants
    /// to know, so what S3 refused to say is logged once, as a number.
    pub async fn hold(&self, objects: Vec<(String, Object)>) -> Result<Vec<bool>> {
        let mut held = vec![false; objects.len()];
        let mut refused = 0;
        let mut looks = JoinSet::new();
        for (at, (key, expected)) in objects.into_iter().enumerate() {
            let storage = self.clone();
            looks.spawn(async move { (at, expected, storage.look(&key).await) });
        }
        while let Some(look) = looks.join_next().await {
            let (at, expected, look) = look.map_err(ApiError::internal)?;
            match look? {
                Look::Found(object) => held[at] = object == expected,
                Look::Missing => {}
                Look::Refused => refused += 1,
            }
        }
        if refused > 0 {
            let of = held.len();
            tracing::info!(refused, of, "parts of a message that S3 does not show");
        }
        Ok(held)
    }

    /// Without `s3:ListBucket` S3 answers a missing key with 403, as it does
    /// for a fault in the API's permissions.
    async fn look(&self, key: &str) -> Result<Look> {
        match self {
            Self::S3 { client, bucket } => {
                let answer = client
                    .head_object()
                    .bucket(bucket)
                    .key(key)
                    .checksum_mode(ChecksumMode::Enabled)
                    .send()
                    .await;
                let output = match answer {
                    Ok(output) => output,
                    Err(SdkError::ServiceError(error)) if error.raw().status().as_u16() == 404 => {
                        return Ok(Look::Missing);
                    }
                    Err(SdkError::ServiceError(error)) if error.raw().status().as_u16() == 403 => {
                        return Ok(Look::Refused);
                    }
                    Err(error) => return Err(error.into()),
                };
                let size = output
                    .content_length()
                    .and_then(|size| u64::try_from(size).ok())
                    .unwrap_or(0);
                let sha256 = output
                    .checksum_sha256()
                    .and_then(|value| STANDARD.decode(value).ok())
                    .and_then(|bytes| <[u8; 32]>::try_from(bytes).ok());
                Ok(Look::Found(Object { size, sha256 }))
            }
            Self::Memory(memory) => {
                memory.looks.fetch_add(1, Ordering::SeqCst);
                Ok(memory
                    .objects()
                    .get(key)
                    .map_or(Look::Missing, |object| Look::Found(*object)))
            }
        }
    }

    /// Deletes the object, which may already be gone.
    pub async fn delete(&self, key: &str) -> Result<()> {
        match self {
            Self::S3 { client, bucket } => {
                client
                    .delete_object()
                    .bucket(bucket)
                    .key(key)
                    .send()
                    .await?;
            }
            Self::Memory(memory) => {
                memory.objects().remove(key);
            }
        }
        Ok(())
    }

    /// Deletes up to [`DELETE_KEYS`] objects.
    pub async fn delete_many(&self, keys: &[String]) -> Result<()> {
        if keys.is_empty() {
            return Ok(());
        }
        match self {
            Self::S3 { client, bucket } => {
                let objects = keys
                    .iter()
                    .map(|key| ObjectIdentifier::builder().key(key).build())
                    .collect::<std::result::Result<Vec<_>, _>>()?;
                let output = client
                    .delete_objects()
                    .bucket(bucket)
                    .delete(
                        Delete::builder()
                            .set_objects(Some(objects))
                            .quiet(true)
                            .build()?,
                    )
                    .send()
                    .await?;
                if let Some(error) = output.errors().first() {
                    // The key names the account, and the message can hold it.
                    return Err(ApiError::internal(format!(
                        "S3 did not delete an object: {}",
                        error.code().unwrap_or("none")
                    )));
                }
            }
            Self::Memory(memory) => {
                let mut objects = memory.objects();
                for key in keys {
                    objects.remove(key);
                }
            }
        }
        Ok(())
    }

    /// Up to `max` keys under `prefix` that sort after `after`.
    pub async fn list(&self, prefix: &str, after: Option<&str>, max: usize) -> Result<Listing> {
        match self {
            Self::S3 { client, bucket } => {
                let output = client
                    .list_objects_v2()
                    .bucket(bucket)
                    .prefix(prefix)
                    .set_start_after(after.map(str::to_owned))
                    .max_keys(i32::try_from(max).unwrap_or(1_000))
                    .send()
                    .await?;
                let keys: Vec<String> = output
                    .contents()
                    .iter()
                    .filter_map(|object| object.key().map(str::to_owned))
                    .collect();
                let next = if output.is_truncated() == Some(true) {
                    keys.last().cloned()
                } else {
                    None
                };
                Ok(Listing { keys, next })
            }
            Self::Memory(memory) => {
                let objects = memory.objects();
                let mut keys: Vec<String> = objects
                    .keys()
                    .filter(|key| key.starts_with(prefix))
                    .filter(|key| after.is_none_or(|after| key.as_str() > after))
                    .take(max + 1)
                    .cloned()
                    .collect();
                let next = if keys.len() > max {
                    keys.truncate(max);
                    keys.last().cloned()
                } else {
                    None
                };
                Ok(Listing { keys, next })
            }
        }
    }
}

fn presigning(now: u64, life: u64) -> Result<PresigningConfig> {
    PresigningConfig::builder()
        .start_time(UNIX_EPOCH + Duration::from_secs(now))
        .expires_in(Duration::from_secs(life))
        .build()
        .map_err(ApiError::internal)
}

/// The key of a segment's object, in the `life` of its session's
/// transcript.
pub fn segment_key(account: &str, session: &str, life: u64, seq: u32, upload: &str) -> String {
    format!("t/{account}/{session}/{life:010}-{seq:010}-{upload}")
}

/// The key of an asset's object.
pub fn asset_key(account: &str, asset: &str, upload: &str) -> String {
    format!("a/{account}/{asset}-{upload}")
}

/// The key of the object of a message's part, numbered from 1.
pub fn part_key(account: &Id, message: &Id, number: usize, upload: &str) -> String {
    format!("m/{account}/{message}/{number}-{upload}")
}

/// The prefixes that hold an account's objects, in the order their keys
/// sort.
pub fn account_prefixes(account: &str) -> [String; 3] {
    ["a", "m", "t"].map(|kind| format!("{kind}/{account}/"))
}

/// What an object's key says of the items that can name it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeyOf {
    Segment {
        session: Id,
        life: u64,
        seq: u32,
        upload: String,
    },
    Asset {
        asset: Id,
        upload: String,
    },
    Part {
        message: Id,
    },
}

/// Reads a key of the account's that [`segment_key`], [`asset_key`] or
/// [`part_key`] made, and `None` for any other.
pub fn key_of(account: &str, key: &str) -> Option<KeyOf> {
    if let Some(rest) = key.strip_prefix(&format!("a/{account}/")) {
        let (asset, upload) = rest.split_at_checked(ID_CHARS)?;
        return Some(KeyOf::Asset {
            asset: asset.parse().ok()?,
            upload: upload.strip_prefix('-')?.to_owned(),
        });
    }
    if let Some(rest) = key.strip_prefix(&format!("m/{account}/")) {
        let (message, _) = rest.split_once('/')?;
        return Some(KeyOf::Part {
            message: message.parse().ok()?,
        });
    }
    let rest = key.strip_prefix(&format!("t/{account}/"))?;
    let (session, rest) = rest.split_once('/')?;
    let (life, rest) = rest.split_once('-')?;
    let (seq, upload) = rest.split_once('-')?;
    Some(KeyOf::Segment {
        session: session.parse().ok()?,
        life: life.parse().ok()?,
        seq: seq.parse().ok()?,
        upload: upload.to_owned(),
    })
}

/// The characters of an id written in base64url.
const ID_CHARS: usize = 22;

/// A new upload id: 16 random bytes in base64url.
pub fn upload_id() -> Result<String> {
    let mut bytes = [0; 16];
    getrandom::fill(&mut bytes).map_err(ApiError::internal)?;
    Ok(base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::{Log, endpoint};

    fn s3() -> Storage {
        s3_with(aws_sdk_s3::Config::builder())
    }

    /// A bucket whose every request is answered with `response`.
    fn s3_answering(response: String) -> Storage {
        s3_with(
            aws_sdk_s3::Config::builder()
                .endpoint_url(endpoint(Some(response)))
                .force_path_style(true),
        )
    }

    fn s3_with(config: aws_sdk_s3::config::Builder) -> Storage {
        let config = config
            .behavior_version(aws_sdk_s3::config::BehaviorVersion::latest())
            .region(aws_sdk_s3::config::Region::new("eu-north-1"))
            .credentials_provider(aws_sdk_s3::config::Credentials::new(
                "AKIDEXAMPLE",
                "secret",
                None,
                None,
                "test",
            ))
            .build();
        Storage::S3 {
            client: aws_sdk_s3::Client::from_conf(config),
            bucket: "the-bucket".to_owned(),
        }
    }

    #[tokio::test]
    async fn a_put_signs_its_length_and_checksum() {
        let upload = s3()
            .presign_put("t/a/s/0000000001-u", 1234, &[1; 32], 100)
            .await
            .unwrap();
        let signed = upload
            .url
            .split('&')
            .find_map(|part| part.strip_prefix("X-Amz-SignedHeaders="))
            .unwrap()
            .replace("%3B", ";");
        let signed: Vec<&str> = signed.split(';').collect();
        assert!(signed.contains(&"content-length"), "{signed:?}");
        assert!(signed.contains(&"x-amz-checksum-sha256"), "{signed:?}");
        assert_eq!(upload.headers["content-length"], "1234");
        assert_eq!(
            upload.headers["x-amz-checksum-sha256"],
            STANDARD.encode([1; 32])
        );
        assert!(upload.url.contains("X-Amz-Expires=900"));
        assert!(upload.url.contains("X-Amz-Date=19700101T000140Z"));
        assert_eq!(upload.expires, 100 + URL_SECONDS);
        for name in signed {
            assert!(
                name == "host" || upload.headers.contains_key(name),
                "{name} is signed but not returned"
            );
        }
    }

    #[tokio::test]
    async fn a_get_begins_within_its_life_from_when_it_was_asked_for() {
        let download = s3().presign_get("m/a/b/1-u", 100, 120).await.unwrap();
        assert!(download.url.contains("X-Amz-Expires=120"));
        assert!(download.url.contains("X-Amz-Date=19700101T000140Z"));
        assert_eq!(download.expires, 220);
    }

    #[tokio::test]
    async fn an_object_s3_refuses_to_read_is_missing_and_logged_without_its_key() {
        let refused = "HTTP/1.1 403 Forbidden\r\nconnection: close\r\n\r\n";
        let (log, _guard) = Log::start();
        let key = segment_key("the-account", "the-session", 1, 2, "the-upload");
        let object = s3_answering(refused.to_owned()).head(&key).await.unwrap();
        assert_eq!(object, None);
        let logged = log.text();
        assert!(logged.contains("S3 refused to read an object"), "{logged}");
        for part in ["the-account", "the-session", "the-upload"] {
            assert!(!logged.contains(part), "{part} is in {logged}");
        }
    }

    #[tokio::test]
    async fn parts_s3_does_not_show_are_logged_as_a_number() {
        let refused = "HTTP/1.1 403 Forbidden\r\nconnection: close\r\n\r\n";
        let (log, _guard) = Log::start();
        let (account, message) = (Id::from([1; 16]), Id::from([2; 16]));
        let part = Object {
            size: 1,
            sha256: Some([3; 32]),
        };
        let asked = vec![(part_key(&account, &message, 1, "the-upload"), part)];
        let held = s3_answering(refused.to_owned()).hold(asked).await.unwrap();
        assert_eq!(held, [false]);
        let logged = log.text();
        assert!(logged.contains("does not show"), "{logged}");
        for part in [account.to_string(), message.to_string()] {
            assert!(!logged.contains(&part), "{part} is in {logged}");
        }
        assert!(!logged.contains("the-upload"), "{logged}");
    }

    #[tokio::test]
    async fn parts_are_held_with_their_size_and_checksum_alone() {
        let memory = Memory::default();
        let object = |size, sha256| Object { size, sha256 };
        memory.put("right", object(5, Some([1; 32])));
        memory.put("longer", object(6, Some([1; 32])));
        memory.put("other", object(5, Some([2; 32])));
        memory.put("unsummed", object(5, None));
        let asked = ["right", "longer", "other", "unsummed", "missing"]
            .map(|key| (key.to_owned(), object(5, Some([1; 32]))));
        let held = Storage::Memory(memory).hold(asked.to_vec()).await.unwrap();
        assert_eq!(held, [true, false, false, false, false]);
    }

    #[tokio::test]
    async fn an_object_s3_does_not_delete_is_logged_by_the_code_alone() {
        let key = segment_key("the-account", "the-session", 1, 2, "the-upload");
        let body = format!(
            "<DeleteResult><Error><Key>{key}</Key><Code>AccessDenied</Code><Message>No access to {key}</Message></Error></DeleteResult>"
        );
        let response = format!(
            "HTTP/1.1 200 OK\r\ncontent-type: application/xml\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
            body.len()
        );
        let (log, _guard) = Log::start();
        let error = s3_answering(response)
            .delete_many(&[key])
            .await
            .expect_err("S3 deleted nothing");
        assert_eq!(error.status(), 500);
        let logged = log.text();
        assert!(logged.contains("AccessDenied"), "{logged}");
        for part in ["the-account", "the-session", "the-upload"] {
            assert!(!logged.contains(part), "{part} is in {logged}");
        }
    }

    #[tokio::test]
    async fn memory_lists_in_pages() {
        let memory = Memory::default();
        for key in ["t/a/1", "t/a/2", "t/a/3", "t/b/1"] {
            memory.put(
                key,
                Object {
                    size: 1,
                    sha256: None,
                },
            );
        }
        let storage = Storage::Memory(memory);
        let first = storage.list("t/a/", None, 2).await.unwrap();
        assert_eq!(first.keys, ["t/a/1", "t/a/2"]);
        let rest = storage
            .list("t/a/", first.next.as_deref(), 2)
            .await
            .unwrap();
        assert_eq!(
            rest,
            Listing {
                keys: vec!["t/a/3".to_owned()],
                next: None
            }
        );
    }

    #[test]
    fn keys_read_back() {
        let (account, session, asset) = (
            Id::from([1; 16]).to_string(),
            Id::from([2; 16]),
            Id::from([3; 16]),
        );
        let upload = upload_id().unwrap();
        let key = segment_key(&account, &session.to_string(), 7, 42, &upload);
        assert_eq!(
            key_of(&account, &key),
            Some(KeyOf::Segment {
                session,
                life: 7,
                seq: 42,
                upload: upload.clone()
            })
        );
        let key = asset_key(&account, &asset.to_string(), &upload);
        assert_eq!(
            key_of(&account, &key),
            Some(KeyOf::Asset {
                asset,
                upload: upload.clone()
            })
        );
        let key = part_key(&Id::from([1; 16]), &session, 12, &upload);
        assert_eq!(key, format!("m/{account}/{session}/12-{upload}"));
        assert_eq!(
            key_of(&account, &key),
            Some(KeyOf::Part { message: session })
        );
        assert_eq!(key_of(&account, &format!("m/{account}/x/1-orphan")), None);
        let prefixes = account_prefixes(&account);
        assert!(prefixes.is_sorted(), "{prefixes:?}");
        let other = Id::from([4; 16]).to_string();
        assert_eq!(key_of(&other, &key), None);
        assert_eq!(key_of(&account, &format!("t/{account}/x/1-orphan")), None);
    }

    #[test]
    fn upload_ids_are_sixteen_bytes() {
        let id = upload_id().unwrap();
        assert_eq!(id.len(), 22);
        assert_ne!(id, upload_id().unwrap());
    }
}
