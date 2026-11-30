//! Where segments and assets are held: the bucket, or a map in memory that
//! stands in for it in tests.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use aws_sdk_s3::error::SdkError;
use aws_sdk_s3::presigning::PresigningConfig;
use aws_sdk_s3::types::{ChecksumMode, Delete, ObjectIdentifier};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use chord_account_wire::{Download, Upload};

use crate::error::{ApiError, Result};

/// How long a presigned URL lives.
pub const URL_SECONDS: u64 = 15 * 60;

/// The most keys one `DeleteObjects` takes.
pub const DELETE_KEYS: usize = 1_000;

/// What the store says of an object.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Object {
    pub size: u64,
    /// Absent when the object was put without a SHA-256 checksum.
    pub sha256: Option<[u8; 32]>,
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
/// URL.
#[derive(Debug, Clone, Default)]
pub struct Memory(Arc<Mutex<BTreeMap<String, Object>>>);

impl Memory {
    pub fn put(&self, key: &str, object: Object) {
        self.objects().insert(key.to_owned(), object);
    }

    pub fn keys(&self) -> Vec<String> {
        self.objects().keys().cloned().collect()
    }

    fn objects(&self) -> std::sync::MutexGuard<'_, BTreeMap<String, Object>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl Storage {
    /// A PUT that S3 accepts only with this length and SHA-256, and the
    /// headers that go with it.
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
                    .presigned(presigning()?)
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

    pub async fn presign_get(&self, key: &str, now: u64) -> Result<Download> {
        let expires = now + URL_SECONDS;
        match self {
            Self::S3 { client, bucket } => {
                let request = client
                    .get_object()
                    .bucket(bucket)
                    .key(key)
                    .presigned(presigning()?)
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

    /// The object's size and checksum, or `None` when there is none. Without
    /// `s3:ListBucket` S3 answers a missing key with 403, so that is read as
    /// missing too.
    pub async fn head(&self, key: &str) -> Result<Option<Object>> {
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
                    Err(SdkError::ServiceError(error))
                        if matches!(error.raw().status().as_u16(), 403 | 404) =>
                    {
                        return Ok(None);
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
                Ok(Some(Object { size, sha256 }))
            }
            Self::Memory(memory) => Ok(memory.objects().get(key).copied()),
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
                    return Err(ApiError::internal(format!(
                        "S3 did not delete {}: {}",
                        error.key().unwrap_or_default(),
                        error.message().unwrap_or_default()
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

fn presigning() -> Result<PresigningConfig> {
    PresigningConfig::expires_in(Duration::from_secs(URL_SECONDS)).map_err(ApiError::internal)
}

/// The key of a segment's object.
pub fn segment_key(account: &str, session: &str, seq: u32, upload: &str) -> String {
    format!("t/{account}/{session}/{seq:010}-{upload}")
}

/// The key of an asset's object.
pub fn asset_key(account: &str, asset: &str, upload: &str) -> String {
    format!("a/{account}/{asset}-{upload}")
}

/// The prefixes that hold an account's objects.
pub fn account_prefixes(account: &str) -> [String; 2] {
    [format!("t/{account}/"), format!("a/{account}/")]
}

/// A new upload id: 16 random bytes in base64url.
pub fn upload_id() -> Result<String> {
    let mut bytes = [0; 16];
    getrandom::fill(&mut bytes).map_err(ApiError::internal)?;
    Ok(base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s3() -> Storage {
        let config = aws_sdk_s3::Config::builder()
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
        assert_eq!(upload.expires, 100 + URL_SECONDS);
        for name in signed {
            assert!(
                name == "host" || upload.headers.contains_key(name),
                "{name} is signed but not returned"
            );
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
    fn upload_ids_are_sixteen_bytes() {
        let id = upload_id().unwrap();
        assert_eq!(id.len(), 22);
        assert_ne!(id, upload_id().unwrap());
    }
}
