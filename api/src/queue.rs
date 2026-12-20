//! The queue of messages to phones: SQS, or a list in memory that stands in
//! for it in tests. A message holds the account id, the event id and the
//! phone's device id, and nothing else.

use std::sync::{Arc, Mutex, PoisonError};

use aws_sdk_sqs::error::{ProvideErrorMetadata, SdkError};
use aws_sdk_sqs::types::SendMessageBatchRequestEntry;
use chord_account_wire::Id;
use serde::{Deserialize, Serialize};

use crate::error::{ApiError, Result};

/// The most messages one `SendMessageBatch` takes.
const BATCH: usize = 10;

/// One message: wake `phone` for `event` of `account`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Message {
    pub account: Id,
    pub event: Id,
    pub phone: Id,
}

#[derive(Debug, Clone)]
pub enum Queue {
    /// The service has no sender, so nothing is queued.
    None,
    Sqs {
        client: aws_sdk_sqs::Client,
        url: String,
    },
    Memory(Messages),
}

/// What a test's queue was given: the bodies sent, in order, and each change
/// of a message's visibility. Set to fail, it takes nothing.
#[derive(Debug, Clone, Default)]
pub struct Messages {
    sent: Arc<Mutex<Vec<String>>>,
    delays: Arc<Mutex<Vec<(String, u64)>>>,
    failing: Arc<Mutex<bool>>,
}

impl Messages {
    pub fn sent(&self) -> Vec<String> {
        lock(&self.sent).clone()
    }

    /// Takes the bodies sent so far.
    pub fn take(&self) -> Vec<String> {
        std::mem::take(&mut *lock(&self.sent))
    }

    /// The receipt handles whose visibility was changed, with the seconds.
    pub fn delays(&self) -> Vec<(String, u64)> {
        lock(&self.delays).clone()
    }

    pub fn fail(&self, failing: bool) {
        *lock(&self.failing) = failing;
    }
}

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Queue {
    pub fn is_some(&self) -> bool {
        !matches!(self, Self::None)
    }

    /// Queues `messages`. An error leaves it unknown which were taken, so a
    /// caller that tries again can queue some twice.
    pub async fn send(&self, messages: &[Message]) -> Result<()> {
        let bodies: Vec<String> = messages
            .iter()
            .map(|message| serde_json::to_string(message).map_err(ApiError::internal))
            .collect::<Result<_>>()?;
        match self {
            Self::None => Err(ApiError::internal("the service has no queue")),
            Self::Memory(messages) => {
                if *lock(&messages.failing) {
                    return Err(ApiError::internal("the queue takes nothing"));
                }
                lock(&messages.sent).extend(bodies);
                Ok(())
            }
            Self::Sqs { client, url } => {
                for chunk in bodies.chunks(BATCH) {
                    let entries = chunk
                        .iter()
                        .enumerate()
                        .map(|(index, body)| {
                            SendMessageBatchRequestEntry::builder()
                                .id(index.to_string())
                                .message_body(body)
                                .build()
                                .map_err(ApiError::internal)
                        })
                        .collect::<Result<Vec<_>>>()?;
                    let output = client
                        .send_message_batch()
                        .queue_url(url)
                        .set_entries(Some(entries))
                        .send()
                        .await
                        .map_err(|error| refused("a batch of messages", &error))?;
                    // The failures name the entries' ids within the batch and
                    // SQS's code, not their bodies.
                    if let Some(failed) = output.failed.first() {
                        return Err(ApiError::internal(format!(
                            "SQS refused a message with {}",
                            failed.code
                        )));
                    }
                }
                Ok(())
            }
        }
    }

    /// Keeps a message that was received from being received again for
    /// `seconds`.
    pub async fn delay(&self, receipt: &str, seconds: u64) -> Result<()> {
        match self {
            Self::None => Err(ApiError::internal("the service has no queue")),
            Self::Memory(messages) => {
                lock(&messages.delays).push((receipt.to_owned(), seconds));
                Ok(())
            }
            Self::Sqs { client, url } => {
                let seconds = i32::try_from(seconds).map_err(ApiError::internal)?;
                client
                    .change_message_visibility()
                    .queue_url(url)
                    .receipt_handle(receipt)
                    .visibility_timeout(seconds)
                    .send()
                    .await
                    .map_err(|error| refused("the wait", &error))?;
                Ok(())
            }
        }
    }
}

/// An error of SQS by its code alone, since its message can quote what the
/// request held, such as a receipt handle.
fn refused<E: ProvideErrorMetadata, R>(what: &str, error: &SdkError<E, R>) -> ApiError {
    let code = match error {
        SdkError::ServiceError(_) => error.code().unwrap_or("an unnamed error"),
        SdkError::TimeoutError(_) => "a timeout",
        SdkError::DispatchFailure(_) => "no connection",
        SdkError::ResponseError(_) => "an unreadable answer",
        _ => "an error before sending",
    };
    ApiError::internal(format!("SQS did not take {what}: {code}"))
}
