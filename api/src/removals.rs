//! The account's removal log: the checks a statement passes before the API
//! takes it, and what a write that takes it adds.

use chord_account_wire::{ErrorCode, Fixed, Id, RemovalHead, RemovalStatement, Sha256};
use sha2::Digest;

use crate::App;
use crate::error::{ApiError, Result};
use crate::feed::{self, Write};
use crate::signing;
use crate::store::{self, StoredDevice};

/// The SHA-256 of the statement's signed bytes, which the next statement
/// names as `previous`.
pub fn hash(account: &Id, statement: &RemovalStatement) -> Sha256 {
    let digest: [u8; 32] = sha2::Sha256::digest(statement.signing_bytes(account)).into();
    Fixed::from(digest)
}

/// The answer to statements that do not continue the log as it is now.
pub fn head_moved() -> ApiError {
    ApiError::new(
        ErrorCode::DevicesChanged,
        "The removal log changed since it was read.",
    )
}

/// Checks the statements a request carries, in the order of the log, and
/// returns the head they bring the log to. The first must continue `head`
/// and each later one the one before it; each must be made by `by` and
/// verify with its signing key. Which device each removes is the caller's
/// to check.
pub fn check(
    account: &Id,
    head: &RemovalHead,
    statements: &[RemovalStatement],
    by: &StoredDevice,
) -> Result<RemovalHead> {
    let mut head = *head;
    for (index, statement) in statements.iter().enumerate() {
        if !statement.follows(&head) {
            return Err(if index == 0 {
                head_moved()
            } else {
                ApiError::bad_request("The removals do not follow one another.")
            });
        }
        if statement.by != by.id {
            return Err(ApiError::bad_request(
                "A removal is made by the device that sends it.",
            ));
        }
        if !signing::removal_verifies(statement, account, &by.dsk) {
            return Err(ApiError::bad_request(
                "The removal is not signed by this device.",
            ));
        }
        head = statement.head(hash(account, statement));
    }
    Ok(head)
}

/// Adds checked statements to `write`, with the head they bring the log to.
/// A `REMOVAL` item already in a statement's place is one a reset left, or
/// one a write that read the same head put first.
pub fn add<T>(
    write: &mut Write<T>,
    app: &App,
    account: &Id,
    generation: u64,
    statements: &[RemovalStatement],
    by: &StoredDevice,
    head: &RemovalHead,
) -> Result<()> {
    if statements.is_empty() {
        return Ok(());
    }
    for statement in statements {
        write.guard(
            feed::put_new(app, store::removal_item(account, statement, by), generation)?,
            head_moved(),
        );
    }
    write.meta = std::mem::take(&mut write.meta)
        .set("removals", store::n(head.seq))
        .set("removals_head", store::b(head.hash.as_bytes().to_vec()));
    Ok(())
}
