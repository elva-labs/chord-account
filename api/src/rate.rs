//! The hourly counters: record writes, segments and assets begun, pairings
//! started, rotations, resets and removal statements taken for devices that
//! are not registered, per account, and account deletions per GitHub user.

use aws_sdk_dynamodb::operation::update_item::UpdateItemError;
use aws_sdk_dynamodb::types::{ReturnValue, TransactWriteItem, Update};
use chord_account_wire::Id;

use crate::App;
use crate::error::{ApiError, Result};
use crate::feed::Write;
use crate::store::{self, Expr};

pub const WRITES: &str = "writes";
pub const PAIRINGS: &str = "pairings";
pub const ROTATIONS: &str = "rotations";
pub const RESETS: &str = "resets";
pub const SEGMENTS: &str = "segments";
pub const DELETES: &str = "deletes";
pub const UNREGISTERED_REMOVALS: &str = "unregistered_removals";

const HOUR: u64 = 3600;

/// Counts one more request against `counter` this hour, or answers
/// `429 rate_limited` when the hour already has `limit`.
pub async fn count(app: &App, account: &Id, counter: &str, limit: u64) -> Result<()> {
    count_at(app, store::pk(account), counter, limit).await
}

/// Counts one more against `counter` this hour in the same transaction as
/// `write`, which is refused with `429 rate_limited` when the hour already
/// has `limit`. Only a write that commits counts.
pub fn count_in<T>(
    write: &mut Write<T>,
    app: &App,
    account: &Id,
    counter: &str,
    limit: u64,
) -> Result<()> {
    let now = app.clock.now();
    let hour = now / HOUR;
    let (expression, condition, expr) = increment(hour, limit);
    let update = Update::builder()
        .table_name(&app.config.table)
        .set_key(Some(store::key(
            store::pk(account),
            store::rate_sk(counter, hour),
        )))
        .update_expression(expression)
        .condition_expression(condition)
        .set_expression_attribute_names(expr.names())
        .set_expression_attribute_values(expr.values())
        .build()?;
    write.guard(
        TransactWriteItem::builder().update(update).build(),
        ApiError::rate_limited((hour + 1) * HOUR - now),
    );
    Ok(())
}

/// The update that adds one to an hour's counter, and its condition that the
/// counter is below `limit`.
fn increment(hour: u64, limit: u64) -> (String, String, Expr) {
    let mut expr = Expr::default();
    let count = expr.name("count");
    let ttl = expr.name("ttl");
    let one = expr.value(store::n(1));
    let limit_value = expr.value(store::n(limit));
    // The item outlives its hour by another, as the design keeps it two.
    let expires = expr.value(store::n((hour + 1) * HOUR + HOUR));
    (
        format!("ADD {count} {one} SET {ttl} = {expires}"),
        format!("attribute_not_exists({count}) OR {count} < {limit_value}"),
        expr,
    )
}

/// Counts as [`count`] does, on the counter kept under `pk`.
pub async fn count_at(app: &App, pk: String, counter: &str, limit: u64) -> Result<()> {
    let now = app.clock.now();
    let hour = now / HOUR;
    let (expression, condition, expr) = increment(hour, limit);
    let result = app
        .db
        .update_item()
        .table_name(&app.config.table)
        .set_key(Some(store::key(pk, store::rate_sk(counter, hour))))
        .update_expression(expression)
        .condition_expression(condition)
        .set_expression_attribute_names(expr.names())
        .set_expression_attribute_values(expr.values())
        .return_values(ReturnValue::None)
        .send()
        .await;
    match result {
        Ok(_) => Ok(()),
        Err(error)
            if matches!(
                error.as_service_error(),
                Some(UpdateItemError::ConditionalCheckFailedException(_))
            ) =>
        {
            Err(ApiError::rate_limited((hour + 1) * HOUR - now))
        }
        Err(error) => Err(error.into()),
    }
}
