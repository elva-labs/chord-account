//! The hourly counters: record writes, pairings started and resets, per
//! account.

use aws_sdk_dynamodb::operation::update_item::UpdateItemError;
use aws_sdk_dynamodb::types::ReturnValue;
use chord_account_wire::Id;

use crate::App;
use crate::error::{ApiError, Result};
use crate::store::{self, Expr};

pub const WRITES: &str = "writes";
pub const PAIRINGS: &str = "pairings";
pub const RESETS: &str = "resets";

const HOUR: u64 = 3600;

/// Counts one more request against `counter` this hour, or answers
/// `429 rate_limited` when the hour already has `limit`.
pub async fn count(app: &App, account: &Id, counter: &str, limit: u64) -> Result<()> {
    let now = app.clock.now();
    let hour = now / HOUR;
    let mut expr = Expr::default();
    let count = expr.name("count");
    let ttl = expr.name("ttl");
    let one = expr.value(store::n(1));
    let limit_value = expr.value(store::n(limit));
    // The item outlives its hour by another, as the design keeps it two.
    let expires = expr.value(store::n((hour + 1) * HOUR + HOUR));
    let result = app
        .db
        .update_item()
        .table_name(&app.config.table)
        .set_key(Some(store::key(
            store::pk(account),
            store::rate_sk(counter, hour),
        )))
        .update_expression(format!("ADD {count} {one} SET {ttl} = {expires}"))
        .condition_expression(format!(
            "attribute_not_exists({count}) OR {count} < {limit_value}"
        ))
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
