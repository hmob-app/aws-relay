//! The relay's table in DynamoDB: one table, string key `pk`, number TTL
//! attribute `exp`.
//!
//! - seat `pk = "seat#<pair>#<role>"`: `conn`, `at` (connect time, ms), `exp`;
//! - connection `pk = "conn#<id>"`: `gen`, `at`, `exp`, and `pair` and `role`
//!   once joined, `retired` once displaced but not closable.
//!
//! `exp` is the connect time plus 3 hours, in seconds. DynamoDB's TTL sweep
//! lags, so every read treats an item past `exp` as absent. Every read is a
//! strongly consistent `GetItem`. Attribute names in expressions are aliased
//! (`at`, `pair` and `role` are reserved words). Errors carry the operation and
//! the AWS error code only, never a key or a value: keys hold pair ids.

use std::collections::HashMap;
use std::time::{SystemTime, UNIX_EPOCH};

use aws_sdk_dynamodb::error::{ProvideErrorMetadata, SdkError};
use aws_sdk_dynamodb::operation::delete_item::DeleteItemError;
use aws_sdk_dynamodb::operation::update_item::UpdateItemError;
use aws_sdk_dynamodb::types::{AttributeValue, ReturnValue, ReturnValuesOnConditionCheckFailure};
use aws_sdk_dynamodb::Client;

use crate::protocol::{Role, Seat};
use crate::store::{Claim, ConnItem, SeatConn, SeatItem, Store, StoreError};

type Item = HashMap<String, AttributeValue>;

/// How long an item outlives its connection's connect: API Gateway closes a
/// connection after 2 hours.
const TTL_S: i64 = 3 * 3600;

pub struct DynamoStore {
    client: Client,
    table: String,
}

impl DynamoStore {
    pub fn new(client: Client, table: String) -> Self {
        DynamoStore { client, table }
    }

    async fn get(&self, op: &str, pk: String) -> Result<Option<Item>, StoreError> {
        let out = self
            .client
            .get_item()
            .table_name(&self.table)
            .key("pk", AttributeValue::S(pk))
            .consistent_read(true)
            .send()
            .await
            .map_err(|e| store_error(op, &e))?;
        Ok(out.item)
    }
}

impl Store for DynamoStore {
    async fn put_conn(&self, conn: &str, gen: &str, at: i64) -> Result<(), StoreError> {
        self.client
            .put_item()
            .table_name(&self.table)
            .set_item(Some(conn_item(conn, gen, at)))
            .send()
            .await
            .map_err(|e| store_error("put_conn", &e))?;
        Ok(())
    }

    async fn get_conn(&self, conn: &str) -> Result<Option<ConnItem>, StoreError> {
        let item = self.get("get_conn", conn_key(conn)).await?;
        Ok(item.and_then(|item| conn_from_item(&item, now_s())))
    }

    async fn seat_conn(&self, conn: &str, seat: &Seat) -> Result<SeatConn, StoreError> {
        let result = self
            .client
            .update_item()
            .table_name(&self.table)
            .key("pk", AttributeValue::S(conn_key(conn)))
            .update_expression("SET #pair = :pair, #role = :role")
            .condition_expression("attribute_exists(#pk) AND attribute_not_exists(#pair)")
            .expression_attribute_names("#pk", "pk")
            .expression_attribute_names("#pair", "pair")
            .expression_attribute_names("#role", "role")
            .expression_attribute_values(":pair", AttributeValue::S(seat.pair.clone()))
            .expression_attribute_values(":role", AttributeValue::S(seat.role.as_str().into()))
            // A failed condition returns the item as it was, so there is no
            // second read for another write to slip in front of.
            .return_values_on_condition_check_failure(ReturnValuesOnConditionCheckFailure::AllOld)
            .send()
            .await;
        let err = match result {
            Ok(_) => return Ok(SeatConn::Seated),
            Err(err) => err,
        };
        let Some(UpdateItemError::ConditionalCheckFailedException(failed)) = err.as_service_error()
        else {
            return Err(store_error("seat_conn", &err));
        };
        // No item, or one past `exp`: the connection is gone. An item that
        // failed the condition while open is seated.
        match failed.item().and_then(|item| conn_from_item(item, now_s())) {
            None => Ok(SeatConn::Missing),
            Some(ConnItem {
                seat: Some(held), ..
            }) => Ok(SeatConn::AlreadySeated(held)),
            Some(_) => Err(StoreError("seat_conn: malformed seat".into())),
        }
    }

    async fn claim_seat(&self, seat: &Seat, conn: &str, at: i64) -> Result<Claim, StoreError> {
        let result = self
            .client
            .put_item()
            .table_name(&self.table)
            .set_item(Some(seat_item(seat, conn, at)))
            .condition_expression("attribute_not_exists(#pk) OR #at <= :mine")
            .expression_attribute_names("#pk", "pk")
            .expression_attribute_names("#at", "at")
            .expression_attribute_values(":mine", AttributeValue::N(at.to_string()))
            .return_values(ReturnValue::AllOld)
            .send()
            .await;
        match result {
            // A retried write whose first attempt landed passes the condition
            // (`at` equal) and returns this connection's own item: the relay
            // reads `previous == conn` as that.
            Ok(out) => Ok(Claim::Taken {
                previous: out
                    .attributes
                    .and_then(|old| seat_from_item(&old, now_s()))
                    .map(|old| old.conn),
            }),
            Err(err)
                if err
                    .as_service_error()
                    .is_some_and(|e| e.is_conditional_check_failed_exception()) =>
            {
                Ok(Claim::Newer)
            }
            Err(err) => Err(store_error("claim_seat", &err)),
        }
    }

    async fn get_seat(&self, seat: &Seat) -> Result<Option<SeatItem>, StoreError> {
        let item = self.get("get_seat", seat_key(seat)).await?;
        Ok(item.and_then(|item| seat_from_item(&item, now_s())))
    }

    async fn release_seat(&self, seat: &Seat, conn: &str) -> Result<bool, StoreError> {
        let result = self
            .client
            .delete_item()
            .table_name(&self.table)
            .key("pk", AttributeValue::S(seat_key(seat)))
            .condition_expression("#conn = :me")
            .expression_attribute_names("#conn", "conn")
            .expression_attribute_values(":me", AttributeValue::S(conn.into()))
            // Says whether the condition failed on another holder or on no item.
            .return_values_on_condition_check_failure(ReturnValuesOnConditionCheckFailure::AllOld)
            .send()
            .await;
        let err = match result {
            Ok(_) => return Ok(true),
            Err(err) => err,
        };
        match err.as_service_error() {
            Some(DeleteItemError::ConditionalCheckFailedException(failed)) => {
                Ok(released_after_failed_condition(failed.item(), now_s()))
            }
            _ => Err(store_error("release_seat", &err)),
        }
    }

    async fn retire_conn(&self, conn: &str) -> Result<(), StoreError> {
        let result = self
            .client
            .update_item()
            .table_name(&self.table)
            .key("pk", AttributeValue::S(conn_key(conn)))
            .update_expression("SET #retired = :yes")
            .condition_expression("attribute_exists(#pk)")
            .expression_attribute_names("#pk", "pk")
            .expression_attribute_names("#retired", "retired")
            .expression_attribute_values(":yes", AttributeValue::Bool(true))
            .send()
            .await;
        match result {
            Ok(_) => Ok(()),
            // Already disconnected: nothing left to retire, nothing re-created.
            Err(err)
                if err
                    .as_service_error()
                    .is_some_and(|e| e.is_conditional_check_failed_exception()) =>
            {
                Ok(())
            }
            Err(err) => Err(store_error("retire_conn", &err)),
        }
    }

    async fn delete_conn(&self, conn: &str) -> Result<(), StoreError> {
        self.client
            .delete_item()
            .table_name(&self.table)
            .key("pk", AttributeValue::S(conn_key(conn)))
            .send()
            .await
            .map_err(|e| store_error("delete_conn", &e))?;
        Ok(())
    }
}

pub fn seat_key(seat: &Seat) -> String {
    format!("seat#{}#{}", seat.pair, seat.role.as_str())
}

pub fn conn_key(conn: &str) -> String {
    format!("conn#{conn}")
}

/// A fresh connection item, as `put_conn` writes it.
fn conn_item(conn: &str, gen: &str, at: i64) -> Item {
    HashMap::from([
        ("pk".into(), AttributeValue::S(conn_key(conn))),
        ("gen".into(), AttributeValue::S(gen.into())),
        ("at".into(), AttributeValue::N(at.to_string())),
        ("exp".into(), AttributeValue::N(exp_of(at).to_string())),
    ])
}

/// A seat item, as `claim_seat` writes it.
fn seat_item(seat: &Seat, conn: &str, at: i64) -> Item {
    HashMap::from([
        ("pk".into(), AttributeValue::S(seat_key(seat))),
        ("conn".into(), AttributeValue::S(conn.into())),
        ("at".into(), AttributeValue::N(at.to_string())),
        ("exp".into(), AttributeValue::N(exp_of(at).to_string())),
    ])
}

/// The attributes `seat_conn` adds to a connection item (in tests, the item
/// it leaves behind).
#[cfg(test)]
fn seat_attrs(seat: &Seat) -> Item {
    HashMap::from([
        ("pair".into(), AttributeValue::S(seat.pair.clone())),
        ("role".into(), AttributeValue::S(seat.role.as_str().into())),
    ])
}

/// A connection item as read, or None if it is past `exp` or malformed.
pub fn conn_from_item(item: &Item, now_s: i64) -> Option<ConnItem> {
    if expired(item, now_s) {
        return None;
    }
    let seat = match (
        string(item, "pair"),
        string(item, "role").and_then(Role::parse),
    ) {
        (Some(pair), Some(role)) => Some(Seat {
            pair: pair.to_string(),
            role,
        }),
        _ => None,
    };
    Some(ConnItem {
        gen: string(item, "gen")?.to_string(),
        at: number(item, "at")?,
        seat,
        retired: matches!(item.get("retired"), Some(AttributeValue::Bool(true))),
    })
}

/// A seat item as read, or None if it is past `exp` or malformed.
pub fn seat_from_item(item: &Item, now_s: i64) -> Option<SeatItem> {
    if expired(item, now_s) {
        return None;
    }
    Some(SeatItem {
        conn: string(item, "conn")?.to_string(),
        at: number(item, "at")?,
    })
}

/// A release whose condition (`conn = :me`) failed, given the item as it was:
/// with no item, or one past `exp`, the seat is empty already, as after an
/// SDK-retried delete whose first attempt landed, so it counts as released;
/// held by another connection, it does not.
fn released_after_failed_condition(old: Option<&Item>, now_s: i64) -> bool {
    old.and_then(|item| seat_from_item(item, now_s)).is_none()
}

fn exp_of(at_ms: i64) -> i64 {
    at_ms.div_euclid(1000) + TTL_S
}

/// Past `exp`. An item without one is not: the relay writes none such.
fn expired(item: &Item, now_s: i64) -> bool {
    number(item, "exp").is_some_and(|exp| exp < now_s)
}

fn string<'a>(item: &'a Item, name: &str) -> Option<&'a str> {
    item.get(name)?.as_s().ok().map(String::as_str)
}

fn number(item: &Item, name: &str) -> Option<i64> {
    item.get(name)?.as_n().ok()?.parse().ok()
}

fn now_s() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64)
}

/// The operation and what went wrong, by code: an AWS error message can quote
/// the request, and the request holds pair ids.
fn store_error<E: ProvideErrorMetadata, R>(op: &str, err: &SdkError<E, R>) -> StoreError {
    let code = match err {
        SdkError::ServiceError(_) => err.code().unwrap_or("service"),
        SdkError::TimeoutError(_) => "timeout",
        SdkError::DispatchFailure(_) => "dispatch",
        SdkError::ResponseError(_) => "response",
        SdkError::ConstructionFailure(_) => "construction",
        _ => "unknown",
    };
    StoreError(format!("{op}: {code}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::Role;

    // 2026-12-06T00:00:00Z, in milliseconds.
    const AT: i64 = 1_796_515_200_000;
    const NOW_S: i64 = AT / 1000 + 60;

    fn seat() -> Seat {
        Seat {
            pair: "00112233445566aa".to_string(),
            role: Role::Phone,
        }
    }

    #[test]
    fn keys_have_prefixes() {
        assert_eq!(seat_key(&seat()), "seat#00112233445566aa#phone");
        let host = Seat {
            role: Role::Host,
            ..seat()
        };
        assert_eq!(seat_key(&host), "seat#00112233445566aa#host");
        assert_eq!(conn_key("Ab1=cD"), "conn#Ab1=cD");
    }

    #[test]
    fn items_expire_three_hours_after_connect() {
        let exp = AttributeValue::N((AT / 1000 + 3 * 3600).to_string());
        assert_eq!(conn_item("c", "g", AT).get("exp"), Some(&exp));
        assert_eq!(seat_item(&seat(), "c", AT).get("exp"), Some(&exp));
        assert_eq!(
            conn_item("c", "g", AT).get("pk"),
            Some(&AttributeValue::S("conn#c".into()))
        );
        assert_eq!(
            seat_item(&seat(), "c", AT).get("pk"),
            Some(&AttributeValue::S(seat_key(&seat())))
        );
    }

    #[test]
    fn expired_items_are_absent() {
        let exp = AT / 1000 + 3 * 3600;
        let conn = conn_item("c", "g", AT);
        let held = seat_item(&seat(), "c", AT);
        // Still there at `exp` itself, gone a second later.
        assert!(conn_from_item(&conn, exp).is_some());
        assert!(seat_from_item(&held, exp).is_some());
        assert_eq!(conn_from_item(&conn, exp + 1), None);
        assert_eq!(seat_from_item(&held, exp + 1), None);
    }

    #[test]
    fn item_round_trip() {
        let mut item = conn_item("c", "0123456789abcdef", AT);
        let fresh = ConnItem {
            gen: "0123456789abcdef".to_string(),
            at: AT,
            seat: None,
            retired: false,
        };
        assert_eq!(conn_from_item(&item, NOW_S), Some(fresh.clone()));

        item.extend(seat_attrs(&seat()));
        let seated = ConnItem {
            seat: Some(seat()),
            ..fresh
        };
        assert_eq!(conn_from_item(&item, NOW_S), Some(seated.clone()));

        item.insert("retired".into(), AttributeValue::Bool(true));
        let retired = ConnItem {
            retired: true,
            ..seated
        };
        assert_eq!(conn_from_item(&item, NOW_S), Some(retired));

        let held = SeatItem {
            conn: "c".to_string(),
            at: AT,
        };
        assert_eq!(
            seat_from_item(&seat_item(&seat(), "c", AT), NOW_S),
            Some(held)
        );
    }

    #[test]
    fn failed_release_is_a_release_only_when_the_seat_is_empty() {
        // No item: the seat is already empty (an SDK-retried delete).
        assert!(released_after_failed_condition(None, NOW_S));
        // Held by another connection: not released.
        let other = seat_item(&seat(), "other", AT);
        assert!(!released_after_failed_condition(Some(&other), NOW_S));
        // Held by another connection, but past `exp`: reads as empty.
        let exp = AT / 1000 + 3 * 3600;
        assert!(released_after_failed_condition(Some(&other), exp + 1));
    }

    #[test]
    fn malformed_items_are_absent() {
        let mut no_gen = conn_item("c", "g", AT);
        no_gen.remove("gen");
        assert_eq!(conn_from_item(&no_gen, NOW_S), None);

        let mut bad_at = seat_item(&seat(), "c", AT);
        bad_at.insert("at".into(), AttributeValue::S("soon".into()));
        assert_eq!(seat_from_item(&bad_at, NOW_S), None);

        // Half a seat, or an unknown role, is no seat.
        let mut half = conn_item("c", "g", AT);
        half.insert("pair".into(), AttributeValue::S(seat().pair));
        assert_eq!(conn_from_item(&half, NOW_S).unwrap().seat, None);
        half.insert("role".into(), AttributeValue::S("tablet".into()));
        assert_eq!(conn_from_item(&half, NOW_S).unwrap().seat, None);
    }
}
