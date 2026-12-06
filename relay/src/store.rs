//! What the relay needs from the world, as traits: the table that records
//! connections and seats, the API that sends to a connection, and a clock.
//!
//! The relay runs on a single-threaded runtime, one event per Lambda
//! invocation, so the traits use plain `async fn` with no `Send` bounds. The AWS
//! adapters implement them for Lambda; in-memory fakes implement them for tests.

use std::fmt;

use crate::protocol::Seat;

/// A connection item (`pk = "conn#<id>"`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConnItem {
    /// The credential generation that admitted the connection.
    pub gen: String,
    /// When API Gateway accepted the connection, in milliseconds.
    pub at: i64,
    /// The seat the connection joined, once it has.
    pub seat: Option<Seat>,
    /// The connection was displaced from its seat but could not be closed:
    /// nothing it sends counts any more.
    pub retired: bool,
}

/// A seat item (`pk = "seat#<pair>#<role>"`): who holds that side of a pair.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SeatItem {
    /// The connection holding the seat.
    pub conn: String,
    /// That connection's connect time, in milliseconds: the newest connect wins.
    pub at: i64,
}

/// The result of recording a seat on a connection item.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SeatConn {
    /// The item now records the seat.
    Seated,
    /// There is no item: the connection has already disconnected.
    Missing,
    /// The item already records a seat, which is left as it is.
    AlreadySeated(Seat),
}

/// The result of claiming a seat.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Claim {
    /// The seat is now this connection's. `previous` is whoever held it before,
    /// which can be this connection itself when a write was retried.
    Taken { previous: Option<String> },
    /// A connection that connected later holds the seat; it was not taken.
    Newer,
}

/// A failed table call. The message is for logs, so an adapter must not put
/// keys or item values in it (they contain pair ids), only an error code.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoreError(pub String);

impl fmt::Display for StoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for StoreError {}

/// The relay's table. Every read is strongly consistent, and an item past its
/// `exp` reads as absent even before DynamoDB's TTL sweep deletes it.
// The relay never moves these futures across threads; see the module doc.
#[allow(async_fn_in_trait)]
pub trait Store {
    /// Writes a fresh connection item with no seat.
    async fn put_conn(&self, conn: &str, gen: &str, at: i64) -> Result<(), StoreError>;

    async fn get_conn(&self, conn: &str) -> Result<Option<ConnItem>, StoreError>;

    /// Records `seat` on the connection item, only if the item exists and has
    /// no seat yet.
    async fn seat_conn(&self, conn: &str, seat: &Seat) -> Result<SeatConn, StoreError>;

    /// Gives `seat` to `conn`, connected at `at`, unless the seat's holder
    /// connected later: `attribute_not_exists(pk) OR at <= :mine`, returning
    /// the old item.
    async fn claim_seat(&self, seat: &Seat, conn: &str, at: i64) -> Result<Claim, StoreError>;

    async fn get_seat(&self, seat: &Seat) -> Result<Option<SeatItem>, StoreError>;

    /// Deletes the seat item only if `conn` holds it. True when the seat is now
    /// empty because of `conn`: deleted, or found already empty (an SDK-retried
    /// delete whose first attempt landed, or a seat released earlier by
    /// `conn`'s own abandoned join). False when another connection holds it.
    async fn release_seat(&self, seat: &Seat, conn: &str) -> Result<bool, StoreError>;

    /// Marks the connection item retired, only if it still exists
    /// (`attribute_exists(pk)`); a missing item is not an error.
    async fn retire_conn(&self, conn: &str) -> Result<(), StoreError>;

    async fn delete_conn(&self, conn: &str) -> Result<(), StoreError>;
}

/// What became of a frame sent to a connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Post {
    Delivered,
    /// The connection no longer exists.
    Gone,
    /// API Gateway refused it for rate; worth one more try.
    Throttled,
    /// Anything else. Not evidence that the connection is gone.
    Failed,
}

/// API Gateway's management API.
// The relay never moves these futures across threads; see the module doc.
#[allow(async_fn_in_trait)]
pub trait Sender {
    async fn post(&self, conn: &str, text: &str) -> Post;

    /// Closes the connection (`DeleteConnection`).
    async fn close(&self, conn: &str) -> Post;
}

/// Wall-clock time and waiting, so tests can run the relay's waits instantly.
// The relay never moves these futures across threads; see the module doc.
#[allow(async_fn_in_trait)]
pub trait Clock {
    fn now_ms(&self) -> i64;

    async fn sleep_ms(&self, ms: u64);
}
