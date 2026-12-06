//! In-memory stand-ins for the table, the management API and the clock, for the
//! relay's tests. Each is a cheap handle onto shared state: a test keeps one
//! clone to inspect and gives another to the relay (or to a second relay, which
//! then plays another Lambda instance over the same table).

use std::cell::{Cell, RefCell};
use std::collections::{HashMap, VecDeque};
use std::rc::Rc;

use crate::protocol::Seat;
use crate::store::{Claim, Clock, ConnItem, Post, SeatConn, SeatItem, Sender, Store, StoreError};

type Hook = Box<dyn FnOnce(&FakeStore)>;

#[derive(Default)]
struct StoreState {
    conns: RefCell<HashMap<String, ConnItem>>,
    seats: RefCell<HashMap<Seat, SeatItem>>,
    hooks: RefCell<Vec<(&'static str, Hook)>>,
    calls: RefCell<Vec<&'static str>>,
    claim_answers: RefCell<VecDeque<Claim>>,
    failures: RefCell<Vec<&'static str>>,
    interleaved: Cell<bool>,
}

/// The table, with the same conditions as the DynamoDB adapter.
#[derive(Clone, Default)]
pub struct FakeStore(Rc<StoreState>);

impl FakeStore {
    /// Runs `hook` once, right after the next `op` call has taken effect and
    /// before its result reaches the relay: another connection's write landing
    /// between two of this one's.
    pub fn after(&self, op: &'static str, hook: impl FnOnce(&FakeStore) + 'static) {
        self.0.hooks.borrow_mut().push((op, Box::new(hook)));
    }

    /// The next `claim_seat` answers `claim` instead of evaluating its
    /// condition. A `Taken` answer still gives the seat to the claimant, as the
    /// write did: `Taken { previous: Some(claimant) }` is a retried write that
    /// read back its own first attempt.
    pub fn answer_claim(&self, claim: Claim) {
        self.0.claim_answers.borrow_mut().push_back(claim);
    }

    /// The next `op` call fails with a `StoreError` and changes nothing.
    pub fn fail_next(&self, op: &'static str) {
        self.0.failures.borrow_mut().push(op);
    }

    /// From now on every operation yields once before it takes effect, so two
    /// events polled in turn (`relay_tests::both`) interleave call by call, as
    /// two Lambda instances racing over the table.
    pub fn interleave(&self) {
        self.0.interleaved.set(true);
    }

    /// The store operations called so far, in order.
    pub fn calls(&self) -> Vec<&'static str> {
        self.0.calls.borrow().clone()
    }

    pub fn conn(&self, conn: &str) -> Option<ConnItem> {
        self.0.conns.borrow().get(conn).cloned()
    }

    pub fn seat(&self, seat: &Seat) -> Option<SeatItem> {
        self.0.seats.borrow().get(seat).cloned()
    }

    /// Records `seat` on a connection item directly, as another instance's
    /// join would.
    pub fn set_conn_seat(&self, conn: &str, seat: &Seat) {
        if let Some(item) = self.0.conns.borrow_mut().get_mut(conn) {
            item.seat = Some(seat.clone());
        }
    }

    /// Writes a seat item directly, as another relay instance would.
    pub fn set_seat(&self, seat: &Seat, conn: &str, at: i64) {
        self.0.seats.borrow_mut().insert(
            seat.clone(),
            SeatItem {
                conn: conn.to_string(),
                at,
            },
        );
    }

    /// Deletes a seat item directly, as another relay instance (or an
    /// earlier attempt of a retried delete) would.
    pub fn remove_seat(&self, seat: &Seat) {
        self.0.seats.borrow_mut().remove(seat);
    }

    /// The start of every operation: its turn, if interleaved, then an
    /// injected failure, if one is due.
    async fn begin(&self, op: &'static str) -> Result<(), StoreError> {
        if self.0.interleaved.get() {
            tokio::task::yield_now().await;
        }
        let mut failures = self.0.failures.borrow_mut();
        match failures.iter().position(|name| *name == op) {
            Some(i) => {
                failures.remove(i);
                self.0.calls.borrow_mut().push(op);
                Err(StoreError("injected".to_string()))
            }
            None => Ok(()),
        }
    }

    fn done<T>(&self, op: &'static str, value: T) -> Result<T, StoreError> {
        self.0.calls.borrow_mut().push(op);
        let hook = {
            let mut hooks = self.0.hooks.borrow_mut();
            hooks
                .iter()
                .position(|(name, _)| *name == op)
                .map(|i| hooks.remove(i).1)
        };
        if let Some(hook) = hook {
            hook(self);
        }
        Ok(value)
    }
}

impl Store for FakeStore {
    async fn put_conn(&self, conn: &str, gen: &str, at: i64) -> Result<(), StoreError> {
        self.begin("put_conn").await?;
        self.0.conns.borrow_mut().insert(
            conn.to_string(),
            ConnItem {
                gen: gen.to_string(),
                at,
                seat: None,
                retired: false,
            },
        );
        self.done("put_conn", ())
    }

    async fn get_conn(&self, conn: &str) -> Result<Option<ConnItem>, StoreError> {
        self.begin("get_conn").await?;
        let item = self.conn(conn);
        self.done("get_conn", item)
    }

    async fn seat_conn(&self, conn: &str, seat: &Seat) -> Result<SeatConn, StoreError> {
        self.begin("seat_conn").await?;
        let result = match self.0.conns.borrow_mut().get_mut(conn) {
            None => SeatConn::Missing,
            Some(ConnItem {
                seat: Some(held), ..
            }) => SeatConn::AlreadySeated(held.clone()),
            Some(item) => {
                item.seat = Some(seat.clone());
                SeatConn::Seated
            }
        };
        self.done("seat_conn", result)
    }

    async fn claim_seat(&self, seat: &Seat, conn: &str, at: i64) -> Result<Claim, StoreError> {
        self.begin("claim_seat").await?;
        let answer = self.0.claim_answers.borrow_mut().pop_front();
        if let Some(answer) = answer {
            if matches!(answer, Claim::Taken { .. }) {
                self.set_seat(seat, conn, at);
            }
            return self.done("claim_seat", answer);
        }
        let previous = self.seat(seat);
        let result = match previous {
            Some(held) if held.at > at => Claim::Newer,
            previous => {
                self.set_seat(seat, conn, at);
                Claim::Taken {
                    previous: previous.map(|held| held.conn),
                }
            }
        };
        self.done("claim_seat", result)
    }

    async fn get_seat(&self, seat: &Seat) -> Result<Option<SeatItem>, StoreError> {
        self.begin("get_seat").await?;
        let item = self.seat(seat);
        self.done("get_seat", item)
    }

    async fn release_seat(&self, seat: &Seat, conn: &str) -> Result<bool, StoreError> {
        self.begin("release_seat").await?;
        // As the adapter answers: released unless another connection holds it.
        let released = {
            let mut seats = self.0.seats.borrow_mut();
            match seats.get(seat) {
                Some(held) if held.conn != conn => false,
                _ => {
                    seats.remove(seat);
                    true
                }
            }
        };
        self.done("release_seat", released)
    }

    async fn retire_conn(&self, conn: &str) -> Result<(), StoreError> {
        self.begin("retire_conn").await?;
        if let Some(item) = self.0.conns.borrow_mut().get_mut(conn) {
            item.retired = true;
        }
        self.done("retire_conn", ())
    }

    async fn delete_conn(&self, conn: &str) -> Result<(), StoreError> {
        self.begin("delete_conn").await?;
        self.0.conns.borrow_mut().remove(conn);
        self.done("delete_conn", ())
    }
}

#[derive(Default)]
struct SenderState {
    sent: RefCell<Vec<(String, String)>>,
    closed: RefCell<Vec<String>>,
    scripted: RefCell<HashMap<String, VecDeque<Post>>>,
    scripted_closes: RefCell<HashMap<String, VecDeque<Post>>>,
}

/// The management API. A post is delivered unless a result was scripted for
/// that connection, or the connection was closed (then it is `Gone`).
#[derive(Clone, Default)]
pub struct FakeSender(Rc<SenderState>);

impl FakeSender {
    /// The next posts to `conn` return these, in order, instead of the default.
    pub fn script(&self, conn: &str, results: impl IntoIterator<Item = Post>) {
        self.0
            .scripted
            .borrow_mut()
            .entry(conn.to_string())
            .or_default()
            .extend(results);
    }

    /// The next closes of `conn` return these, in order, instead of closing it.
    pub fn script_close(&self, conn: &str, results: impl IntoIterator<Item = Post>) {
        self.0
            .scripted_closes
            .borrow_mut()
            .entry(conn.to_string())
            .or_default()
            .extend(results);
    }

    /// Every frame delivered to `conn`, in order.
    pub fn to(&self, conn: &str) -> Vec<String> {
        self.0
            .sent
            .borrow()
            .iter()
            .filter(|(to, _)| to == conn)
            .map(|(_, text)| text.clone())
            .collect()
    }

    /// Every frame delivered, to anyone.
    pub fn sent(&self) -> Vec<(String, String)> {
        self.0.sent.borrow().clone()
    }

    /// The connections closed so far, in order.
    pub fn closed(&self) -> Vec<String> {
        self.0.closed.borrow().clone()
    }
}

impl Sender for FakeSender {
    async fn post(&self, conn: &str, text: &str) -> Post {
        let scripted = self
            .0
            .scripted
            .borrow_mut()
            .get_mut(conn)
            .and_then(VecDeque::pop_front);
        let result = scripted.unwrap_or_else(|| {
            if self.0.closed.borrow().iter().any(|c| c == conn) {
                Post::Gone
            } else {
                Post::Delivered
            }
        });
        if result == Post::Delivered {
            self.0
                .sent
                .borrow_mut()
                .push((conn.to_string(), text.to_string()));
        }
        result
    }

    async fn close(&self, conn: &str) -> Post {
        let scripted = self
            .0
            .scripted_closes
            .borrow_mut()
            .get_mut(conn)
            .and_then(VecDeque::pop_front);
        if let Some(result) = scripted {
            return result;
        }
        let mut closed = self.0.closed.borrow_mut();
        if closed.iter().any(|c| c == conn) {
            return Post::Gone;
        }
        closed.push(conn.to_string());
        Post::Delivered
    }
}

/// A clock whose sleeps return at once, having moved time forward.
#[derive(Clone, Default)]
pub struct FakeClock(Rc<Cell<i64>>);

impl FakeClock {
    pub fn advance(&self, ms: i64) {
        self.0.set(self.0.get() + ms);
    }
}

impl Clock for FakeClock {
    fn now_ms(&self) -> i64 {
        self.0.get()
    }

    async fn sleep_ms(&self, ms: u64) {
        self.advance(ms as i64);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::Role;

    fn host() -> Seat {
        Seat {
            pair: "00112233445566aa".to_string(),
            role: Role::Host,
        }
    }

    // The fakes must hold the adapters' conditions, or the relay's tests prove
    // nothing about the deployed relay.
    #[tokio::test]
    async fn store_conditions() {
        let store = FakeStore::default();
        assert_eq!(store.seat_conn("a", &host()).await, Ok(SeatConn::Missing));
        store.put_conn("a", "g", 10).await.unwrap();
        assert_eq!(store.seat_conn("a", &host()).await, Ok(SeatConn::Seated));
        assert_eq!(
            store.seat_conn("a", &host()).await,
            Ok(SeatConn::AlreadySeated(host()))
        );

        let taken = |previous: Option<&str>| {
            Ok(Claim::Taken {
                previous: previous.map(str::to_string),
            })
        };
        assert_eq!(store.claim_seat(&host(), "a", 10).await, taken(None));
        assert_eq!(store.claim_seat(&host(), "a", 10).await, taken(Some("a")));
        assert_eq!(store.claim_seat(&host(), "b", 20).await, taken(Some("a")));
        assert_eq!(store.claim_seat(&host(), "a", 10).await, Ok(Claim::Newer));

        assert_eq!(store.release_seat(&host(), "a").await, Ok(false));
        assert_eq!(store.release_seat(&host(), "b").await, Ok(true));
        assert_eq!(store.get_seat(&host()).await, Ok(None));
        // Already empty (a retried delete whose first attempt landed): released.
        assert_eq!(store.release_seat(&host(), "b").await, Ok(true));

        store.retire_conn("a").await.unwrap();
        store.retire_conn("gone").await.unwrap();
        assert!(store.conn("a").unwrap().retired);
        assert_eq!(store.conn("gone"), None);
    }

    #[tokio::test]
    async fn store_hooks_run_once_after_their_op() {
        let store = FakeStore::default();
        store.after("get_seat", |s| s.set_seat(&host(), "late", 1));
        assert_eq!(store.get_seat(&host()).await, Ok(None));
        assert_eq!(store.seat(&host()).map(|s| s.conn).as_deref(), Some("late"));
        store.release_seat(&host(), "late").await.unwrap();
        assert_eq!(store.get_seat(&host()).await, Ok(None));
        assert_eq!(store.calls(), ["get_seat", "release_seat", "get_seat"]);
    }

    #[tokio::test]
    async fn claim_answers_write_as_the_claim_did() {
        let store = FakeStore::default();
        store.set_seat(&host(), "x", 5);
        let own = Claim::Taken {
            previous: Some("a".to_string()),
        };
        store.answer_claim(own.clone());
        assert_eq!(store.claim_seat(&host(), "a", 10).await, Ok(own));
        assert_eq!(store.seat(&host()).map(|s| s.conn).as_deref(), Some("a"));

        store.answer_claim(Claim::Newer);
        assert_eq!(store.claim_seat(&host(), "b", 20).await, Ok(Claim::Newer));
        assert_eq!(store.seat(&host()).map(|s| s.conn).as_deref(), Some("a"));
        // Answers are used once; then the condition applies again.
        assert_eq!(
            store.claim_seat(&host(), "b", 20).await,
            Ok(Claim::Taken {
                previous: Some("a".to_string())
            })
        );
    }

    #[tokio::test]
    async fn injected_failure_is_one_shot_and_changes_nothing() {
        let store = FakeStore::default();
        store.fail_next("put_conn");
        assert!(store.put_conn("a", "g", 10).await.is_err());
        assert_eq!(store.conn("a"), None);
        store.put_conn("a", "g", 10).await.unwrap();
        assert!(store.conn("a").is_some());
        assert_eq!(store.calls(), ["put_conn", "put_conn"]);
    }

    #[tokio::test]
    async fn sender_scripts_then_defaults() {
        let sender = FakeSender::default();
        sender.script("a", [Post::Throttled, Post::Failed]);
        assert_eq!(sender.post("a", "1").await, Post::Throttled);
        assert_eq!(sender.post("a", "2").await, Post::Failed);
        assert_eq!(sender.post("a", "3").await, Post::Delivered);
        assert_eq!(sender.close("a").await, Post::Delivered);
        assert_eq!(sender.close("a").await, Post::Gone);
        assert_eq!(sender.post("a", "4").await, Post::Gone);
        assert_eq!(sender.to("a"), ["3"]);
        assert_eq!(sender.closed(), ["a"]);

        sender.script_close("b", [Post::Failed]);
        assert_eq!(sender.close("b").await, Post::Failed);
        assert_eq!(sender.close("b").await, Post::Delivered);
        assert_eq!(sender.closed(), ["a", "b"]);
    }
}
