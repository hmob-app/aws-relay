//! The relay's state machine: what a connect, a frame and a disconnect do,
//! given the table, the management API and a clock.
//!
//! It answers clients exactly as cloudflare-relay does. The difference is
//! underneath: cloudflare-relay is one Durable Object that sees every socket,
//! while here each event is a separate Lambda invocation, possibly on another
//! instance, possibly concurrent with the same socket's other events. So the
//! seats live in DynamoDB, guarded by conditional writes, and every path that
//! can see stale state repairs it:
//!
//! - A seat goes to the connection that connected last. A join from an older
//!   connection is refused and that connection retired; a newer one closes
//!   exactly the connection it displaced (retiring it if the close fails), and
//!   that connection's disconnect finds the seat no longer its own and
//!   announces nothing.
//! - A displaced connection is not heard: an instance that reads its
//!   connection item finds it retired, or finds its seat held by a later
//!   connection, and closes it instead of forwarding.
//! - A post that finds its target gone deletes that seat only if the dead
//!   connection still holds it, and an `offline` it sends is followed by a
//!   fresh read, so a connection that took the seat meanwhile is announced
//!   again rather than left looking offline.
//!
//! No method returns an error. A failed table call is logged and ends the
//! event; the clients' retries and the `Gone` paths recover from it.

use std::collections::HashMap;
use std::hash::Hash;
use std::sync::{Mutex, MutexGuard};

use serde_json::{Map, Value};

use crate::protocol::{
    classify, out, redact, valid_pair, valid_push_token, ErrorCode, Inbound, Role, Seat,
};
use crate::store::{Claim, Clock, ConnItem, Post, SeatConn, SeatItem, Sender, Store, StoreError};

/// How long a frame from a connection with no seat waits for its own join,
/// which one socket's concurrent invocations can let it overtake.
const OVERTAKE_WAIT_MS: u64 = 30;
/// The pause before posting once more after API Gateway throttled a post, and
/// the first pause between attempts to close a connection (doubling after).
const RETRY_WAIT_MS: u64 = 20;
/// How many times closing a displaced connection is tried.
const CLOSE_ATTEMPTS: u32 = 3;
/// How long a cache entry is used before it is read from the table again. A
/// connection displaced on another instance (and not closable) is heard, or
/// sent to, for at most this long; it costs one read per entry per window.
const CACHE_REVALIDATE_MS: i64 = 5_000;

/// The event ends here, for a reason already logged (a failed table call, or a
/// connection found displaced and closed).
struct Stop;

type Step<T = ()> = Result<T, Stop>;

/// What a connection joined: its seat, and its connect time, which says whether
/// another holder of that seat displaced it or is about to be displaced by it.
#[derive(Clone, Debug)]
struct Joined {
    seat: Seat,
    at: i64,
}

impl Joined {
    fn of(item: ConnItem) -> Option<Joined> {
        let at = item.at;
        item.seat.map(|seat| Joined { seat, at })
    }
}

/// A cache entry and when it was last read from (or written to) the table.
struct Cached<V> {
    value: V,
    read_at: i64,
}

type Cache<K, V> = Mutex<HashMap<K, Cached<V>>>;

pub struct Relay<S: Store, T: Sender, C: Clock> {
    store: S,
    sender: T,
    clock: C,
    /// The credential generation this deployment admits.
    gen: String,
    /// Connection id → what it joined. A connection never changes seats, so an
    /// entry is right until the connection is displaced; this instance drops it
    /// when it displaces the connection or finds it displaced, and checks it
    /// again once it is older than `CACHE_REVALIDATE_MS`.
    seats: Cache<String, Joined>,
    /// Seat → the connection last seen holding it. Dropped when a post finds
    /// that connection gone, overwritten by every fresh read, read again once
    /// older than `CACHE_REVALIDATE_MS`.
    holders: Cache<Seat, String>,
}

impl<S: Store, T: Sender, C: Clock> Relay<S, T, C> {
    pub fn new(store: S, sender: T, clock: C, gen: String) -> Self {
        Relay {
            store,
            sender,
            clock,
            gen,
            seats: Mutex::default(),
            holders: Mutex::default(),
        }
    }

    /// `$connect`. False refuses the connection: one admitted by an authorizer
    /// still on an earlier credential, or one the table could not record.
    pub async fn on_connect(
        &self,
        conn: &str,
        connected_at_ms: i64,
        authorizer_gen: Option<&str>,
    ) -> bool {
        if authorizer_gen != Some(self.gen.as_str()) {
            log("WARN", "connect refused: stale credential", None, &[]);
            return false;
        }
        self.ok(
            "put_conn",
            None,
            self.store.put_conn(conn, &self.gen, connected_at_ms).await,
        )
        .is_ok()
    }

    /// `$default`: one text frame from `conn`.
    pub async fn on_message(&self, conn: &str, raw: &str) {
        let _ = self.message(conn, raw).await;
    }

    /// `$disconnect`.
    pub async fn on_disconnect(&self, conn: &str) {
        let _ = self.disconnect(conn).await;
    }

    async fn message(&self, conn: &str, raw: &str) -> Step {
        match classify(raw) {
            Inbound::NotJson => self.refuse(conn, ErrorCode::NotJson).await,
            Inbound::Reserved => self.refuse(conn, ErrorCode::ReservedType).await,
            Inbound::Join { role, pair } => {
                return self.join(conn, role.as_deref(), pair.as_deref()).await
            }
            Inbound::Ping => self.reply(conn, out::PONG).await,
            Inbound::PushRegister { token } => {
                // Same checks and answers as cloudflare-relay: this relay holds
                // no push key either, so push is reported unavailable.
                if !is_role(self.seat_of(conn).await?, Role::Phone) {
                    self.refuse(conn, ErrorCode::PushNotJoined).await;
                } else if !token.as_deref().is_some_and(valid_push_token) {
                    self.refuse(conn, ErrorCode::BadPushToken).await;
                } else {
                    self.reply(conn, out::PUSH_DISABLED).await;
                }
            }
            Inbound::PushWake { kind } => {
                if !is_role(self.seat_of(conn).await?, Role::Host) {
                    self.refuse(conn, ErrorCode::WakeNotJoined).await;
                } else if !matches!(kind.as_deref(), Some("blocked" | "done")) {
                    self.refuse(conn, ErrorCode::BadWakeKind).await;
                }
                // A valid wake has nothing to send it with: accepted and dropped.
            }
            Inbound::Forward => return self.forward(conn, raw).await,
        }
        Ok(())
    }

    async fn join(&self, conn: &str, role: Option<&str>, pair: Option<&str>) -> Step {
        let (Some(role), Some(pair)) = (role.and_then(Role::parse), pair.filter(|p| valid_pair(p)))
        else {
            self.refuse(conn, ErrorCode::BadJoin).await;
            return Ok(());
        };
        let seat = Seat {
            pair: pair.to_string(),
            role,
        };

        if let Some(held) = self.known_seat(conn).await? {
            return self.rejoin(conn, held, &seat, false).await;
        }
        let Some(item) = self.read_open_conn(conn, Some(&seat)).await? else {
            log("INFO", "join ignored: connection closed", Some(&seat), &[]);
            return Ok(());
        };
        let at = item.at;
        if let Some(held) = Joined::of(item) {
            self.remember_seat(conn, held.clone());
            return self.rejoin(conn, held, &seat, true).await;
        }
        // Step 1: record the seat on the connection, only while it is open and
        // unseated, so a join racing its own disconnect cannot re-create it.
        match self.ok(
            "seat_conn",
            Some(&seat),
            self.store.seat_conn(conn, &seat).await,
        )? {
            SeatConn::Seated => {}
            SeatConn::Missing => {
                log("INFO", "join ignored: connection closed", Some(&seat), &[]);
                return Ok(());
            }
            SeatConn::AlreadySeated(held) => {
                let held = Joined { seat: held, at };
                self.remember_seat(conn, held.clone());
                return self.rejoin(conn, held, &seat, true).await;
            }
        }
        // The holder is read first because a retried claim can answer with
        // this connection as its own predecessor, and then this read is the
        // only record of whom it displaced. It only matters then, so a failed
        // read (logged) does not stop the join.
        let before = self
            .ok("get_seat", Some(&seat), self.store.get_seat(&seat).await)
            .unwrap_or(None);
        self.claim(conn, &seat, at, before).await
    }

    /// Steps 2 and 3, then the welcome: the newest connect takes the seat and
    /// closes exactly the connection it displaced. `before` is the holder read
    /// just before claiming, if that read succeeded.
    async fn claim(&self, conn: &str, seat: &Seat, at: i64, before: Option<SeatItem>) -> Step {
        let claim = self.store.claim_seat(seat, conn, at).await;
        let took_over = match self.ok("claim_seat", Some(seat), claim)? {
            Claim::Newer => return self.lose_seat(conn, seat).await,
            Claim::Taken { previous } => match displaced(conn, at, previous, before) {
                Some(previous) => {
                    log("INFO", "seat taken over", Some(seat), &[]);
                    self.displace(&previous, seat).await;
                    true
                }
                None => false,
            },
        };
        self.remember_seat(
            conn,
            Joined {
                seat: seat.clone(),
                at,
            },
        );
        self.remember_holder(seat, conn);
        self.welcome(conn, seat, took_over).await
    }

    /// A join refused because a connection that connected later holds the
    /// seat. Its item records the seat it lost: retired, so no instance that
    /// reads it forwards for it or answers a later join; and it is closed.
    async fn lose_seat(&self, conn: &str, seat: &Seat) -> Step {
        log(
            "INFO",
            "join refused: newer connection holds the seat",
            Some(seat),
            &[],
        );
        self.retire(conn, seat).await;
        self.drop_conn(conn, Some(seat)).await;
        Ok(())
    }

    /// A join on a connection whose item already records a seat: another seat
    /// is refused. For the same seat, the seat item is read once, since the
    /// first join's claim may have failed or been overtaken: held by this
    /// connection, the join is answered as a first join; held by a later
    /// connection, it is refused as a lost claim; empty or held by an earlier
    /// one, the claim is made now. `item_read` says the caller has just read
    /// the item and found it open and not retired; a join answered from the
    /// cache reads it before claiming. The caller caches `held` only when it
    /// was just read, so repeated joins cannot keep a cache entry fresh
    /// without a table read.
    async fn rejoin(&self, conn: &str, held: Joined, wanted: &Seat, item_read: bool) -> Step {
        if held.seat != *wanted {
            self.refuse(conn, ErrorCode::BadJoin).await;
            return Ok(());
        }
        match self.ok("get_seat", Some(wanted), self.store.get_seat(wanted).await)? {
            Some(holder) if holder.conn == conn => {
                self.remember_holder(wanted, conn);
                self.welcome(conn, wanted, false).await
            }
            Some(holder) if holder.at > held.at => self.lose_seat(conn, wanted).await,
            before => {
                if !item_read {
                    self.require_open_conn(conn, wanted).await?;
                }
                log("INFO", "join claims an unclaimed seat", Some(wanted), &[]);
                self.claim(conn, wanted, held.at, before).await
            }
        }
    }

    /// Steps 4 and 5: `$joined`, then presence on both sides if the other seat
    /// is held by a live connection. `took_over` says this join displaced the
    /// seat's previous holder, whose peer was told it is online.
    async fn welcome(&self, conn: &str, seat: &Seat, took_over: bool) -> Step {
        let other = across(seat);
        if self.post(conn, out::JOINED).await == Post::Gone {
            self.lock_seats().remove(conn);
            self.forget_holder(seat, conn);
            let released = self.store.release_seat(seat, conn).await;
            let released = self.ok("release_seat", Some(seat), released)?;
            log("INFO", "join abandoned: connection gone", Some(seat), &[]);
            if released && took_over {
                // Neither the displaced holder nor this one will say goodbye.
                if let Some(peer) = self.read_holder(&other).await? {
                    self.leave_notice(&peer.conn, seat, &other).await?;
                }
            }
            return Ok(());
        }
        let mut peer = false;
        if let Some(holder) = self.read_holder(&other).await? {
            match self.post(&holder.conn, out::peer(true)).await {
                Post::Delivered => {
                    self.post(conn, out::peer(true)).await;
                    peer = true;
                }
                Post::Gone => self.release_dead(&other, &holder.conn).await?,
                Post::Throttled | Post::Failed => {
                    log("WARN", "presence dropped", Some(&other), &[]);
                }
            }
        }
        log("INFO", "join", Some(seat), &[("peer", peer.into())]);
        Ok(())
    }

    async fn forward(&self, conn: &str, raw: &str) -> Step {
        let Some(me) = self.seat_of(conn).await? else {
            self.refuse(conn, ErrorCode::NotJoined).await;
            return Ok(());
        };
        let other = across(&me.seat);
        let Some(peer) = self.holder_of(&other).await? else {
            self.reply(conn, out::peer(false)).await;
            return Ok(());
        };
        match self.post(&peer, raw).await {
            Post::Delivered => {}
            Post::Gone => return self.peer_gone(conn, &me, &other, &peer, raw).await,
            lost @ (Post::Throttled | Post::Failed) => {
                let reason = if lost == Post::Throttled {
                    "throttled"
                } else {
                    "failed"
                };
                log(
                    "WARN",
                    "frame dropped",
                    Some(&me.seat),
                    &[("reason", reason.into())],
                );
            }
        }
        Ok(())
    }

    /// A frame's target `dead` is gone. The sender may itself have been
    /// displaced meanwhile; if not, another connection may hold the other seat
    /// by now; otherwise that seat is cleared and the sender told it is empty.
    async fn peer_gone(
        &self,
        conn: &str,
        me: &Joined,
        other: &Seat,
        dead: &str,
        raw: &str,
    ) -> Step {
        self.forget_holder(other, dead);
        self.check_not_displaced(conn, me).await?;
        match self.read_holder(other).await? {
            Some(holder) if holder.conn != dead => {
                if self.post(&holder.conn, raw).await != Post::Delivered {
                    log(
                        "WARN",
                        "frame dropped",
                        Some(other),
                        &[("reason", "repost".into())],
                    );
                }
                return Ok(());
            }
            Some(_) => {
                let released = self.store.release_seat(other, dead).await;
                if !self.ok("release_seat", Some(other), released)? {
                    // Taken between the two calls: the new holder announces itself.
                    log(
                        "WARN",
                        "frame dropped",
                        Some(other),
                        &[("reason", "seat moved".into())],
                    );
                    return Ok(());
                }
                log("INFO", "stale seat released", Some(other), &[]);
            }
            None => {}
        }
        self.offline_then_recheck(conn, other).await?;
        Ok(())
    }

    async fn disconnect(&self, conn: &str) -> Step {
        // A cached seat of any age will do: a connection never changes seats.
        let cached = self.lock_seats().get(conn).map(|c| c.value.seat.clone());
        let seat = match cached {
            Some(seat) => Some(seat),
            None => self
                .ok("get_conn", None, self.store.get_conn(conn).await)?
                .and_then(|item| item.seat),
        };
        // Even if this fails, the seat below is still worth freeing; `exp`
        // removes the item later.
        let _ = self.ok(
            "delete_conn",
            seat.as_ref(),
            self.store.delete_conn(conn).await,
        );
        self.lock_seats().remove(conn);
        let Some(seat) = seat else {
            return Ok(());
        };
        self.forget_holder(&seat, conn);
        if !self.ok(
            "release_seat",
            Some(&seat),
            self.store.release_seat(&seat, conn).await,
        )? {
            // A newer connection took the seat and has announced itself.
            log("INFO", "leave: displaced", Some(&seat), &[]);
            return Ok(());
        }
        log("INFO", "leave", Some(&seat), &[]);
        // Read fresh, not from the cache: the peer may have reconnected
        // through another instance, and it is the new socket that must hear.
        let other = across(&seat);
        if let Some(peer) = self.read_holder(&other).await? {
            self.leave_notice(&peer.conn, &seat, &other).await?;
        }
        Ok(())
    }

    /// Tells `peer`, holder of `other`, that `seat` is empty (then rechecks it).
    /// A peer found gone has its own seat cleared.
    async fn leave_notice(&self, peer: &str, seat: &Seat, other: &Seat) -> Step {
        if self.offline_then_recheck(peer, seat).await? == Post::Gone {
            self.release_dead(other, peer).await?;
        }
        Ok(())
    }

    /// Tells `to` that `seat` is empty, then reads the seat again: a connection
    /// that took it meanwhile may have announced itself before this `offline`
    /// arrived, so it is announced once more and `offline` is not the last word.
    async fn offline_then_recheck(&self, to: &str, seat: &Seat) -> Step<Post> {
        let sent = self.post(to, out::peer(false)).await;
        if sent == Post::Delivered && self.read_holder(seat).await?.is_some() {
            self.post(to, out::peer(true)).await;
        }
        Ok(sent)
    }

    /// Clears a seat whose holder `dead` was found gone, unless someone else
    /// holds it by now.
    async fn release_dead(&self, seat: &Seat, dead: &str) -> Step {
        self.forget_holder(seat, dead);
        if self.ok(
            "release_seat",
            Some(seat),
            self.store.release_seat(seat, dead).await,
        )? {
            log("INFO", "stale seat released", Some(seat), &[]);
        }
        Ok(())
    }

    /// What `conn` joined, from the cache or the table. A connection with no
    /// seat yet is read once more after a pause, for a frame that overtook its
    /// join. Read from the table, a retired or displaced connection is closed
    /// and the event stops.
    async fn seat_of(&self, conn: &str) -> Step<Option<Joined>> {
        if let Some(held) = self.known_seat(conn).await? {
            return Ok(Some(held));
        }
        let mut joined = self.read_joined(conn).await?;
        if joined.is_none() {
            self.clock.sleep_ms(OVERTAKE_WAIT_MS).await;
            joined = self.read_joined(conn).await?;
        }
        if let Some(me) = &joined {
            self.check_not_displaced(conn, me).await?;
            self.remember_seat(conn, me.clone());
        }
        Ok(joined)
    }

    async fn read_joined(&self, conn: &str) -> Step<Option<Joined>> {
        Ok(self.read_open_conn(conn, None).await?.and_then(Joined::of))
    }

    /// The connection's item, read from the table; None if it is gone. A
    /// retired connection is closed and the event stops.
    async fn read_open_conn(&self, conn: &str, seat: Option<&Seat>) -> Step<Option<ConnItem>> {
        let Some(item) = self.ok("get_conn", seat, self.store.get_conn(conn).await)? else {
            return Ok(None);
        };
        if item.retired {
            let seat = seat.cloned().or(item.seat);
            log("INFO", "retired connection closed", seat.as_ref(), &[]);
            self.drop_conn(conn, seat.as_ref()).await;
            return Err(Stop);
        }
        Ok(Some(item))
    }

    /// As `read_open_conn`, but a connection found gone is closed too and the
    /// event stops: for a caller that holds a seat for it.
    async fn require_open_conn(&self, conn: &str, seat: &Seat) -> Step {
        if self.read_open_conn(conn, Some(seat)).await?.is_none() {
            log("INFO", "closed connection dropped", Some(seat), &[]);
            self.drop_conn(conn, Some(seat)).await;
            return Err(Stop);
        }
        Ok(())
    }

    /// Stops the event and closes `conn` if a connection that connected later
    /// holds its seat, dropping this instance's cache entries naming `conn`
    /// (so its peer's next frame goes to the new holder). An earlier holder is
    /// not proof: this connection's own claim may still be on its way.
    async fn check_not_displaced(&self, conn: &str, me: &Joined) -> Step {
        let holder = self.ok(
            "get_seat",
            Some(&me.seat),
            self.store.get_seat(&me.seat).await,
        )?;
        if holder.as_ref().is_some_and(|h| h.conn == conn) {
            self.remember_holder(&me.seat, conn);
        }
        if holder.is_some_and(|h| h.conn != conn && h.at > me.at) {
            log(
                "INFO",
                "frame from a displaced connection",
                Some(&me.seat),
                &[],
            );
            self.drop_conn(conn, Some(&me.seat)).await;
            return Err(Stop);
        }
        Ok(())
    }

    /// Who holds `seat`, from the cache while the entry is fresh, else read.
    async fn holder_of(&self, seat: &Seat) -> Step<Option<String>> {
        let now = self.clock.now_ms();
        let cached = lock(&self.holders)
            .get(seat)
            .filter(|c| fresh(c, now))
            .map(|c| c.value.clone());
        if let Some(conn) = cached {
            return Ok(Some(conn));
        }
        Ok(self.read_holder(seat).await?.map(|item| item.conn))
    }

    /// Who holds `seat`, read fresh; the cache is updated to match.
    async fn read_holder(&self, seat: &Seat) -> Step<Option<SeatItem>> {
        let item = self.ok("get_seat", Some(seat), self.store.get_seat(seat).await)?;
        if let Some(item) = &item {
            self.remember_holder(seat, &item.conn);
        }
        Ok(item)
    }

    /// Posts once more after a pause if throttled.
    async fn post(&self, conn: &str, text: &str) -> Post {
        match self.sender.post(conn, text).await {
            Post::Throttled => {
                self.clock.sleep_ms(RETRY_WAIT_MS).await;
                self.sender.post(conn, text).await
            }
            sent => sent,
        }
    }

    /// An answer to the sender itself. If it is gone there is no one to tell.
    async fn reply(&self, conn: &str, text: &str) {
        self.post(conn, text).await;
    }

    async fn refuse(&self, conn: &str, code: ErrorCode) {
        self.reply(conn, &out::error(code)).await;
    }

    /// Closes the connection this join displaced. If it cannot be closed it is
    /// retired, so no instance forwards for it once its cache entry is gone.
    async fn displace(&self, previous: &str, seat: &Seat) {
        if !self.drop_conn(previous, Some(seat)).await {
            self.retire(previous, seat).await;
        }
    }

    /// Stops this instance from hearing or sending to `conn`, which held (or
    /// claimed) `seat`: drops its cached seat and a cached holder entry naming
    /// it, then closes it. True when it is closed.
    async fn drop_conn(&self, conn: &str, seat: Option<&Seat>) -> bool {
        self.lock_seats().remove(conn);
        if let Some(seat) = seat {
            self.forget_holder(seat, conn);
        }
        self.close(conn, seat).await
    }

    /// Closes a connection, backing off between attempts. Gone counts as
    /// closed. True when it is closed.
    async fn close(&self, conn: &str, seat: Option<&Seat>) -> bool {
        for attempt in 0..CLOSE_ATTEMPTS {
            if attempt > 0 {
                self.clock.sleep_ms(RETRY_WAIT_MS << (attempt - 1)).await;
            }
            if matches!(self.sender.close(conn).await, Post::Delivered | Post::Gone) {
                return true;
            }
        }
        log("WARN", "close failed", seat, &[]);
        false
    }

    async fn retire(&self, conn: &str, seat: &Seat) {
        let _ = self.ok(
            "retire_conn",
            Some(seat),
            self.store.retire_conn(conn).await,
        );
    }

    fn ok<V>(&self, op: &str, seat: Option<&Seat>, result: Result<V, StoreError>) -> Step<V> {
        result.map_err(|e| {
            let fields = [("op", op.into()), ("error", e.to_string().into())];
            log("ERROR", "store call failed", seat, &fields);
            Stop
        })
    }

    /// What `conn` joined, from the cache: as cached while the entry is fresh;
    /// once it is older than `CACHE_REVALIDATE_MS`, read again, and a
    /// connection now closed, retired or displaced is closed and the event
    /// stops. None when this instance has no entry.
    async fn known_seat(&self, conn: &str) -> Step<Option<Joined>> {
        let now = self.clock.now_ms();
        let (held, is_fresh) = match self.lock_seats().get(conn) {
            Some(c) => (c.value.clone(), fresh(c, now)),
            None => return Ok(None),
        };
        if is_fresh {
            return Ok(Some(held));
        }
        self.require_open_conn(conn, &held.seat).await?;
        self.check_not_displaced(conn, &held).await?;
        self.remember_seat(conn, held.clone());
        Ok(Some(held))
    }

    fn lock_seats(&self) -> MutexGuard<'_, HashMap<String, Cached<Joined>>> {
        lock(&self.seats)
    }

    fn remember_seat(&self, conn: &str, joined: Joined) {
        let entry = Cached {
            value: joined,
            read_at: self.clock.now_ms(),
        };
        self.lock_seats().insert(conn.to_string(), entry);
    }

    fn remember_holder(&self, seat: &Seat, conn: &str) {
        let entry = Cached {
            value: conn.to_string(),
            read_at: self.clock.now_ms(),
        };
        lock(&self.holders).insert(seat.clone(), entry);
    }

    /// Drops the cached holder of `seat`, if it is still `conn`.
    fn forget_holder(&self, seat: &Seat, conn: &str) {
        let mut holders = lock(&self.holders);
        if holders.get(seat).is_some_and(|held| held.value == conn) {
            holders.remove(seat);
        }
    }
}

/// A cache stays usable even if a panic poisoned its lock: every entry is a
/// complete insert, and the table is the authority anyway.
fn lock<K: Eq + Hash, V>(cache: &Mutex<HashMap<K, V>>) -> MutexGuard<'_, HashMap<K, V>> {
    cache
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// Whether a cache entry may still be used without reading the table.
fn fresh<V>(entry: &Cached<V>, now: i64) -> bool {
    now - entry.read_at <= CACHE_REVALIDATE_MS
}

/// Whom a claim by `conn`, connected at `at`, displaced. The claim's answer
/// says, unless a retried write answered with `conn` itself; then it is the
/// holder read before claiming, if that connected earlier.
///
/// That read can be stale in a three-way race: X holds the seat and is read
/// as `before`; Z (connected after X, before `conn`) takes the seat and closes
/// X; then `conn`'s write lands over Z, its answer is lost, and the SDK's
/// retry answers with `conn` itself. X is then closed a second time (Gone,
/// harmless) and Z is not closed here. Z stays open, believing it holds the
/// seat, until its next frame that reads the table (a cold instance, or its
/// cache entry older than `CACHE_REVALIDATE_MS`) finds `conn`, connected
/// later, holding the seat and closes Z.
fn displaced(
    conn: &str,
    at: i64,
    previous: Option<String>,
    before: Option<SeatItem>,
) -> Option<String> {
    match previous {
        Some(previous) if previous == conn => before
            .filter(|held| held.conn != conn && held.at < at)
            .map(|held| held.conn),
        previous => previous,
    }
}

/// The other side of the same pair.
fn across(seat: &Seat) -> Seat {
    Seat {
        pair: seat.pair.clone(),
        role: seat.role.other(),
    }
}

fn is_role(joined: Option<Joined>, role: Role) -> bool {
    joined.is_some_and(|joined| joined.seat.role == role)
}

/// One JSON log line: a fixed message, and for a seat only the pair's 4-hex
/// prefix and the role. Never a frame, a header or a full pair id.
fn log(level: &str, msg: &str, seat: Option<&Seat>, fields: &[(&str, Value)]) {
    let mut line = Map::new();
    line.insert("level".into(), level.into());
    line.insert("msg".into(), msg.into());
    if let Some(seat) = seat {
        line.insert("pair".into(), redact(&seat.pair).into());
        line.insert("role".into(), seat.role.as_str().into());
    }
    for (key, value) in fields {
        line.insert((*key).into(), value.clone());
    }
    println!("{}", Value::Object(line));
}
