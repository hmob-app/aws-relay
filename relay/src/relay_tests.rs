//! The relay against in-memory fakes: ports of cloudflare-relay's
//! `test/relay.test.ts` (names follow its cases), so both relays answer a client
//! the same way, plus what the table holds afterwards. Events are also sent
//! through a second `Relay` over the same fakes, as another Lambda instance.
//! The races, takeovers and failure paths are in `relay_race_tests`, which
//! shares these helpers.

use crate::fake::{FakeClock, FakeSender, FakeStore};
use crate::protocol::{out, ErrorCode, Role, Seat};
use crate::relay::Relay;
use crate::store::{Clock, ConnItem, SeatItem};

pub(crate) const GEN: &str = "0123456789abcdef";
pub(crate) const PAIR: &str = "00112233445566aa";
pub(crate) const OTHER_PAIR: &str = "00112233445566bb";

pub(crate) type TestRelay = Relay<FakeStore, FakeSender, FakeClock>;

pub(crate) struct Fx {
    pub(crate) store: FakeStore,
    pub(crate) sender: FakeSender,
    pub(crate) clock: FakeClock,
    pub(crate) relay: TestRelay,
}

impl Fx {
    pub(crate) fn new() -> Fx {
        let (store, sender, clock) = (
            FakeStore::default(),
            FakeSender::default(),
            FakeClock::default(),
        );
        clock.advance(1_000_000);
        let relay = Relay::new(
            store.clone(),
            sender.clone(),
            clock.clone(),
            GEN.to_string(),
        );
        Fx {
            store,
            sender,
            clock,
            relay,
        }
    }

    /// Another Lambda instance: its own caches over the same table and API.
    pub(crate) fn instance(&self) -> TestRelay {
        Relay::new(
            self.store.clone(),
            self.sender.clone(),
            self.clock.clone(),
            GEN.to_string(),
        )
    }

    /// Connects `conn` a millisecond after the previous connect.
    pub(crate) async fn connect(&self, conn: &str) {
        self.clock.advance(1);
        assert!(
            self.relay
                .on_connect(conn, self.clock.now_ms(), Some(GEN))
                .await
        );
    }

    pub(crate) async fn send(&self, conn: &str, raw: &str) {
        self.relay.on_message(conn, raw).await;
    }

    pub(crate) async fn join(&self, conn: &str, role: &str, pair: &str) {
        self.send(conn, &join_frame(role, pair)).await;
    }

    pub(crate) async fn joined(&self, conn: &str, role: &str, pair: &str) {
        self.connect(conn).await;
        self.join(conn, role, pair).await;
        assert_eq!(self.to(conn).first().map(String::as_str), Some(out::JOINED));
    }

    pub(crate) fn to(&self, conn: &str) -> Vec<String> {
        self.sender.to(conn)
    }
}

pub(crate) fn join_frame(role: &str, pair: &str) -> String {
    format!(r#"{{"t":"join","role":"{role}","pair":"{pair}"}}"#)
}

pub(crate) fn seat(pair: &str, role: Role) -> Seat {
    Seat {
        pair: pair.to_string(),
        role,
    }
}

pub(crate) fn holder(fx: &Fx, pair: &str, role: Role) -> Option<String> {
    fx.store.seat(&seat(pair, role)).map(|item| item.conn)
}

// --- connect ---------------------------------------------------------------

#[tokio::test]
async fn connect_refuses_stale_gen() {
    let fx = Fx::new();
    assert!(!fx.relay.on_connect("a", 5, Some("ffffffffffffffff")).await);
    assert!(!fx.relay.on_connect("b", 5, None).await);
    assert_eq!(fx.store.conn("a"), None);
    assert_eq!(fx.store.conn("b"), None);
    assert!(fx.store.calls().is_empty());
}

#[tokio::test]
async fn connect_records_gen() {
    let fx = Fx::new();
    assert!(fx.relay.on_connect("a", 1234, Some(GEN)).await);
    assert_eq!(
        fx.store.conn("a"),
        Some(ConnItem {
            gen: GEN.to_string(),
            at: 1234,
            seat: None,
            retired: false,
        })
    );
    assert!(fx.sender.sent().is_empty());
}

// --- join and presence -----------------------------------------------------

#[tokio::test]
async fn join_answers_joined_and_reports_full_room() {
    let fx = Fx::new();
    fx.joined("h", "host", PAIR).await;
    assert_eq!(fx.to("h"), [out::JOINED]);

    fx.joined("p", "phone", PAIR).await;
    assert_eq!(fx.to("p"), [out::JOINED, out::peer(true)]);
    assert_eq!(fx.to("h"), [out::JOINED, out::peer(true)]);

    assert_eq!(
        fx.store.conn("p").unwrap().seat,
        Some(seat(PAIR, Role::Phone))
    );
    assert_eq!(holder(&fx, PAIR, Role::Host).as_deref(), Some("h"));
    assert_eq!(holder(&fx, PAIR, Role::Phone).as_deref(), Some("p"));
}

#[tokio::test]
async fn refuses_malformed_join() {
    let fx = Fx::new();
    fx.connect("c").await;
    for bad in [
        join_frame("admin", PAIR),
        join_frame("host", "ABCDEF0123456789"),
        join_frame("host", "0123"),
        r#"{"t":"join","role":"host"}"#.to_string(),
        r#"{"t":"join","pair":"00112233445566aa"}"#.to_string(),
        r#"{"t":"join","role":"host","pair":7}"#.to_string(),
    ] {
        fx.send("c", &bad).await;
    }
    let bad_join = out::error(ErrorCode::BadJoin);
    assert_eq!(fx.to("c"), vec![bad_join; 6]);
    assert_eq!(fx.store.conn("c").unwrap().seat, None);
}

#[tokio::test]
async fn same_seat_rejoin_is_answered_again() {
    let fx = Fx::new();
    fx.joined("h", "host", PAIR).await;
    fx.joined("p", "phone", PAIR).await;

    // On the instance that saw the first join, and on one that did not.
    fx.join("p", "phone", PAIR).await;
    fx.instance()
        .on_message("p", &join_frame("phone", PAIR))
        .await;

    let first = [out::JOINED, out::peer(true)];
    assert_eq!(fx.to("p"), [first, first, first].concat());
    assert_eq!(
        fx.to("h"),
        [
            out::JOINED,
            out::peer(true),
            out::peer(true),
            out::peer(true)
        ]
    );
    assert!(fx.sender.closed().is_empty());
    assert_eq!(holder(&fx, PAIR, Role::Phone).as_deref(), Some("p"));
}

#[tokio::test]
async fn seat_change_is_bad_join() {
    let fx = Fx::new();
    fx.joined("h", "host", PAIR).await;

    fx.join("h", "phone", PAIR).await;
    fx.instance()
        .on_message("h", &join_frame("host", OTHER_PAIR))
        .await;

    let bad_join = out::error(ErrorCode::BadJoin);
    assert_eq!(
        fx.to("h"),
        [out::JOINED, bad_join.as_str(), bad_join.as_str()]
    );
    assert_eq!(
        fx.store.conn("h").unwrap().seat,
        Some(seat(PAIR, Role::Host))
    );
    assert_eq!(holder(&fx, PAIR, Role::Phone), None);
    assert_eq!(holder(&fx, OTHER_PAIR, Role::Host), None);
}

#[tokio::test]
async fn peer_told_on_disconnect() {
    let fx = Fx::new();
    fx.joined("h", "host", PAIR).await;
    fx.joined("p", "phone", PAIR).await;

    fx.relay.on_disconnect("p").await;

    assert_eq!(
        fx.to("h").last().map(String::as_str),
        Some(out::peer(false))
    );
    assert_eq!(fx.store.conn("p"), None);
    assert_eq!(holder(&fx, PAIR, Role::Phone), None);
    assert_eq!(holder(&fx, PAIR, Role::Host).as_deref(), Some("h"));
}

#[tokio::test]
async fn peer_told_on_disconnect_by_another_instance() {
    let fx = Fx::new();
    fx.joined("h", "host", PAIR).await;
    fx.joined("p", "phone", PAIR).await;

    fx.instance().on_disconnect("p").await;

    assert_eq!(
        fx.to("h").last().map(String::as_str),
        Some(out::peer(false))
    );
    assert_eq!(holder(&fx, PAIR, Role::Phone), None);
}

#[tokio::test]
async fn newest_takes_seat_without_reporting_empty() {
    let fx = Fx::new();
    fx.joined("h", "host", PAIR).await;
    fx.joined("a", "phone", PAIR).await;

    fx.joined("b", "phone", PAIR).await;
    assert_eq!(fx.sender.closed(), ["a"]);
    assert_eq!(holder(&fx, PAIR, Role::Phone).as_deref(), Some("b"));
    assert_eq!(fx.to("b"), [out::JOINED, out::peer(true)]);

    // API Gateway reports the displaced socket's close afterwards.
    fx.relay.on_disconnect("a").await;
    assert_eq!(fx.to("h"), [out::JOINED, out::peer(true), out::peer(true)]);

    let frame = r#"{"t":"f","d":"after-takeover"}"#;
    fx.send("h", frame).await;
    assert_eq!(fx.to("b").last().map(String::as_str), Some(frame));
    assert!(!fx.to("a").contains(&frame.to_string()));
}

// --- forwarding ------------------------------------------------------------

#[tokio::test]
async fn forwards_verbatim_both_ways() {
    let fx = Fx::new();
    fx.joined("h", "host", PAIR).await;
    fx.joined("p", "phone", PAIR).await;

    // Unusual spacing and key order must survive: the relay forwards bytes.
    let from_phone = r#"{"d":"c2VhbGVk",   "t":"f"}"#;
    fx.send("p", from_phone).await;
    assert_eq!(fx.to("h").last().map(String::as_str), Some(from_phone));

    let from_host = r#"{"t":"hello","d":"AAAA"}"#;
    fx.instance().on_message("h", from_host).await;
    assert_eq!(fx.to("p").last().map(String::as_str), Some(from_host));

    // Neither sender hears anything back.
    assert_eq!(fx.to("p"), [out::JOINED, out::peer(true), from_host]);
    assert_eq!(fx.to("h"), [out::JOINED, out::peer(true), from_phone]);
}

#[tokio::test]
async fn keeps_rooms_apart() {
    let fx = Fx::new();
    fx.joined("ha", "host", PAIR).await;
    fx.joined("pa", "phone", PAIR).await;
    fx.joined("hb", "host", OTHER_PAIR).await;
    fx.joined("pb", "phone", OTHER_PAIR).await;

    let frame = r#"{"t":"f","d":"for-b"}"#;
    fx.send("pb", frame).await;

    assert_eq!(fx.to("hb").last().map(String::as_str), Some(frame));
    assert_eq!(fx.to("ha"), [out::JOINED, out::peer(true)]);
    assert_eq!(fx.to("pa"), [out::JOINED, out::peer(true)]);
}

#[tokio::test]
async fn empty_room_reported_to_sender() {
    let fx = Fx::new();
    fx.joined("h", "host", PAIR).await;
    fx.send("h", r#"{"t":"f","d":"nobody"}"#).await;
    assert_eq!(fx.to("h"), [out::JOINED, out::peer(false)]);
}

#[tokio::test]
async fn unjoined_frame_is_not_joined_retryable() {
    let fx = Fx::new();
    fx.connect("c").await;
    let before = fx.clock.now_ms();

    fx.send("c", r#"{"t":"f","d":"early"}"#).await;

    assert_eq!(fx.to("c"), [out::error(ErrorCode::NotJoined)]);
    assert_eq!(
        out::error(ErrorCode::NotJoined),
        r#"{"t":"$error","code":"not-joined","m":"join first","retryable":true}"#
    );
    // Read once, and once more after 30 ms in case the frame overtook its join.
    assert!(fx.clock.now_ms() - before >= 30);
    assert_eq!(
        fx.store
            .calls()
            .iter()
            .filter(|op| **op == "get_conn")
            .count(),
        2
    );
}

#[tokio::test]
async fn relay_types_refused() {
    let fx = Fx::new();
    fx.joined("h", "host", PAIR).await;
    fx.joined("p", "phone", PAIR).await;

    fx.send("p", r#"{"t":"$peer","online":false}"#).await;

    assert_eq!(
        fx.to("p").last().cloned(),
        Some(out::error(ErrorCode::ReservedType))
    );
    assert_eq!(fx.to("h"), [out::JOINED, out::peer(true)]);
}

#[tokio::test]
async fn non_objects_refused() {
    let fx = Fx::new();
    fx.connect("c").await;
    for raw in ["not json", "[1,2]", "null"] {
        fx.send("c", raw).await;
    }
    assert_eq!(fx.to("c"), vec![out::error(ErrorCode::NotJson); 3]);
}

// --- keep-alive ------------------------------------------------------------

#[tokio::test]
async fn ping_answered_never_forwarded() {
    let fx = Fx::new();
    fx.connect("lone").await;
    fx.send("lone", r#"{"t":"ping"}"#).await;
    fx.send("lone", r#"{"t": "ping"}"#).await;
    assert_eq!(fx.to("lone"), [out::PONG, out::PONG]);

    fx.joined("h", "host", PAIR).await;
    fx.joined("p", "phone", PAIR).await;
    fx.send("p", r#"{"t":"ping"}"#).await;
    assert_eq!(fx.to("p").last().map(String::as_str), Some(out::PONG));
    assert!(fx.to("h").iter().all(|t| !t.contains("ping")));
}

// --- push ------------------------------------------------------------------

fn good_token() -> String {
    "ab".repeat(32)
}

#[tokio::test]
async fn push_register_disabled_for_joined_phone() {
    let fx = Fx::new();
    fx.joined("p", "phone", PAIR).await;
    let frame = format!(
        r#"{{"t":"push-register","token":"{}","sandbox":true}}"#,
        good_token()
    );
    fx.send("p", &frame).await;
    assert_eq!(fx.to("p"), [out::JOINED, out::PUSH_DISABLED]);
}

#[tokio::test]
async fn push_register_refused_unless_joined_phone() {
    let fx = Fx::new();
    let frame = format!(r#"{{"t":"push-register","token":"{}"}}"#, good_token());
    let refused = out::error(ErrorCode::PushNotJoined);

    fx.connect("lone").await;
    fx.send("lone", &frame).await;
    assert_eq!(fx.to("lone"), [refused.as_str()]);

    fx.joined("h", "host", PAIR).await;
    fx.joined("p", "phone", PAIR).await;
    fx.send("h", &frame).await;
    assert_eq!(fx.to("h").last(), Some(&refused));
    assert!(fx.to("p").iter().all(|t| !t.contains("push-register")));
}

#[tokio::test]
async fn push_token_validated() {
    let fx = Fx::new();
    fx.joined("p", "phone", PAIR).await;
    fx.send("p", r#"{"t":"push-register","token":"not-hex"}"#)
        .await;
    fx.send("p", r#"{"t":"push-register"}"#).await;
    let bad = out::error(ErrorCode::BadPushToken);
    assert_eq!(fx.to("p"), [out::JOINED, bad.as_str(), bad.as_str()]);
}

#[tokio::test]
async fn wake_dropped_and_checked() {
    let fx = Fx::new();
    fx.joined("h", "host", PAIR).await;
    fx.joined("p", "phone", PAIR).await;

    fx.send("h", r#"{"t":"push-wake","kind":"blocked","n":1,"w":"7"}"#)
        .await;
    fx.send("h", r#"{"t":"push-wake","kind":"done"}"#).await;
    assert_eq!(fx.to("h"), [out::JOINED, out::peer(true)]);
    assert_eq!(fx.to("p"), [out::JOINED, out::peer(true)]);

    fx.send("p", r#"{"t":"push-wake","kind":"blocked"}"#).await;
    assert_eq!(
        fx.to("p").last().cloned(),
        Some(out::error(ErrorCode::WakeNotJoined))
    );

    fx.send("h", r#"{"t":"push-wake","kind":"agent claude is waiting"}"#)
        .await;
    assert_eq!(
        fx.to("h").last().cloned(),
        Some(out::error(ErrorCode::BadWakeKind))
    );
    assert!(fx.to("p").iter().all(|t| !t.contains("push-wake")));
}

// --- the seat items the joins leave ------------------------------------------

#[tokio::test]
async fn seat_records_connect_time() {
    let fx = Fx::new();
    fx.connect("h").await;
    let at = fx.clock.now_ms();
    fx.join("h", "host", PAIR).await;
    assert_eq!(
        fx.store.seat(&seat(PAIR, Role::Host)),
        Some(SeatItem {
            conn: "h".to_string(),
            at
        })
    );
}
