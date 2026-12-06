//! The relay's races, takeovers and failure paths against the fakes: stale
//! caches, displaced sockets, two instances interleaving over the table, and
//! table or management calls that fail. Helpers come from `relay_tests`.

use std::future::{poll_fn, Future};
use std::pin::pin;
use std::task::Poll;

use crate::protocol::{out, Role};
use crate::relay_tests::{holder, join_frame, seat, Fx, TestRelay, GEN, PAIR};
use crate::store::{Claim, Clock, Post, Sender};

// --- stale caches and displaced sockets -------------------------

/// Connects and joins `conn` through `relay` (another instance), a millisecond
/// after the previous connect.
async fn join_via(fx: &Fx, relay: &TestRelay, conn: &str, role: &str, pair: &str) {
    fx.clock.advance(1);
    assert!(relay.on_connect(conn, fx.clock.now_ms(), Some(GEN)).await);
    relay.on_message(conn, &join_frame(role, pair)).await;
}

#[tokio::test]
async fn disconnect_tells_reconnected_peer() {
    let fx = Fx::new();
    fx.joined("h", "host", PAIR).await;
    fx.joined("p", "phone", PAIR).await;
    // The host reconnects through another instance; this one still caches "h".
    join_via(&fx, &fx.instance(), "h2", "host", PAIR).await;

    fx.relay.on_disconnect("p").await;

    assert_eq!(
        fx.to("h2").last().map(String::as_str),
        Some(out::peer(false))
    );
}

#[tokio::test]
async fn failed_close_retires_predecessor() {
    let fx = Fx::new();
    fx.joined("h", "host", PAIR).await;
    fx.joined("a", "phone", PAIR).await;
    fx.sender.script_close("a", [Post::Failed; 3]);

    fx.joined("b", "phone", PAIR).await;

    assert!(fx.sender.closed().is_empty());
    assert!(fx.store.conn("a").unwrap().retired);
    assert_eq!(holder(&fx, PAIR, Role::Phone).as_deref(), Some("b"));
}

#[tokio::test]
async fn retired_connection_frames_refused() {
    let fx = Fx::new();
    fx.joined("h", "host", PAIR).await;
    fx.joined("a", "phone", PAIR).await;
    fx.sender.script_close("a", [Post::Failed; 3]);
    fx.joined("b", "phone", PAIR).await;
    let host_before = fx.to("h");

    let frame = r#"{"t":"f","d":"from-the-displaced-phone"}"#;
    fx.instance().on_message("a", frame).await;
    // The instance that saw the takeover drops its cached seat for "a" too.
    fx.send("a", frame).await;

    assert_eq!(fx.to("h"), host_before);
    assert!(!fx.to("b").contains(&frame.to_string()));
    assert_eq!(fx.sender.closed(), ["a"]);
}

#[tokio::test]
async fn newer_holder_leaves_loser_unseated() {
    let fx = Fx::new();
    fx.joined("h", "host", PAIR).await;
    // "a" connects first but joins last: "b" is newer and keeps the seat.
    fx.connect("a").await;
    fx.joined("b", "phone", PAIR).await;
    fx.join("a", "phone", PAIR).await;
    assert_eq!(fx.to("a"), Vec::<String>::new());
    assert_eq!(fx.sender.closed(), ["a"]);
    assert!(fx.store.conn("a").unwrap().retired);

    let host_before = fx.to("h");
    let frame = r#"{"t":"f","d":"from-the-loser"}"#;
    fx.instance().on_message("a", frame).await;
    fx.send("a", frame).await;
    fx.instance()
        .on_message("a", &join_frame("phone", PAIR))
        .await;

    assert_eq!(fx.to("h"), host_before);
    assert_eq!(fx.to("a"), Vec::<String>::new());
    assert_eq!(holder(&fx, PAIR, Role::Phone).as_deref(), Some("b"));
}

#[tokio::test]
async fn joined_gone_after_takeover_reports_offline() {
    let fx = Fx::new();
    fx.joined("h", "host", PAIR).await;
    fx.joined("a", "phone", PAIR).await;
    fx.sender.script("b", [Post::Gone]);

    fx.connect("b").await;
    fx.join("b", "phone", PAIR).await;

    assert_eq!(fx.sender.closed(), ["a"]);
    assert_eq!(holder(&fx, PAIR, Role::Phone), None);
    assert_eq!(fx.to("h"), [out::JOINED, out::peer(true), out::peer(false)]);
}

// --- warm caches are revalidated after 5 s -------------

/// Store reads so far (calls that cost a DynamoDB read).
fn reads(fx: &Fx) -> usize {
    fx.store
        .calls()
        .iter()
        .filter(|op| matches!(**op, "get_conn" | "get_seat"))
        .count()
}

/// Host "h" and phone "a" joined on `fx.relay`; "a" is then displaced by "b"
/// through another instance and cannot be closed, so it stays open, retired.
async fn displaced_but_open(fx: &Fx) {
    fx.joined("h", "host", PAIR).await;
    fx.joined("a", "phone", PAIR).await;
    fx.sender.script_close("a", [Post::Failed; 3]);
    join_via(fx, &fx.instance(), "b", "phone", PAIR).await;
    assert!(fx.store.conn("a").unwrap().retired);
    assert!(fx.sender.closed().is_empty());
}

#[tokio::test]
async fn warm_displaced_sender_stops_after_window() {
    let fx = Fx::new();
    fx.joined("h", "host", PAIR).await;
    fx.joined("a", "phone", PAIR).await;
    // A third instance learns "a"'s seat while it is still the holder.
    let third = fx.instance();
    third.on_message("a", r#"{"t":"f","d":"0"}"#).await;
    assert_eq!(
        fx.to("h").last().map(String::as_str),
        Some(r#"{"t":"f","d":"0"}"#)
    );

    fx.sender.script_close("a", [Post::Failed; 3]);
    join_via(&fx, &fx.instance(), "b", "phone", PAIR).await;
    let host_before = fx.to("h");

    fx.clock.advance(5_001);
    let frame = r#"{"t":"f","d":"after-the-window"}"#;
    third.on_message("a", frame).await;

    assert_eq!(fx.to("h"), host_before);
    assert_eq!(fx.sender.closed(), ["a"]);
}

#[tokio::test]
async fn warm_rejoin_from_retired_socket_refused_after_window() {
    let fx = Fx::new();
    displaced_but_open(&fx).await;
    let (host_before, phone_before) = (fx.to("h"), fx.to("a"));

    fx.clock.advance(5_001);
    fx.join("a", "phone", PAIR).await;

    assert_eq!(fx.to("a"), phone_before);
    assert_eq!(fx.to("h"), host_before);
    assert_eq!(fx.sender.closed(), ["a"]);
    assert_eq!(holder(&fx, PAIR, Role::Phone).as_deref(), Some("b"));
}

#[tokio::test]
async fn warm_displaced_holder_stops_receiving_after_window() {
    let fx = Fx::new();
    displaced_but_open(&fx).await;

    fx.clock.advance(5_001);
    let frame = r#"{"t":"f","d":"for-the-current-phone"}"#;
    fx.send("h", frame).await;

    assert_eq!(fx.to("b").last().map(String::as_str), Some(frame));
    assert!(!fx.to("a").contains(&frame.to_string()));
}

#[tokio::test]
async fn retired_sender_close_is_retried() {
    let fx = Fx::new();
    displaced_but_open(&fx).await;
    // Found retired on a frame: the close is retried like any other.
    fx.sender.script_close("a", [Post::Failed]);
    fx.instance().on_message("a", r#"{"t":"f","d":"x"}"#).await;
    assert_eq!(fx.sender.closed(), ["a"]);

    // The same on the warm instance, once its entry is older than the window.
    let fx = Fx::new();
    displaced_but_open(&fx).await;
    fx.clock.advance(5_001);
    fx.sender.script_close("a", [Post::Failed]);
    fx.send("a", r#"{"t":"f","d":"x"}"#).await;
    assert_eq!(fx.sender.closed(), ["a"]);
}

#[tokio::test]
async fn warm_caches_skip_reads_within_window() {
    let fx = Fx::new();
    fx.joined("h", "host", PAIR).await;
    fx.joined("p", "phone", PAIR).await;
    let before = reads(&fx);

    fx.clock.advance(4_000);
    fx.send("p", r#"{"t":"f","d":"1"}"#).await;
    fx.send("h", r#"{"t":"f","d":"2"}"#).await;
    assert_eq!(reads(&fx), before);

    fx.clock.advance(2_000);
    fx.send("p", r#"{"t":"f","d":"3"}"#).await;
    assert!(reads(&fx) > before);
    // Revalidated, so the next frame is warm again.
    let after = reads(&fx);
    fx.send("p", r#"{"t":"f","d":"4"}"#).await;
    assert_eq!(reads(&fx), after);
    assert_eq!(
        fx.to("h").last().map(String::as_str),
        Some(r#"{"t":"f","d":"4"}"#)
    );
}

// --- races and failure paths -------------------------------------------------

/// Runs two events at once, as two Lambda instances would. With the store
/// interleaved (`FakeStore::interleave`) each takes one table call in turn,
/// `a`'s landing first.
async fn both(a: impl Future<Output = ()>, b: impl Future<Output = ()>) {
    let (mut a, mut b) = (pin!(a), pin!(b));
    let (mut a_done, mut b_done) = (false, false);
    poll_fn(|cx| {
        a_done = a_done || a.as_mut().poll(cx).is_ready();
        b_done = b_done || b.as_mut().poll(cx).is_ready();
        if a_done && b_done {
            Poll::Ready(())
        } else {
            Poll::Pending
        }
    })
    .await;
}

fn count(fx: &Fx, op: &str) -> usize {
    fx.store.calls().iter().filter(|o| **o == op).count()
}

#[tokio::test]
async fn frame_overtaking_its_join_is_forwarded() {
    let fx = Fx::new();
    fx.joined("h", "host", PAIR).await;
    fx.connect("p").await;
    let at = fx.clock.now_ms();
    // The join commits (on another instance) just after the frame's first read.
    fx.store.after("get_conn", move |s| {
        s.set_conn_seat("p", &seat(PAIR, Role::Phone));
        s.set_seat(&seat(PAIR, Role::Phone), "p", at);
    });
    let before = fx.clock.now_ms();

    let frame = r#"{"t":"f","d":"overtook-its-join"}"#;
    fx.send("p", frame).await;

    assert_eq!(fx.to("h").last().map(String::as_str), Some(frame));
    assert!(fx.to("p").is_empty());
    assert_eq!(fx.clock.now_ms() - before, 30);
}

#[tokio::test]
async fn overlapping_takeovers_close_both_predecessors() {
    let fx = Fx::new();
    fx.joined("h", "host", PAIR).await;
    fx.joined("x", "phone", PAIR).await;
    fx.connect("a").await;
    fx.connect("b").await;
    let (one, two) = (fx.instance(), fx.instance());
    fx.store.interleave();

    // Both read "x" as the holder before either claims; "a" claims first and
    // gets "x" back, then "b" claims and gets "a".
    both(
        one.on_message("a", &join_frame("phone", PAIR)),
        two.on_message("b", &join_frame("phone", PAIR)),
    )
    .await;

    assert_eq!(fx.sender.closed(), ["x", "a"]);
    assert_eq!(holder(&fx, PAIR, Role::Phone).as_deref(), Some("b"));
    assert_eq!(fx.to("b"), [out::JOINED, out::peer(true)]);
}

#[tokio::test]
async fn older_connection_cannot_take_seat_back() {
    let fx = Fx::new();
    fx.joined("h", "host", PAIR).await;
    fx.connect("old").await;
    fx.joined("new", "phone", PAIR).await;
    let host_before = fx.to("h");

    fx.instance()
        .on_message("old", &join_frame("phone", PAIR))
        .await;

    assert!(fx.to("old").is_empty());
    assert_eq!(fx.sender.closed(), ["old"]);
    assert_eq!(holder(&fx, PAIR, Role::Phone).as_deref(), Some("new"));
    assert_eq!(fx.to("h"), host_before);
}

#[tokio::test]
async fn retried_claim_returning_self_does_not_close_self() {
    let fx = Fx::new();
    fx.joined("h", "host", PAIR).await;
    fx.joined("x", "phone", PAIR).await;
    fx.connect("y").await;
    // The claim's first attempt wrote; its retry read back "y" itself.
    fx.store.answer_claim(Claim::Taken {
        previous: Some("y".to_string()),
    });

    fx.join("y", "phone", PAIR).await;

    assert_eq!(fx.sender.closed(), ["x"]);
    assert_eq!(holder(&fx, PAIR, Role::Phone).as_deref(), Some("y"));
    assert_eq!(fx.to("y"), [out::JOINED, out::peer(true)]);
}

#[tokio::test]
async fn join_racing_own_disconnect() {
    let fx = Fx::new();
    fx.joined("h", "host", PAIR).await;
    fx.connect("p").await;
    let (seat_conns, claims) = (count(&fx, "seat_conn"), count(&fx, "claim_seat"));
    fx.store.interleave();

    // The disconnect deletes the item between the join's read and its write.
    both(
        fx.instance().on_disconnect("p"),
        fx.relay.on_message("p", &join_frame("phone", PAIR)),
    )
    .await;

    assert_eq!(count(&fx, "seat_conn"), seat_conns + 1);
    assert_eq!(count(&fx, "claim_seat"), claims);
    assert_eq!(holder(&fx, PAIR, Role::Phone), None);
    assert_eq!(fx.store.conn("p"), None);
    assert!(fx.to("p").is_empty());
    assert_eq!(fx.to("h"), [out::JOINED]);
}

#[tokio::test]
async fn joined_post_gone_releases_seat() {
    let fx = Fx::new();
    fx.joined("h", "host", PAIR).await;
    fx.connect("p").await;
    fx.sender.script("p", [Post::Gone]);

    fx.join("p", "phone", PAIR).await;

    assert_eq!(holder(&fx, PAIR, Role::Phone), None);
    assert_eq!(fx.to("h"), [out::JOINED]);
}

#[tokio::test]
async fn stale_peer_at_join() {
    let fx = Fx::new();
    fx.joined("h", "host", PAIR).await;
    // The host's socket died; its disconnect has not arrived.
    fx.sender.close("h").await;

    fx.joined("p", "phone", PAIR).await;

    assert_eq!(fx.to("p"), [out::JOINED]);
    assert_eq!(holder(&fx, PAIR, Role::Host), None);
    assert_eq!(holder(&fx, PAIR, Role::Phone).as_deref(), Some("p"));
}

#[tokio::test]
async fn displaced_disconnect_announces_nothing() {
    let fx = Fx::new();
    fx.joined("h", "host", PAIR).await;
    fx.joined("a", "phone", PAIR).await;
    fx.joined("b", "phone", PAIR).await;
    let host_before = fx.to("h");

    // On an instance with no cached seat for "a", so it reads the table.
    fx.instance().on_disconnect("a").await;

    assert_eq!(fx.to("h"), host_before);
    assert_eq!(holder(&fx, PAIR, Role::Phone).as_deref(), Some("b"));
}

/// After the next `release_seat`, `conn` takes the phone seat: a reconnect
/// landing between the release and the `offline` it triggers.
fn phone_retaken_after_release(fx: &Fx, conn: &'static str) {
    let at = fx.clock.now_ms() + 1;
    fx.store.after("release_seat", move |s| {
        s.set_seat(&seat(PAIR, Role::Phone), conn, at)
    });
}

#[tokio::test]
async fn late_offline_is_corrected() {
    let fx = Fx::new();
    fx.joined("h", "host", PAIR).await;
    fx.joined("p", "phone", PAIR).await;
    phone_retaken_after_release(&fx, "p2");

    fx.relay.on_disconnect("p").await;

    assert_eq!(
        fx.to("h"),
        [
            out::JOINED,
            out::peer(true),
            out::peer(false),
            out::peer(true)
        ]
    );
}

#[tokio::test]
async fn gone_with_new_holder_reposts_once() {
    let fx = Fx::new();
    fx.joined("h", "host", PAIR).await;
    fx.joined("p", "phone", PAIR).await;
    // The phone reconnects through another instance; this one caches "p".
    join_via(&fx, &fx.instance(), "p2", "phone", PAIR).await;
    let host_before = fx.to("h");

    let frame = r#"{"t":"f","d":"for-the-new-phone"}"#;
    fx.send("h", frame).await;
    assert_eq!(fx.to("p2").iter().filter(|t| *t == frame).count(), 1);
    assert!(!fx.to("p").contains(&frame.to_string()));
    assert_eq!(fx.to("h"), host_before);

    // A repost that fails too is dropped: no third post, no release.
    join_via(&fx, &fx.instance(), "p3", "phone", PAIR).await;
    fx.sender.script("p3", [Post::Gone]);
    let host_before = fx.to("h");
    fx.send("h", r#"{"t":"f","d":"lost"}"#).await;
    assert_eq!(fx.to("h"), host_before);
    assert_eq!(holder(&fx, PAIR, Role::Phone).as_deref(), Some("p3"));
}

#[tokio::test]
async fn gone_with_dead_holder_releases_and_reports_offline() {
    let fx = Fx::new();
    fx.joined("h", "host", PAIR).await;
    fx.joined("p", "phone", PAIR).await;
    // The phone's socket died; its disconnect has not arrived.
    fx.sender.close("p").await;

    fx.send("h", r#"{"t":"f","d":"to-nobody"}"#).await;

    assert_eq!(holder(&fx, PAIR, Role::Phone), None);
    assert_eq!(fx.to("h"), [out::JOINED, out::peer(true), out::peer(false)]);
}

#[tokio::test]
async fn gone_offline_is_corrected() {
    let fx = Fx::new();
    fx.joined("h", "host", PAIR).await;
    fx.joined("p", "phone", PAIR).await;
    fx.sender.close("p").await;
    phone_retaken_after_release(&fx, "p2");

    fx.send("h", r#"{"t":"f","d":"to-nobody"}"#).await;

    assert_eq!(
        fx.to("h"),
        [
            out::JOINED,
            out::peer(true),
            out::peer(false),
            out::peer(true)
        ]
    );
}

#[tokio::test]
async fn throttled_post_retried_once_then_dropped() {
    let fx = Fx::new();
    fx.joined("h", "host", PAIR).await;
    fx.joined("p", "phone", PAIR).await;

    fx.sender.script("p", [Post::Throttled, Post::Delivered]);
    fx.send("h", r#"{"t":"f","d":"retried"}"#).await;
    assert_eq!(
        fx.to("p").last().map(String::as_str),
        Some(r#"{"t":"f","d":"retried"}"#)
    );

    let phone_before = fx.to("p");
    fx.sender.script("p", [Post::Throttled, Post::Throttled]);
    fx.send("h", r#"{"t":"f","d":"dropped"}"#).await;
    assert_eq!(fx.to("p"), phone_before);
    assert_eq!(fx.to("h"), [out::JOINED, out::peer(true)]);
    assert_eq!(holder(&fx, PAIR, Role::Phone).as_deref(), Some("p"));
}

#[tokio::test]
async fn failed_post_changes_nothing() {
    let fx = Fx::new();
    fx.joined("h", "host", PAIR).await;
    fx.joined("p", "phone", PAIR).await;
    fx.sender.script("p", [Post::Failed]);
    let before = reads(&fx);

    fx.send("h", r#"{"t":"f","d":"failed"}"#).await;
    fx.send("h", r#"{"t":"f","d":"next"}"#).await;

    assert_eq!(fx.to("h"), [out::JOINED, out::peer(true)]);
    assert_eq!(holder(&fx, PAIR, Role::Phone).as_deref(), Some("p"));
    // The cached holder was kept: the next frame went out with no read.
    assert_eq!(reads(&fx), before);
    assert_eq!(
        fx.to("p").last().map(String::as_str),
        Some(r#"{"t":"f","d":"next"}"#)
    );
}

#[tokio::test]
async fn peer_cache_used_when_warm() {
    let fx = Fx::new();
    fx.joined("h", "host", PAIR).await;
    fx.joined("p", "phone", PAIR).await;
    // An instance that has seen neither join.
    let cold = fx.instance();

    cold.on_message("h", r#"{"t":"f","d":"1"}"#).await;
    let seat_reads = count(&fx, "get_seat");
    cold.on_message("h", r#"{"t":"f","d":"2"}"#).await;

    assert_eq!(count(&fx, "get_seat"), seat_reads);
    assert_eq!(
        fx.to("p")[2..],
        [r#"{"t":"f","d":"1"}"#, r#"{"t":"f","d":"2"}"#]
    );
}

#[tokio::test]
async fn displaced_sender_found_on_frame_drops_cached_holder() {
    let fx = Fx::new();
    fx.joined("h", "host", PAIR).await;
    // "a" joins elsewhere; this instance learns it as the phone's holder only.
    join_via(&fx, &fx.instance(), "a", "phone", PAIR).await;
    fx.send("h", r#"{"t":"f","d":"0"}"#).await;
    // "b" has claimed the seat on another instance, which has not closed "a"
    // yet; and closing "a" fails here, so it stays open.
    fx.connect("b").await;
    fx.store.set_conn_seat("b", &seat(PAIR, Role::Phone));
    fx.store
        .set_seat(&seat(PAIR, Role::Phone), "b", fx.clock.now_ms());
    fx.sender.script_close("a", [Post::Failed; 3]);

    fx.send("a", r#"{"t":"f","d":"from-the-displaced-phone"}"#)
        .await;
    let frame = r#"{"t":"f","d":"for-the-current-phone"}"#;
    fx.send("h", frame).await;

    assert_eq!(fx.to("b").last().map(String::as_str), Some(frame));
    assert!(!fx.to("a").contains(&frame.to_string()));
}

#[tokio::test]
async fn disconnect_after_retried_release_announces_offline() {
    let fx = Fx::new();
    fx.joined("h", "host", PAIR).await;
    fx.joined("p", "phone", PAIR).await;
    // The delete's first attempt landed; the SDK's retry finds no item.
    fx.store.remove_seat(&seat(PAIR, Role::Phone));

    fx.instance().on_disconnect("p").await;

    assert_eq!(fx.to("h"), [out::JOINED, out::peer(true), out::peer(false)]);
    assert_eq!(fx.store.conn("p"), None);
}

#[tokio::test]
async fn disconnect_after_gone_rejoin_announces_offline() {
    let fx = Fx::new();
    fx.joined("h", "host", PAIR).await;
    fx.joined("p", "phone", PAIR).await;
    // A re-join whose `$joined` finds the socket gone releases the seat.
    fx.sender.script("p", [Post::Gone]);
    fx.join("p", "phone", PAIR).await;
    assert_eq!(holder(&fx, PAIR, Role::Phone), None);
    assert_eq!(fx.to("h"), [out::JOINED, out::peer(true)]);

    fx.relay.on_disconnect("p").await;

    assert_eq!(fx.to("h"), [out::JOINED, out::peer(true), out::peer(false)]);
}

// --- a join whose claim failed ------------------------------------

#[tokio::test]
async fn failed_claim_then_rejoin_claims_seat() {
    let fx = Fx::new();
    fx.joined("h", "host", PAIR).await;
    fx.connect("p").await;
    fx.store.fail_next("claim_seat");
    // The item now records the seat; no seat item names "p".
    fx.join("p", "phone", PAIR).await;
    assert!(fx.to("p").is_empty());
    assert_eq!(holder(&fx, PAIR, Role::Phone), None);

    fx.join("p", "phone", PAIR).await;

    assert_eq!(fx.to("p"), [out::JOINED, out::peer(true)]);
    assert_eq!(holder(&fx, PAIR, Role::Phone).as_deref(), Some("p"));
    let frame = r#"{"t":"f","d":"after-the-retry"}"#;
    fx.instance().on_message("h", frame).await;
    assert_eq!(fx.to("p").last().map(String::as_str), Some(frame));
}

#[tokio::test]
async fn failed_pre_claim_read_still_joins() {
    let fx = Fx::new();
    fx.joined("h", "host", PAIR).await;
    fx.connect("p").await;
    fx.store.fail_next("get_seat");

    fx.join("p", "phone", PAIR).await;

    assert_eq!(fx.to("p"), [out::JOINED, out::peer(true)]);
    assert_eq!(holder(&fx, PAIR, Role::Phone).as_deref(), Some("p"));
}

#[tokio::test]
async fn rejoin_after_displacement_is_refused() {
    let fx = Fx::new();
    fx.joined("h", "host", PAIR).await;
    fx.joined("a", "phone", PAIR).await;
    // "b" has claimed the seat on another instance, which has not closed "a".
    fx.connect("b").await;
    fx.store.set_conn_seat("b", &seat(PAIR, Role::Phone));
    fx.store
        .set_seat(&seat(PAIR, Role::Phone), "b", fx.clock.now_ms());
    let (host_before, phone_before) = (fx.to("h"), fx.to("a"));

    // Warm on this instance, and read from the table on another.
    fx.join("a", "phone", PAIR).await;
    fx.instance()
        .on_message("a", &join_frame("phone", PAIR))
        .await;

    assert_eq!(fx.to("a"), phone_before);
    assert_eq!(fx.to("h"), host_before);
    assert_eq!(fx.sender.closed(), ["a"]);
    assert_eq!(holder(&fx, PAIR, Role::Phone).as_deref(), Some("b"));
}

#[tokio::test]
async fn retired_rejoin_does_not_claim_vacated_seat() {
    let fx = Fx::new();
    // "a" (warm on this instance) is retired; "b" holds the seat, then leaves.
    displaced_but_open(&fx).await;
    fx.instance().on_disconnect("b").await;
    assert_eq!(holder(&fx, PAIR, Role::Phone), None);
    let phone_before = fx.to("a");

    fx.join("a", "phone", PAIR).await;

    assert_eq!(fx.to("a"), phone_before);
    assert_eq!(holder(&fx, PAIR, Role::Phone), None);
    assert_eq!(fx.sender.closed(), ["a"]);
}
