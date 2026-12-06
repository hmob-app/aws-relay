//! The relay protocol, as the hmob host and the hmob app speak it.
//!
//! It mirrors the Cloudflare relay byte for byte where a client looks: message
//! types, error codes, the `retryable` flag and key order. Nothing in the clients
//! knows which relay it is talking to.
//!
//! ```text
//! peer  -> relay  {"t":"join","role":"host"|"phone","pair":"<16 hex>"}
//! peer  -> relay  {"t":"ping"}                        answered, never forwarded
//! phone -> relay  {"t":"push-register","token":...}
//! host  -> relay  {"t":"push-wake","kind":...}
//! peer  -> relay  anything else: forwarded verbatim to the other peer
//!
//! relay -> peer   {"t":"$joined"}
//! relay -> peer   {"t":"$peer","online":true|false}
//! relay -> peer   {"t":"$pong"}
//! relay -> peer   {"t":"$push","enabled":false}
//! relay -> peer   {"t":"$error","code":"...","m":"...","retryable":bool}
//! ```
//!
//! Everything a peer forwards is sealed end to end by the two devices, so the
//! relay only ever handles ciphertext.

use serde_json::Value;

/// API Gateway's ceiling for one WebSocket message (128 KiB). The host already
/// keeps every message under it, so the same limit keeps relays interchangeable.
pub const MAX_MESSAGE_BYTES: usize = 131072;

/// `$` names the relay's own messages. A peer may never send one, which is how
/// the devices tell relay chatter from each other's traffic on one socket.
const RELAY_PREFIX: char = '$';

/// Which side of a pair a connection is.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum Role {
    Host,
    Phone,
}

impl Role {
    pub fn parse(s: &str) -> Option<Role> {
        match s {
            "host" => Some(Role::Host),
            "phone" => Some(Role::Phone),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Role::Host => "host",
            Role::Phone => "phone",
        }
    }

    pub fn other(self) -> Role {
        match self {
            Role::Host => Role::Phone,
            Role::Phone => Role::Host,
        }
    }
}

/// One side of one pair: what a connection holds once it has joined.
#[derive(Clone, PartialEq, Eq, Hash, Debug)]
pub struct Seat {
    pub pair: String,
    pub role: Role,
}

/// What an inbound text frame is, before any state is consulted. Fields are
/// `None` when absent or not a string; whether they are valid is the caller's
/// call (`Role::parse`, `valid_pair`, `valid_push_token`).
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Inbound {
    /// Not a JSON object.
    NotJson,
    /// A `t` starting with `$`, which only the relay may send.
    Reserved,
    Join {
        role: Option<String>,
        pair: Option<String>,
    },
    Ping,
    PushRegister {
        token: Option<String>,
    },
    PushWake {
        kind: Option<String>,
    },
    /// Opaque: hand it to the other side of the sender's pair.
    Forward,
}

/// Classifies one text frame. Checks run in the order the Cloudflare relay runs
/// them: object, reserved prefix, then the message type.
///
/// Parsing uses `serde_json`, which refuses nesting deeper than 128 levels and
/// numbers outside `f64` range; both are answered `NotJson`. Real traffic is a
/// sealed string payload, so neither is reachable by a hmob client.
pub fn classify(raw: &str) -> Inbound {
    let Ok(Value::Object(message)) = serde_json::from_str::<Value>(raw) else {
        return Inbound::NotJson;
    };
    let text = |key: &str| message.get(key).and_then(Value::as_str).map(str::to_owned);
    match message.get("t").and_then(Value::as_str) {
        Some(t) if t.starts_with(RELAY_PREFIX) => Inbound::Reserved,
        Some("join") => Inbound::Join {
            role: text("role"),
            pair: text("pair"),
        },
        Some("ping") => Inbound::Ping,
        Some("push-register") => Inbound::PushRegister {
            token: text("token"),
        },
        Some("push-wake") => Inbound::PushWake { kind: text("kind") },
        _ => Inbound::Forward,
    }
}

/// A pair id is the first 16 hex digits of a SHA-256: `^[0-9a-f]{16}$`.
pub fn valid_pair(pair: &str) -> bool {
    pair.len() == 16 && pair.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// An APNs device token as hex: `^[0-9a-fA-F]{64,200}$`.
pub fn valid_push_token(token: &str) -> bool {
    (64..=200).contains(&token.len()) && token.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Enough to correlate two log lines, not enough to address a pair.
pub fn redact(pair: &str) -> String {
    let head: String = pair.chars().take(4).collect();
    format!("{head}...")
}

/// Why the relay refuses a frame.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ErrorCode {
    NotJson,
    ReservedType,
    BadJoin,
    NotJoined,
    PushNotJoined,
    BadPushToken,
    WakeNotJoined,
    BadWakeKind,
}

impl ErrorCode {
    /// The wire `code`, the human `m` and whether a client should retry.
    fn parts(self) -> (&'static str, &'static str, bool) {
        match self {
            ErrorCode::NotJson => ("not-json", "not json", false),
            ErrorCode::ReservedType => ("reserved-type", "reserved message type", false),
            ErrorCode::BadJoin => ("bad-join", "bad join", false),
            ErrorCode::NotJoined => ("not-joined", "join first", true),
            ErrorCode::PushNotJoined => {
                ("push-not-joined", "only a joined phone may register", true)
            }
            ErrorCode::BadPushToken => ("bad-push-token", "bad push token", false),
            ErrorCode::WakeNotJoined => ("wake-not-joined", "only a joined host may wake", true),
            ErrorCode::BadWakeKind => ("bad-wake-kind", "bad wake kind", false),
        }
    }
}

/// Frames the relay sends. The bytes are fixed, key order included, so they are
/// written out rather than built with a JSON serializer.
pub mod out {
    use super::ErrorCode;

    pub const JOINED: &str = r#"{"t":"$joined"}"#;
    pub const PONG: &str = r#"{"t":"$pong"}"#;
    pub const PUSH_DISABLED: &str = r#"{"t":"$push","enabled":false}"#;

    pub fn peer(online: bool) -> &'static str {
        if online {
            r#"{"t":"$peer","online":true}"#
        } else {
            r#"{"t":"$peer","online":false}"#
        }
    }

    pub fn error(e: ErrorCode) -> String {
        let (code, m, retryable) = e.parts();
        format!(r#"{{"t":"$error","code":"{code}","m":"{m}","retryable":{retryable}}}"#)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn join(role: &str, pair: &str) -> Inbound {
        Inbound::Join {
            role: Some(role.to_string()),
            pair: Some(pair.to_string()),
        }
    }

    #[test]
    fn classify_join() {
        assert_eq!(
            classify(r#"{"t":"join","role":"host","pair":"0123456789abcdef"}"#),
            join("host", "0123456789abcdef")
        );
        // Missing or non-string fields are the relay's call (bad-join), not a parse error.
        assert_eq!(
            classify(r#"{"t":"join","role":5}"#),
            Inbound::Join {
                role: None,
                pair: None
            }
        );
    }

    #[test]
    fn classify_not_json() {
        for raw in [
            "nope",
            "[1]",
            r#""s""#,
            "null",
            "",
            "5",
            "true",
            r#"{"t":"f""#,
        ] {
            assert_eq!(classify(raw), Inbound::NotJson, "{raw}");
        }
    }

    #[test]
    fn classify_reserved() {
        assert_eq!(
            classify(r#"{"t":"$peer","online":true}"#),
            Inbound::Reserved
        );
        assert_eq!(classify(r#"{"t":"$"}"#), Inbound::Reserved);
    }

    #[test]
    fn classify_ping() {
        assert_eq!(classify(r#"{"t":"ping"}"#), Inbound::Ping);
        assert_eq!(classify(r#"{ "t" : "ping" }"#), Inbound::Ping);
    }

    #[test]
    fn classify_push() {
        assert_eq!(
            classify(r#"{"t":"push-register","token":"ab"}"#),
            Inbound::PushRegister {
                token: Some("ab".to_string())
            }
        );
        assert_eq!(
            classify(r#"{"t":"push-register","token":7}"#),
            Inbound::PushRegister { token: None }
        );
        assert_eq!(
            classify(r#"{"t":"push-wake","kind":"done"}"#),
            Inbound::PushWake {
                kind: Some("done".to_string())
            }
        );
        assert_eq!(
            classify(r#"{"t":"push-wake"}"#),
            Inbound::PushWake { kind: None }
        );
    }

    #[test]
    fn classify_forward() {
        for raw in [r#"{"t":"f","d":"x"}"#, "{}", r#"{"t":5}"#, r#"{"t":null}"#] {
            assert_eq!(classify(raw), Inbound::Forward, "{raw}");
        }
    }

    #[test]
    fn wire_bytes() {
        let cases = [
            (
                ErrorCode::NotJson,
                r#"{"t":"$error","code":"not-json","m":"not json","retryable":false}"#,
            ),
            (
                ErrorCode::ReservedType,
                r#"{"t":"$error","code":"reserved-type","m":"reserved message type","retryable":false}"#,
            ),
            (
                ErrorCode::BadJoin,
                r#"{"t":"$error","code":"bad-join","m":"bad join","retryable":false}"#,
            ),
            (
                ErrorCode::NotJoined,
                r#"{"t":"$error","code":"not-joined","m":"join first","retryable":true}"#,
            ),
            (
                ErrorCode::PushNotJoined,
                r#"{"t":"$error","code":"push-not-joined","m":"only a joined phone may register","retryable":true}"#,
            ),
            (
                ErrorCode::BadPushToken,
                r#"{"t":"$error","code":"bad-push-token","m":"bad push token","retryable":false}"#,
            ),
            (
                ErrorCode::WakeNotJoined,
                r#"{"t":"$error","code":"wake-not-joined","m":"only a joined host may wake","retryable":true}"#,
            ),
            (
                ErrorCode::BadWakeKind,
                r#"{"t":"$error","code":"bad-wake-kind","m":"bad wake kind","retryable":false}"#,
            ),
        ];
        for (code, expected) in cases {
            assert_eq!(out::error(code), expected);
        }
        assert_eq!(out::JOINED, r#"{"t":"$joined"}"#);
        assert_eq!(out::PONG, r#"{"t":"$pong"}"#);
        assert_eq!(out::PUSH_DISABLED, r#"{"t":"$push","enabled":false}"#);
        assert_eq!(out::peer(true), r#"{"t":"$peer","online":true}"#);
        assert_eq!(out::peer(false), r#"{"t":"$peer","online":false}"#);
    }

    #[test]
    fn pair_and_token_rules() {
        assert!(valid_pair("0123456789abcdef"));
        assert!(!valid_pair("0123456789ABCDEF"));
        assert!(!valid_pair("0123456789abcde"));
        assert!(!valid_pair("0123456789abcdef0"));
        assert!(!valid_pair("0123456789abcdeg"));
        assert!(!valid_pair("0123456789abcde\n"));
        assert!(!valid_pair(""));

        assert!(valid_push_token(&"a".repeat(64)));
        assert!(valid_push_token(&"A".repeat(200)));
        assert!(valid_push_token(&"0123456789abcdefABCDEF".repeat(5)));
        assert!(!valid_push_token(&"a".repeat(63)));
        assert!(!valid_push_token(&"a".repeat(201)));
        assert!(!valid_push_token(&format!("{}g", "a".repeat(63))));
        assert!(!valid_push_token(""));
    }

    #[test]
    fn roles() {
        assert_eq!(Role::parse("host"), Some(Role::Host));
        assert_eq!(Role::parse("phone"), Some(Role::Phone));
        assert_eq!(Role::parse("Host"), None);
        assert_eq!(Role::parse(""), None);
        assert_eq!(Role::Host.as_str(), "host");
        assert_eq!(Role::Phone.as_str(), "phone");
        assert_eq!(Role::Host.other(), Role::Phone);
        assert_eq!(Role::Phone.other(), Role::Host);
    }

    #[test]
    fn redaction_and_limit() {
        assert_eq!(redact("0123456789abcdef"), "0123...");
        assert_eq!(redact("ab"), "ab...");
        assert_eq!(MAX_MESSAGE_BYTES, 128 * 1024);
    }
}
