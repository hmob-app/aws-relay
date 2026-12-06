//! The relay Lambda function, on the WebSocket API's `$connect`, `$disconnect`
//! and `$default` routes.
//!
//! It never returns an error: API Gateway would answer one with its own
//! `{"message": "Internal server error"}` frame to the client. A `$connect`
//! answered 403 is refused; every other route answers 200. It logs route
//! outcomes by code, never the event, a header or a frame.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aws_config::BehaviorVersion;
use aws_lambda_events::apigw::{
    ApiGatewayProxyResponse as Response, ApiGatewayWebsocketProxyRequest as Request,
};
use hmob_relay::apigw::{management_client, ApiSender};
use hmob_relay::dynamo::DynamoStore;
use hmob_relay::relay::Relay;
use hmob_relay::store::Clock;
use lambda_runtime::{service_fn, Error, LambdaEvent};
use serde_json::{json, Value};

/// Wall-clock time and tokio's timer.
struct SystemClock;

impl Clock for SystemClock {
    fn now_ms(&self) -> i64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_millis() as i64)
    }

    async fn sleep_ms(&self, ms: u64) {
        tokio::time::sleep(Duration::from_millis(ms)).await;
    }
}

type AwsRelay = Relay<DynamoStore, ApiSender, SystemClock>;

// One relay per instance, kept for its lifetime; lambda_runtime runs one
// invocation at a time on it, but the relay must still be shareable.
const _: () = {
    const fn shareable<T: Send + Sync>() {}
    shareable::<AwsRelay>()
};

const OK: i64 = 200;
const REFUSED: i64 = 403;

/// What an event asks of the relay.
#[derive(Debug, PartialEq, Eq)]
enum Route<'a> {
    Connect {
        conn: &'a str,
        at: i64,
        gen: &'a str,
    },
    Disconnect {
        conn: &'a str,
    },
    Message {
        conn: &'a str,
        body: &'a str,
    },
    /// Answered 403 without asking the relay, for the logged reason.
    Refuse(&'static str),
    /// Answered 200 without asking the relay, for the logged reason.
    Ignore(&'static str),
}

fn route(event: &Request) -> Route<'_> {
    let ctx = &event.request_context;
    let Some(conn) = ctx.connection_id.as_deref().filter(|id| !id.is_empty()) else {
        return Route::Refuse("no connection id");
    };
    match ctx.route_key.as_deref() {
        Some("$connect") => {
            if ctx.connected_at <= 0 {
                return Route::Refuse("connect refused: no connect time");
            }
            match ctx.authorizer.fields.get("gen").and_then(Value::as_str) {
                Some(gen) => Route::Connect {
                    conn,
                    at: ctx.connected_at,
                    gen,
                },
                None => Route::Refuse("connect refused: no authorizer gen"),
            }
        }
        Some("$disconnect") => Route::Disconnect { conn },
        Some("$default") => Route::Message {
            conn,
            body: event.body.as_deref().unwrap_or(""),
        },
        _ => Route::Ignore("unknown route"),
    }
}

async fn handle(relay: &AwsRelay, event: Value) -> i64 {
    // Parsed here rather than by the runtime, so a malformed event is
    // answered too, not turned into an error.
    let Ok(event) = serde_json::from_value::<Request>(event) else {
        log("bad event");
        return REFUSED;
    };
    match route(&event) {
        Route::Connect { conn, at, gen } => {
            if relay.on_connect(conn, at, Some(gen)).await {
                OK
            } else {
                REFUSED
            }
        }
        Route::Disconnect { conn } => {
            relay.on_disconnect(conn).await;
            OK
        }
        Route::Message { conn, body } => {
            relay.on_message(conn, body).await;
            OK
        }
        Route::Refuse(reason) => {
            log(reason);
            REFUSED
        }
        Route::Ignore(reason) => {
            log(reason);
            OK
        }
    }
}

fn log(msg: &str) {
    println!("{}", json!({"level": "WARN", "msg": msg}));
}

fn env(name: &str) -> Result<String, Error> {
    match std::env::var(name) {
        Ok(value) if !value.is_empty() => Ok(value),
        _ => Err(format!("{name} is not set").into()),
    }
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Error> {
    // A missing setting stops the function from starting, which API Gateway
    // reports as a failed connect.
    let table = env("TABLE")?;
    let endpoint = env("MGMT_ENDPOINT")?;
    let gen = env("GEN")?;

    let sdk = aws_config::load_defaults(BehaviorVersion::latest()).await;
    let store = DynamoStore::new(aws_sdk_dynamodb::Client::new(&sdk), table);
    let sender = ApiSender::new(management_client(&sdk, &endpoint));
    let relay: &'static AwsRelay = Box::leak(Box::new(Relay::new(store, sender, SystemClock, gen)));

    lambda_runtime::run(service_fn(move |event: LambdaEvent<Value>| async move {
        let mut response = Response::default();
        response.status_code = handle(relay, event.payload).await;
        Ok::<_, Error>(response)
    }))
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    // The shape API Gateway sends a WebSocket API's integration, with the
    // authorizer's context (and the fields API Gateway adds) under `authorizer`.
    fn event(route_key: &str, connected_at: i64, authorizer: Value, body: Option<&str>) -> Request {
        let mut event = json!({
            "requestContext": {
                "routeKey": route_key,
                "eventType": "MESSAGE",
                "messageId": "msg-id",
                "extendedRequestId": "ext-id",
                "requestTime": "06/Dec/2026:00:00:00 +0000",
                "messageDirection": "IN",
                "stage": "$default",
                "connectedAt": connected_at,
                "requestTimeEpoch": 1796515200100_i64,
                "identity": {"sourceIp": "192.0.2.1"},
                "requestId": "request-id",
                "domainName": "api.example.com",
                "connectionId": "conn-A=",
                "apiId": "api",
                "authorizer": authorizer
            },
            "isBase64Encoded": false
        });
        if let Some(body) = body {
            event["body"] = json!(body);
        }
        serde_json::from_value(event).expect("a WebSocket proxy event")
    }

    fn context() -> Value {
        json!({"gen": "0123456789abcdef", "principalId": "hmob-relay", "integrationLatency": 3})
    }

    #[test]
    fn connect_takes_the_connect_time_and_the_authorizer_gen() {
        let event = event("$connect", 1796515200000, context(), None);
        assert_eq!(
            route(&event),
            Route::Connect {
                conn: "conn-A=",
                at: 1796515200000,
                gen: "0123456789abcdef"
            }
        );
    }

    #[test]
    fn connect_without_gen_or_connect_time_is_refused() {
        let no_gen = event("$connect", 1796515200000, json!({"principalId": "x"}), None);
        assert!(matches!(route(&no_gen), Route::Refuse(_)));
        let no_context = event("$connect", 1796515200000, Value::Null, None);
        assert!(matches!(route(&no_context), Route::Refuse(_)));
        let numeric_gen = event("$connect", 1796515200000, json!({"gen": 7}), None);
        assert!(matches!(route(&numeric_gen), Route::Refuse(_)));
        let no_time = event("$connect", 0, context(), None);
        assert!(matches!(route(&no_time), Route::Refuse(_)));
    }

    #[test]
    fn other_routes() {
        let frame = event(
            "$default",
            1796515200000,
            context(),
            Some(r#"{"t":"ping"}"#),
        );
        assert_eq!(
            route(&frame),
            Route::Message {
                conn: "conn-A=",
                body: r#"{"t":"ping"}"#
            }
        );
        let empty = event("$default", 1796515200000, context(), None);
        assert_eq!(
            route(&empty),
            Route::Message {
                conn: "conn-A=",
                body: ""
            }
        );
        let gone = event("$disconnect", 1796515200000, context(), None);
        assert_eq!(route(&gone), Route::Disconnect { conn: "conn-A=" });
        let other = event("custom", 1796515200000, context(), None);
        assert!(matches!(route(&other), Route::Ignore(_)));
    }

    #[test]
    fn an_event_without_a_connection_id_is_refused() {
        let mut event = event("$default", 1796515200000, context(), Some("x"));
        event.request_context.connection_id = None;
        assert!(matches!(route(&event), Route::Refuse(_)));
    }
}
