//! The `$connect` authorizer of the relay's WebSocket API.
//!
//! API Gateway invokes it once per connect with the request's headers. It
//! answers with an IAM policy: Allow on the connect's own method ARN, or Deny.
//! It never logs the event or any header, only that a connect was denied.

use aws_lambda_events::apigw::{
    ApiGatewayCustomAuthorizerPolicy, ApiGatewayCustomAuthorizerRequestTypeRequest as Request,
    ApiGatewayCustomAuthorizerResponse as Response,
};
use aws_lambda_events::iam::{IamPolicyEffect, IamPolicyStatement};
use hmob_relay::auth::{authorize, AuthConfig};
use lambda_runtime::{service_fn, Error, LambdaEvent};
use serde_json::{json, Value};

/// Who the connection is, as far as API Gateway's logs and the relay care: the
/// relay has one credential, so every admitted client is the same principal.
const PRINCIPAL: &str = "hmob-relay";

fn respond(event: &Request, cfg: &AuthConfig) -> Response {
    let arn = event.method_arn.as_deref().filter(|arn| !arn.is_empty());
    let headers = event
        .headers
        .iter()
        .filter_map(|(name, value)| Some((name.as_str(), value.to_str().ok()?)));
    // Without an ARN there is nothing to scope an Allow to, so even a client
    // that presents the credential is denied.
    let gen = arn.and_then(|_| authorize(headers, cfg));

    match (arn, gen) {
        (Some(arn), Some(gen)) => response(IamPolicyEffect::Allow, arn, json!({ "gen": gen })),
        _ => {
            println!("{}", json!({"level": "WARN", "msg": "connect denied"}));
            response(IamPolicyEffect::Deny, arn.unwrap_or("*"), json!({}))
        }
    }
}

// The AWS event types are non_exhaustive, so they are built from Default.
fn response(effect: IamPolicyEffect, resource: &str, context: Value) -> Response {
    let mut statement = IamPolicyStatement::default();
    statement.action = vec!["execute-api:Invoke".to_string()];
    statement.effect = effect;
    statement.resource = vec![resource.to_string()];

    let mut policy = ApiGatewayCustomAuthorizerPolicy::default();
    policy.version = Some("2012-10-17".to_string());
    policy.statement = vec![statement];

    let mut response = Response::default();
    response.principal_id = Some(PRINCIPAL.to_string());
    response.policy_document = policy;
    response.context = context;
    response
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Error> {
    // Loaded once. A missing or malformed digest stops the function from
    // starting, which API Gateway reports as a failed (denied) connect.
    let cfg = AuthConfig::from_env()?;
    let cfg = &cfg;
    lambda_runtime::run(service_fn(move |event: LambdaEvent<Request>| async move {
        Ok::<_, Error>(respond(&event.payload, cfg))
    }))
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use hmob_relay::auth::{digest, gen_of};
    use serde_json::{json, Value};

    const ARN: &str = "arn:aws:execute-api:region:account:api/stage/$connect";
    const BEARER: &str = "Bearer right-credential";
    const ORIGIN: &str = "origin-a";

    fn config() -> AuthConfig {
        let token_digest = digest(BEARER.as_bytes());
        AuthConfig {
            token_digest,
            origin_digests: vec![digest(ORIGIN.as_bytes())],
            gen: gen_of(&token_digest),
        }
    }

    // The shape API Gateway sends a WebSocket API's `$connect` REQUEST authorizer.
    fn connect_event(headers: Value, method_arn: Option<&str>) -> Request {
        let mut event = json!({
            "type": "REQUEST",
            "headers": headers,
            "multiValueHeaders": {"Sec-WebSocket-Version": ["13"]},
            "queryStringParameters": null,
            "multiValueQueryStringParameters": null,
            "stageVariables": null,
            "requestContext": {
                "routeKey": "$connect",
                "eventType": "CONNECT",
                "extendedRequestId": "ext-id",
                "requestTime": "06/Dec/2026:00:00:00 +0000",
                "messageDirection": "IN",
                "stage": "stage",
                "connectedAt": 1796515200000_i64,
                "requestTimeEpoch": 1796515200000_i64,
                "identity": {"sourceIp": "192.0.2.1", "userAgent": "test"},
                "requestId": "request-id",
                "domainName": "api.example.com",
                "connectionId": "conn-id",
                "apiId": "api"
            }
        });
        if let Some(arn) = method_arn {
            event["methodArn"] = json!(arn);
        }
        serde_json::from_value(event).expect("a WebSocket authorizer event")
    }

    fn good_headers() -> Value {
        json!({
            "Host": "api.example.com",
            "authorization": BEARER,
            "X-Hmob-Origin": ORIGIN,
            "Sec-WebSocket-Version": "13"
        })
    }

    fn respond_json(event: &Request) -> Value {
        serde_json::to_value(respond(event, &config())).expect("serializes")
    }

    #[test]
    fn allows_with_policy_on_the_connect_arn_and_gen_in_context() {
        let out = respond_json(&connect_event(good_headers(), Some(ARN)));
        assert_eq!(out["principalId"], "hmob-relay");
        assert_eq!(out["policyDocument"]["Version"], "2012-10-17");
        let statements = out["policyDocument"]["Statement"].as_array().unwrap();
        assert_eq!(statements.len(), 1);
        assert_eq!(statements[0]["Effect"], "Allow");
        assert_eq!(statements[0]["Action"], json!(["execute-api:Invoke"]));
        assert_eq!(statements[0]["Resource"], json!([ARN]));
        assert_eq!(out["context"], json!({"gen": config().gen}));
    }

    #[test]
    fn denies_on_the_connect_arn_without_context() {
        let headers = json!({"authorization": "Bearer wrong", "x-hmob-origin": ORIGIN});
        let out = respond_json(&connect_event(headers, Some(ARN)));
        assert_eq!(out["principalId"], "hmob-relay");
        let statements = out["policyDocument"]["Statement"].as_array().unwrap();
        assert_eq!(statements.len(), 1);
        assert_eq!(statements[0]["Effect"], "Deny");
        assert_eq!(statements[0]["Action"], json!(["execute-api:Invoke"]));
        assert_eq!(statements[0]["Resource"], json!([ARN]));
        assert_eq!(out["context"], json!({}));
    }

    #[test]
    fn denies_when_a_header_is_missing() {
        for headers in [
            json!({"authorization": BEARER}),
            json!({"x-hmob-origin": ORIGIN}),
            json!({}),
        ] {
            let out = respond_json(&connect_event(headers, Some(ARN)));
            assert_eq!(out["policyDocument"]["Statement"][0]["Effect"], "Deny");
        }
    }

    #[test]
    fn denies_on_every_resource_without_a_method_arn_even_with_good_credentials() {
        for event in [
            connect_event(good_headers(), None),
            connect_event(good_headers(), Some("")),
        ] {
            let out = respond_json(&event);
            let statement = &out["policyDocument"]["Statement"][0];
            assert_eq!(statement["Effect"], "Deny");
            assert_eq!(statement["Resource"], json!(["*"]));
            assert_eq!(out["context"], json!({}));
        }
    }

    #[test]
    fn denies_a_header_value_that_is_not_text() {
        let mut event = connect_event(good_headers(), Some(ARN));
        event.headers.insert(
            "authorization",
            http::HeaderValue::from_bytes(b"Bearer \xff").unwrap(),
        );
        let out = respond_json(&event);
        assert_eq!(out["policyDocument"]["Statement"][0]["Effect"], "Deny");
    }
}
