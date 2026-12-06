//! Sending to WebSocket connections through API Gateway's management API
//! (`PostToConnection`, `DeleteConnection`).

use aws_config::SdkConfig;
use aws_sdk_apigatewaymanagement::config::http::HttpResponse;
use aws_sdk_apigatewaymanagement::config::retry::RetryConfig;
use aws_sdk_apigatewaymanagement::error::{ProvideErrorMetadata, SdkError};
use aws_sdk_apigatewaymanagement::operation::post_to_connection::PostToConnectionError;
use aws_sdk_apigatewaymanagement::primitives::Blob;
use aws_sdk_apigatewaymanagement::Client;
use serde_json::json;

use crate::store::{Post, Sender};

/// A management API client for the API's stage URL (`https://<api>.execute-api.
/// <region>.amazonaws.com/<stage>`).
///
/// The SDK's own retries are off: the relay retries a throttled post once
/// after 20 ms and a failed close with its own backoff, and an SDK retry of a
/// post whose first attempt landed would deliver the frame twice, after a
/// backoff that can outlast the function's 5 s timeout.
pub fn management_client(sdk: &SdkConfig, endpoint: &str) -> Client {
    let conf = aws_sdk_apigatewaymanagement::config::Builder::from(sdk)
        .endpoint_url(endpoint)
        .retry_config(RetryConfig::disabled())
        .build();
    Client::from_conf(conf)
}

pub struct ApiSender {
    client: Client,
}

impl ApiSender {
    pub fn new(client: Client) -> Self {
        ApiSender { client }
    }
}

impl Sender for ApiSender {
    async fn post(&self, conn: &str, text: &str) -> Post {
        let result = self
            .client
            .post_to_connection()
            .connection_id(conn)
            .data(Blob::new(text.as_bytes()))
            .send()
            .await;
        match result {
            Ok(_) => Post::Delivered,
            Err(err) => logged("post", conn, &err, classify_post_error(&err)),
        }
    }

    async fn close(&self, conn: &str) -> Post {
        let result = self
            .client
            .delete_connection()
            .connection_id(conn)
            .send()
            .await;
        match result {
            Ok(_) => Post::Delivered,
            Err(err) => logged("close", conn, &err, classify(&err)),
        }
    }
}

pub fn classify_post_error(err: &SdkError<PostToConnectionError>) -> Post {
    classify(err)
}

/// Gone and throttled by error code or, for an error the SDK could not
/// parse, by HTTP status (410, 429). Anything else is a plain failure, not
/// evidence that the connection is gone.
fn classify<E: ProvideErrorMetadata>(err: &SdkError<E, HttpResponse>) -> Post {
    let status = err.raw_response().map(|raw| raw.status().as_u16());
    match (err.code(), status) {
        (Some("GoneException"), _) | (_, Some(410)) => Post::Gone,
        (Some("LimitExceededException" | "TooManyRequestsException"), _) | (_, Some(429)) => {
            Post::Throttled
        }
        _ => Post::Failed,
    }
}

/// Logs a plain failure (a gone or throttled connection is routine and the
/// relay handles it) with the connection id and the error code only.
fn logged<E: ProvideErrorMetadata>(
    op: &str,
    conn: &str,
    err: &SdkError<E, HttpResponse>,
    post: Post,
) -> Post {
    if post == Post::Failed {
        let code = err.code().unwrap_or(match err {
            SdkError::TimeoutError(_) => "timeout",
            SdkError::DispatchFailure(_) => "dispatch",
            _ => "unknown",
        });
        let line = json!({"level": "WARN", "msg": "management call failed", "op": op, "conn": conn, "code": code});
        println!("{line}");
    }
    post
}

#[cfg(test)]
mod tests {
    use super::*;
    use aws_sdk_apigatewaymanagement::error::ErrorMetadata;
    use aws_sdk_apigatewaymanagement::types::error::{
        ForbiddenException, GoneException, LimitExceededException, PayloadTooLargeException,
    };
    use aws_smithy_runtime_api::client::result::ConnectorError;
    use aws_smithy_runtime_api::http::StatusCode;
    use aws_smithy_types::body::SdkBody;

    fn service(err: PostToConnectionError, status: u16) -> SdkError<PostToConnectionError> {
        let raw = HttpResponse::new(StatusCode::try_from(status).unwrap(), SdkBody::empty());
        SdkError::service_error(err, raw)
    }

    fn code(code: &str) -> ErrorMetadata {
        ErrorMetadata::builder().code(code).build()
    }

    fn unmodeled(name: &str, status: u16) -> SdkError<PostToConnectionError> {
        service(PostToConnectionError::generic(code(name)), status)
    }

    #[test]
    fn gone_maps_to_gone() {
        let gone = PostToConnectionError::GoneException(GoneException::builder().build());
        assert_eq!(classify_post_error(&service(gone, 410)), Post::Gone);
        // The error code alone decides it, whatever the status says.
        let gone = PostToConnectionError::GoneException(
            GoneException::builder().meta(code("GoneException")).build(),
        );
        assert_eq!(classify_post_error(&service(gone, 400)), Post::Gone);
        // A 410 whose body named no error is still the connection gone.
        assert_eq!(classify_post_error(&unmodeled("", 410)), Post::Gone);
    }

    #[test]
    fn throttle_maps_to_throttled() {
        let limit = PostToConnectionError::LimitExceededException(
            LimitExceededException::builder().build(),
        );
        assert_eq!(classify_post_error(&service(limit, 429)), Post::Throttled);
        // The error code alone decides it, whatever the status says.
        let limit = PostToConnectionError::LimitExceededException(
            LimitExceededException::builder()
                .meta(code("LimitExceededException"))
                .build(),
        );
        assert_eq!(classify_post_error(&service(limit, 400)), Post::Throttled);
        assert_eq!(
            classify_post_error(&unmodeled("TooManyRequestsException", 400)),
            Post::Throttled
        );
        assert_eq!(
            classify_post_error(&unmodeled("TooManyRequestsException", 429)),
            Post::Throttled
        );
        assert_eq!(classify_post_error(&unmodeled("", 429)), Post::Throttled);
    }

    #[test]
    fn other_errors_map_to_failed() {
        let forbidden =
            PostToConnectionError::ForbiddenException(ForbiddenException::builder().build());
        assert_eq!(classify_post_error(&service(forbidden, 403)), Post::Failed);
        let too_large = PostToConnectionError::PayloadTooLargeException(
            PayloadTooLargeException::builder().build(),
        );
        assert_eq!(classify_post_error(&service(too_large, 413)), Post::Failed);
        assert_eq!(
            classify_post_error(&unmodeled("InternalServerError", 500)),
            Post::Failed
        );
        let io = ConnectorError::io("connection reset".into());
        assert_eq!(
            classify_post_error(&SdkError::dispatch_failure(io)),
            Post::Failed
        );
        assert_eq!(
            classify_post_error(&SdkError::timeout_error("deadline")),
            Post::Failed
        );
    }
}
