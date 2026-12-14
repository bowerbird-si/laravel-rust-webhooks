use std::error::Error;
use std::time::{SystemTime, UNIX_EPOCH};

use http_body_util::{BodyExt as _, LengthLimitError};
use laravel::http::{HeaderMap, Middleware, Next, Request, Response, StatusCode, header};

use crate::StandardWebhookVerifier;

/// Default maximum webhook body size, in bytes.
///
/// ```
/// use laravel_rust_webhooks::DEFAULT_MAX_BODY_BYTES;
/// assert_eq!(DEFAULT_MAX_BODY_BYTES, 1024 * 1024);
/// ```
pub const DEFAULT_MAX_BODY_BYTES: usize = 1024 * 1024;

/// The authenticated message ID made available by [`VerifyWebhook`].
///
/// ```
/// use laravel::http::Request;
/// use laravel_rust_webhooks::VerifiedWebhookId;
///
/// async fn receive(request: Request) {
///     if let Some(id) = request.extension::<VerifiedWebhookId>() {
///         // Use id.as_str() as the key in the application's idempotency store.
///         assert!(!id.as_str().is_empty());
///     }
/// }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedWebhookId(String);

impl VerifiedWebhookId {
    /// Borrow the authenticated ID.
    ///
    /// ```
    /// # use laravel::http::Request;
    /// # use laravel_rust_webhooks::VerifiedWebhookId;
    /// fn message_id(request: &Request) -> Option<&str> {
    ///     request.extension::<VerifiedWebhookId>().map(VerifiedWebhookId::as_str)
    /// }
    /// ```
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Authenticates a Laravel route using the key configured for that endpoint.
///
/// Register it on routes receiving JSON or other non-form webhook payloads, before any
/// route middleware that consumes the body. Under Laravel 0.3's default global middleware
/// stack, `SpoofMethods` inspects `POST` requests with `application/x-www-form-urlencoded`
/// or `multipart/form-data` bodies before route middleware runs, and route-level exclusions
/// leave the global stack in place. Applications that must accept form-encoded signed
/// deliveries should remove `SpoofMethods` globally in `Application::configure().with_middleware(...)`
/// with `middleware.remove::<laravel::http::middleware::SpoofMethods>()`.
///
/// The initial headers must contain exactly one value for each of `webhook-id`,
/// `webhook-timestamp` and `webhook-signature`. The signature list belongs in a single
/// header. On success, the downstream request receives the original body bytes and a
/// [`VerifiedWebhookId`] extension. Requests with trailers or an empty multipart stream
/// are rejected as unreadable bodies.
///
/// ```
/// use laravel::routing::Router;
/// use laravel_rust_webhooks::{StandardWebhookVerifier, VerifyWebhook};
///
/// fn routes(router: &mut Router, verifier: StandardWebhookVerifier) {
///     router
///         .post("/webhooks/orders", || async { "received" })
///         .middleware(VerifyWebhook::new(verifier));
/// }
/// ```
#[derive(Debug, Clone)]
pub struct VerifyWebhook {
    verifier: StandardWebhookVerifier,
    max_body_bytes: usize,
}

impl VerifyWebhook {
    /// Bind the middleware to an endpoint verifier and use [`DEFAULT_MAX_BODY_BYTES`].
    ///
    /// ```
    /// # use laravel_rust_webhooks::{StandardWebhookVerifier, VerifyWebhook};
    /// let verifier = StandardWebhookVerifier::from_raw_key(b"synthetic-key-for-examples")?;
    /// let middleware = VerifyWebhook::new(verifier);
    /// # Ok::<(), laravel_rust_webhooks::WebhookError>(())
    /// ```
    pub const fn new(verifier: StandardWebhookVerifier) -> Self {
        Self {
            verifier,
            max_body_bytes: DEFAULT_MAX_BODY_BYTES,
        }
    }

    /// Override the inclusive byte cap. A zero cap permits only an empty body.
    ///
    /// ```
    /// # use laravel_rust_webhooks::{StandardWebhookVerifier, VerifyWebhook};
    /// # let verifier = StandardWebhookVerifier::from_raw_key(b"synthetic-key-for-examples")?;
    /// let middleware = VerifyWebhook::new(verifier).with_max_body_bytes(64 * 1024);
    /// # Ok::<(), laravel_rust_webhooks::WebhookError>(())
    /// ```
    #[must_use]
    pub const fn with_max_body_bytes(mut self, bytes: usize) -> Self {
        self.max_body_bytes = bytes;
        self
    }

    async fn authenticate(&self, request: Request) -> Result<Request, StatusCode> {
        self.authenticate_with_clock(request, SystemTime::now).await
    }

    async fn authenticate_with_clock(
        &self,
        request: Request,
        now: impl FnOnce() -> SystemTime,
    ) -> Result<Request, StatusCode> {
        let mut request = request.into_http();
        let mut body = std::mem::take(request.body_mut());
        let id = single_header(request.headers(), "webhook-id")?;
        let timestamp = single_header(request.headers(), "webhook-timestamp")?;
        let signatures = single_header(request.headers(), "webhook-signature")?;

        let mut payload = Vec::new();
        while let Some(frame) = body.frame().await {
            let frame = frame.map_err(|error| body_error_status(&error))?;
            let bytes = frame.into_data().map_err(|_| StatusCode::BAD_REQUEST)?;
            if bytes.len() > self.max_body_bytes - payload.len() {
                return Err(StatusCode::PAYLOAD_TOO_LARGE);
            }
            payload.extend_from_slice(&bytes);
        }

        // Laravel cannot replay a multipart body that an earlier middleware has parsed.
        if payload.is_empty() && is_multipart(request.headers()) {
            return Err(StatusCode::BAD_REQUEST);
        }

        let now = unix_timestamp_secs(now())?;
        self.verifier
            .verify(id, timestamp, signatures, &payload, now)
            .map_err(|_| StatusCode::UNAUTHORIZED)?;
        let id = VerifiedWebhookId(id.to_owned());
        request.extensions_mut().insert(id);
        *request.body_mut() = payload.into();
        Ok(Request::from_http(request))
    }
}

impl Middleware for VerifyWebhook {
    async fn handle(&self, request: Request, next: Next) -> laravel::Result<Response> {
        match self.authenticate(request).await {
            Ok(request) => Ok(next.run(request).await),
            Err(status) => Ok(Response::new(status)),
        }
    }
}

fn single_header<'a>(headers: &'a HeaderMap, name: &str) -> Result<&'a str, StatusCode> {
    let mut values = headers.get_all(name).into_iter();
    let value = values.next().ok_or(StatusCode::UNAUTHORIZED)?;
    if values.next().is_some() {
        return Err(StatusCode::UNAUTHORIZED);
    }
    value.to_str().map_err(|_| StatusCode::UNAUTHORIZED)
}

fn is_multipart(headers: &HeaderMap) -> bool {
    headers
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split(';').next())
        .is_some_and(|media_type| media_type.trim().eq_ignore_ascii_case("multipart/form-data"))
}

fn unix_timestamp_secs(now: SystemTime) -> Result<i64, StatusCode> {
    unix_timestamp_from_elapsed(now.duration_since(UNIX_EPOCH).ok().map(|d| d.as_secs()))
}

fn unix_timestamp_from_elapsed(elapsed_secs: Option<u64>) -> Result<i64, StatusCode> {
    elapsed_secs
        .and_then(|secs| i64::try_from(secs).ok())
        .ok_or(StatusCode::INTERNAL_SERVER_ERROR)
}

fn body_error_status(error: &(dyn Error + 'static)) -> StatusCode {
    let mut source = Some(error);
    while let Some(error) = source {
        if error.is::<LengthLimitError>() {
            return StatusCode::PAYLOAD_TOO_LARGE;
        }
        source = error.source();
    }
    StatusCode::BAD_REQUEST
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use axum::body::Body;
    use axum::http::Request as HttpRequest;

    use super::*;

    #[test]
    fn clock_conversion_fails_closed_with_500() {
        assert_eq!(unix_timestamp_secs(UNIX_EPOCH), Ok(0));
        assert_eq!(
            unix_timestamp_secs(UNIX_EPOCH - Duration::from_secs(1)),
            Err(StatusCode::INTERNAL_SERVER_ERROR)
        );
        assert_eq!(
            unix_timestamp_from_elapsed(Some(u64::MAX)),
            Err(StatusCode::INTERNAL_SERVER_ERROR)
        );
    }

    #[tokio::test]
    async fn authenticate_returns_500_when_system_clock_is_before_unix_epoch() {
        let verifier = StandardWebhookVerifier::from_raw_key(b"synthetic-clock-test-key").unwrap();
        let body = br#"{"event":"ping"}"#;
        let signature = verifier.sign("msg_clock", 0, body).unwrap();
        let http_request = HttpRequest::post("/webhooks/clock")
            .header("webhook-id", "msg_clock")
            .header("webhook-timestamp", "0")
            .header("webhook-signature", signature)
            .body(Body::from(body.as_slice()))
            .unwrap();
        let middleware = VerifyWebhook::new(verifier);
        let result = middleware
            .authenticate_with_clock(Request::from_http(http_request), || {
                UNIX_EPOCH - Duration::from_secs(1)
            })
            .await;
        assert_eq!(result.err(), Some(StatusCode::INTERNAL_SERVER_ERROR));
    }
}
