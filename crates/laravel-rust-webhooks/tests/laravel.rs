//! Full Laravel routing and middleware checks with a streamed request body.
#![allow(
    clippy::unwrap_used,
    reason = "invalid fixtures should fail their tests immediately"
)]
#![cfg(feature = "laravel")]

use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};
use std::time::{SystemTime, UNIX_EPOCH};
use std::{future, io};

use axum::body::{Body, Bytes};
use axum::http::{Request, StatusCode, header};
use futures_util::stream;
use http_body_util::{BodyExt as _, Limited};
use laravel::Application;
use laravel_rust_webhooks::{
    DEFAULT_MAX_BODY_BYTES, StandardWebhookVerifier, VerifiedWebhookId, VerifyWebhook,
};
use tower::ServiceExt as _;

const ID: &str = "msg_orders";
const BODY: &[u8] = b"{ \"test\": 1 }\n";
const KEY: &[u8] = b"synthetic-orders-endpoint-key";
const OTHER_KEY: &[u8] = b"synthetic-other-endpoint-key";
const PATH: &str = "/webhooks/orders";
const OTHER_PATH: &str = "/webhooks/other";

#[derive(Clone, Default)]
struct HandlerCalls(Arc<AtomicUsize>);

struct Receiver {
    router: axum::Router,
    calls: HandlerCalls,
}

impl Receiver {
    fn new(cap: usize) -> Self {
        let orders = StandardWebhookVerifier::from_raw_key(KEY).unwrap();
        let other = StandardWebhookVerifier::from_raw_key(OTHER_KEY).unwrap();
        let app = Application::configure()
            .for_testing(env!("CARGO_MANIFEST_DIR"))
            .with_routing(move |routing, _| {
                routing.routes(move |router| {
                    router
                        .post(PATH, receive)
                        .middleware(VerifyWebhook::new(orders).with_max_body_bytes(cap));
                    router
                        .post(OTHER_PATH, receive)
                        .middleware(VerifyWebhook::new(other).with_max_body_bytes(cap));
                });
            })
            .create();
        Self {
            router: app.into_router(),
            calls: HandlerCalls::default(),
        }
    }

    async fn send(&self, mut request: Request<Body>) -> (StatusCode, Bytes) {
        request.extensions_mut().insert(self.calls.clone());
        let response = self.router.clone().oneshot(request).await.unwrap();
        (
            response.status(),
            response.into_body().collect().await.unwrap().to_bytes(),
        )
    }

    async fn rejects(&self, request: Request<Body>, status: StatusCode) {
        let before = self.calls.0.load(Ordering::Relaxed);
        assert_eq!(self.send(request).await, (status, Bytes::new()));
        assert_eq!(self.calls.0.load(Ordering::Relaxed), before);
    }
}

async fn receive(request: laravel::http::Request) -> (StatusCode, Vec<u8>) {
    request
        .extension::<HandlerCalls>()
        .unwrap()
        .0
        .fetch_add(1, Ordering::Relaxed);
    assert_eq!(request.extension::<VerifiedWebhookId>().unwrap().as_str(), ID);
    (StatusCode::OK, request.content().unwrap().to_vec())
}

fn signed(path: &str, signing_key: &[u8], signed_bytes: &[u8], body: Body) -> Request<Body> {
    let time = i64::try_from(SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs()).unwrap();
    let verifier = StandardWebhookVerifier::from_raw_key(signing_key).unwrap();
    let signature = verifier.sign(ID, time, signed_bytes).unwrap();
    Request::post(path)
        .header("webhook-id", ID)
        .header("webhook-timestamp", time.to_string())
        .header("webhook-signature", signature)
        .body(body)
        .unwrap()
}

fn streamed(chunks: impl IntoIterator<Item = Result<Bytes, io::Error>, IntoIter: Send + 'static>) -> Body {
    Body::from_stream(stream::iter(chunks))
}

#[tokio::test]
async fn verifies_chunked_body_at_the_cap_and_restores_exact_bytes_to_the_handler() {
    let receiver = Receiver::new(BODY.len());
    let mut request = signed(
        PATH,
        KEY,
        BODY,
        streamed([
            Ok(Bytes::from_static(&BODY[..3])),
            Ok(Bytes::new()),
            Ok(Bytes::from_static(&BODY[3..8])),
            Ok(Bytes::from_static(&BODY[8..])),
        ]),
    );
    request
        .headers_mut()
        .insert(header::CONTENT_TYPE, "application/json".parse().unwrap());
    request
        .headers_mut()
        .insert(header::TRANSFER_ENCODING, "chunked".parse().unwrap());
    assert!(!request.headers().contains_key(header::CONTENT_LENGTH));

    assert_eq!(
        receiver.send(request).await,
        (StatusCode::OK, Bytes::from_static(BODY))
    );
    assert_eq!(receiver.calls.0.load(Ordering::Relaxed), 1);
}

#[tokio::test]
async fn rejects_one_byte_over_the_cap_even_with_a_valid_signature_and_no_declared_length() {
    let receiver = Receiver::new(BODY.len() - 1);
    let request = signed(
        PATH,
        KEY,
        BODY,
        streamed([
            Ok(Bytes::from_static(&BODY[..BODY.len() - 1])),
            Ok(Bytes::from_static(&BODY[BODY.len() - 1..])),
        ]),
    );
    assert!(!request.headers().contains_key(header::CONTENT_LENGTH));

    receiver.rejects(request, StatusCode::PAYLOAD_TOO_LARGE).await;
}

#[tokio::test]
async fn rejects_a_body_read_error_even_if_all_signed_bytes_arrived_first() {
    let receiver = Receiver::new(BODY.len());
    let request = signed(
        PATH,
        KEY,
        BODY,
        streamed([
            Ok(Bytes::from_static(BODY)),
            Err(io::Error::other("synthetic transport error")),
        ]),
    );
    receiver.rejects(request, StatusCode::BAD_REQUEST).await;
}

#[tokio::test]
async fn rejects_missing_duplicate_or_malformed_authentication_headers() {
    let receiver = Receiver::new(BODY.len());
    for name in ["webhook-id", "webhook-timestamp", "webhook-signature"] {
        let mut missing = signed(PATH, KEY, BODY, Body::from(BODY));
        missing.headers_mut().remove(name);
        receiver.rejects(missing, StatusCode::UNAUTHORIZED).await;

        let mut duplicate = signed(PATH, KEY, BODY, Body::from(BODY));
        let identical = duplicate.headers().get(name).unwrap().clone();
        duplicate.headers_mut().append(name, identical);
        receiver.rejects(duplicate, StatusCode::UNAUTHORIZED).await;

        let mut malformed = signed(PATH, KEY, BODY, Body::from(BODY));
        malformed
            .headers_mut()
            .insert(name, header::HeaderValue::from_bytes(b"\xff").unwrap());
        receiver.rejects(malformed, StatusCode::UNAUTHORIZED).await;
    }
}

#[tokio::test]
async fn rejects_tampered_bodies_and_keys_from_other_endpoints() {
    let receiver = Receiver::new(BODY.len());
    receiver
        .rejects(
            signed(PATH, KEY, BODY, Body::from("changed")),
            StatusCode::UNAUTHORIZED,
        )
        .await;
    receiver
        .rejects(
            signed(OTHER_PATH, KEY, BODY, Body::from(BODY)),
            StatusCode::UNAUTHORIZED,
        )
        .await;
    receiver
        .rejects(
            signed(PATH, OTHER_KEY, BODY, Body::from(BODY)),
            StatusCode::UNAUTHORIZED,
        )
        .await;
    assert_eq!(
        receiver
            .send(signed(OTHER_PATH, OTHER_KEY, BODY, Body::from(BODY)))
            .await,
        (StatusCode::OK, Bytes::from_static(BODY))
    );
}

#[tokio::test]
async fn zero_cap_accepts_empty_body_and_rejects_nonempty_body() {
    let receiver = Receiver::new(0);
    assert_eq!(
        receiver.send(signed(PATH, KEY, b"", Body::empty())).await,
        (StatusCode::OK, Bytes::new())
    );
    receiver
        .rejects(
            signed(PATH, KEY, b"x", Body::from("x")),
            StatusCode::PAYLOAD_TOO_LARGE,
        )
        .await;
}

#[tokio::test]
async fn rejects_an_upstream_body_limit_error_as_oversize() {
    let receiver = Receiver::new(BODY.len());
    let body = Body::new(Limited::new(Body::from(BODY), BODY.len() - 1));
    receiver
        .rejects(signed(PATH, KEY, BODY, body), StatusCode::PAYLOAD_TOO_LARGE)
        .await;
}

#[tokio::test]
async fn rejects_trailers_after_a_valid_body() {
    let receiver = Receiver::new(BODY.len());
    let mut trailers = axum::http::HeaderMap::new();
    trailers.insert("webhook-id", "msg_trailer".parse().unwrap());
    let body = Body::new(Body::from(BODY).with_trailers(future::ready(Some(Ok(trailers)))));
    receiver
        .rejects(signed(PATH, KEY, BODY, body), StatusCode::BAD_REQUEST)
        .await;
}

#[tokio::test]
async fn rejects_empty_multipart_even_with_a_valid_empty_body_signature() {
    let receiver = Receiver::new(BODY.len());
    let mut request = signed(PATH, KEY, b"", Body::empty());
    request.headers_mut().insert(
        header::CONTENT_TYPE,
        "Multipart/Form-Data; boundary=synth".parse().unwrap(),
    );
    receiver.rejects(request, StatusCode::BAD_REQUEST).await;
}

#[tokio::test]
async fn default_constructor_enforces_one_mib_cap_inclusively() {
    let verifier = StandardWebhookVerifier::from_raw_key(KEY).unwrap();
    let app = Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_routing(move |routing, _| {
            routing.routes(move |router| {
                router
                    .post(PATH, receive)
                    .middleware(VerifyWebhook::new(verifier));
            });
        })
        .create();
    let receiver = Receiver {
        router: app.into_router(),
        calls: HandlerCalls::default(),
    };

    let at_cap = vec![b'a'; DEFAULT_MAX_BODY_BYTES];
    let (status, echoed) = receiver
        .send(signed(PATH, KEY, &at_cap, Body::from(at_cap.clone())))
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(echoed.len(), DEFAULT_MAX_BODY_BYTES);
    assert_eq!(receiver.calls.0.load(Ordering::Relaxed), 1);

    let over_cap = vec![b'b'; DEFAULT_MAX_BODY_BYTES + 1];
    receiver
        .rejects(
            signed(PATH, KEY, &over_cap, Body::from(over_cap.clone())),
            StatusCode::PAYLOAD_TOO_LARGE,
        )
        .await;
}

#[tokio::test]
async fn default_global_stack_passes_json_untouched_and_spoofs_form_post_before_route_middleware() {
    let receiver = Receiver::new(1024);

    let json_body = br#"{"_method":"DELETE","event":"order.created"}"#;
    let mut json_request = signed(PATH, KEY, json_body, Body::from(json_body.as_slice()));
    json_request
        .headers_mut()
        .insert(header::CONTENT_TYPE, "application/json".parse().unwrap());
    assert_eq!(
        receiver.send(json_request).await,
        (StatusCode::OK, Bytes::from_static(json_body))
    );
    assert_eq!(receiver.calls.0.load(Ordering::Relaxed), 1);

    // Under Laravel 0.5's default global SpoofMethods middleware, a form-encoded POST
    // carrying `_method=DELETE` is read and rewritten before route middleware runs.
    let form_body = b"_method=DELETE&event=order.created";
    let mut form_request = signed(PATH, KEY, form_body, Body::from(form_body.as_slice()));
    form_request.headers_mut().insert(
        header::CONTENT_TYPE,
        "application/x-www-form-urlencoded".parse().unwrap(),
    );
    form_request.headers_mut().insert(
        header::CONTENT_LENGTH,
        form_body.len().to_string().parse().unwrap(),
    );
    let (status, _) = receiver.send(form_request).await;
    assert_eq!(status, StatusCode::METHOD_NOT_ALLOWED);
    assert_eq!(receiver.calls.0.load(Ordering::Relaxed), 1);
}
