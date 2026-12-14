#![no_main]

use std::time::{SystemTime, UNIX_EPOCH};

use axum::body::Body;
use axum::http::{HeaderValue, Request, StatusCode};
use laravel::Application;
use laravel_rust_webhooks::{StandardWebhookVerifier, VerifiedWebhookId, VerifyWebhook};
use libfuzzer_sys::fuzz_target;
use tokio::runtime::{Builder, Runtime};
use tower::ServiceExt as _;

const KEY: &[u8] = b"synthetic-key-for-examples";
const ID: &str = "msg_example";
const CAP: usize = 64;

thread_local! {
    static RECEIVER: (Runtime, axum::Router) = {
        let verifier = StandardWebhookVerifier::from_raw_key(KEY).unwrap();
        let receiver = Application::configure()
            .for_testing(env!("CARGO_MANIFEST_DIR"))
            .with_routing(move |routing, _| {
                routing.routes(move |router| {
                    router.post("/receive", receive).middleware(VerifyWebhook::new(verifier).with_max_body_bytes(CAP));
                });
            })
            .create()
            .into_router();
        (Builder::new_current_thread().enable_all().build().unwrap(), receiver)
    };
}

async fn receive(request: laravel::http::Request) -> StatusCode {
    assert!(request.extension::<VerifiedWebhookId>().is_some());
    if let Some(content) = request.content() {
        assert!(content.len() <= CAP);
    }
    StatusCode::NO_CONTENT
}

fuzz_target!(|input: &[u8]| {
    let Some((&layout, input)) = input.split_first() else {
        return;
    };
    let mut fields = input.splitn(3, |&byte| byte == 0);
    let value = fields.next().unwrap_or_default();
    let media_type = fields.next().unwrap_or_default();
    let body = fields.next().unwrap_or_default();

    let verifier = StandardWebhookVerifier::from_raw_key(KEY).unwrap();
    let now = i64::try_from(SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs()).unwrap();
    let timestamp = now.to_string();
    let signature = verifier.sign(ID, now, body).unwrap();
    let mut request = Request::post("/receive").body(Body::from(body.to_vec())).unwrap();
    if let Ok(media_type) = HeaderValue::from_bytes(media_type) {
        request.headers_mut().insert("content-type", media_type);
    }
    let headers = [
        ("webhook-id", ID),
        ("webhook-timestamp", &timestamp),
        ("webhook-signature", &signature),
    ];
    for (index, (name, valid)) in headers.into_iter().enumerate() {
        let mode = (layout >> (index * 2)) & 3;
        if matches!(mode, 0 | 2) {
            request
                .headers_mut()
                .append(name, HeaderValue::from_str(valid).unwrap());
        }
        if matches!(mode, 1 | 2)
            && let Ok(value) = HeaderValue::from_bytes(value)
        {
            request.headers_mut().append(name, value);
        }
    }

    RECEIVER.with(|(runtime, router)| {
        let response = runtime.block_on(router.clone().oneshot(request)).unwrap();
        if body.len() > CAP {
            assert_ne!(response.status(), StatusCode::NO_CONTENT);
        }
    });
});
