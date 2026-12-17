# Getting started

Install the crate, verify a signed body, and configure a Laravel for Rust route to authenticate deliveries before your handler receives them.

## Install

Use Rust 1.99 or later with Laravel for Rust 0.4.

```shellscript
cargo add laravel-rust-webhooks
```

The default `laravel` feature supplies route middleware. To use the signing and verification API without the framework, install with `--no-default-features`.

## Verify a delivery

The [quick-start example](../crates/laravel-rust-webhooks/examples/quickstart.rs) signs a body with a synthetic key and verifies its signature. Configure `StandardWebhookVerifier::from_serialized_secret` with the provider's `whsec_` secret in your application. Use `from_raw_key` for explicitly configured raw bytes. Supply the original timestamp header, body bytes, and the current Unix time in seconds to `verify`.

## Protect a Laravel route

See the [Laravel route example](../crates/laravel-rust-webhooks/examples/laravel.rs) for a complete setup. In your routing configuration, attach `VerifyWebhook::new(verifier)` to webhook routes receiving JSON or other non-form payloads, before any route middleware that consumes the body. The handler can read the original body and look up `VerifiedWebhookId` with `request.extension::<VerifiedWebhookId>()`. Call `as_str()` on the verified ID when making your idempotency claim.

Laravel 0.3 enables the global `SpoofMethods` middleware by default. For `application/json` (the Standard Webhooks wire format) and other non-form media types, `SpoofMethods` leaves the request body untouched before route middleware runs. For `POST` requests carrying `application/x-www-form-urlencoded` or `multipart/form-data`, `SpoofMethods` inspects or loads the body globally before route middleware runs, and route-level exclusions leave the global stack in place. If your application must accept signed form payloads, remove `SpoofMethods` globally in `Application::configure().with_middleware(|middleware, _| { middleware.remove::<laravel::http::middleware::SpoofMethods>(); })`.

| Setting | Default | Method |
| --- | --- | --- |
| Timestamp tolerance in either direction | 300 seconds, inclusive | `StandardWebhookVerifier::with_tolerance_secs` |
| Buffered request body limit | 1 MiB | `VerifyWebhook::with_max_body_bytes` |

Send one physical header each for `webhook-id`, `webhook-timestamp`, and `webhook-signature`. During rotation, send the space-separated signatures in a single signature header. The middleware returns 401 on failed authentication, 413 above the byte cap, 400 when the body cannot be read or includes unsupported trailers, and 500 if the system clock is unavailable.

Read the [cookbook](cookbook.md) for key rotation and idempotent delivery handling.
