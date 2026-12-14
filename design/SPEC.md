# Standard Webhooks

This package implements symmetric Standard Webhooks v1 signing and verification. Use it to sign outgoing payloads or verify incoming requests before handling their events.

## Wire contract

- Sign the message ID, decimal Unix timestamp in seconds, and raw body with HMAC-SHA256. Separate the fields with periods and encode the MAC as a Base64 `v1,` entry.
- Validate the ID and timestamp before computing the MAC. The ID excludes periods and separators. Verification authenticates the timestamp as received.
- Read a configured `whsec_` secret or explicit raw key bytes. Reject empty keys. Debug output omits secret material.
- Compare MACs in constant time. Accept a matching v1 entry in a space-delimited list so a sender can rotate keys.
- Use a 300-second freshness tolerance by default in both time directions. The caller supplies the current Unix time to the core API.

## Laravel route middleware

Configure one verifier for each route's endpoint key. Read a bounded body, authenticate the required headers and exact bytes, then pass the body and verified ID to the handler. Reject an unauthenticated request before calling the handler.

See [the quick start](../crates/laravel-rust-webhooks/examples/quickstart.rs) for core signing and verification. The [getting started guide](../docs/getting-started.md) covers route setup.

## Scope

The package handles symmetric v1 signatures. Applications own delivery and retry scheduling, durable idempotency, payload parsing, and authorization for the verified event.
