# laravel-rust-webhooks

<!-- kit:badges -->
[![CI](https://img.shields.io/github/actions/workflow/status/bowerbird-si/laravel-rust-webhooks/ci.yml?branch=main&style=flat&logo=githubactions&logoColor=white&label=CI)](https://github.com/bowerbird-si/laravel-rust-webhooks/actions/workflows/ci.yml) [![status: alpha](https://img.shields.io/badge/status-alpha-orange?style=flat)](#status-and-licence) [![crates.io](https://img.shields.io/crates/v/laravel-rust-webhooks?style=flat&logo=rust&label=crates.io)](https://crates.io/crates/laravel-rust-webhooks) [![docs.rs](https://img.shields.io/docsrs/laravel-rust-webhooks?style=flat&logo=docsdotrs&label=docs.rs)](https://docs.rs/laravel-rust-webhooks) [![MSRV 1.99](https://img.shields.io/badge/MSRV-1.99-blue?style=flat&logo=rust)](#compatibility) [![Licence: MIT](https://img.shields.io/badge/licence-MIT-blue?style=flat)](LICENSE) [![Discord](https://img.shields.io/badge/community-Discord-5865F2?style=flat&logo=discord)](https://bowerbird.si/community)
<!-- /kit:badges -->

Sign and verify Standard Webhooks v1 with HMAC-SHA256. Add route middleware to authenticate the exact request body before your Laravel for Rust handler runs.

## Quick start

```shellscript
cargo add laravel-rust-webhooks
```

```rust
use laravel_rust_webhooks::{StandardWebhookVerifier, WebhookError};

fn main() -> Result<(), WebhookError> {
    let endpoint = StandardWebhookVerifier::from_serialized_secret(
        "whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw",
    )?;
    let id = "msg_example";
    let timestamp = 1_750_000_000;
    let payload = br#"{"type":"order.created"}"#;
    let signature = endpoint.sign(id, timestamp, payload)?;

    endpoint.verify(id, &timestamp.to_string(), &signature, payload, timestamp + 10)
}
```

See the [compiled example](https://github.com/bowerbird-si/laravel-rust-webhooks/blob/main/crates/laravel-rust-webhooks/examples/quickstart.rs).

## Installation and configuration

The default `laravel` feature includes the route middleware. Disable default features for core signing and verification only. Use `from_serialized_secret` with the `whsec_` key from your provider. Keep a separate key for each endpoint.

Read [Getting started](https://oss.bowerbird.si/webhooks/docs/getting-started/) for route setup, body limits, and error responses.

## Compatibility

<!-- kit:compatibility -->
| Crate | Framework | Lowest supported | Latest tested | MSRV |
| --- | --- | --- | --- | --- |
| `laravel-rust-webhooks` | `laravel-rust` 0.5 | 0.5.0 | 0.5.0 | 1.99 |
<!-- /kit:compatibility -->

<!-- kit:counts -->
21 tests · 3 fuzz targets (counted by `kit readme`)
<!-- /kit:counts -->

<!-- kit:related -->
## Related packages

- [`laravel-go-webhooks`](https://github.com/bowerbird-si/laravel-go-webhooks): the Go version of this package.
<!-- /kit:related -->

## Contributing

Issues and pull requests are welcome, of any size: bug reports, failing test cases, docs fixes, new
features. Contributions written with AI coding agents are welcome too; please say what you checked. Run
`scripts/kit ci` before opening a pull request, and see [CONTRIBUTING.md](https://github.com/bowerbird-si/laravel-rust-webhooks/blob/main/CONTRIBUTING.md). If you aren't
sure, open an issue first.

## Credits

Implements the symmetric signature scheme from the [Standard Webhooks specification](https://github.com/standard-webhooks/standard-webhooks/blob/main/spec/standard-webhooks.md).

## Status and licence

Maintenance status: active. MIT licensed, see [LICENSE](LICENSE).

Community package, not affiliated with Laravel.
