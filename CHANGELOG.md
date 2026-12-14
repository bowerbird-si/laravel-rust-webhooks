# Changelog

All notable changes to this package. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow the package standards'
versioning rules: while the version is `0.x`, a minor release may break, a patch never does.

## [Unreleased]

## [0.1.0] - 2026-12-14

### Added

- Standard Webhooks v1 symmetric HMAC-SHA256 signing and constant-time verification (`StandardWebhookVerifier`, `WebhookError`).
- Laravel for Rust 0.3 route middleware (`VerifyWebhook`, `VerifiedWebhookId`) with bounded body buffering and duplicate-header rejection.
- Framework-free mode via `--no-default-features`, examples, fuzz targets with committed corpora, and user documentation.
