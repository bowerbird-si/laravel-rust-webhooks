# Security

The configured endpoint key authenticates a webhook's ID, delivery timestamp, and raw body. The receiver still controls how to parse and apply the event.

- Serve the route over HTTPS. Use a distinct cryptographically random 24–64-byte signing key per endpoint, store it in your application secret store, and omit it from logs.
- Use `VerifyWebhook` on routes receiving JSON or other non-form payloads, and register it before route middleware that consumes, normalizes, or decompresses the body. Under Laravel 0.3's default global stack, `SpoofMethods` inspects `application/x-www-form-urlencoded` and `multipart/form-data` `POST` bodies before route middleware runs, and route-level exclusions leave the global stack in place; remove `SpoofMethods` globally with `middleware.remove::<laravel::http::middleware::SpoofMethods>()` inside `Application::configure().with_middleware(...)` if your application must verify signed form deliveries.
- Configure a body size limit for the route. Set timeouts and rate limits at the server or proxy to control concurrent requests.
- Verify freshness, then use an atomic endpoint-scoped claim on the verified ID retained across both the retry horizon and the full signature freshness window (including future clock skew). Keep clock synchronization enabled. See the [cookbook](cookbook.md) for key rotation and idempotent delivery handling.
- Validate the event's schema and decide which event types the endpoint may apply. A valid signature authenticates the payload under the configured key.

Report vulnerabilities through the [security policy](../SECURITY.md).
