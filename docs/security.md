# Security

The configured endpoint key authenticates a webhook's ID, delivery timestamp, and raw body. The receiver still controls how to parse and apply the event.

- Serve the route over HTTPS. Store each endpoint's key in your application secret store and omit it from logs.
- Register verification before middleware that consumes, normalizes, or decompresses the body.
- Configure a body size limit for the route. Set timeouts and rate limits at the server or proxy to control concurrent requests.
- Verify freshness, then use an atomic claim on the verified ID to handle concurrent retries. Keep clock synchronization enabled.
- Validate the event's schema and decide which event types the endpoint may apply. A valid signature authenticates the payload under the configured key.

Report vulnerabilities through the [security policy](../SECURITY.md).
