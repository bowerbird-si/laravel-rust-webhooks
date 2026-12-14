# 0001. Symmetric v1 signatures

Date 2026-12-14

Standard Webhooks defines both symmetric v1 and asymmetric v2a signatures. The initial release implements symmetric v1 with the endpoint's preconfigured HMAC key. A sender can include signatures for both the outgoing and incoming keys in one header during rotation.

The application assigns a key per endpoint. The middleware exposes the authenticated message ID to support durable deduplication at the point where business effects are committed.
