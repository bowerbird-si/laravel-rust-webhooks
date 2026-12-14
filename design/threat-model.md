# Threat model

The receiver trusts the locally configured key for the specific endpoint and its own clock. Incoming headers, the body, and network framing are untrusted. A passing signature authenticates the bytes and signed metadata under that key.

| Risk | Control |
| --- | --- |
| Changed ID, timestamp, or payload | Validate signed field boundaries and authenticate the exact bytes with HMAC-SHA256. |
| Invalid or ambiguous request metadata | Reject missing or ambiguous header fields. Accept only a matching v1 signature. |
| Timing disclosure during MAC comparison | Compare the expected and supplied MAC in constant time. |
| Stale or future-dated delivery | Compare the authenticated timestamp with a configured tolerance in either direction. |
| Repeated business effects | The handler atomically claims the verified ID within its endpoint and retains it at least across both the provider's retry horizon and the full signature freshness window (including allowed future clock skew). |
| Oversized or interrupted request | The middleware enforces a byte cap while collecting the body and stops before calling the handler on errors. |
| Key exposure | Keep each key in the application secret store and omit key material from debug output. Rotate a compromised key and remove it from trusted configuration. |

Run verification before parsing or rewriting the body. The application also owns TLS, request timeouts, rate limits, payload validation, and endpoint and event authorization. A party that holds the symmetric key can sign messages for that endpoint.
