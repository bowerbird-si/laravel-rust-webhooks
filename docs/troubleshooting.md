# Troubleshooting

Find the cause of failed webhook verification by checking header forwarding, clock synchronization, payload handling, and body size.

| Symptom | Check |
| --- | --- |
| A correctly signed delivery is rejected | Confirm the route uses the sender's key for that endpoint and receives the three Standard Webhooks headers. Keep the bytes from the sender intact until middleware verifies them. Whitespace changes in JSON change the MAC. |
| New deliveries fail the timestamp check | Compare the receiver clock with the sender clock. The timestamp is the delivery attempt's Unix time in seconds. |
| A large delivery is rejected | Compare the body size with the route's limit. If this endpoint must receive larger bodies, raise the route limit to the size you intend to accept. |
| A retried event applies twice | Read the verified ID from the request and persist an atomic endpoint-scoped claim. See [Process a delivery once](cookbook.md#process-a-delivery-once). |
