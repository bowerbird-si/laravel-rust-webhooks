# Cookbook

Rotate an endpoint key while it is receiving deliveries and handle provider retries without applying the same event twice.

## Rotate a signing key

1. Configure the sender to sign the same ID, timestamp, and body with the old and new keys during the overlap. Put both signature entries in one `webhook-signature` header separated by a space.
2. Update the receiver route to trust the new endpoint key. During the overlap, its verifier accepts the matching signature from the same header.
3. Confirm that the receiver is accepting events with the new key, then have the sender stop including the old signature.

## Process a delivery once

1. Protect the route with verification middleware. Read the verified ID from the request after validation.
2. Add a unique constraint on the pair of endpoint identifier and verified ID in your delivery table.
3. Insert the delivery record and make the event's database changes in one transaction. If the unique constraint reports an already completed delivery, acknowledge it with a successful response.
4. Roll back the transaction on failure so a retry can claim the ID again. For external side effects, commit an outbox record with the claim and use the same ID as the external operation's idempotency key.
5. Keep the claim at least as long as both your provider's retry horizon and the full signature freshness window (including allowed future clock skew), so a replayed delivery cannot be accepted again while its timestamp remains valid. A retry can carry the same ID with a fresh timestamp.
