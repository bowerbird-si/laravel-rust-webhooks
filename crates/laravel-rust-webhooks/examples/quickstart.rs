//! Sign and verify a message using the exact same body bytes.

use laravel_rust_webhooks::{StandardWebhookVerifier, WebhookError};

fn main() -> Result<(), WebhookError> {
    let endpoint = StandardWebhookVerifier::from_serialized_secret("whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw")?;
    let id = "msg_example";
    let timestamp = 1_750_000_000;
    let payload = br#"{"type":"order.created"}"#;
    let signature = endpoint.sign(id, timestamp, payload)?;

    endpoint.verify(id, &timestamp.to_string(), &signature, payload, timestamp + 10)
}
