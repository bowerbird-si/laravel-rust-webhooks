#![no_main]

use laravel_rust_webhooks::StandardWebhookVerifier;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|input: &str| {
    if let Ok(verifier) = StandardWebhookVerifier::from_serialized_secret(input) {
        let signature = verifier.sign("msg_example", 0, b"").unwrap();
        assert!(verifier.verify("msg_example", "0", &signature, b"", 0).is_ok());
    }
});
