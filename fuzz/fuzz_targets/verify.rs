#![no_main]

use std::str;

use laravel_rust_webhooks::StandardWebhookVerifier;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|input: &[u8]| {
    let mut fields = input.splitn(4, |&byte| byte == 0);
    let [Some(id), Some(timestamp), Some(signatures)] =
        std::array::from_fn(|_| fields.next().and_then(|value| str::from_utf8(value).ok()))
    else {
        return;
    };
    let body = fields.next().unwrap_or_default();
    let verifier = StandardWebhookVerifier::from_raw_key(b"synthetic-key-for-examples").unwrap();
    let _ = verifier.verify(id, timestamp, signatures, body, 1_750_000_000);
    let _ = verifier.sign(id, 1_750_000_000, body);
});
