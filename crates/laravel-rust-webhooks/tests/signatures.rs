//! Interoperability and exact-input checks for symmetric v1.
#![allow(
    clippy::unwrap_used,
    reason = "invalid fixtures should fail their tests immediately"
)]

use laravel_rust_webhooks::{DEFAULT_TOLERANCE_SECS, StandardWebhookVerifier, WebhookError};

const NOW: i64 = 1_750_000_000;
const ID: &str = "msg_exact";
const TIMESTAMP: &str = "1750000000";
const KEY: &[u8] = b"synthetic-key-for-examples";
const BODY: &[u8] = br#"{"sample": true}"#;

fn endpoint() -> StandardWebhookVerifier {
    StandardWebhookVerifier::from_raw_key(KEY).unwrap()
}

#[test]
fn matches_published_standard_webhooks_v1_vector() {
    // https://github.com/standard-webhooks/standard-webhooks/blob/main/libraries/php/tests/WebhookTest.php
    let webhook =
        StandardWebhookVerifier::from_serialized_secret("whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw").unwrap();
    let id = "msg_p5jXN8AQM9LWM0D4loKWxJek";
    let timestamp = 1_614_265_330;
    let body = br#"{"test": 2432232314}"#;
    let signature = "v1,g0hM9SsE+OTPJTGt/tmIKtSyZlE3uFJELVlNIOLJ1OE=";

    assert_eq!(webhook.sign(id, timestamp, body).unwrap(), signature);
    assert_eq!(
        webhook.verify(id, "1614265330", signature, body, timestamp),
        Ok(())
    );
}

#[test]
fn authenticates_the_received_timestamp_spelling() {
    // Independent HMAC-SHA256 of b"msg_exact.0001750000000.{\"sample\": true}".
    let signature = "v1,SH46J5dOTfpTHEyDRQbI9n+QgHsI22t7R6NujTRpWfc=";
    let webhook = endpoint();
    assert_eq!(webhook.verify(ID, "0001750000000", signature, BODY, NOW), Ok(()));
    assert_eq!(
        webhook.verify(ID, TIMESTAMP, signature, BODY, NOW),
        Err(WebhookError::SignatureMismatch)
    );

    let canonical = webhook.sign(ID, NOW, BODY).unwrap();
    assert_eq!(
        webhook.verify(ID, "0001750000000", &canonical, BODY, NOW),
        Err(WebhookError::SignatureMismatch)
    );
}

#[test]
fn authenticates_id_and_raw_body() {
    let webhook = endpoint();
    let body = b"binary.\0\xff\r\n";
    let signature = webhook.sign(ID, NOW, body).unwrap();
    assert_eq!(webhook.verify(ID, TIMESTAMP, &signature, body, NOW), Ok(()));
    assert_eq!(
        webhook.verify("msg_changed", TIMESTAMP, &signature, body, NOW),
        Err(WebhookError::SignatureMismatch)
    );
    assert_eq!(
        webhook.verify(ID, TIMESTAMP, &signature, b"binary.\0\xff\n", NOW),
        Err(WebhookError::SignatureMismatch)
    );
}

#[test]
fn accepts_either_rotation_position_and_ignores_unknown_versions() {
    let webhook = endpoint();
    let current = webhook.sign(ID, NOW, BODY).unwrap();
    let previous = StandardWebhookVerifier::from_raw_key(b"synthetic-previous-key-v1")
        .unwrap()
        .sign(ID, NOW, BODY)
        .unwrap();
    for signatures in [
        format!("v2a,unsupported  {current} {previous}"),
        format!("{previous} v1,! {current} v99,unsupported"),
    ] {
        assert_eq!(webhook.verify(ID, TIMESTAMP, &signatures, BODY, NOW), Ok(()));
    }
    let unknown = current.replacen("v1,", "v2a,", 1);
    for signatures in ["", "v1,=", &unknown, &previous, &format!("{previous},{current}")] {
        assert_eq!(
            webhook.verify(ID, TIMESTAMP, signatures, BODY, NOW),
            Err(WebhookError::SignatureMismatch)
        );
    }
}

#[test]
fn tolerance_includes_both_boundaries_and_is_overflow_safe() {
    let webhook = endpoint();
    let tolerance = i64::try_from(DEFAULT_TOLERANCE_SECS).unwrap();
    for timestamp in [NOW - tolerance, NOW + tolerance] {
        let sig = webhook.sign(ID, timestamp, BODY).unwrap();
        assert_eq!(
            webhook.verify(ID, &timestamp.to_string(), &sig, BODY, NOW),
            Ok(())
        );
    }
    for timestamp in [NOW - tolerance - 1, NOW + tolerance + 1, i64::MIN, i64::MAX] {
        let sig = webhook.sign(ID, timestamp, BODY).unwrap();
        assert_eq!(
            webhook.verify(ID, &timestamp.to_string(), &sig, BODY, NOW),
            Err(WebhookError::TimestampOutOfTolerance)
        );
    }

    let sig = webhook.sign(ID, i64::MIN, BODY).unwrap();
    let minimum = i64::MIN.to_string();
    assert_eq!(
        webhook.verify(ID, &minimum, &sig, BODY, i64::MAX),
        Err(WebhookError::TimestampOutOfTolerance)
    );
    assert_eq!(
        webhook
            .with_tolerance_secs(u64::MAX)
            .verify(ID, &minimum, &sig, BODY, i64::MAX),
        Ok(())
    );
}

#[test]
fn custom_zero_tolerance_requires_the_exact_second() {
    let webhook = endpoint().with_tolerance_secs(0);
    let sig = webhook.sign(ID, NOW, BODY).unwrap();
    assert_eq!(webhook.verify(ID, TIMESTAMP, &sig, BODY, NOW), Ok(()));
    assert_eq!(
        webhook.verify(ID, TIMESTAMP, &sig, BODY, NOW + 1),
        Err(WebhookError::TimestampOutOfTolerance)
    );
}

#[test]
fn rejects_empty_or_ambiguous_envelope_fields() {
    let webhook = endpoint();
    let sig = webhook.sign(ID, NOW, BODY).unwrap();
    for id in [
        "",
        "msg.has.period",
        "msg,other",
        "msg_with\ttab",
        " msg_leading",
        "é",
    ] {
        assert_eq!(webhook.sign(id, NOW, BODY), Err(WebhookError::InvalidId));
        assert_eq!(
            webhook.verify(id, TIMESTAMP, &sig, BODY, NOW),
            Err(WebhookError::InvalidId)
        );
    }
    for timestamp in [
        "",
        "1.0",
        " 1750000000",
        "+1750000000",
        "1e9",
        "9223372036854775808",
        "-9223372036854775809",
    ] {
        assert_eq!(
            webhook.verify(ID, timestamp, &sig, BODY, NOW),
            Err(WebhookError::InvalidTimestamp)
        );
    }
}

#[test]
fn key_constructors_are_explicit_and_debug_is_redacted() {
    for secret in [
        "",
        "whsec_",
        "YXNk",
        " whsec_YXNk",
        "whsec_YXNk ",
        "whsec_ YXNk",
        "whsec__-==",
        "whsec_YQ",
    ] {
        assert!(matches!(
            StandardWebhookVerifier::from_serialized_secret(secret),
            Err(WebhookError::InvalidSecret)
        ));
    }
    assert!(matches!(
        StandardWebhookVerifier::from_raw_key(b""),
        Err(WebhookError::InvalidSecret)
    ));

    let decoded = StandardWebhookVerifier::from_raw_key(b"a").unwrap();
    let serialized = StandardWebhookVerifier::from_serialized_secret("whsec_YQ==").unwrap();
    assert_eq!(decoded.sign(ID, NOW, BODY), serialized.sign(ID, NOW, BODY));
    for raw in [b"whsec_YQ==".as_slice(), b" a ", b"\x00\xff"] {
        let endpoint = StandardWebhookVerifier::from_raw_key(raw).unwrap();
        assert_ne!(endpoint.sign(ID, NOW, BODY), decoded.sign(ID, NOW, BODY));
    }
    assert_eq!(
        format!("{:?}", endpoint()),
        "StandardWebhookVerifier { tolerance_secs: 300, .. }"
    );
}
