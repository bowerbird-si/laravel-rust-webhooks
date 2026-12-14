//! Sign and verify symmetric Standard Webhooks v1 messages.
//!
//! Use [`StandardWebhookVerifier`] with the exact bytes you send or receive. With the
//! default `laravel` feature, attach `VerifyWebhook` to the receiving route.
//!
//! ```
//! use laravel_rust_webhooks::StandardWebhookVerifier;
//!
//! let webhook = StandardWebhookVerifier::from_serialized_secret(
//!     "whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw",
//! )?;
//! let signature = webhook.sign("msg_example", 1_750_000_000, b"{}")?;
//! webhook.verify("msg_example", "1750000000", &signature, b"{}", 1_750_000_000)?;
//! # Ok::<(), laravel_rust_webhooks::WebhookError>(())
//! ```

use std::fmt;

use base64::{Engine as _, engine::general_purpose::STANDARD};
use hmac::{Hmac, KeyInit as _, Mac as _};
use sha2::Sha256;
use subtle::{Choice, ConstantTimeEq as _};
use thiserror::Error;

#[cfg(feature = "laravel")]
mod middleware;
#[cfg(feature = "laravel")]
pub use middleware::{DEFAULT_MAX_BODY_BYTES, VerifiedWebhookId, VerifyWebhook};

type HmacSha256 = Hmac<Sha256>;

/// Default maximum difference between the delivery timestamp and the verifier's clock.
///
/// ```
/// use laravel_rust_webhooks::DEFAULT_TOLERANCE_SECS;
/// assert_eq!(DEFAULT_TOLERANCE_SECS, 300);
/// ```
pub const DEFAULT_TOLERANCE_SECS: u64 = 300;

/// A signing, verification, or key configuration failure.
///
/// ```
/// use laravel_rust_webhooks::{StandardWebhookVerifier, WebhookError};
///
/// assert!(matches!(
///     StandardWebhookVerifier::from_serialized_secret("whsec_"),
///     Err(WebhookError::InvalidSecret)
/// ));
/// ```
#[derive(Debug, Error, PartialEq, Eq)]
#[non_exhaustive]
pub enum WebhookError {
    /// The serialized secret is malformed or the key is empty.
    #[error("invalid webhook signing secret")]
    InvalidSecret,
    /// The message ID is empty or contains bytes that cannot be used in a v1 ID.
    #[error("invalid webhook ID")]
    InvalidId,
    /// The timestamp is outside the range of an `i64` or is not in decimal Unix seconds.
    #[error("invalid webhook timestamp")]
    InvalidTimestamp,
    /// The delivery is older or newer than the configured tolerance allows.
    #[error("webhook timestamp outside tolerance window")]
    TimestampOutOfTolerance,
    /// No supported signature matches the message under this key.
    #[error("webhook signature mismatch")]
    SignatureMismatch,
}

/// Signs and verifies messages with one endpoint's symmetric key.
///
/// ```
/// use laravel_rust_webhooks::StandardWebhookVerifier;
///
/// let endpoint = StandardWebhookVerifier::from_raw_key(b"synthetic-key-for-examples")?;
/// let signature = endpoint.sign("msg_example", 1_750_000_000, b"{}")?;
/// assert!(signature.starts_with("v1,"));
/// # Ok::<(), laravel_rust_webhooks::WebhookError>(())
/// ```
#[derive(Clone)]
pub struct StandardWebhookVerifier {
    mac: HmacSha256,
    tolerance_secs: u64,
}

impl fmt::Debug for StandardWebhookVerifier {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("StandardWebhookVerifier")
            .field("tolerance_secs", &self.tolerance_secs)
            .finish_non_exhaustive()
    }
}

impl StandardWebhookVerifier {
    /// Decode a `whsec_` secret using standard padded Base64.
    ///
    /// The prefix is required and whitespace is significant.
    ///
    /// ```
    /// use laravel_rust_webhooks::StandardWebhookVerifier;
    ///
    /// let endpoint = StandardWebhookVerifier::from_serialized_secret(
    ///     "whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw",
    /// )?;
    /// # Ok::<(), laravel_rust_webhooks::WebhookError>(())
    /// ```
    pub fn from_serialized_secret(secret: &str) -> Result<Self, WebhookError> {
        let encoded = secret.strip_prefix("whsec_").ok_or(WebhookError::InvalidSecret)?;
        let key = STANDARD
            .decode(encoded)
            .map_err(|_| WebhookError::InvalidSecret)?;
        Self::from_raw_key(&key)
    }

    /// Initialize HMAC from nonempty key bytes. Every supplied byte is part of the key.
    ///
    /// Generate a distinct random 24–64 byte key for each endpoint.
    ///
    /// ```
    /// use laravel_rust_webhooks::StandardWebhookVerifier;
    ///
    /// let endpoint = StandardWebhookVerifier::from_raw_key(b"synthetic-key-for-examples")?;
    /// # Ok::<(), laravel_rust_webhooks::WebhookError>(())
    /// ```
    pub fn from_raw_key(key: &[u8]) -> Result<Self, WebhookError> {
        if key.is_empty() {
            return Err(WebhookError::InvalidSecret);
        }
        let mac = HmacSha256::new_from_slice(key).map_err(|_| WebhookError::InvalidSecret)?;
        Ok(Self {
            mac,
            tolerance_secs: DEFAULT_TOLERANCE_SECS,
        })
    }

    /// Set the inclusive tolerance, in seconds, for both past and future timestamps.
    ///
    /// ```
    /// # use laravel_rust_webhooks::StandardWebhookVerifier;
    /// let endpoint = StandardWebhookVerifier::from_raw_key(b"synthetic-key-for-examples")?
    ///     .with_tolerance_secs(60);
    /// # Ok::<(), laravel_rust_webhooks::WebhookError>(())
    /// ```
    #[must_use]
    pub const fn with_tolerance_secs(mut self, secs: u64) -> Self {
        self.tolerance_secs = secs;
        self
    }

    /// Return the `v1,<base64>` signature for an ID, Unix timestamp and exact body bytes.
    ///
    /// Use the decimal rendering of `timestamp` in the `webhook-timestamp` header.
    /// The ID must be nonempty visible ASCII, excluding periods and commas.
    ///
    /// ```
    /// # use laravel_rust_webhooks::StandardWebhookVerifier;
    /// # let endpoint = StandardWebhookVerifier::from_raw_key(b"synthetic-key-for-examples")?;
    /// let signature = endpoint.sign("msg_example", 1_750_000_000, b"{}")?;
    /// # Ok::<(), laravel_rust_webhooks::WebhookError>(())
    /// ```
    pub fn sign(&self, id: &str, timestamp: i64, body: &[u8]) -> Result<String, WebhookError> {
        validate_id(id)?;
        Ok(format!(
            "v1,{}",
            self.encoded_mac(id, &timestamp.to_string(), body)
        ))
    }

    /// Verify the exact ID, timestamp header and body against a space-separated signature list.
    ///
    /// The timestamp is decimal with an optional leading minus. Use the original header value:
    /// leading zeroes, if present, are included in the signed bytes. Unknown signature versions
    /// are ignored. Callers must supply the clock in Unix seconds and enforce header uniqueness
    /// if they extract the values from an HTTP request.
    ///
    /// ```
    /// # use laravel_rust_webhooks::StandardWebhookVerifier;
    /// # let endpoint = StandardWebhookVerifier::from_raw_key(b"synthetic-key-for-examples")?;
    /// let signature = endpoint.sign("msg_example", 1_750_000_000, b"{}")?;
    /// endpoint.verify("msg_example", "1750000000", &signature, b"{}", 1_750_000_020)?;
    /// # Ok::<(), laravel_rust_webhooks::WebhookError>(())
    /// ```
    pub fn verify(
        &self,
        id: &str,
        timestamp: &str,
        signatures: &str,
        body: &[u8],
        now_unix_secs: i64,
    ) -> Result<(), WebhookError> {
        validate_id(id)?;
        let timestamp_secs = parse_timestamp(timestamp)?;
        if now_unix_secs.abs_diff(timestamp_secs) > self.tolerance_secs {
            return Err(WebhookError::TimestampOutOfTolerance);
        }

        let expected = self.encoded_mac(id, timestamp, body);
        let mut matched = Choice::from(0);
        for candidate in signatures
            .split(' ')
            .filter_map(|entry| entry.strip_prefix("v1,"))
        {
            matched |= candidate.as_bytes().ct_eq(expected.as_bytes());
        }
        if bool::from(matched) {
            Ok(())
        } else {
            Err(WebhookError::SignatureMismatch)
        }
    }

    fn encoded_mac(&self, id: &str, timestamp: &str, body: &[u8]) -> String {
        let mut mac = self.mac.clone();
        mac.update(id.as_bytes());
        mac.update(b".");
        mac.update(timestamp.as_bytes());
        mac.update(b".");
        mac.update(body);
        STANDARD.encode(mac.finalize().into_bytes())
    }
}

fn validate_id(id: &str) -> Result<(), WebhookError> {
    if id.is_empty()
        || !id
            .bytes()
            .all(|byte| byte.is_ascii_graphic() && !matches!(byte, b'.' | b','))
    {
        return Err(WebhookError::InvalidId);
    }
    Ok(())
}

fn parse_timestamp(value: &str) -> Result<i64, WebhookError> {
    let digits = value.strip_prefix('-').unwrap_or(value);
    if digits.is_empty() || !digits.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(WebhookError::InvalidTimestamp);
    }
    value.parse().map_err(|_| WebhookError::InvalidTimestamp)
}
