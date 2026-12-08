//! Standard Webhooks (https://www.standardwebhooks.com), used by Svix and
//! the services that send through it, such as Clerk and Resend.
//!
//! Headers: `webhook-id`, `webhook-timestamp` and
//! `webhook-signature: v1,<base64> v1,<base64>` (space-separated).
//! Signed payload: `"{id}.{timestamp}.{body}"`. The secret is `whsec_`
//! followed by the base64 of the real HMAC key.

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;

use crate::crypto::{Algorithm, Encoding, any_signature_matches};
use crate::timestamp::check_timestamp;
use crate::{Headers, VerifyError, VerifyOptions};

pub(crate) fn verify(
    body: &[u8],
    headers: &Headers,
    secret: &str,
    options: &VerifyOptions,
) -> Result<(), VerifyError> {
    let id = headers.require("webhook-id")?;
    let timestamp = headers.require("webhook-timestamp")?;
    let header = headers.require("webhook-signature")?;
    let key = decode_secret(secret)?;

    // Keep only "v1," entries; "v1a," is a different (Ed25519) scheme.
    let signatures: Vec<&str> = header
        .split_whitespace()
        .filter_map(|entry| entry.strip_prefix("v1,"))
        .collect();
    if signatures.is_empty() {
        return Err(VerifyError::MalformedHeader);
    }

    let payload = [id.as_bytes(), b".", timestamp.as_bytes(), b".", body];
    if !any_signature_matches(
        &signatures,
        Encoding::Base64,
        Algorithm::Sha256,
        &key,
        &payload,
    ) {
        return Err(VerifyError::BadSignature);
    }

    check_timestamp(timestamp, options.tolerance(), options.now())
}

fn decode_secret(secret: &str) -> Result<Vec<u8>, VerifyError> {
    let encoded = secret.strip_prefix("whsec_").unwrap_or(secret);
    BASE64
        .decode(encoded)
        .map_err(|_| VerifyError::InvalidSecret)
}
