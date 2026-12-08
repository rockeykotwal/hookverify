//! Stripe: `Stripe-Signature: t=1700000000,v1=<hex>,v1=<hex>`
//!
//! Stripe signs `"{t}.{body}"` with HMAC-SHA256 and may send several `v1`
//! signatures while a secret is being rotated: one match is enough.

use crate::crypto::{Algorithm, Encoding, any_signature_matches};
use crate::timestamp::check_timestamp;
use crate::{Headers, VerifyError, VerifyOptions};

pub(crate) fn verify(
    body: &[u8],
    headers: &Headers,
    secret: &str,
    options: &VerifyOptions,
) -> Result<(), VerifyError> {
    let header = headers.require("stripe-signature")?;
    let (timestamp, signatures) = parse_header(header)?;

    let payload = [timestamp.as_bytes(), b".", body];
    let key = secret.as_bytes();
    if !any_signature_matches(&signatures, Encoding::Hex, Algorithm::Sha256, key, &payload) {
        return Err(VerifyError::BadSignature);
    }

    check_timestamp(timestamp, options.tolerance(), options.now())
}

/// Splits the header into its timestamp and `v1` signatures. Other schemes
/// (such as Stripe's test-only `v0`) are ignored.
fn parse_header(header: &str) -> Result<(&str, Vec<&str>), VerifyError> {
    let mut timestamp = None;
    let mut signatures = Vec::new();

    for part in header.split(',') {
        let (key, value) = part
            .trim()
            .split_once('=')
            .ok_or(VerifyError::MalformedHeader)?;
        match key {
            "t" => timestamp = Some(value),
            "v1" => signatures.push(value),
            _ => {}
        }
    }

    let timestamp = timestamp.ok_or(VerifyError::MalformedHeader)?;
    if signatures.is_empty() {
        return Err(VerifyError::MalformedHeader);
    }
    Ok((timestamp, signatures))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_timestamp_and_signatures() {
        assert_eq!(
            parse_header("t=17, v1=aa,v0=bb,v1=cc"),
            Ok(("17", vec!["aa", "cc"]))
        );
    }

    #[test]
    fn rejects_malformed_headers() {
        for header in ["v1=aa", "t=17", "t=17,aa"] {
            assert_eq!(
                parse_header(header),
                Err(VerifyError::MalformedHeader),
                "header: {header}"
            );
        }
    }
}
