mod error;

pub use error::VerifyError;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;

type HmacSha256 = Hmac<Sha256>;

/// Verifies a GitHub webhook signature from the `X-Hub-Signature-256` header.
pub fn verify_github(
    body: &[u8],
    secret: &str,
    signature_header: Option<&str>,
) -> Result<(), VerifyError> {
    let header = require_header(signature_header, "x-hub-signature-256")?;
    let hex_signature = header
        .strip_prefix("sha256=")
        .ok_or(VerifyError::MalformedHeader)?;
    let signature = decode_hex(hex_signature)?;
    verify_hmac_sha256(&[body], secret, &signature)
}

/// Verifies a Razorpay webhook signature from the `X-Razorpay-Signature` header.
pub fn verify_razorpay(
    body: &[u8],
    secret: &str,
    signature_header: Option<&str>,
) -> Result<(), VerifyError> {
    let header = require_header(signature_header, "x-razorpay-signature")?;
    let signature = decode_hex(header)?;
    verify_hmac_sha256(&[body], secret, &signature)
}

/// Verifies a Shopify webhook signature from the `X-Shopify-Hmac-Sha256` header.
pub fn verify_shopify(
    body: &[u8],
    secret: &str,
    signature_header: Option<&str>,
) -> Result<(), VerifyError> {
    let header = require_header(signature_header, "x-shopify-hmac-sha256")?;
    let signature = decode_base64(header)?;
    verify_hmac_sha256(&[body], secret, &signature)
}

/// Verifies a Stripe webhook signature from the `Stripe-Signature` header.
///
/// The header looks like `t=1700000000,v1=<hex>,v1=<hex>`. Stripe signs
/// `"{t}.{body}"`, and may send several `v1` signatures while a secret is
/// being rotated: the webhook is valid if any one of them matches.
pub fn verify_stripe(
    body: &[u8],
    secret: &str,
    signature_header: Option<&str>,
) -> Result<(), VerifyError> {
    let header = require_header(signature_header, "stripe-signature")?;
    let (timestamp, signatures) = parse_stripe_header(header)?;

    let payload = [timestamp.as_bytes(), b".", body];
    let any_match = signatures
        .iter()
        .any(|hex_signature| match decode_hex(hex_signature) {
            Ok(signature) => verify_hmac_sha256(&payload, secret, &signature).is_ok(),
            Err(_) => false,
        });

    if any_match {
        Ok(())
    } else {
        Err(VerifyError::BadSignature)
    }
}

/// Splits a `Stripe-Signature` header into its timestamp and `v1` signatures.
/// Other schemes (such as Stripe's test-only `v0`) are ignored.
fn parse_stripe_header(header: &str) -> Result<(&str, Vec<&str>), VerifyError> {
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

/// Returns the header's value, or `MissingHeader` naming the header.
fn require_header<'a>(value: Option<&'a str>, name: &str) -> Result<&'a str, VerifyError> {
    value.ok_or_else(|| VerifyError::MissingHeader(name.to_string()))
}

/// Decodes a hex signature into bytes.
fn decode_hex(signature: &str) -> Result<Vec<u8>, VerifyError> {
    hex::decode(signature).map_err(|_| VerifyError::MalformedHeader)
}

/// Decodes a base64 signature into bytes.
fn decode_base64(signature: &str) -> Result<Vec<u8>, VerifyError> {
    BASE64
        .decode(signature)
        .map_err(|_| VerifyError::MalformedHeader)
}

/// Checks, in constant time, that `signature` is the HMAC-SHA256 of the
/// signed payload. The payload is given in parts (e.g. timestamp, ".", body),
/// so we never copy the body just to glue strings together.
fn verify_hmac_sha256(
    payload: &[&[u8]],
    secret: &str,
    signature: &[u8],
) -> Result<(), VerifyError> {
    let mut mac =
        HmacSha256::new_from_slice(secret.as_bytes()).expect("HMAC accepts keys of any length");
    for part in payload {
        mac.update(part);
    }
    mac.verify_slice(signature)
        .map_err(|_| VerifyError::BadSignature)
}

#[cfg(test)]
mod tests {
    use super::*;

    // Example from GitHub's docs: "Validating webhook deliveries"
    const SECRET: &str = "It's a Secret to Everybody";
    const BODY: &[u8] = b"Hello, World!";
    const SIGNATURE: &str =
        "sha256=757107ea0eb2509fc211221cce984b8a37570b6d7586c22c46f4379c8b043e17";

    #[test]
    fn accepts_valid_signature() {
        assert_eq!(verify_github(BODY, SECRET, Some(SIGNATURE)), Ok(()));
    }

    #[test]
    fn rejects_tampered_body() {
        assert_eq!(
            verify_github(b"Hello, World?", SECRET, Some(SIGNATURE)),
            Err(VerifyError::BadSignature)
        );
    }

    #[test]
    fn rejects_wrong_secret() {
        assert_eq!(
            verify_github(BODY, "wrong secret", Some(SIGNATURE)),
            Err(VerifyError::BadSignature)
        );
    }

    #[test]
    fn rejects_missing_header() {
        assert_eq!(
            verify_github(BODY, SECRET, None),
            Err(VerifyError::MissingHeader(
                "x-hub-signature-256".to_string()
            ))
        );
    }

    #[test]
    fn rejects_missing_prefix() {
        let without_prefix = &SIGNATURE["sha256=".len()..];
        assert_eq!(
            verify_github(BODY, SECRET, Some(without_prefix)),
            Err(VerifyError::MalformedHeader)
        );
    }

    #[test]
    fn rejects_non_hex_signature() {
        assert_eq!(
            verify_github(BODY, SECRET, Some("sha256=not-hex")),
            Err(VerifyError::MalformedHeader)
        );
    }

    // Razorpay: signature generated with `openssl dgst -sha256 -hmac`
    const RAZORPAY_SECRET: &str = "razorpay_test_secret";
    const RAZORPAY_BODY: &[u8] = br#"{"event":"payment.captured"}"#;
    const RAZORPAY_SIGNATURE: &str =
        "79077f62d3b5187e94b27a969fe69473bf4ad2a53ff7825aba3be2272ced9b79";

    #[test]
    fn razorpay_accepts_valid_signature() {
        assert_eq!(
            verify_razorpay(RAZORPAY_BODY, RAZORPAY_SECRET, Some(RAZORPAY_SIGNATURE)),
            Ok(())
        );
    }

    #[test]
    fn razorpay_rejects_tampered_body() {
        assert_eq!(
            verify_razorpay(
                br#"{"event":"payment.failed"}"#,
                RAZORPAY_SECRET,
                Some(RAZORPAY_SIGNATURE)
            ),
            Err(VerifyError::BadSignature)
        );
    }

    #[test]
    fn razorpay_rejects_missing_header() {
        assert_eq!(
            verify_razorpay(RAZORPAY_BODY, RAZORPAY_SECRET, None),
            Err(VerifyError::MissingHeader(
                "x-razorpay-signature".to_string()
            ))
        );
    }

    #[test]
    fn razorpay_rejects_github_style_prefix() {
        let prefixed = format!("sha256={RAZORPAY_SIGNATURE}");
        assert_eq!(
            verify_razorpay(RAZORPAY_BODY, RAZORPAY_SECRET, Some(&prefixed)),
            Err(VerifyError::MalformedHeader)
        );
    }

    // Shopify: signature generated with `openssl dgst -sha256 -hmac … -binary | base64`
    const SHOPIFY_SECRET: &str = "shopify_test_secret";
    const SHOPIFY_BODY: &[u8] = br#"{"id":820982911946154508,"topic":"orders/create"}"#;
    const SHOPIFY_SIGNATURE: &str = "PteNpLu4hhQxuLBWRLrEnCxyzQWX4RLReVA1RwRYh4o=";

    #[test]
    fn shopify_accepts_valid_signature() {
        assert_eq!(
            verify_shopify(SHOPIFY_BODY, SHOPIFY_SECRET, Some(SHOPIFY_SIGNATURE)),
            Ok(())
        );
    }

    #[test]
    fn shopify_rejects_tampered_body() {
        assert_eq!(
            verify_shopify(
                br#"{"id":1,"topic":"orders/create"}"#,
                SHOPIFY_SECRET,
                Some(SHOPIFY_SIGNATURE)
            ),
            Err(VerifyError::BadSignature)
        );
    }

    #[test]
    fn shopify_rejects_missing_header() {
        assert_eq!(
            verify_shopify(SHOPIFY_BODY, SHOPIFY_SECRET, None),
            Err(VerifyError::MissingHeader(
                "x-shopify-hmac-sha256".to_string()
            ))
        );
    }

    #[test]
    fn shopify_rejects_invalid_base64() {
        assert_eq!(
            verify_shopify(SHOPIFY_BODY, SHOPIFY_SECRET, Some("not base64!")),
            Err(VerifyError::MalformedHeader)
        );
    }

    // Stripe: signature of "1700000000.{body}", generated with `openssl dgst -sha256 -hmac`
    const STRIPE_SECRET: &str = "whsec_test_secret";
    const STRIPE_BODY: &[u8] = br#"{"id":"evt_test","type":"payment_intent.succeeded"}"#;
    const STRIPE_V1: &str = "1fa069bafb0fb0ec61ca8e80964ba68904130b9623f205d87d85ad75d5de7d02";

    #[test]
    fn stripe_accepts_valid_signature() {
        let header = format!("t=1700000000,v1={STRIPE_V1}");
        assert_eq!(
            verify_stripe(STRIPE_BODY, STRIPE_SECRET, Some(&header)),
            Ok(())
        );
    }

    #[test]
    fn stripe_accepts_any_v1_during_secret_rotation() {
        let header = format!("t=1700000000,v1={},v1={STRIPE_V1}", "ab".repeat(32));
        assert_eq!(
            verify_stripe(STRIPE_BODY, STRIPE_SECRET, Some(&header)),
            Ok(())
        );
    }

    #[test]
    fn stripe_ignores_v0_and_spaces() {
        let header = format!("t=1700000000, v1={STRIPE_V1}, v0=deadbeef");
        assert_eq!(
            verify_stripe(STRIPE_BODY, STRIPE_SECRET, Some(&header)),
            Ok(())
        );
    }

    #[test]
    fn stripe_rejects_tampered_body() {
        let header = format!("t=1700000000,v1={STRIPE_V1}");
        assert_eq!(
            verify_stripe(br#"{"id":"evt_fake"}"#, STRIPE_SECRET, Some(&header)),
            Err(VerifyError::BadSignature)
        );
    }

    #[test]
    fn stripe_rejects_changed_timestamp() {
        let header = format!("t=1700000001,v1={STRIPE_V1}");
        assert_eq!(
            verify_stripe(STRIPE_BODY, STRIPE_SECRET, Some(&header)),
            Err(VerifyError::BadSignature)
        );
    }

    #[test]
    fn stripe_rejects_missing_header() {
        assert_eq!(
            verify_stripe(STRIPE_BODY, STRIPE_SECRET, None),
            Err(VerifyError::MissingHeader("stripe-signature".to_string()))
        );
    }

    #[test]
    fn stripe_rejects_malformed_headers() {
        let cases = [
            format!("v1={STRIPE_V1}"),           // no timestamp
            "t=1700000000".to_string(),          // no v1 signature
            format!("t=1700000000,{STRIPE_V1}"), // part without "="
        ];
        for header in &cases {
            assert_eq!(
                verify_stripe(STRIPE_BODY, STRIPE_SECRET, Some(header)),
                Err(VerifyError::MalformedHeader),
                "header: {header}"
            );
        }
    }
}
