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
    verify_hmac_sha256(body, secret, &signature)
}

/// Verifies a Razorpay webhook signature from the `X-Razorpay-Signature` header.
pub fn verify_razorpay(
    body: &[u8],
    secret: &str,
    signature_header: Option<&str>,
) -> Result<(), VerifyError> {
    let header = require_header(signature_header, "x-razorpay-signature")?;
    let signature = decode_hex(header)?;
    verify_hmac_sha256(body, secret, &signature)
}

/// Verifies a Shopify webhook signature from the `X-Shopify-Hmac-Sha256` header.
pub fn verify_shopify(
    body: &[u8],
    secret: &str,
    signature_header: Option<&str>,
) -> Result<(), VerifyError> {
    let header = require_header(signature_header, "x-shopify-hmac-sha256")?;
    let signature = decode_base64(header)?;
    verify_hmac_sha256(body, secret, &signature)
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

/// Checks, in constant time, that `signature` is the HMAC-SHA256 of `body`.
fn verify_hmac_sha256(body: &[u8], secret: &str, signature: &[u8]) -> Result<(), VerifyError> {
    let mut mac =
        HmacSha256::new_from_slice(secret.as_bytes()).expect("HMAC accepts keys of any length");
    mac.update(body);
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
}
