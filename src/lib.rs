mod error;

pub use error::VerifyError;

use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;

type HmacSha256 = Hmac<Sha256>;

/// Verifies a GitHub webhook signature from the `X-Hub-Signature-256` header.
pub fn verify_github(
    body: &[u8],
    secret: &str,
    signature_header: Option<&str>,
) -> Result<(), VerifyError> {
    let header = signature_header
        .ok_or_else(|| VerifyError::MissingHeader("x-hub-signature-256".to_string()))?;
    let hex_signature = header
        .strip_prefix("sha256=")
        .ok_or(VerifyError::MalformedHeader)?;
    let expected = hex::decode(hex_signature).map_err(|_| VerifyError::MalformedHeader)?;

    let mut mac = HmacSha256::new_from_slice(secret.as_bytes())
        .expect("HMAC accepts keys of any length");
    mac.update(body);
    mac.verify_slice(&expected)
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
            Err(VerifyError::MissingHeader("x-hub-signature-256".to_string()))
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
}
