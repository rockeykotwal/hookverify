mod error;

pub use error::VerifyError;

use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;

type HmacSha256 = Hmac<Sha256>;

/// Verifies a GitHub webhook signature from the `X-Hub-Signature-256` header.
pub fn verify_github(body: &[u8], secret: &str, signature_header: &str) -> bool {
    let Some(hex_signature) = signature_header.strip_prefix("sha256=") else {
        return false;
    };
    let Ok(expected) = hex::decode(hex_signature) else {
        return false;
    };

    let mut mac = HmacSha256::new_from_slice(secret.as_bytes())
        .expect("HMAC accepts keys of any length");
    mac.update(body);
    mac.verify_slice(&expected).is_ok()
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
        assert!(verify_github(BODY, SECRET, SIGNATURE));
    }

    #[test]
    fn rejects_tampered_body() {
        assert!(!verify_github(b"Hello, World?", SECRET, SIGNATURE));
    }

    #[test]
    fn rejects_wrong_secret() {
        assert!(!verify_github(BODY, "wrong secret", SIGNATURE));
    }

    #[test]
    fn rejects_missing_prefix() {
        let without_prefix = &SIGNATURE["sha256=".len()..];
        assert!(!verify_github(BODY, SECRET, without_prefix));
    }
}
