use std::str::FromStr;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use hmac::{Hmac, KeyInit, Mac};
use sha2::{Sha256, Sha512};

use crate::VerifyError;

/// The hash function inside the HMAC.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Algorithm {
    Sha256,
    Sha512,
}

/// How the signature is written as text in the header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Encoding {
    Hex,
    Base64,
}

impl FromStr for Algorithm {
    type Err = VerifyError;

    fn from_str(name: &str) -> Result<Self, Self::Err> {
        match name.to_ascii_lowercase().as_str() {
            "sha256" => Ok(Algorithm::Sha256),
            "sha512" => Ok(Algorithm::Sha512),
            _ => Err(VerifyError::InvalidScheme(format!(
                "unknown algorithm \"{name}\" (expected sha256 or sha512)"
            ))),
        }
    }
}

impl FromStr for Encoding {
    type Err = VerifyError;

    fn from_str(name: &str) -> Result<Self, Self::Err> {
        match name.to_ascii_lowercase().as_str() {
            "hex" => Ok(Encoding::Hex),
            "base64" => Ok(Encoding::Base64),
            _ => Err(VerifyError::InvalidScheme(format!(
                "unknown encoding \"{name}\" (expected hex or base64)"
            ))),
        }
    }
}

impl Encoding {
    /// Turns the signature text from a header back into raw bytes.
    pub(crate) fn decode(self, text: &str) -> Result<Vec<u8>, VerifyError> {
        let decoded = match self {
            Encoding::Hex => hex::decode(text).ok(),
            Encoding::Base64 => BASE64.decode(text).ok(),
        };
        decoded.ok_or(VerifyError::MalformedHeader)
    }
}

/// Checks, in constant time, that `signature` is the HMAC of the payload.
///
/// The payload is given in parts (e.g. timestamp, ".", body) so the body is
/// never copied just to glue strings together.
pub(crate) fn verify_hmac(
    algorithm: Algorithm,
    key: &[u8],
    payload: &[&[u8]],
    signature: &[u8],
) -> Result<(), VerifyError> {
    match algorithm {
        Algorithm::Sha256 => verify_with::<Hmac<Sha256>>(key, payload, signature),
        Algorithm::Sha512 => verify_with::<Hmac<Sha512>>(key, payload, signature),
    }
}

/// The same check for any HMAC type `M`: one generic function instead of a
/// copy per hash algorithm.
fn verify_with<M: Mac + KeyInit>(
    key: &[u8],
    payload: &[&[u8]],
    signature: &[u8],
) -> Result<(), VerifyError> {
    let mut mac = <M as KeyInit>::new_from_slice(key).expect("HMAC accepts keys of any length");
    for part in payload {
        mac.update(part);
    }
    mac.verify_slice(signature)
        .map_err(|_| VerifyError::BadSignature)
}

/// True if any of the encoded `signatures` is valid. Providers such as Stripe
/// send several during secret rotation; one match is enough.
pub(crate) fn any_signature_matches(
    signatures: &[&str],
    encoding: Encoding,
    algorithm: Algorithm,
    key: &[u8],
    payload: &[&[u8]],
) -> bool {
    signatures
        .iter()
        .any(|encoded| match encoding.decode(encoded) {
            Ok(signature) => verify_hmac(algorithm, key, payload, &signature).is_ok(),
            Err(_) => false,
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_names_case_insensitively() {
        assert_eq!("SHA512".parse::<Algorithm>(), Ok(Algorithm::Sha512));
        assert_eq!("Base64".parse::<Encoding>(), Ok(Encoding::Base64));
        assert!("md5".parse::<Algorithm>().is_err());
    }

    #[test]
    fn payload_parts_equal_one_joined_payload() {
        // openssl: printf 'Hello, World!' | openssl dgst -sha256 -hmac "It's a Secret to Everybody"
        let signature =
            hex::decode("757107ea0eb2509fc211221cce984b8a37570b6d7586c22c46f4379c8b043e17")
                .unwrap();
        let key = b"It's a Secret to Everybody";
        let parts: [&[u8]; 3] = [b"Hello", b", ", b"World!"];
        assert_eq!(
            verify_hmac(Algorithm::Sha256, key, &parts, &signature),
            Ok(())
        );
    }
}
