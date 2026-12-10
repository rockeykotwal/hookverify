//! Fast, safe webhook signature verification.
//!
//! ```
//! use hookverify::{Headers, Provider, VerifyOptions, verify};
//!
//! let body = b"Hello, World!";
//! let headers = Headers::from_iter([(
//!     "X-Hub-Signature-256",
//!     "sha256=757107ea0eb2509fc211221cce984b8a37570b6d7586c22c46f4379c8b043e17",
//! )]);
//! let secret = "It's a Secret to Everybody";
//!
//! verify(&Provider::GitHub, body, &headers, secret, &VerifyOptions::default())?;
//! # Ok::<(), hookverify::VerifyError>(())
//! ```

mod crypto;
mod error;
mod headers;
mod providers;
mod scheme;
mod timestamp;

use std::str::FromStr;

pub use crypto::{Algorithm, Encoding};
pub use error::VerifyError;
pub use headers::Headers;
pub use scheme::Scheme;

/// Default replay window for providers that sign a timestamp: 5 minutes.
pub const DEFAULT_TOLERANCE_SECONDS: u64 = 300;

/// Who sent the webhook, and so how it was signed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Provider {
    GitHub,
    Razorpay,
    Shopify,
    Stripe,
    Slack,
    StandardWebhooks,
    /// Any other HMAC-based provider, described by a [`Scheme`].
    Custom(Scheme),
}

/// `"stripe".parse::<Provider>()`, used when the provider name comes from JS.
impl FromStr for Provider {
    type Err = VerifyError;

    fn from_str(name: &str) -> Result<Self, Self::Err> {
        match name.to_ascii_lowercase().as_str() {
            "github" => Ok(Provider::GitHub),
            "razorpay" => Ok(Provider::Razorpay),
            "shopify" => Ok(Provider::Shopify),
            "stripe" => Ok(Provider::Stripe),
            "slack" => Ok(Provider::Slack),
            "standard-webhooks" | "standardwebhooks" | "svix" => Ok(Provider::StandardWebhooks),
            _ => Err(VerifyError::UnknownProvider(name.to_string())),
        }
    }
}

/// Optional settings. `VerifyOptions::default()` is right for most uses.
#[derive(Debug, Clone, Default)]
pub struct VerifyOptions {
    /// Replay window for timestamped providers (Stripe, Slack, Standard
    /// Webhooks, custom schemes with a timestamp header). Defaults to
    /// [`DEFAULT_TOLERANCE_SECONDS`]. Setting it for a provider that doesn't
    /// sign a timestamp is an `UnsupportedOption` error, so nobody believes
    /// they have replay protection when they don't.
    pub tolerance_seconds: Option<u64>,

    /// "Now" as a Unix timestamp. Leave it `None` to use the system clock;
    /// set it in tests to check old webhooks deterministically.
    pub now: Option<i64>,
}

impl VerifyOptions {
    pub(crate) fn tolerance(&self) -> u64 {
        self.tolerance_seconds.unwrap_or(DEFAULT_TOLERANCE_SECONDS)
    }

    pub(crate) fn now(&self) -> i64 {
        self.now.unwrap_or_else(timestamp::unix_now)
    }
}

/// Verifies a webhook. `body` must be the exact bytes received, before any
/// JSON parsing. Returns `Ok(())` if the signature is valid.
pub fn verify(
    provider: &Provider,
    body: &[u8],
    headers: &Headers,
    secret: &str,
    options: &VerifyOptions,
) -> Result<(), VerifyError> {
    // An HMAC with an empty key is one anyone can compute, so a missing
    // secret (e.g. an unset environment variable) must never verify.
    if secret.is_empty() {
        return Err(VerifyError::InvalidSecret);
    }
    match provider {
        Provider::GitHub => providers::GITHUB.verify(body, headers, secret, options),
        Provider::Razorpay => providers::RAZORPAY.verify(body, headers, secret, options),
        Provider::Shopify => providers::SHOPIFY.verify(body, headers, secret, options),
        Provider::Slack => providers::SLACK.verify(body, headers, secret, options),
        Provider::Stripe => providers::stripe::verify(body, headers, secret, options),
        Provider::StandardWebhooks => {
            providers::standard_webhooks::verify(body, headers, secret, options)
        }
        Provider::Custom(scheme) => scheme.verify(body, headers, secret, options),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_empty_secret_for_every_provider() {
        // The secret is checked before any header, so the headers don't matter.
        let headers = Headers::new();
        for provider in [
            Provider::GitHub,
            Provider::Razorpay,
            Provider::Shopify,
            Provider::Stripe,
            Provider::Slack,
            Provider::StandardWebhooks,
        ] {
            assert_eq!(
                verify(
                    &provider,
                    b"Hello, World!",
                    &headers,
                    "",
                    &VerifyOptions::default()
                ),
                Err(VerifyError::InvalidSecret),
                "provider: {provider:?}"
            );
        }
    }
}
