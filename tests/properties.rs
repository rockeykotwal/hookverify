//! Property tests: instead of a few hand-picked examples, proptest generates
//! thousands of random inputs and checks rules that must always hold.
//! If one fails, it shrinks the input to the smallest failing case.

use hmac::{Hmac, KeyInit, Mac};
use hookverify::{Headers, Provider, Scheme, VerifyError, VerifyOptions, verify};
use proptest::prelude::*;
use sha2::Sha256;

const SECRET: &str = "property_test_secret";

fn github_header(body: &[u8]) -> String {
    let mut mac = Hmac::<Sha256>::new_from_slice(SECRET.as_bytes()).unwrap();
    mac.update(body);
    format!("sha256={}", hex::encode(mac.finalize().into_bytes()))
}

fn stripe_header(timestamp: i64, body: &[u8]) -> String {
    let mut mac = Hmac::<Sha256>::new_from_slice(SECRET.as_bytes()).unwrap();
    mac.update(format!("{timestamp}.").as_bytes());
    mac.update(body);
    format!(
        "t={timestamp},v1={}",
        hex::encode(mac.finalize().into_bytes())
    )
}

fn all_providers() -> Vec<Provider> {
    vec![
        Provider::GitHub,
        Provider::Razorpay,
        Provider::Shopify,
        Provider::Stripe,
        Provider::Slack,
        Provider::StandardWebhooks,
    ]
}

proptest! {
    /// A correctly signed body always verifies, whatever its bytes.
    #[test]
    fn any_signed_body_verifies(body in prop::collection::vec(any::<u8>(), 0..4096)) {
        let headers = Headers::from_iter([("x-hub-signature-256", github_header(&body))]);
        prop_assert_eq!(
            verify(&Provider::GitHub, &body, &headers, SECRET, &VerifyOptions::default()),
            Ok(())
        );
    }

    /// Changing any single byte of the body always breaks the signature.
    #[test]
    fn any_changed_byte_is_rejected(
        body in prop::collection::vec(any::<u8>(), 1..4096),
        position in any::<prop::sample::Index>(),
        flip in 1u8..=255,
    ) {
        let headers = Headers::from_iter([("x-hub-signature-256", github_header(&body))]);
        let mut tampered = body.clone();
        let i = position.index(tampered.len());
        tampered[i] ^= flip;

        prop_assert_eq!(
            verify(&Provider::GitHub, &tampered, &headers, SECRET, &VerifyOptions::default()),
            Err(VerifyError::BadSignature)
        );
    }

    /// Stripe: a valid signature is accepted exactly when the timestamp is
    /// within the tolerance, in either direction.
    #[test]
    fn stripe_tolerance_is_exact(
        signed_at in 0i64..4_000_000_000,
        offset in -1000i64..1000,
        tolerance in 0u64..600,
    ) {
        let body = b"{\"id\":\"evt_prop\"}";
        let headers = Headers::from_iter([("stripe-signature", stripe_header(signed_at, body))]);
        let options = VerifyOptions { tolerance_seconds: Some(tolerance), now: Some(signed_at + offset) };
        let result = verify(&Provider::Stripe, body, &headers, SECRET, &options);

        if offset.unsigned_abs() <= tolerance {
            prop_assert_eq!(result, Ok(()));
        } else {
            prop_assert_eq!(result, Err(VerifyError::TimestampExpired));
        }
    }

    /// Hostile or garbage headers never panic (which would crash a Node
    /// process); every provider returns an error instead.
    #[test]
    fn garbage_headers_never_panic(
        values in prop::collection::vec(".{0,200}", 4),
        body in prop::collection::vec(any::<u8>(), 0..256),
    ) {
        let names = [
            "x-hub-signature-256", "x-razorpay-signature", "x-shopify-hmac-sha256",
            "stripe-signature", "x-slack-signature", "x-slack-request-timestamp",
            "webhook-id", "webhook-timestamp", "webhook-signature",
        ];
        let headers: Headers = names
            .iter()
            .enumerate()
            .map(|(i, name)| (*name, values[i % values.len()].clone()))
            .collect();

        for provider in all_providers() {
            let result = verify(&provider, &body, &headers, "whsec_c2VjcmV0", &VerifyOptions::default());
            prop_assert!(result.is_err(), "{:?} accepted garbage", provider);
        }
    }

    /// Any template string either builds a scheme or returns InvalidScheme:
    /// never a panic.
    #[test]
    fn any_template_is_handled(template in ".{0,64}") {
        match Scheme::new("x-sig", &template) {
            Ok(_) | Err(VerifyError::InvalidScheme(_)) => {}
            Err(other) => prop_assert!(false, "unexpected error {:?}", other),
        }
    }
}
