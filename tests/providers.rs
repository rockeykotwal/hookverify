//! Integration tests: they use hookverify exactly as a user would, through
//! the public API only. Signatures are real, generated with `openssl`.

use hookverify::{
    Algorithm, Encoding, Headers, Provider, Scheme, VerifyError, VerifyOptions, verify,
};

/// "Now" for timestamped tests: 10 seconds after the webhooks were signed.
const NOW: i64 = 1_700_000_010;

fn at_now() -> VerifyOptions {
    VerifyOptions {
        now: Some(NOW),
        ..VerifyOptions::default()
    }
}

fn headers(pairs: &[(&str, &str)]) -> Headers {
    pairs.iter().copied().collect()
}

// ---------- GitHub (example from GitHub's docs) ----------

const GITHUB_SECRET: &str = "It's a Secret to Everybody";
const GITHUB_BODY: &[u8] = b"Hello, World!";
const GITHUB_SIGNATURE: &str =
    "sha256=757107ea0eb2509fc211221cce984b8a37570b6d7586c22c46f4379c8b043e17";

fn github(body: &[u8], header: Option<&str>, options: &VerifyOptions) -> Result<(), VerifyError> {
    let headers = match header {
        Some(value) => headers(&[("X-Hub-Signature-256", value)]),
        None => Headers::new(),
    };
    verify(&Provider::GitHub, body, &headers, GITHUB_SECRET, options)
}

#[test]
fn github_valid() {
    assert_eq!(
        github(
            GITHUB_BODY,
            Some(GITHUB_SIGNATURE),
            &VerifyOptions::default()
        ),
        Ok(())
    );
}

#[test]
fn github_rejects_tampered_body() {
    assert_eq!(
        github(
            b"Hello, World?",
            Some(GITHUB_SIGNATURE),
            &VerifyOptions::default()
        ),
        Err(VerifyError::BadSignature)
    );
}

#[test]
fn github_rejects_wrong_secret() {
    let headers = headers(&[("x-hub-signature-256", GITHUB_SIGNATURE)]);
    assert_eq!(
        verify(
            &Provider::GitHub,
            GITHUB_BODY,
            &headers,
            "wrong",
            &VerifyOptions::default()
        ),
        Err(VerifyError::BadSignature)
    );
}

#[test]
fn github_rejects_missing_or_malformed_header() {
    let defaults = VerifyOptions::default();
    assert_eq!(
        github(GITHUB_BODY, None, &defaults),
        Err(VerifyError::MissingHeader(
            "x-hub-signature-256".to_string()
        ))
    );
    assert_eq!(
        github(GITHUB_BODY, Some(&GITHUB_SIGNATURE[7..]), &defaults),
        Err(VerifyError::MalformedHeader)
    );
    assert_eq!(
        github(GITHUB_BODY, Some("sha256=not-hex"), &defaults),
        Err(VerifyError::MalformedHeader)
    );
}

#[test]
fn github_rejects_tolerance_option() {
    let options = VerifyOptions {
        tolerance_seconds: Some(300),
        ..VerifyOptions::default()
    };
    assert!(matches!(
        github(GITHUB_BODY, Some(GITHUB_SIGNATURE), &options),
        Err(VerifyError::UnsupportedOption(_))
    ));
}

// ---------- Razorpay ----------

#[test]
fn razorpay_valid_and_tampered() {
    let secret = "razorpay_test_secret";
    let headers = headers(&[(
        "X-Razorpay-Signature",
        "79077f62d3b5187e94b27a969fe69473bf4ad2a53ff7825aba3be2272ced9b79",
    )]);
    let defaults = VerifyOptions::default();
    assert_eq!(
        verify(
            &Provider::Razorpay,
            br#"{"event":"payment.captured"}"#,
            &headers,
            secret,
            &defaults
        ),
        Ok(())
    );
    assert_eq!(
        verify(
            &Provider::Razorpay,
            br#"{"event":"payment.failed"}"#,
            &headers,
            secret,
            &defaults
        ),
        Err(VerifyError::BadSignature)
    );
}

// ---------- Shopify ----------

#[test]
fn shopify_valid_and_invalid_base64() {
    let secret = "shopify_test_secret";
    let body = br#"{"id":820982911946154508,"topic":"orders/create"}"#;
    let defaults = VerifyOptions::default();
    let valid = headers(&[(
        "X-Shopify-Hmac-Sha256",
        "PteNpLu4hhQxuLBWRLrEnCxyzQWX4RLReVA1RwRYh4o=",
    )]);
    assert_eq!(
        verify(&Provider::Shopify, body, &valid, secret, &defaults),
        Ok(())
    );

    let invalid = headers(&[("X-Shopify-Hmac-Sha256", "not base64!")]);
    assert_eq!(
        verify(&Provider::Shopify, body, &invalid, secret, &defaults),
        Err(VerifyError::MalformedHeader)
    );
}

// ---------- Stripe ----------

const STRIPE_SECRET: &str = "whsec_test_secret";
const STRIPE_BODY: &[u8] = br#"{"id":"evt_test","type":"payment_intent.succeeded"}"#;
const STRIPE_V1: &str = "1fa069bafb0fb0ec61ca8e80964ba68904130b9623f205d87d85ad75d5de7d02";

fn stripe(body: &[u8], header: &str, options: &VerifyOptions) -> Result<(), VerifyError> {
    let headers = headers(&[("Stripe-Signature", header)]);
    verify(&Provider::Stripe, body, &headers, STRIPE_SECRET, options)
}

#[test]
fn stripe_valid() {
    let header = format!("t=1700000000,v1={STRIPE_V1}");
    assert_eq!(stripe(STRIPE_BODY, &header, &at_now()), Ok(()));
}

#[test]
fn stripe_accepts_any_v1_during_secret_rotation() {
    let header = format!(
        "t=1700000000,v1={},v1={STRIPE_V1},v0=ignored",
        "ab".repeat(32)
    );
    assert_eq!(stripe(STRIPE_BODY, &header, &at_now()), Ok(()));
}

#[test]
fn stripe_rejects_tampered_body_or_timestamp() {
    let header = format!("t=1700000000,v1={STRIPE_V1}");
    assert_eq!(
        stripe(br#"{"id":"evt_fake"}"#, &header, &at_now()),
        Err(VerifyError::BadSignature)
    );
    let moved = format!("t=1700000001,v1={STRIPE_V1}");
    assert_eq!(
        stripe(STRIPE_BODY, &moved, &at_now()),
        Err(VerifyError::BadSignature)
    );
}

#[test]
fn stripe_rejects_replayed_webhook() {
    let header = format!("t=1700000000,v1={STRIPE_V1}");
    let an_hour_later = VerifyOptions {
        now: Some(1_700_003_600),
        ..VerifyOptions::default()
    };
    assert_eq!(
        stripe(STRIPE_BODY, &header, &an_hour_later),
        Err(VerifyError::TimestampExpired)
    );

    let wider_window = VerifyOptions {
        tolerance_seconds: Some(7200),
        ..an_hour_later
    };
    assert_eq!(stripe(STRIPE_BODY, &header, &wider_window), Ok(()));
}

// ---------- Slack ----------

#[test]
fn slack_valid_and_replayed() {
    let secret = "slack_test_secret";
    let body = b"token=abc&team_id=T1";
    let headers = headers(&[
        (
            "X-Slack-Signature",
            "v0=8af4f64f906b255527bf324a2913598abd9934be90d07f18e8a17953b1ce1ab8",
        ),
        ("X-Slack-Request-Timestamp", "1700000000"),
    ]);
    assert_eq!(
        verify(&Provider::Slack, body, &headers, secret, &at_now()),
        Ok(())
    );

    let next_day = VerifyOptions {
        now: Some(1_700_086_400),
        ..VerifyOptions::default()
    };
    assert_eq!(
        verify(&Provider::Slack, body, &headers, secret, &next_day),
        Err(VerifyError::TimestampExpired)
    );
}

#[test]
fn slack_requires_timestamp_header() {
    let headers = headers(&[("X-Slack-Signature", "v0=00")]);
    assert_eq!(
        verify(&Provider::Slack, b"", &headers, "s", &at_now()),
        Err(VerifyError::MissingHeader(
            "x-slack-request-timestamp".to_string()
        ))
    );
}

// ---------- Standard Webhooks ----------

/// A fake test key, not a real secret. Standard Webhooks secrets are
/// `whsec_` + base64(key); it's built at runtime so the test reads clearly
/// and secret scanners don't mistake it for a leaked credential.
const STANDARD_KEY: &[u8] = b"standard-webhooks-test-key-32byt";

fn standard_secret() -> String {
    use base64::Engine;
    format!(
        "whsec_{}",
        base64::engine::general_purpose::STANDARD.encode(STANDARD_KEY)
    )
}
const STANDARD_BODY: &[u8] = br#"{"type":"user.created"}"#;

fn standard(signature: &str, secret: &str) -> Result<(), VerifyError> {
    let headers = headers(&[
        ("webhook-id", "msg_test"),
        ("webhook-timestamp", "1700000000"),
        ("webhook-signature", signature),
    ]);
    verify(
        &Provider::StandardWebhooks,
        STANDARD_BODY,
        &headers,
        secret,
        &at_now(),
    )
}

#[test]
fn standard_webhooks_valid_with_several_signatures() {
    let signature = "v1a,ignored v1,bm9wZQ== v1,SMic3XueazPyCgrcLInWT/1a6iUynCL8G79sWsm5I7s=";
    assert_eq!(standard(signature, &standard_secret()), Ok(()));
}

#[test]
fn standard_webhooks_rejects_bad_signature_and_secret() {
    assert_eq!(
        standard("v1,bm9wZQ==", &standard_secret()),
        Err(VerifyError::BadSignature)
    );
    assert_eq!(
        standard("v2,abc", &standard_secret()),
        Err(VerifyError::MalformedHeader)
    );
    assert_eq!(
        standard(
            "v1,SMic3XueazPyCgrcLInWT/1a6iUynCL8G79sWsm5I7s=",
            "whsec_%%%"
        ),
        Err(VerifyError::InvalidSecret)
    );
}

// ---------- Custom schemes ----------

#[test]
fn custom_scheme_sha512() {
    let scheme = Scheme::new("X-Acme-Signature", "{body}")
        .unwrap()
        .prefix("sha512=")
        .algorithm(Algorithm::Sha512);
    let headers = headers(&[(
        "x-acme-signature",
        "sha512=6133b6d8544b26b45800601af37664ff0c4564d16afad0268c9d6e4e4f425bdf8183600474ebf8f382016a41c8b9b3449a5a8e27e005108b53b4aff4f0572bb2",
    )]);
    let provider = Provider::Custom(scheme);
    let defaults = VerifyOptions::default();
    let body = br#"{"event":"order.paid"}"#;

    assert_eq!(
        verify(&provider, body, &headers, "custom_test_secret", &defaults),
        Ok(())
    );
    assert_eq!(
        verify(&provider, b"{}", &headers, "custom_test_secret", &defaults),
        Err(VerifyError::BadSignature)
    );
}

#[test]
fn custom_scheme_can_describe_slack() {
    // Slack's built-in preset, rebuilt by hand: proves custom schemes are
    // as capable as the presets.
    let scheme = Scheme::new("X-Slack-Signature", "v0:{ts}:{body}")
        .unwrap()
        .prefix("v0=")
        .encoding(Encoding::Hex)
        .timestamp_header("X-Slack-Request-Timestamp");
    let headers = headers(&[
        (
            "X-Slack-Signature",
            "v0=8af4f64f906b255527bf324a2913598abd9934be90d07f18e8a17953b1ce1ab8",
        ),
        ("X-Slack-Request-Timestamp", "1700000000"),
    ]);
    assert_eq!(
        verify(
            &Provider::Custom(scheme),
            b"token=abc&team_id=T1",
            &headers,
            "slack_test_secret",
            &at_now()
        ),
        Ok(())
    );
}

#[test]
fn custom_scheme_using_ts_without_header_is_invalid() {
    let scheme = Scheme::new("x-sig", "{ts}.{body}").unwrap();
    let headers = headers(&[("x-sig", "00")]);
    assert!(matches!(
        verify(
            &Provider::Custom(scheme),
            b"",
            &headers,
            "s",
            &VerifyOptions::default()
        ),
        Err(VerifyError::InvalidScheme(_))
    ));
}

// ---------- Provider names ----------

#[test]
fn parses_provider_names() {
    assert_eq!("Stripe".parse::<Provider>(), Ok(Provider::Stripe));
    assert_eq!("svix".parse::<Provider>(), Ok(Provider::StandardWebhooks));
    assert_eq!(
        "paypal".parse::<Provider>(),
        Err(VerifyError::UnknownProvider("paypal".to_string()))
    );
}
