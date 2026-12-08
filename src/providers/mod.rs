//! Built-in providers. Most are just presets of [`Scheme`]; Stripe and
//! Standard Webhooks pack several signatures into one header, so they get
//! their own small modules.

pub(crate) mod standard_webhooks;
pub(crate) mod stripe;

use std::sync::LazyLock;

use crate::{Encoding, Scheme};

// `LazyLock` builds each preset once, the first time it's used, and then
// reuses it, like a module-level `const` in JS that is computed lazily.

pub(crate) static GITHUB: LazyLock<Scheme> = LazyLock::new(|| {
    Scheme::new("x-hub-signature-256", "{body}")
        .expect("valid preset")
        .prefix("sha256=")
});

pub(crate) static RAZORPAY: LazyLock<Scheme> =
    LazyLock::new(|| Scheme::new("x-razorpay-signature", "{body}").expect("valid preset"));

pub(crate) static SHOPIFY: LazyLock<Scheme> = LazyLock::new(|| {
    Scheme::new("x-shopify-hmac-sha256", "{body}")
        .expect("valid preset")
        .encoding(Encoding::Base64)
});

pub(crate) static SLACK: LazyLock<Scheme> = LazyLock::new(|| {
    Scheme::new("x-slack-signature", "v0:{ts}:{body}")
        .expect("valid preset")
        .prefix("v0=")
        .timestamp_header("x-slack-request-timestamp")
});
