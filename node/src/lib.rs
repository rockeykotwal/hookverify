//! Node.js bindings for hookverify, built with napi-rs.
//!
//! This layer only translates between JS values and the Rust core. The
//! friendly API (`verify`, `isValid`, `WebhookVerificationError`) lives in
//! `index.js`, which calls `verify` below and throws on failure.

use std::collections::HashMap;

use hookverify::{Headers, Provider, Scheme, VerifyError, VerifyOptions};
use napi::bindgen_prelude::{Buffer, Either};
use napi_derive::napi;

/// A custom provider, described from JS.
#[napi(object)]
pub struct CustomScheme {
    pub signature_header: String,
    /// What was signed, e.g. "{ts}.{body}". Defaults to "{body}".
    pub payload: Option<String>,
    pub prefix: Option<String>,
    /// "sha256" (default) or "sha512".
    pub algorithm: Option<String>,
    /// "hex" (default) or "base64".
    pub encoding: Option<String>,
    pub timestamp_header: Option<String>,
    pub id_header: Option<String>,
}

#[napi(object)]
pub struct NativeOptions {
    pub tolerance_seconds: Option<f64>,
    pub now: Option<f64>,
}

/// Why verification failed. `null` is returned on success instead.
#[napi(object)]
pub struct Failure {
    pub code: String,
    pub message: String,
}

/// Verifies a webhook. Returns `null` if valid, otherwise the failure.
///
/// Synchronous on purpose: an HMAC takes microseconds, so moving it to a
/// background thread would cost more than the work itself.
#[napi]
pub fn verify(
    provider: Either<String, CustomScheme>,
    body: Buffer,
    headers: HashMap<String, String>,
    secret: String,
    options: Option<NativeOptions>,
) -> Option<Failure> {
    match run(provider, &body, headers, &secret, options) {
        Ok(()) => None,
        Err(err) => Some(Failure {
            code: err.code().to_string(),
            message: err.to_string(),
        }),
    }
}

fn run(
    provider: Either<String, CustomScheme>,
    body: &[u8],
    headers: HashMap<String, String>,
    secret: &str,
    options: Option<NativeOptions>,
) -> Result<(), VerifyError> {
    let provider = match provider {
        Either::A(name) => name.parse::<Provider>()?,
        Either::B(custom) => Provider::Custom(build_scheme(custom)?),
    };
    let headers: Headers = headers.into_iter().collect();
    let options = options
        .map(|options| VerifyOptions {
            // index.js has already checked these are non-negative integers.
            tolerance_seconds: options.tolerance_seconds.map(|seconds| seconds as u64),
            now: options.now.map(|now| now as i64),
        })
        .unwrap_or_default();

    hookverify::verify(&provider, body, &headers, secret, &options)
}

fn build_scheme(custom: CustomScheme) -> Result<Scheme, VerifyError> {
    let template = custom.payload.as_deref().unwrap_or("{body}");
    let mut scheme = Scheme::new(&custom.signature_header, template)?;

    if let Some(prefix) = &custom.prefix {
        scheme = scheme.prefix(prefix);
    }
    if let Some(algorithm) = &custom.algorithm {
        scheme = scheme.algorithm(algorithm.parse()?);
    }
    if let Some(encoding) = &custom.encoding {
        scheme = scheme.encoding(encoding.parse()?);
    }
    if let Some(name) = &custom.timestamp_header {
        scheme = scheme.timestamp_header(name);
    }
    if let Some(name) = &custom.id_header {
        scheme = scheme.id_header(name);
    }
    Ok(scheme)
}
