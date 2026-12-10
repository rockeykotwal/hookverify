use crate::crypto::{Algorithm, Encoding, verify_hmac};
use crate::timestamp::check_timestamp;
use crate::{Headers, VerifyError, VerifyOptions};

/// Describes how a provider signs its webhooks, so any HMAC-based provider
/// can be verified without new code. GitHub, Razorpay, Shopify and Slack are
/// built in as presets of this same type.
///
/// ```
/// use hookverify::{Algorithm, Scheme};
///
/// let acme = Scheme::new("X-Acme-Signature", "{ts}.{body}")?
///     .prefix("sha512=")
///     .algorithm(Algorithm::Sha512)
///     .timestamp_header("X-Acme-Timestamp");
/// # Ok::<(), hookverify::VerifyError>(())
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Scheme {
    signature_header: String,
    prefix: Option<String>,
    payload: Vec<Segment>,
    algorithm: Algorithm,
    encoding: Encoding,
    timestamp_header: Option<String>,
    id_header: Option<String>,
}

/// One piece of the signed payload template, e.g. `v0:{ts}:{body}` is
/// `[Literal("v0:"), Timestamp, Literal(":"), Body]`.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Segment {
    Literal(String),
    Body,
    Timestamp,
    Id,
}

impl Scheme {
    /// Starts a scheme with HMAC-SHA256 and hex encoding.
    ///
    /// `payload_template` says what was signed. It must include `{body}` and
    /// may use `{ts}` (needs `timestamp_header`) and `{id}` (needs `id_header`).
    pub fn new(signature_header: &str, payload_template: &str) -> Result<Self, VerifyError> {
        Ok(Scheme {
            signature_header: signature_header.to_string(),
            prefix: None,
            payload: parse_template(payload_template)?,
            algorithm: Algorithm::Sha256,
            encoding: Encoding::Hex,
            timestamp_header: None,
            id_header: None,
        })
    }

    /// Text before the signature in the header, e.g. `sha256=`.
    pub fn prefix(mut self, prefix: &str) -> Self {
        self.prefix = Some(prefix.to_string());
        self
    }

    pub fn algorithm(mut self, algorithm: Algorithm) -> Self {
        self.algorithm = algorithm;
        self
    }

    pub fn encoding(mut self, encoding: Encoding) -> Self {
        self.encoding = encoding;
        self
    }

    /// Header holding the signed Unix timestamp. Enables replay protection.
    pub fn timestamp_header(mut self, name: &str) -> Self {
        self.timestamp_header = Some(name.to_string());
        self
    }

    /// Header holding a message ID that is part of the signed payload.
    pub fn id_header(mut self, name: &str) -> Self {
        self.id_header = Some(name.to_string());
        self
    }

    /// Checks a webhook against this scheme.
    pub(crate) fn verify(
        &self,
        body: &[u8],
        headers: &Headers,
        secret: &str,
        options: &VerifyOptions,
    ) -> Result<(), VerifyError> {
        self.validate()?;
        if self.timestamp_header.is_none() && options.tolerance_seconds.is_some() {
            return Err(VerifyError::UnsupportedOption(
                "toleranceSeconds: this provider does not sign a timestamp".to_string(),
            ));
        }

        let header = headers.require(&self.signature_header)?;
        let encoded = match &self.prefix {
            Some(prefix) => header
                .strip_prefix(prefix.as_str())
                .ok_or(VerifyError::MalformedHeader)?,
            None => header,
        };
        let signature = self.encoding.decode(encoded.trim())?;

        let timestamp = optional_header(headers, self.timestamp_header.as_deref())?;
        let id = optional_header(headers, self.id_header.as_deref())?;

        let payload = self
            .payload
            .iter()
            .map(|segment| match segment {
                Segment::Literal(text) => Ok(text.as_bytes()),
                Segment::Body => Ok(body),
                Segment::Timestamp => timestamp.map(str::as_bytes).ok_or_else(|| {
                    VerifyError::InvalidScheme("{ts} is used but no timestampHeader is set".into())
                }),
                Segment::Id => id.map(str::as_bytes).ok_or_else(|| {
                    VerifyError::InvalidScheme("{id} is used but no idHeader is set".into())
                }),
            })
            .collect::<Result<Vec<&[u8]>, VerifyError>>()?;

        verify_hmac(self.algorithm, secret.as_bytes(), &payload, &signature)?;

        if let Some(timestamp) = timestamp {
            check_timestamp(timestamp, options.tolerance(), options.now())?;
        }
        Ok(())
    }

    /// Rejects a timestamp or ID header that isn't part of what was signed.
    ///
    /// An unsigned timestamp can be replaced by anyone, so checking it would
    /// look like replay protection without being any: a captured webhook
    /// could be resent with a fresh timestamp and pass.
    fn validate(&self) -> Result<(), VerifyError> {
        if self.timestamp_header.is_some() && !self.payload.contains(&Segment::Timestamp) {
            return Err(VerifyError::InvalidScheme(
                "timestampHeader is set but the payload has no {ts}, so the timestamp \
                 is not signed and gives no replay protection"
                    .to_string(),
            ));
        }
        if self.id_header.is_some() && !self.payload.contains(&Segment::Id) {
            return Err(VerifyError::InvalidScheme(
                "idHeader is set but the payload has no {id}".to_string(),
            ));
        }
        Ok(())
    }
}

/// Reads a header only if the scheme names one.
fn optional_header<'h>(
    headers: &'h Headers,
    name: Option<&str>,
) -> Result<Option<&'h str>, VerifyError> {
    name.map(|name| headers.require(name)).transpose()
}

/// Turns `"v0:{ts}:{body}"` into segments, rejecting unknown placeholders.
fn parse_template(template: &str) -> Result<Vec<Segment>, VerifyError> {
    let mut segments = Vec::new();
    let mut rest = template;

    while let Some(start) = rest.find('{') {
        if start > 0 {
            segments.push(Segment::Literal(rest[..start].to_string()));
        }
        let after_brace = &rest[start + 1..];
        let end = after_brace.find('}').ok_or_else(|| {
            VerifyError::InvalidScheme(format!("unclosed '{{' in \"{template}\""))
        })?;
        segments.push(match &after_brace[..end] {
            "body" => Segment::Body,
            "ts" => Segment::Timestamp,
            "id" => Segment::Id,
            other => {
                return Err(VerifyError::InvalidScheme(format!(
                    "unknown placeholder {{{other}}} (use {{body}}, {{ts}} or {{id}})"
                )));
            }
        });
        rest = &after_brace[end + 1..];
    }
    if !rest.is_empty() {
        segments.push(Segment::Literal(rest.to_string()));
    }

    if !segments.contains(&Segment::Body) {
        return Err(VerifyError::InvalidScheme(
            "payload template must include {body}".to_string(),
        ));
    }
    Ok(segments)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_template_into_segments() {
        assert_eq!(
            parse_template("v0:{ts}:{body}"),
            Ok(vec![
                Segment::Literal("v0:".to_string()),
                Segment::Timestamp,
                Segment::Literal(":".to_string()),
                Segment::Body,
            ])
        );
    }

    #[test]
    fn rejects_unsigned_timestamp_header() {
        // Without {ts} in the payload, an attacker could resend a captured
        // webhook with a fresh timestamp header and pass the replay check.
        let scheme = Scheme::new("x-sig", "{body}")
            .unwrap()
            .timestamp_header("x-ts");
        let headers = Headers::from_iter([("x-sig", "00"), ("x-ts", "1000")]);
        let options = VerifyOptions {
            now: Some(1000),
            ..VerifyOptions::default()
        };
        assert!(matches!(
            scheme.verify(b"body", &headers, "secret", &options),
            Err(VerifyError::InvalidScheme(_))
        ));
    }

    #[test]
    fn rejects_unsigned_id_header() {
        let scheme = Scheme::new("x-sig", "{body}").unwrap().id_header("x-id");
        let headers = Headers::from_iter([("x-sig", "00"), ("x-id", "msg_1")]);
        assert!(matches!(
            scheme.verify(b"body", &headers, "secret", &VerifyOptions::default()),
            Err(VerifyError::InvalidScheme(_))
        ));
    }

    #[test]
    fn rejects_bad_templates() {
        for template in ["{ts}", "{body", "{bodyy}", ""] {
            assert!(
                matches!(parse_template(template), Err(VerifyError::InvalidScheme(_))),
                "template: {template:?}"
            );
        }
    }
}
