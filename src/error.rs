use thiserror::Error;

/// Why a webhook failed verification.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum VerifyError {
    #[error("missing header: {0}")]
    MissingHeader(String),

    #[error("signature header is malformed")]
    MalformedHeader,

    #[error("signature does not match")]
    BadSignature,

    #[error("timestamp is outside the allowed tolerance")]
    TimestampExpired,

    #[error("unsupported option: {0}")]
    UnsupportedOption(String),

    #[error("unknown provider: {0}")]
    UnknownProvider(String),

    #[error("invalid scheme: {0}")]
    InvalidScheme(String),

    #[error("secret is not in the expected format")]
    InvalidSecret,
}

impl VerifyError {
    /// Stable code for JavaScript callers, e.g. "MISSING_HEADER".
    pub fn code(&self) -> &'static str {
        match self {
            VerifyError::MissingHeader(_) => "MISSING_HEADER",
            VerifyError::MalformedHeader => "MALFORMED_HEADER",
            VerifyError::BadSignature => "BAD_SIGNATURE",
            VerifyError::TimestampExpired => "TIMESTAMP_EXPIRED",
            VerifyError::UnsupportedOption(_) => "UNSUPPORTED_OPTION",
            VerifyError::UnknownProvider(_) => "UNKNOWN_PROVIDER",
            VerifyError::InvalidScheme(_) => "INVALID_SCHEME",
            VerifyError::InvalidSecret => "INVALID_SECRET",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn has_stable_codes() {
        assert_eq!(VerifyError::MalformedHeader.code(), "MALFORMED_HEADER");
        assert_eq!(VerifyError::BadSignature.code(), "BAD_SIGNATURE");
        assert_eq!(VerifyError::TimestampExpired.code(), "TIMESTAMP_EXPIRED");
        assert_eq!(VerifyError::InvalidSecret.code(), "INVALID_SECRET");
    }

    #[test]
    fn message_includes_header_name() {
        let err = VerifyError::MissingHeader("x-hub-signature-256".to_string());
        assert_eq!(err.code(), "MISSING_HEADER");
        assert_eq!(err.to_string(), "missing header: x-hub-signature-256");
    }
}
