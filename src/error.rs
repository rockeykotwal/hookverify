use thiserror::Error;

/// Why a webhook failed verification.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum VerifyError {
    #[error("missing header: {0}")]
    MissingHeader(String),

    #[error("signature header is malformed")]
    MalformedHeader,

    #[error("signature does not match")]
    BadSignature,
}

impl VerifyError {
    /// Stable code for JavaScript callers, e.g. "MISSING_HEADER".
    pub fn code(&self) -> &'static str {
        match self {
            VerifyError::MissingHeader(_) => "MISSING_HEADER",
            VerifyError::MalformedHeader => "MALFORMED_HEADER",
            VerifyError::BadSignature => "BAD_SIGNATURE",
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
    }

    #[test]
    fn message_includes_header_name() {
        let err = VerifyError::MissingHeader("x-hub-signature-256".to_string());
        assert_eq!(err.code(), "MISSING_HEADER");
        assert_eq!(err.to_string(), "missing header: x-hub-signature-256");
    }
}
