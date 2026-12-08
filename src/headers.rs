use std::collections::HashMap;

use crate::VerifyError;

/// HTTP headers with case-insensitive names.
///
/// Node lowercases header names but other frameworks don't, so every name is
/// stored and looked up in lowercase.
#[derive(Debug, Clone, Default)]
pub struct Headers {
    map: HashMap<String, String>,
}

impl Headers {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&mut self, name: &str, value: impl Into<String>) {
        self.map.insert(name.to_ascii_lowercase(), value.into());
    }

    pub fn get(&self, name: &str) -> Option<&str> {
        self.map.get(&name.to_ascii_lowercase()).map(String::as_str)
    }

    /// Like `get`, but a missing header is a `MissingHeader` error.
    pub(crate) fn require(&self, name: &str) -> Result<&str, VerifyError> {
        self.get(name)
            .ok_or_else(|| VerifyError::MissingHeader(name.to_ascii_lowercase()))
    }
}

/// Lets you build headers from any list of pairs:
/// `Headers::from_iter([("Stripe-Signature", "t=…")])` or `.collect()`.
impl<K: AsRef<str>, V: Into<String>> FromIterator<(K, V)> for Headers {
    fn from_iter<I: IntoIterator<Item = (K, V)>>(pairs: I) -> Self {
        let mut headers = Headers::new();
        for (name, value) in pairs {
            headers.insert(name.as_ref(), value);
        }
        headers
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_are_case_insensitive() {
        let headers = Headers::from_iter([("X-Hub-Signature-256", "sha256=abc")]);
        assert_eq!(headers.get("x-hub-signature-256"), Some("sha256=abc"));
        assert_eq!(headers.get("X-HUB-SIGNATURE-256"), Some("sha256=abc"));
    }

    #[test]
    fn require_reports_the_missing_name() {
        let headers = Headers::new();
        assert_eq!(
            headers.require("Stripe-Signature"),
            Err(VerifyError::MissingHeader("stripe-signature".to_string()))
        );
    }
}
