use std::time::{SystemTime, UNIX_EPOCH};

use crate::VerifyError;

/// Current time in seconds since 1970 (a Unix timestamp), like `Date.now() / 1000`.
pub(crate) fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs() as i64)
        .unwrap_or(0)
}

/// Replay protection: rejects a signed timestamp that is more than
/// `tolerance_seconds` away from `now`, in the past or the future.
pub(crate) fn check_timestamp(
    timestamp: &str,
    tolerance_seconds: u64,
    now: i64,
) -> Result<(), VerifyError> {
    let signed_at: i64 = timestamp
        .trim()
        .parse()
        .map_err(|_| VerifyError::MalformedHeader)?;

    if now.abs_diff(signed_at) > tolerance_seconds {
        Err(VerifyError::TimestampExpired)
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_within_tolerance() {
        assert_eq!(check_timestamp("1000", 300, 1300), Ok(()));
        assert_eq!(check_timestamp("1000", 300, 700), Ok(()));
    }

    #[test]
    fn rejects_old_and_future_timestamps() {
        assert_eq!(
            check_timestamp("1000", 300, 1301),
            Err(VerifyError::TimestampExpired)
        );
        assert_eq!(
            check_timestamp("1000", 300, 699),
            Err(VerifyError::TimestampExpired)
        );
    }

    #[test]
    fn rejects_non_numeric_timestamp() {
        assert_eq!(
            check_timestamp("yesterday", 300, 1000),
            Err(VerifyError::MalformedHeader)
        );
    }

    #[test]
    fn extreme_values_do_not_overflow() {
        assert_eq!(
            check_timestamp(&i64::MIN.to_string(), 300, i64::MAX),
            Err(VerifyError::TimestampExpired)
        );
    }
}
