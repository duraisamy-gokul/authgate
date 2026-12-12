pub(crate) const DEFAULT_CHALLENGE_TTL_SECS: i64 = 10 * 60;
pub(crate) const DEFAULT_CHALLENGE_MAX_ATTEMPTS: i64 = 5;
pub(crate) const DEFAULT_CHALLENGE_COOLDOWN_SECS: i64 = 60;
pub(crate) const CHALLENGE_CODE_DIGITS: usize = 6;
pub(crate) const CHALLENGE_CODE_SPACE: u32 = 1_000_000;
pub(crate) const VERIFY_IDENTIFIER_PURPOSE: &str = "verify_identifier";
pub(crate) const RESET_SECRET_PURPOSE: &str = "reset_secret";
pub(crate) const REDACTED: &str = "<redacted>";
