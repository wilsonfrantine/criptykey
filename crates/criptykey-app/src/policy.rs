//! Session lifetime and clipboard auto-clear policy.

use std::time::Duration;

/// Default inactivity timeout (5 minutes).
pub const DEFAULT_INACTIVITY_TIMEOUT: Duration = Duration::from_secs(300);

/// Default clipboard auto-clear delay (30 seconds).
pub const DEFAULT_CLIPBOARD_CLEAR_AFTER: Duration = Duration::from_secs(30);

/// Policy controlling session expiration and best-effort clipboard clearing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SessionPolicy {
    /// Maximum idle time before the unlocked session expires.
    pub inactivity_timeout: Option<Duration>,
    /// Optional absolute lifetime cap from the moment the session is unlocked.
    pub absolute_timeout: Option<Duration>,
    /// Delay after copying a credential before attempting to clear the clipboard.
    pub clipboard_clear_after: Option<Duration>,
}

impl Default for SessionPolicy {
    fn default() -> Self {
        Self {
            inactivity_timeout: Some(DEFAULT_INACTIVITY_TIMEOUT),
            absolute_timeout: None,
            clipboard_clear_after: Some(DEFAULT_CLIPBOARD_CLEAR_AFTER),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{SessionPolicy, DEFAULT_CLIPBOARD_CLEAR_AFTER, DEFAULT_INACTIVITY_TIMEOUT};

    #[test]
    fn default_policy_matches_spec() {
        let policy = SessionPolicy::default();
        assert_eq!(policy.inactivity_timeout, Some(DEFAULT_INACTIVITY_TIMEOUT));
        assert_eq!(policy.absolute_timeout, None);
        assert_eq!(
            policy.clipboard_clear_after,
            Some(DEFAULT_CLIPBOARD_CLEAR_AFTER)
        );
    }
}
