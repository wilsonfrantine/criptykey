//! Error types for the CriptyKey application layer.
//!
//! All variants carry only static, non-secret diagnostics so that formatting
//! or logging errors cannot leak passphrases, keys, identifiers, or credentials.

use core::fmt;

use criptykey_core::CryptoError;

/// Error returned by `criptykey-app` operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AppError {
    /// No session is currently unlocked (never unlocked or explicitly locked).
    SessionLocked,
    /// The session expired due to inactivity or absolute lifetime limits.
    SessionExpired,
    /// A clipboard copy was requested with no active generated credential.
    NoActiveCredential,
    /// The clipboard adapter reported a failure.
    ClipboardFailure(&'static str),
    /// A delegated cryptographic core operation failed.
    Crypto(CryptoError),
}

impl From<CryptoError> for AppError {
    fn from(err: CryptoError) -> Self {
        Self::Crypto(err)
    }
}

impl fmt::Display for AppError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SessionLocked => f.write_str("session is locked"),
            Self::SessionExpired => f.write_str("session has expired"),
            Self::NoActiveCredential => f.write_str("no active credential"),
            Self::ClipboardFailure(msg) => write!(f, "clipboard failure: {msg}"),
            Self::Crypto(err) => write!(f, "crypto error: {err}"),
        }
    }
}

impl std::error::Error for AppError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Crypto(err) => Some(err),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::AppError;
    use criptykey_core::CryptoError;
    use std::error::Error;

    #[test]
    fn error_display_is_static_and_clear() {
        let cases = [
            (AppError::SessionLocked, "session is locked"),
            (AppError::SessionExpired, "session has expired"),
            (AppError::NoActiveCredential, "no active credential"),
            (
                AppError::ClipboardFailure("unavailable"),
                "clipboard failure: unavailable",
            ),
            (
                AppError::Crypto(CryptoError::InvalidInput("empty passphrase")),
                "crypto error: invalid input: empty passphrase",
            ),
        ];

        for (err, expected) in cases {
            assert_eq!(err.to_string(), expected);
        }
    }

    #[test]
    fn crypto_error_converts_and_exposes_source() {
        let core_err = CryptoError::UnsupportedTemplate;
        let app_err: AppError = core_err.into();
        assert_eq!(app_err, AppError::Crypto(core_err));
        assert!(app_err.source().is_some());
        assert!(AppError::SessionLocked.source().is_none());
    }
}
