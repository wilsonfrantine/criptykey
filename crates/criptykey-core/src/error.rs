//! Error types that never expose secret material.

use core::fmt;

/// Error returned by CriptyKey cryptographic core operations.
///
/// Variants carry only static, non-secret diagnostic codes so that error
/// formatting and logging cannot leak passphrases, keys, or credentials.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CryptoError {
    /// An input value was empty, invalidly encoded, or outside approved bounds.
    InvalidInput(&'static str),
    /// The requested cryptographic protocol identifier is unsupported.
    UnsupportedProtocolVersion,
    /// The requested template identifier is unsupported or structurally invalid.
    UnsupportedTemplate,
    /// The requested credential revision is invalid.
    InvalidRevision,
    /// Key derivation failed.
    KdfFailure,
    /// Deterministic credential derivation failed or exhausted its limits.
    DerivationFailure(&'static str),
    /// Manifest envelope structure, bounds, or parameters are invalid.
    InvalidManifest(&'static str),
    /// Manifest AEAD authentication failed.
    AuthenticationFailure,
}

impl fmt::Display for CryptoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidInput(msg) => write!(f, "invalid input: {msg}"),
            Self::UnsupportedProtocolVersion => f.write_str("unsupported protocol version"),
            Self::UnsupportedTemplate => f.write_str("unsupported template"),
            Self::InvalidRevision => f.write_str("invalid revision"),
            Self::KdfFailure => f.write_str("key derivation failed"),
            Self::DerivationFailure(msg) => write!(f, "derivation failed: {msg}"),
            Self::InvalidManifest(msg) => write!(f, "invalid manifest: {msg}"),
            Self::AuthenticationFailure => f.write_str("manifest authentication failed"),
        }
    }
}

impl std::error::Error for CryptoError {}

#[cfg(test)]
mod tests {
    use super::CryptoError;

    #[test]
    fn error_display_is_static_and_clear() {
        let cases = [
            (
                CryptoError::InvalidInput("empty passphrase"),
                "invalid input: empty passphrase",
            ),
            (
                CryptoError::UnsupportedProtocolVersion,
                "unsupported protocol version",
            ),
            (CryptoError::UnsupportedTemplate, "unsupported template"),
            (CryptoError::InvalidRevision, "invalid revision"),
            (CryptoError::KdfFailure, "key derivation failed"),
            (
                CryptoError::DerivationFailure("candidate limit exceeded"),
                "derivation failed: candidate limit exceeded",
            ),
            (
                CryptoError::InvalidManifest("bad magic"),
                "invalid manifest: bad magic",
            ),
            (
                CryptoError::AuthenticationFailure,
                "manifest authentication failed",
            ),
        ];

        for (err, expected) in cases {
            assert_eq!(err.to_string(), expected);
        }
    }
}
