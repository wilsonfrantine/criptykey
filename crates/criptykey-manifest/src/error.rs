//! Error types for manifest operations that never expose sensitive data.

use core::fmt;
use std::io;

use criptykey_core::CryptoError;

/// Error returned by CriptyKey manifest parsing, validation, and storage operations.
///
/// Variants carry only static diagnostic messages, numeric versions, or
/// `std::io::ErrorKind` values so that formatting/logging cannot leak master
/// passphrases, derived keys, credentials, file paths, or manifest plaintext.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ManifestError {
    /// Underlying cryptographic core error (authentication, envelope, canonicalization, etc.).
    Crypto(CryptoError),
    /// Manifest plaintext schema version is not supported by this implementation.
    UnsupportedSchemaVersion(u16),
    /// Manifest plaintext TLV framing or field content is malformed or non-canonical.
    InvalidFormat(&'static str),
    /// Manifest or entry field exceeds approved size or count bounds.
    LimitExceeded(&'static str),
    /// Duplicate entry key `(service_id, account_id, credential_protocol_id)`.
    DuplicateEntry,
    /// Duplicate non-secret `entry_id` within the same manifest.
    DuplicateEntryId,
    /// Caller supplied an invalid input value.
    InvalidInput(&'static str),
    /// Requested state transition or invariant check failed.
    InvalidState(&'static str),
    /// Concurrent modification or divergence detected; manual resolution required.
    ///
    /// Note: optimistic on-disk conflict checks use `SHA-256` without OS file locks,
    /// leaving a narrow TOCTOU window between the final check and atomic rename under
    /// simultaneous local multi-process writes (`D-041`).
    Conflict(&'static str),
    /// Target replacement succeeded, but post-commit durability sync failed;
    /// callers must reload and reconcile the manifest before retrying (`ROTATION-FLOW.md` §5).
    UncertainPersistence(&'static str),
    /// Filesystem I/O failure reported without path or payload details.
    Io {
        operation: &'static str,
        kind: io::ErrorKind,
    },
}

impl ManifestError {
    /// Constructs a redacted I/O error carrying only the static operation name and error kind.
    pub fn io(operation: &'static str, err: io::Error) -> Self {
        Self::Io {
            operation,
            kind: err.kind(),
        }
    }
}

impl From<CryptoError> for ManifestError {
    fn from(err: CryptoError) -> Self {
        Self::Crypto(err)
    }
}

impl fmt::Display for ManifestError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Crypto(err) => write!(f, "manifest crypto error: {err}"),
            Self::UnsupportedSchemaVersion(ver) => {
                write!(f, "unsupported manifest schema version: {ver}")
            }
            Self::InvalidFormat(msg) => write!(f, "invalid manifest format: {msg}"),
            Self::LimitExceeded(msg) => write!(f, "manifest limit exceeded: {msg}"),
            Self::DuplicateEntry => f.write_str("duplicate manifest entry key"),
            Self::DuplicateEntryId => f.write_str("duplicate manifest entry id"),
            Self::InvalidInput(msg) => write!(f, "invalid manifest input: {msg}"),
            Self::InvalidState(msg) => write!(f, "invalid manifest state: {msg}"),
            Self::Conflict(msg) => write!(f, "manifest conflict: {msg}"),
            Self::UncertainPersistence(msg) => {
                write!(f, "uncertain manifest persistence state: {msg}")
            }
            Self::Io { operation, kind } => {
                write!(f, "manifest io error during {operation}: {kind}")
            }
        }
    }
}

impl std::error::Error for ManifestError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Crypto(err) => Some(err),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn error_display_is_clear_and_redacted() {
        let cases = [
            (
                ManifestError::UnsupportedSchemaVersion(2),
                "unsupported manifest schema version: 2",
            ),
            (
                ManifestError::InvalidFormat("trailing bytes"),
                "invalid manifest format: trailing bytes",
            ),
            (
                ManifestError::LimitExceeded("too many entries"),
                "manifest limit exceeded: too many entries",
            ),
            (
                ManifestError::DuplicateEntry,
                "duplicate manifest entry key",
            ),
            (
                ManifestError::DuplicateEntryId,
                "duplicate manifest entry id",
            ),
            (
                ManifestError::Conflict("file changed on disk"),
                "manifest conflict: file changed on disk",
            ),
            (
                ManifestError::UncertainPersistence("parent directory sync failed"),
                "uncertain manifest persistence state: parent directory sync failed",
            ),
            (
                ManifestError::io(
                    "read",
                    io::Error::new(io::ErrorKind::NotFound, "/secret/path/user.ckmf"),
                ),
                "manifest io error during read: entity not found",
            ),
        ];

        for (err, expected) in cases {
            let rendered = err.to_string();
            assert_eq!(rendered, expected);
            assert!(!rendered.contains("/secret/path"));
        }
    }
}
