//! Error types for the CriptyKey desktop controller layer.
//!
//! Variants carry only static diagnostics, cryptographic/application/manifest
//! error values, or non-secret conflict fingerprints so formatting errors can
//! never leak passphrases, derived keys, generated credentials, paths, or
//! entry identifiers.

use core::fmt;

use criptykey_app::AppError;
use criptykey_core::CryptoError;
use criptykey_manifest::{ManifestError, SaveConflictReport, SaveFailure};

/// Error returned by [`crate::DesktopController`] operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DesktopError {
    /// Delegated `criptykey-app` session or clipboard error.
    App(AppError),
    /// Delegated `criptykey-manifest` storage, codec, or rotation error.
    Manifest(ManifestError),
    /// Optimistic manifest save detected an on-disk conflict (`D-041`).
    SaveConflict(SaveConflictReport),
    /// Delegated `criptykey-core` error.
    Crypto(CryptoError),
    /// A Managed Rotation operation required an authenticated loaded manifest.
    NoManifestLoaded,
    /// A Managed Rotation persistence operation required a configured manifest path.
    NoManifestPath,
    /// Invalid user-supplied desktop input (static message only).
    InvalidInput(&'static str),
}

impl From<AppError> for DesktopError {
    fn from(err: AppError) -> Self {
        Self::App(err)
    }
}

impl From<ManifestError> for DesktopError {
    fn from(err: ManifestError) -> Self {
        Self::Manifest(err)
    }
}

impl From<CryptoError> for DesktopError {
    fn from(err: CryptoError) -> Self {
        Self::Crypto(err)
    }
}

impl From<SaveFailure> for DesktopError {
    fn from(failure: SaveFailure) -> Self {
        match failure {
            SaveFailure::Conflict(report) => Self::SaveConflict(report),
            SaveFailure::Error(err) => Self::Manifest(err),
        }
    }
}

impl fmt::Display for DesktopError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::App(err) => write!(f, "{err}"),
            Self::Manifest(err) => write!(f, "{err}"),
            Self::SaveConflict(report) => write!(f, "{report}"),
            Self::Crypto(err) => write!(f, "{err}"),
            Self::NoManifestLoaded => f.write_str("no manifest is currently loaded"),
            Self::NoManifestPath => f.write_str("no manifest file path is selected"),
            Self::InvalidInput(msg) => write!(f, "invalid input: {msg}"),
        }
    }
}

impl std::error::Error for DesktopError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::App(err) => Some(err),
            Self::Manifest(err) => Some(err),
            Self::Crypto(err) => Some(err),
            Self::SaveConflict(_)
            | Self::NoManifestLoaded
            | Self::NoManifestPath
            | Self::InvalidInput(_) => None,
        }
    }
}
