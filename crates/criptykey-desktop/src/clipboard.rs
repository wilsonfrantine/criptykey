//! Native write-only clipboard adapter boundary (`D-035`, `D-046`).
//!
//! This module intentionally exposes no clipboard read method. Full
//! platform-specific backends (`windows-sys` on Windows, `wl-copy`/`xsel`
//! stdin-based write/clear on Unix) are implemented in Block 3.

use criptykey_app::{AppError, ClipboardPort};

/// Platform-native *write-only* clipboard adapter placeholder.
///
/// Always fails explicitly until the platform-specific backend is wired in
/// Block 3, ensuring copy/clear operations never report false success.
#[derive(Debug, Default)]
pub struct NativeClipboard {
    _private: (),
}

impl NativeClipboard {
    /// Creates a new native clipboard adapter instance.
    pub const fn new() -> Self {
        Self { _private: () }
    }
}

impl ClipboardPort for NativeClipboard {
    fn copy(&mut self, _text: &str) -> Result<(), AppError> {
        Err(AppError::ClipboardFailure(
            "native clipboard adapter not yet implemented",
        ))
    }

    fn clear(&mut self) -> Result<(), AppError> {
        Err(AppError::ClipboardFailure(
            "native clipboard adapter not yet implemented",
        ))
    }
}
