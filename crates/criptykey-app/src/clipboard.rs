//! Explicit write-only clipboard port and in-memory adapter.

use core::fmt;

use zeroize::Zeroizing;

use crate::error::AppError;

/// Write-only clipboard boundary.
///
/// Intentionally omits any read method so the application layer never accesses
/// clipboard contents written by other applications.
pub trait ClipboardPort {
    /// Copies `text` to the clipboard.
    fn copy(&mut self, text: &str) -> Result<(), AppError>;

    /// Clears the clipboard on a best-effort basis.
    fn clear(&mut self) -> Result<(), AppError>;
}

/// In-memory clipboard adapter with optional failure injection for tests.
#[derive(Default)]
pub struct InMemoryClipboard {
    contents: Option<Zeroizing<String>>,
    fail_copy: Option<&'static str>,
    fail_clear: Option<&'static str>,
    copy_count: usize,
    clear_count: usize,
}

impl InMemoryClipboard {
    /// Creates an empty in-memory clipboard with no injected failures.
    pub fn new() -> Self {
        Self::default()
    }

    /// Configures `copy` to fail with a static message when `Some(...)`.
    pub fn set_fail_copy(&mut self, failure: Option<&'static str>) {
        self.fail_copy = failure;
    }

    /// Configures `clear` to fail with a static message when `Some(...)`.
    pub fn set_fail_clear(&mut self, failure: Option<&'static str>) {
        self.fail_clear = failure;
    }

    /// Returns the currently stored clipboard text, if any.
    pub fn contents(&self) -> Option<&str> {
        self.contents.as_deref().map(String::as_str)
    }

    /// Returns the number of `copy` calls performed.
    pub fn copy_count(&self) -> usize {
        self.copy_count
    }

    /// Returns the number of `clear` calls performed.
    pub fn clear_count(&self) -> usize {
        self.clear_count
    }
}

impl ClipboardPort for InMemoryClipboard {
    fn copy(&mut self, text: &str) -> Result<(), AppError> {
        self.copy_count += 1;
        if let Some(msg) = self.fail_copy {
            return Err(AppError::ClipboardFailure(msg));
        }
        self.contents = Some(Zeroizing::new(text.to_owned()));
        Ok(())
    }

    fn clear(&mut self) -> Result<(), AppError> {
        self.clear_count += 1;
        if let Some(msg) = self.fail_clear {
            return Err(AppError::ClipboardFailure(msg));
        }
        self.contents = None;
        Ok(())
    }
}

impl fmt::Debug for InMemoryClipboard {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InMemoryClipboard")
            .field("has_contents", &self.contents.is_some())
            .field("fail_copy", &self.fail_copy)
            .field("fail_clear", &self.fail_clear)
            .field("copy_count", &self.copy_count)
            .field("clear_count", &self.clear_count)
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::{ClipboardPort, InMemoryClipboard};
    use crate::error::AppError;

    #[test]
    fn copy_clear_and_debug_redaction() {
        let mut cb = InMemoryClipboard::new();
        assert_eq!(cb.contents(), None);

        let secret = "S3cr3t-Credential!";
        cb.copy(secret).unwrap();
        assert_eq!(cb.contents(), Some(secret));
        assert_eq!(cb.copy_count(), 1);

        let debug = format!("{cb:?}");
        assert!(!debug.contains(secret));
        assert!(debug.contains("has_contents: true"));

        cb.clear().unwrap();
        assert_eq!(cb.contents(), None);
        assert_eq!(cb.clear_count(), 1);
    }

    #[test]
    fn simulated_failures_return_clipboard_error() {
        let mut cb = InMemoryClipboard::new();
        cb.set_fail_copy(Some("copy blocked"));
        cb.set_fail_clear(Some("clear blocked"));

        assert_eq!(
            cb.copy("abc"),
            Err(AppError::ClipboardFailure("copy blocked"))
        );
        assert_eq!(
            cb.clear(),
            Err(AppError::ClipboardFailure("clear blocked"))
        );
    }
}
