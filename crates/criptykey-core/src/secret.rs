//! Secret wrappers with redacted `Debug` output and best-effort zeroization.

use core::fmt;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// Internal alias for a 32-byte secret key cleared on drop.
pub(crate) type SecretKey32 = Zeroizing<[u8; 32]>;

/// A derived credential whose contents are zeroized on drop.
///
/// Deliberately does not implement `Display` or `Clone` to reduce accidental
/// logging or unnecessary copies.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct GeneratedCredential {
    value: String,
}

impl GeneratedCredential {
    pub(crate) fn from_utf8_bytes(bytes: Vec<u8>) -> Option<Self> {
        let value = String::from_utf8(bytes).ok()?;
        Some(Self { value })
    }

    /// Returns the generated credential string slice.
    pub fn as_str(&self) -> &str {
        &self.value
    }

    /// Returns the length of the generated credential in bytes.
    pub fn len(&self) -> usize {
        self.value.len()
    }

    /// Returns `true` if the credential is empty.
    pub fn is_empty(&self) -> bool {
        self.value.is_empty()
    }
}

impl fmt::Debug for GeneratedCredential {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("GeneratedCredential(\"[REDACTED]\")")
    }
}

#[cfg(test)]
mod tests {
    use super::GeneratedCredential;

    #[test]
    fn debug_is_redacted() {
        let cred = GeneratedCredential::from_utf8_bytes(b"SuperSecret!12345678".to_vec()).unwrap();
        let dbg = format!("{cred:?}");
        assert_eq!(dbg, "GeneratedCredential(\"[REDACTED]\")");
        assert!(!dbg.contains("SuperSecret"));
        assert_eq!(cred.len(), 20);
        assert!(!cred.is_empty());
        assert_eq!(cred.as_str(), "SuperSecret!12345678");
    }
}
