//! Unlocked credential derivation session holding only the session PRK.

use core::fmt;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::canonical::canonicalize_passphrase;
use crate::error::CryptoError;
use crate::kdf::{argon2id_v13_32, hkdf_extract_sha256, CREDENTIAL_HKDF_SALT, CREDENTIAL_KDF_SALT};

/// Holds the 32-byte HKDF-Extract session PRK for an unlocked session.
///
/// The Argon2id output is cleared immediately after HKDF-Extract, and the PRK
/// is cleared on `lock()` or drop using best-effort zeroization.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct CredentialSession {
    prk: [u8; 32],
}

impl CredentialSession {
    /// Derives the Argon2id credential root once, runs HKDF-SHA-256 Extract,
    /// clears the Argon2id output immediately, and returns the session.
    pub fn unlock(master_passphrase: &[u8]) -> Result<Self, CryptoError> {
        let canonical = canonicalize_passphrase(master_passphrase)?;
        let root_key = argon2id_v13_32(&canonical, CREDENTIAL_KDF_SALT)?;
        let prk = hkdf_extract_sha256(CREDENTIAL_HKDF_SALT, &*root_key);
        // `root_key` and `canonical` are zeroized on drop here.
        let session = Self { prk: *prk };
        Ok(session)
    }

    /// Explicitly locks the session and clears the retained PRK.
    pub fn lock(mut self) {
        self.prk.zeroize();
    }

    pub(crate) fn prk_ref(&self) -> &[u8; 32] {
        &self.prk
    }

    #[cfg(test)]
    pub(crate) fn from_prk_for_test(prk: [u8; 32]) -> Self {
        Self { prk }
    }
}

impl fmt::Debug for CredentialSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("CredentialSession([REDACTED])")
    }
}

/// Convenience function matching the architecture illustration.
pub fn unlock_session(master_passphrase: &[u8]) -> Result<CredentialSession, CryptoError> {
    CredentialSession::unlock(master_passphrase)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unlock_is_deterministic_nfc_equivalent_and_redacted() {
        let s1 = unlock_session("caf\u{00E9} secret".as_bytes()).unwrap();
        let s2 = unlock_session("cafe\u{0301} secret".as_bytes()).unwrap();
        assert_eq!(s1.prk_ref(), s2.prk_ref());
        assert_eq!(format!("{s1:?}"), "CredentialSession([REDACTED])");

        let s3 = unlock_session("caf\u{00E9} secret ".as_bytes()).unwrap();
        assert_ne!(s1.prk_ref(), s3.prk_ref());

        s1.lock();
        s2.lock();
        s3.lock();
    }

    #[test]
    fn unlock_rejects_empty_passphrase() {
        assert_eq!(
            unlock_session(b"").unwrap_err(),
            CryptoError::InvalidInput("empty master passphrase")
        );
    }
}
