//! Argon2id v1.3 and HKDF-SHA-256 primitives matching `CRYPTO-SPEC.md`.

use crate::error::CryptoError;
use crate::secret::SecretKey32;
use argon2::{Algorithm, Argon2, Params, Version};
use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::{Zeroize, Zeroizing};

/// Fixed 16-byte ASCII salt for deterministic credential root KDF.
pub const CREDENTIAL_KDF_SALT: &[u8; 16] = b"CriptyKey-v1-KDF";
/// Fixed ASCII salt for HKDF-SHA-256 Extract of the credential session PRK.
pub const CREDENTIAL_HKDF_SALT: &[u8] = b"CriptyKey-Credential-v1";

/// Argon2id v1.3 memory parameter (64 MiB = 65,536 KiB).
pub const ARGON2_MEMORY_KIB: u32 = 65_536;
/// Argon2id v1.3 iteration count.
pub const ARGON2_ITERATIONS: u32 = 3;
/// Argon2id v1.3 parallelism.
pub const ARGON2_PARALLELISM: u32 = 1;
/// Argon2id v1.3 output length in bytes.
pub const ARGON2_OUTPUT_LEN: usize = 32;

/// Computes Argon2id v1.3 with the fixed CriptyKey profile and a 16-byte salt.
pub(crate) fn argon2id_v13_32(
    passphrase_utf8: &[u8],
    salt_16: &[u8; 16],
) -> Result<SecretKey32, CryptoError> {
    let params = Params::new(
        ARGON2_MEMORY_KIB,
        ARGON2_ITERATIONS,
        ARGON2_PARALLELISM,
        Some(ARGON2_OUTPUT_LEN),
    )
    .map_err(|_| CryptoError::KdfFailure)?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut out = Zeroizing::new([0u8; ARGON2_OUTPUT_LEN]);
    argon2
        .hash_password_into(passphrase_utf8, salt_16, &mut *out)
        .map_err(|_| CryptoError::KdfFailure)?;
    Ok(out)
}

/// Runs HKDF-SHA-256 Extract returning a 32-byte zeroizing PRK.
pub(crate) fn hkdf_extract_sha256(salt: &[u8], ikm: &[u8]) -> SecretKey32 {
    let (mut prk, _) = Hkdf::<Sha256>::extract(Some(salt), ikm);
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(&prk);
    prk.zeroize();
    out
}

/// Runs HKDF-SHA-256 Expand from a 32-byte PRK with multi-part `info`.
pub(crate) fn hkdf_expand_sha256_32(
    prk: &[u8; 32],
    info_components: &[&[u8]],
) -> Result<SecretKey32, CryptoError> {
    let hkdf =
        Hkdf::<Sha256>::from_prk(prk).map_err(|_| CryptoError::DerivationFailure("invalid prk"))?;
    let mut okm = Zeroizing::new([0u8; 32]);
    hkdf.expand_multi_info(info_components, &mut *okm)
        .map_err(|_| CryptoError::DerivationFailure("hkdf expand failed"))?;
    Ok(okm)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn constants_match_spec() {
        assert_eq!(CREDENTIAL_KDF_SALT.len(), 16);
        assert_eq!(CREDENTIAL_KDF_SALT, b"CriptyKey-v1-KDF");
        assert_eq!(CREDENTIAL_HKDF_SALT, b"CriptyKey-Credential-v1");
        assert_eq!(ARGON2_MEMORY_KIB, 65_536);
        assert_eq!(ARGON2_ITERATIONS, 3);
        assert_eq!(ARGON2_PARALLELISM, 1);
        assert_eq!(ARGON2_OUTPUT_LEN, 32);
    }

    #[test]
    fn hkdf_extract_and_expand_match_rfc5869_vector_1() {
        let ikm = hex::decode("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b").unwrap();
        let salt = hex::decode("000102030405060708090a0b0c").unwrap();
        let prk = hkdf_extract_sha256(&salt, &ikm);
        assert_eq!(
            hex::encode(*prk),
            "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5"
        );

        let info = hex::decode("f0f1f2f3f4f5f6f7f8f9").unwrap();
        let okm = hkdf_expand_sha256_32(&prk, &[&info[..5], &info[5..]]).unwrap();
        assert_eq!(
            hex::encode(*okm),
            "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf"
        );
    }
}
