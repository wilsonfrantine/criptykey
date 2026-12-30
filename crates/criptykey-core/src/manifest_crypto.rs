//! Manifest encryption and authentication API (`ck-manifest-v1`).
//!
//! Implements the binary `CKMF` envelope layout, canonical AAD construction
//! (excluding the 24-byte nonce), strict pre-KDF validation, Argon2id v1.3 +
//! HKDF-SHA-256 key derivation, and XChaCha20-Poly1305 AEAD.
//!
//! Derived manifest keys are never returned to callers. This module does NOT
//! define or interpret the manifest plaintext schema or rotation workflow.

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use zeroize::Zeroizing;

use crate::canonical::canonicalize_passphrase;
use crate::error::CryptoError;
use crate::kdf::{
    argon2id_v13_32, hkdf_expand_sha256_32, hkdf_extract_sha256, ARGON2_ITERATIONS,
    ARGON2_MEMORY_KIB, ARGON2_PARALLELISM,
};
use crate::protocol::{ManifestProtocol, MANIFEST_PROTOCOL_V1, MAX_IDENTIFIER_BYTES};
use crate::secret::SecretKey32;

/// Four ASCII magic bytes identifying a CriptyKey manifest envelope.
pub const MANIFEST_MAGIC: &[u8; 4] = b"CKMF";
/// Approved numeric envelope version (`u16` big-endian).
pub const MANIFEST_ENVELOPE_VERSION: u16 = 1;
/// Approved KDF identifier inside the manifest envelope.
pub const MANIFEST_KDF_ID: &str = "argon2id";
/// Approved Argon2 version (`0x13` = v1.3).
pub const MANIFEST_ARGON2_VERSION: u32 = 0x13;
/// Required manifest KDF salt length in bytes.
pub const MANIFEST_KDF_SALT_LEN: usize = 16;
/// Approved AEAD identifier inside the manifest envelope.
pub const MANIFEST_AEAD_ID: &str = "xchacha20-poly1305";
/// Required XChaCha20-Poly1305 nonce length in bytes.
pub const MANIFEST_AEAD_NONCE_LEN: usize = 24;
/// Required Poly1305 authentication tag length in bytes.
pub const MANIFEST_AEAD_TAG_LEN: usize = 16;
/// Maximum allowed envelope size in bytes (4 MiB).
pub const MAX_MANIFEST_ENVELOPE_SIZE: usize = 4 * 1024 * 1024;

/// Exact ASCII salt for HKDF-SHA-256 Extract of manifest keys.
pub const MANIFEST_HKDF_EXTRACT_SALT: &[u8] = b"CriptyKey/v2/manifest-extract";
/// Exact ASCII domain label for HKDF-SHA-256 Expand `info` of manifest keys.
pub const MANIFEST_HKDF_INFO_LABEL: &[u8] = b"CriptyKey/v2/manifest-encryption-key";

/// Exact header overhead for `ck-manifest-v1` envelopes.
const V1_HEADER_LEN: usize = 4 // magic
    + 2 // envelope_version
    + 2 + MANIFEST_PROTOCOL_V1.len()
    + 2 + MANIFEST_KDF_ID.len()
    + 4 // argon2_version
    + 4 // memory_kib
    + 4 // iterations
    + 4 // parallelism
    + MANIFEST_KDF_SALT_LEN
    + 2 + MANIFEST_AEAD_ID.len()
    + MANIFEST_AEAD_NONCE_LEN
    + 4; // ciphertext_plus_tag_len

/// Parsed, pre-KDF-validated `ck-manifest-v1` envelope references.
#[derive(Debug)]
struct ParsedEnvelope<'a> {
    aad: Vec<u8>,
    salt: &'a [u8; MANIFEST_KDF_SALT_LEN],
    nonce: &'a [u8; MANIFEST_AEAD_NONCE_LEN],
    ciphertext_and_tag: &'a [u8],
}

fn read_exact<'a>(buf: &'a [u8], cursor: &mut usize, len: usize) -> Result<&'a [u8], CryptoError> {
    let end = cursor
        .checked_add(len)
        .filter(|&e| e <= buf.len())
        .ok_or(CryptoError::InvalidManifest("truncated envelope"))?;
    let slice = &buf[*cursor..end];
    *cursor = end;
    Ok(slice)
}

fn read_u16_be(buf: &[u8], cursor: &mut usize) -> Result<u16, CryptoError> {
    let bytes = read_exact(buf, cursor, 2)?;
    Ok(u16::from_be_bytes([bytes[0], bytes[1]]))
}

fn read_u32_be(buf: &[u8], cursor: &mut usize) -> Result<u32, CryptoError> {
    let bytes = read_exact(buf, cursor, 4)?;
    Ok(u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

fn read_ascii_id<'a>(buf: &'a [u8], cursor: &mut usize) -> Result<&'a str, CryptoError> {
    let len = read_u16_be(buf, cursor)? as usize;
    if len == 0 || len > MAX_IDENTIFIER_BYTES {
        return Err(CryptoError::InvalidManifest("invalid identifier length"));
    }
    let bytes = read_exact(buf, cursor, len)?;
    if !bytes.is_ascii() {
        return Err(CryptoError::InvalidManifest("non-ascii identifier"));
    }
    core::str::from_utf8(bytes)
        .map_err(|_| CryptoError::InvalidManifest("invalid identifier utf-8"))
}

/// Builds the canonical AAD (fields 1–10 and field 12, excluding field 11 nonce).
fn build_aad(
    salt: &[u8; MANIFEST_KDF_SALT_LEN],
    ciphertext_plus_tag_len: u32,
) -> Result<Vec<u8>, CryptoError> {
    let proto_len = u16::try_from(MANIFEST_PROTOCOL_V1.len())
        .map_err(|_| CryptoError::InvalidManifest("protocol id too long"))?;
    let kdf_len = u16::try_from(MANIFEST_KDF_ID.len())
        .map_err(|_| CryptoError::InvalidManifest("kdf id too long"))?;
    let aead_len = u16::try_from(MANIFEST_AEAD_ID.len())
        .map_err(|_| CryptoError::InvalidManifest("aead id too long"))?;

    let mut aad = Vec::with_capacity(V1_HEADER_LEN - MANIFEST_AEAD_NONCE_LEN);
    aad.extend_from_slice(MANIFEST_MAGIC);
    aad.extend_from_slice(&MANIFEST_ENVELOPE_VERSION.to_be_bytes());
    aad.extend_from_slice(&proto_len.to_be_bytes());
    aad.extend_from_slice(MANIFEST_PROTOCOL_V1.as_bytes());
    aad.extend_from_slice(&kdf_len.to_be_bytes());
    aad.extend_from_slice(MANIFEST_KDF_ID.as_bytes());
    aad.extend_from_slice(&MANIFEST_ARGON2_VERSION.to_be_bytes());
    aad.extend_from_slice(&ARGON2_MEMORY_KIB.to_be_bytes());
    aad.extend_from_slice(&ARGON2_ITERATIONS.to_be_bytes());
    aad.extend_from_slice(&ARGON2_PARALLELISM.to_be_bytes());
    aad.extend_from_slice(salt);
    aad.extend_from_slice(&aead_len.to_be_bytes());
    aad.extend_from_slice(MANIFEST_AEAD_ID.as_bytes());
    aad.extend_from_slice(&ciphertext_plus_tag_len.to_be_bytes());
    Ok(aad)
}

/// Parses and validates all envelope fields, identifiers, KDF parameters, and
/// lengths strictly before running Argon2id or allocating plaintext buffers.
fn parse_and_validate_envelope(envelope: &[u8]) -> Result<ParsedEnvelope<'_>, CryptoError> {
    if envelope.len() > MAX_MANIFEST_ENVELOPE_SIZE {
        return Err(CryptoError::InvalidManifest("envelope exceeds max size"));
    }
    let mut cursor = 0usize;

    // 1. Magic
    let magic = read_exact(envelope, &mut cursor, 4)?;
    if magic != MANIFEST_MAGIC {
        return Err(CryptoError::InvalidManifest("bad magic"));
    }
    // 2. Envelope version
    let version = read_u16_be(envelope, &mut cursor)?;
    if version != MANIFEST_ENVELOPE_VERSION {
        return Err(CryptoError::InvalidManifest("unsupported envelope version"));
    }
    // 3. Manifest-protection protocol ID
    let proto_str = read_ascii_id(envelope, &mut cursor)?;
    let _proto = ManifestProtocol::parse(proto_str)?;
    // 4. KDF ID
    let kdf_id = read_ascii_id(envelope, &mut cursor)?;
    if kdf_id != MANIFEST_KDF_ID {
        return Err(CryptoError::InvalidManifest("unsupported kdf identifier"));
    }
    // 5. Argon2 version
    let argon2_version = read_u32_be(envelope, &mut cursor)?;
    if argon2_version != MANIFEST_ARGON2_VERSION {
        return Err(CryptoError::InvalidManifest("unsupported argon2 version"));
    }
    // 6. Memory cost (KiB)
    let memory_kib = read_u32_be(envelope, &mut cursor)?;
    if memory_kib != ARGON2_MEMORY_KIB {
        return Err(CryptoError::InvalidManifest("unsupported kdf memory cost"));
    }
    // 7. Iterations
    let iterations = read_u32_be(envelope, &mut cursor)?;
    if iterations != ARGON2_ITERATIONS {
        return Err(CryptoError::InvalidManifest("unsupported kdf iterations"));
    }
    // 8. Parallelism
    let parallelism = read_u32_be(envelope, &mut cursor)?;
    if parallelism != ARGON2_PARALLELISM {
        return Err(CryptoError::InvalidManifest("unsupported kdf parallelism"));
    }
    // 9. KDF salt (16 bytes)
    let salt_slice = read_exact(envelope, &mut cursor, MANIFEST_KDF_SALT_LEN)?;
    let salt: &[u8; MANIFEST_KDF_SALT_LEN] = salt_slice
        .try_into()
        .map_err(|_| CryptoError::InvalidManifest("invalid salt length"))?;
    // 10. AEAD ID
    let aead_id = read_ascii_id(envelope, &mut cursor)?;
    if aead_id != MANIFEST_AEAD_ID {
        return Err(CryptoError::InvalidManifest("unsupported aead identifier"));
    }
    // 11. Nonce (24 bytes; excluded from AAD, supplied as AEAD nonce input)
    let nonce_slice = read_exact(envelope, &mut cursor, MANIFEST_AEAD_NONCE_LEN)?;
    let nonce: &[u8; MANIFEST_AEAD_NONCE_LEN] = nonce_slice
        .try_into()
        .map_err(|_| CryptoError::InvalidManifest("invalid nonce length"))?;
    // 12. Ciphertext-plus-tag length
    let ct_len = read_u32_be(envelope, &mut cursor)?;
    if (ct_len as usize) < MANIFEST_AEAD_TAG_LEN {
        return Err(CryptoError::InvalidManifest("ciphertext shorter than tag"));
    }
    // 13. Ciphertext plus authentication tag; reject truncation and trailing bytes
    let remaining = envelope.len() - cursor;
    if remaining != ct_len as usize {
        return Err(CryptoError::InvalidManifest("ciphertext length mismatch"));
    }
    let ciphertext_and_tag = read_exact(envelope, &mut cursor, remaining)?;
    let aad = build_aad(salt, ct_len)?;

    Ok(ParsedEnvelope {
        aad,
        salt,
        nonce,
        ciphertext_and_tag,
    })
}

/// Derives the 32-byte manifest AEAD key internally; never exposed outside this module.
fn derive_manifest_key(
    master_passphrase: &[u8],
    salt: &[u8; MANIFEST_KDF_SALT_LEN],
) -> Result<SecretKey32, CryptoError> {
    let canonical = canonicalize_passphrase(master_passphrase)?;
    let kdf_out = argon2id_v13_32(&canonical, salt)?;
    let prk = hkdf_extract_sha256(MANIFEST_HKDF_EXTRACT_SALT, &*kdf_out);
    let proto_bytes = MANIFEST_PROTOCOL_V1.as_bytes();
    let proto_len = u16::try_from(proto_bytes.len())
        .map_err(|_| CryptoError::InvalidManifest("protocol id too long"))?
        .to_be_bytes();
    hkdf_expand_sha256_32(&prk, &[MANIFEST_HKDF_INFO_LABEL, &proto_len, proto_bytes])
}

fn encrypt_with_salt_and_nonce(
    master_passphrase: &[u8],
    plaintext: &[u8],
    salt: &[u8; MANIFEST_KDF_SALT_LEN],
    nonce: &[u8; MANIFEST_AEAD_NONCE_LEN],
) -> Result<Vec<u8>, CryptoError> {
    let ct_len_usize = plaintext
        .len()
        .checked_add(MANIFEST_AEAD_TAG_LEN)
        .ok_or(CryptoError::InvalidManifest("plaintext size overflow"))?;
    let total_len = V1_HEADER_LEN
        .checked_add(ct_len_usize)
        .ok_or(CryptoError::InvalidManifest("envelope size overflow"))?;
    if total_len > MAX_MANIFEST_ENVELOPE_SIZE {
        return Err(CryptoError::InvalidManifest("envelope exceeds max size"));
    }
    let ct_len_u32 = u32::try_from(ct_len_usize)
        .map_err(|_| CryptoError::InvalidManifest("ciphertext length overflow"))?;

    let aad = build_aad(salt, ct_len_u32)?;
    let key = derive_manifest_key(master_passphrase, salt)?;
    let cipher = XChaCha20Poly1305::new((&*key).into());
    let ciphertext = cipher
        .encrypt(
            XNonce::from_slice(nonce),
            Payload {
                msg: plaintext,
                aad: &aad,
            },
        )
        .map_err(|_| CryptoError::DerivationFailure("manifest encryption failed"))?;

    if ciphertext.len() != ct_len_usize {
        return Err(CryptoError::DerivationFailure(
            "unexpected ciphertext length",
        ));
    }

    // Serialize exact 13-field layout: AAD prefix (fields 1..=10) || nonce (11) || ct_len (12) || ct (13)
    let split = aad.len() - 4;
    let mut envelope = Vec::with_capacity(total_len);
    envelope.extend_from_slice(&aad[..split]);
    envelope.extend_from_slice(nonce);
    envelope.extend_from_slice(&aad[split..]);
    envelope.extend_from_slice(&ciphertext);
    Ok(envelope)
}

/// Encrypts and authenticates an opaque manifest payload under `ck-manifest-v1`.
///
/// Generates a fresh 16-byte Argon2id salt and a fresh 24-byte XChaCha20-Poly1305
/// nonce using the operating system CSPRNG (`getrandom`). Derived keys never leave
/// the cryptographic core.
pub fn encrypt_manifest(
    master_passphrase: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let ct_len_usize = plaintext
        .len()
        .checked_add(MANIFEST_AEAD_TAG_LEN)
        .ok_or(CryptoError::InvalidManifest("plaintext size overflow"))?;
    let total_len = V1_HEADER_LEN
        .checked_add(ct_len_usize)
        .ok_or(CryptoError::InvalidManifest("envelope size overflow"))?;
    if total_len > MAX_MANIFEST_ENVELOPE_SIZE {
        return Err(CryptoError::InvalidManifest("envelope exceeds max size"));
    }
    // Validate passphrase before requesting CSPRNG or running KDF.
    let _ = canonicalize_passphrase(master_passphrase)?;

    let mut salt = [0u8; MANIFEST_KDF_SALT_LEN];
    let mut nonce = [0u8; MANIFEST_AEAD_NONCE_LEN];
    getrandom::getrandom(&mut salt)
        .map_err(|_| CryptoError::DerivationFailure("csprng failure"))?;
    getrandom::getrandom(&mut nonce)
        .map_err(|_| CryptoError::DerivationFailure("csprng failure"))?;

    encrypt_with_salt_and_nonce(master_passphrase, plaintext, &salt, &nonce)
}

/// Validates, authenticates, and decrypts a `ck-manifest-v1` envelope.
///
/// Performs strict pre-KDF validation of magic, version, identifiers, KDF profile,
/// and lengths before running Argon2id or allocating plaintext buffers.
pub fn decrypt_manifest(
    master_passphrase: &[u8],
    envelope: &[u8],
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    let parsed = parse_and_validate_envelope(envelope)?;
    let key = derive_manifest_key(master_passphrase, parsed.salt)?;
    let cipher = XChaCha20Poly1305::new((&*key).into());
    let plaintext = cipher
        .decrypt(
            XNonce::from_slice(parsed.nonce),
            Payload {
                msg: parsed.ciphertext_and_tag,
                aad: &parsed.aad,
            },
        )
        .map_err(|_| CryptoError::AuthenticationFailure)?;
    Ok(Zeroizing::new(plaintext))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn synthetic_envelope(plaintext: &[u8]) -> Vec<u8> {
        let salt = [0x11u8; MANIFEST_KDF_SALT_LEN];
        let nonce = [0x22u8; MANIFEST_AEAD_NONCE_LEN];
        encrypt_with_salt_and_nonce(b"synthetic-manifest-pass", plaintext, &salt, &nonce).unwrap()
    }

    #[test]
    fn encrypt_decrypt_roundtrip_and_fresh_randomness() {
        let pass = b"synthetic-manifest-pass";
        let pt = b"opaque-manifest-payload-bytes";

        let e1 = encrypt_manifest(pass, pt).unwrap();
        let e2 = encrypt_manifest(pass, pt).unwrap();
        assert_ne!(e1, e2);

        // Salt & nonce positions in v1 layout
        let salt_off = 4 + 2 + (2 + 14) + (2 + 8) + 16;
        let nonce_off = salt_off + 16 + (2 + 18);
        assert_ne!(&e1[salt_off..salt_off + 16], &e2[salt_off..salt_off + 16]);
        assert_ne!(
            &e1[nonce_off..nonce_off + 24],
            &e2[nonce_off..nonce_off + 24]
        );

        let d1 = decrypt_manifest(pass, &e1).unwrap();
        let d2 = decrypt_manifest(pass, &e2).unwrap();
        assert_eq!(&d1[..], pt);
        assert_eq!(&d2[..], pt);

        // Empty plaintext roundtrip
        let e_empty = encrypt_manifest(pass, b"").unwrap();
        let d_empty = decrypt_manifest(pass, &e_empty).unwrap();
        assert!(d_empty.is_empty());
    }

    #[test]
    fn rejects_wrong_passphrase_and_tampered_fields() {
        let env = synthetic_envelope(b"hello manifest");

        // Wrong passphrase -> AuthenticationFailure
        assert_eq!(
            decrypt_manifest(b"wrong-pass", &env).unwrap_err(),
            CryptoError::AuthenticationFailure
        );

        // Flip salt byte (passes pre-KDF checks, must fail AEAD auth)
        let salt_off = 4 + 2 + (2 + 14) + (2 + 8) + 16;
        let mut tampered_salt = env.clone();
        tampered_salt[salt_off] ^= 0x01;
        assert_eq!(
            decrypt_manifest(b"synthetic-manifest-pass", &tampered_salt).unwrap_err(),
            CryptoError::AuthenticationFailure
        );

        // Flip nonce byte
        let nonce_off = salt_off + 16 + (2 + 18);
        let mut tampered_nonce = env.clone();
        tampered_nonce[nonce_off] ^= 0x01;
        assert_eq!(
            decrypt_manifest(b"synthetic-manifest-pass", &tampered_nonce).unwrap_err(),
            CryptoError::AuthenticationFailure
        );

        // Flip ciphertext byte and tag byte
        let mut tampered_ct = env.clone();
        tampered_ct[V1_HEADER_LEN] ^= 0x01;
        assert_eq!(
            decrypt_manifest(b"synthetic-manifest-pass", &tampered_ct).unwrap_err(),
            CryptoError::AuthenticationFailure
        );
        let mut tampered_tag = env.clone();
        let last = tampered_tag.len() - 1;
        tampered_tag[last] ^= 0x01;
        assert_eq!(
            decrypt_manifest(b"synthetic-manifest-pass", &tampered_tag).unwrap_err(),
            CryptoError::AuthenticationFailure
        );
    }

    #[test]
    fn rejects_invalid_header_fields_and_bounds_pre_kdf() {
        let env = synthetic_envelope(b"payload");
        // Verify pre-KDF checks reject without running Argon2id (even with empty pass)
        let mut bad_magic = env.clone();
        bad_magic[0] = b'X';
        assert_eq!(
            decrypt_manifest(b"", &bad_magic).unwrap_err(),
            CryptoError::InvalidManifest("bad magic")
        );

        let mut bad_ver = env.clone();
        bad_ver[5] = 2;
        assert_eq!(
            decrypt_manifest(b"", &bad_ver).unwrap_err(),
            CryptoError::InvalidManifest("unsupported envelope version")
        );

        // Out-of-profile KDF memory cost (attacker tries u32::MAX KiB)
        let mem_off = 4 + 2 + (2 + 14) + (2 + 8) + 4;
        let mut bad_mem = env.clone();
        bad_mem[mem_off..mem_off + 4].copy_from_slice(&u32::MAX.to_be_bytes());
        assert_eq!(
            decrypt_manifest(b"", &bad_mem).unwrap_err(),
            CryptoError::InvalidManifest("unsupported kdf memory cost")
        );

        // Out-of-profile KDF iterations
        let iter_off = mem_off + 4;
        let mut bad_iter = env.clone();
        bad_iter[iter_off..iter_off + 4].copy_from_slice(&1_000_000u32.to_be_bytes());
        assert_eq!(
            decrypt_manifest(b"", &bad_iter).unwrap_err(),
            CryptoError::InvalidManifest("unsupported kdf iterations")
        );

        // Out-of-profile parallelism
        let par_off = iter_off + 4;
        let mut bad_par = env.clone();
        bad_par[par_off..par_off + 4].copy_from_slice(&4u32.to_be_bytes());
        assert_eq!(
            decrypt_manifest(b"", &bad_par).unwrap_err(),
            CryptoError::InvalidManifest("unsupported kdf parallelism")
        );

        // Unsupported Argon2 version
        let a2v_off = mem_off - 4;
        let mut bad_a2v = env.clone();
        bad_a2v[a2v_off..a2v_off + 4].copy_from_slice(&0x10u32.to_be_bytes());
        assert_eq!(
            decrypt_manifest(b"", &bad_a2v).unwrap_err(),
            CryptoError::InvalidManifest("unsupported argon2 version")
        );

        // Unsupported protocol ID
        let mut bad_proto = env.clone();
        bad_proto[8 + 13] = b'2';
        assert_eq!(
            decrypt_manifest(b"", &bad_proto).unwrap_err(),
            CryptoError::UnsupportedProtocolVersion
        );

        // Unsupported KDF ID
        let kdf_off = 4 + 2 + (2 + 14) + 2;
        let mut bad_kdf = env.clone();
        bad_kdf[kdf_off] = b'x';
        assert_eq!(
            decrypt_manifest(b"", &bad_kdf).unwrap_err(),
            CryptoError::InvalidManifest("unsupported kdf identifier")
        );

        // Unsupported AEAD ID
        let aead_off = 4 + 2 + (2 + 14) + (2 + 8) + 16 + 16 + 2;
        let mut bad_aead = env.clone();
        bad_aead[aead_off] = b'z';
        assert_eq!(
            decrypt_manifest(b"", &bad_aead).unwrap_err(),
            CryptoError::InvalidManifest("unsupported aead identifier")
        );

        // Ciphertext shorter than Poly1305 tag
        let ctlen_off = V1_HEADER_LEN - 4;
        let mut short_ct = env.clone();
        short_ct[ctlen_off..ctlen_off + 4].copy_from_slice(&15u32.to_be_bytes());
        assert_eq!(
            decrypt_manifest(b"", &short_ct).unwrap_err(),
            CryptoError::InvalidManifest("ciphertext shorter than tag")
        );

        // Trailing bytes
        let mut trailing = env.clone();
        trailing.push(0x00);
        assert_eq!(
            decrypt_manifest(b"", &trailing).unwrap_err(),
            CryptoError::InvalidManifest("ciphertext length mismatch")
        );

        // Truncated envelope
        assert_eq!(
            decrypt_manifest(b"", &env[..env.len() - 1]).unwrap_err(),
            CryptoError::InvalidManifest("ciphertext length mismatch")
        );
        assert_eq!(
            decrypt_manifest(b"", &env[..10]).unwrap_err(),
            CryptoError::InvalidManifest("truncated envelope")
        );

        // Oversized envelope rejected before KDF
        let oversized = vec![0u8; MAX_MANIFEST_ENVELOPE_SIZE + 1];
        assert_eq!(
            decrypt_manifest(b"", &oversized).unwrap_err(),
            CryptoError::InvalidManifest("envelope exceeds max size")
        );

        // Oversized encrypt rejected before KDF
        let big_pt = vec![0u8; MAX_MANIFEST_ENVELOPE_SIZE];
        assert_eq!(
            encrypt_manifest(b"pass", &big_pt).unwrap_err(),
            CryptoError::InvalidManifest("envelope exceeds max size")
        );
    }

    #[test]
    fn aad_excludes_nonce_bytes() {
        let salt = [0xA1u8; MANIFEST_KDF_SALT_LEN];
        let nonce = [0xB2u8; MANIFEST_AEAD_NONCE_LEN];
        let pt = b"synthetic-manifest-plaintext";
        let env =
            encrypt_with_salt_and_nonce(b"synthetic-manifest-pass", pt, &salt, &nonce).unwrap();
        let parsed = parse_and_validate_envelope(&env).unwrap();
        assert_eq!(parsed.aad.len(), V1_HEADER_LEN - MANIFEST_AEAD_NONCE_LEN);
        assert_eq!(parsed.salt, &salt);
        assert_eq!(parsed.nonce, &nonce);
        assert!(!parsed
            .aad
            .windows(MANIFEST_AEAD_NONCE_LEN)
            .any(|w| w == nonce));
        let dec = decrypt_manifest(b"synthetic-manifest-pass", &env).unwrap();
        assert_eq!(&dec[..], pt);
    }
}
