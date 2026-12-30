//! Cryptographic core for CriptyKey v2.
//!
//! This crate is intentionally independent of UI frameworks, filesystems,
//! networking, clipboards, and persistent storage.

#![forbid(unsafe_code)]
#![deny(missing_debug_implementations)]

pub mod canonical;
pub mod cred;
pub mod error;
pub mod kdf;
pub mod manifest_crypto;
pub mod protocol;
pub mod secret;
pub mod session;
pub mod stream;
pub mod template;
pub mod tlv;

pub use cred::{
    encode_credential_context_tlv, CredentialContext, CREDENTIAL_CONTEXT_KEY_LABEL,
    TLV_TAG_ACCOUNT_ID, TLV_TAG_PROTOCOL_ID, TLV_TAG_REVISION, TLV_TAG_SERVICE_ID,
    TLV_TAG_TEMPLATE_ID,
};

pub use error::CryptoError;
pub use manifest_crypto::{
    decrypt_manifest, encrypt_manifest, MANIFEST_AEAD_ID, MANIFEST_AEAD_NONCE_LEN,
    MANIFEST_AEAD_TAG_LEN, MANIFEST_ARGON2_VERSION, MANIFEST_ENVELOPE_VERSION,
    MANIFEST_HKDF_EXTRACT_SALT, MANIFEST_HKDF_INFO_LABEL, MANIFEST_KDF_ID, MANIFEST_KDF_SALT_LEN,
    MANIFEST_MAGIC, MAX_MANIFEST_ENVELOPE_SIZE,
};
pub use protocol::{
    CredentialProtocol, ManifestProtocol, TemplateId, CREDENTIAL_PROTOCOL_V1, MANIFEST_PROTOCOL_V1,
    MAX_IDENTIFIER_BYTES, TEMPLATE_ALPHANUMERIC_V1, TEMPLATE_NUMERIC_V1, TEMPLATE_STANDARD_V1,
};
pub use secret::GeneratedCredential;
pub use session::{unlock_session, CredentialSession};
pub use template::{
    TemplateSpec, MAX_CANDIDATE_ATTEMPTS, MAX_REQUIRED_CLASSES, MAX_TEMPLATE_LENGTH,
};
