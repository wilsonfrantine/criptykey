//! Domain types and invariants for Manifest Plaintext Schema v1 (`D-037`–`D-040`, `D-044`).

use core::fmt;
use std::collections::BTreeSet;

use criptykey_core::canonical::{canonicalize_account, canonicalize_service};
use criptykey_core::{CredentialProtocol, TemplateId, MAX_MANIFEST_ENVELOPE_SIZE};

use crate::error::ManifestError;

/// Approved logical plaintext schema version (`u16` BE).
pub const MANIFEST_SCHEMA_VERSION: u16 = 1;
/// Exact length in bytes of a non-secret manifest lineage identifier.
pub const MANIFEST_ID_LEN: usize = 16;
/// Exact length in bytes of a non-secret entry identifier.
pub const ENTRY_ID_LEN: usize = 16;
/// Maximum number of entries allowed in a schema v1 manifest.
pub const MAX_MANIFEST_ENTRIES: usize = 4_096;
/// Exact envelope overhead in bytes for `ck-manifest-v1` (`CKMF` v1 header + Poly1305 tag).
pub const MANIFEST_ENVELOPE_OVERHEAD: usize = 128;
/// Strict upper bound on canonical plaintext payload size in bytes.
pub const MAX_MANIFEST_PLAINTEXT_SIZE: usize =
    MAX_MANIFEST_ENVELOPE_SIZE - MANIFEST_ENVELOPE_OVERHEAD;

/// Generates 16 non-secret random bytes using the OS CSPRNG (`getrandom`).
pub(crate) fn random_id_16() -> Result<[u8; 16], ManifestError> {
    let mut id = [0u8; 16];
    getrandom::getrandom(&mut id)
        .map_err(|_| ManifestError::InvalidState("csprng failure generating identifier"))?;
    Ok(id)
}

/// Unique canonical entry key: `(service_id, account_id, credential_protocol_id)` (`D-039`).
///
/// Ordering matches the canonical byte order used by the TLV encoder:
/// lexicographic order of `(service_id.as_bytes(), account_id.as_bytes(), protocol.as_str().as_bytes())`.
#[derive(Clone, PartialEq, Eq)]
pub struct EntryKey {
    service_id: String,
    account_id: String,
    protocol: CredentialProtocol,
}

impl core::hash::Hash for EntryKey {
    fn hash<H: core::hash::Hasher>(&self, state: &mut H) {
        self.service_id.hash(state);
        self.account_id.hash(state);
        self.protocol.as_str().hash(state);
    }
}

impl EntryKey {
    /// Constructs a canonical entry key by canonicalizing `service_id` and
    /// `account_id` and validating `protocol_id` via `criptykey-core`.
    pub fn new(
        service_id: &str,
        account_id: &str,
        protocol_id: &str,
    ) -> Result<Self, ManifestError> {
        let service_id = canonicalize_service(service_id.as_bytes())?;
        let account_bytes = canonicalize_account(account_id.as_bytes())?;
        let account_id = String::from_utf8(account_bytes)
            .map_err(|_| ManifestError::InvalidFormat("account id is not valid utf-8"))?;
        let protocol = CredentialProtocol::parse(protocol_id)?;
        Ok(Self {
            service_id,
            account_id,
            protocol,
        })
    }

    /// Constructs an entry key strictly from already-canonical UTF-8/ASCII bytes,
    /// rejecting any input that differs from its canonical representation.
    pub(crate) fn from_canonical_bytes(
        service_raw: &[u8],
        account_raw: &[u8],
        protocol_raw: &[u8],
    ) -> Result<Self, ManifestError> {
        let canonical_service = canonicalize_service(service_raw)?;
        if canonical_service.as_bytes() != service_raw {
            return Err(ManifestError::InvalidFormat("non-canonical service_id"));
        }

        let canonical_account = canonicalize_account(account_raw)?;
        if canonical_account.as_slice() != account_raw {
            return Err(ManifestError::InvalidFormat("non-canonical account_id"));
        }
        let account_id = String::from_utf8(canonical_account)
            .map_err(|_| ManifestError::InvalidFormat("account_id is not valid utf-8"))?;

        if !protocol_raw.is_ascii() {
            return Err(ManifestError::InvalidFormat(
                "non-ascii credential_protocol_id",
            ));
        }
        let protocol_str = core::str::from_utf8(protocol_raw)
            .map_err(|_| ManifestError::InvalidFormat("invalid credential_protocol_id utf-8"))?;
        let protocol = CredentialProtocol::parse(protocol_str)?;

        Ok(Self {
            service_id: canonical_service,
            account_id,
            protocol,
        })
    }

    /// Returns the canonical lowercase IDNA ASCII `service_id`.
    pub fn service_id(&self) -> &str {
        &self.service_id
    }

    /// Returns the canonical NFC UTF-8 `account_id`.
    pub fn account_id(&self) -> &str {
        &self.account_id
    }

    /// Returns the credential derivation protocol identifier.
    pub fn protocol(&self) -> CredentialProtocol {
        self.protocol
    }
}

impl Ord for EntryKey {
    fn cmp(&self, other: &Self) -> core::cmp::Ordering {
        self.service_id
            .as_bytes()
            .cmp(other.service_id.as_bytes())
            .then_with(|| self.account_id.as_bytes().cmp(other.account_id.as_bytes()))
            .then_with(|| {
                self.protocol
                    .as_str()
                    .as_bytes()
                    .cmp(other.protocol.as_str().as_bytes())
            })
    }
}

impl PartialOrd for EntryKey {
    fn partial_cmp(&self, other: &Self) -> Option<core::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl fmt::Debug for EntryKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EntryKey")
            .field("service_id", &"[REDACTED]")
            .field("account_id", &"[REDACTED]")
            .field("protocol", &self.protocol.as_str())
            .finish()
    }
}

/// Active pending rotation metadata attached to a managed entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PendingRotation {
    pending_revision: u64,
    pending_template: TemplateId,
}

impl PendingRotation {
    /// Creates a pending rotation after enforcing `pending_revision == confirmed_revision + 1`.
    pub fn new(
        confirmed_revision: u64,
        pending_revision: u64,
        pending_template: TemplateId,
    ) -> Result<Self, ManifestError> {
        let expected = confirmed_revision
            .checked_add(1)
            .ok_or(ManifestError::InvalidState("revision overflow"))?;
        if pending_revision != expected {
            return Err(ManifestError::InvalidFormat(
                "pending_revision must equal confirmed_revision + 1",
            ));
        }
        Ok(Self {
            pending_revision,
            pending_template,
        })
    }

    /// Returns the pending credential revision.
    pub const fn pending_revision(self) -> u64 {
        self.pending_revision
    }

    /// Returns the template identifier for the pending credential revision.
    pub const fn pending_template(self) -> TemplateId {
        self.pending_template
    }
}

/// Rotation state for a managed credential entry (`D-039`, `D-040`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RotationState {
    /// No rotation is currently pending.
    Idle,
    /// Exactly one pending rotation is awaiting explicit user confirmation or cancellation.
    Pending(PendingRotation),
}

/// A single entry in a schema v1 manifest.
#[derive(Clone, PartialEq, Eq)]
pub struct ManifestEntry {
    entry_id: [u8; ENTRY_ID_LEN],
    key: EntryKey,
    pub(crate) confirmed_revision: u64,
    pub(crate) confirmed_template: TemplateId,
    pub(crate) rotation_state: RotationState,
}

impl ManifestEntry {
    /// Constructs a validated `ManifestEntry`, enforcing pending-revision invariants.
    pub fn new(
        entry_id: [u8; ENTRY_ID_LEN],
        key: EntryKey,
        confirmed_revision: u64,
        confirmed_template: TemplateId,
        rotation_state: RotationState,
    ) -> Result<Self, ManifestError> {
        if let RotationState::Pending(pending) = rotation_state {
            let _ = PendingRotation::new(
                confirmed_revision,
                pending.pending_revision(),
                pending.pending_template(),
            )?;
        }
        Ok(Self {
            entry_id,
            key,
            confirmed_revision,
            confirmed_template,
            rotation_state,
        })
    }

    /// Creates a new idle entry with a freshly generated non-secret 16-byte `entry_id`.
    pub fn new_idle(
        key: EntryKey,
        confirmed_revision: u64,
        confirmed_template: TemplateId,
    ) -> Result<Self, ManifestError> {
        Self::new(
            random_id_16()?,
            key,
            confirmed_revision,
            confirmed_template,
            RotationState::Idle,
        )
    }

    /// Returns the non-secret 16-byte entry identifier.
    pub const fn entry_id(&self) -> &[u8; ENTRY_ID_LEN] {
        &self.entry_id
    }

    /// Returns the unique canonical entry key.
    pub fn key(&self) -> &EntryKey {
        &self.key
    }

    /// Returns the currently confirmed credential revision.
    pub const fn confirmed_revision(&self) -> u64 {
        self.confirmed_revision
    }

    /// Returns the currently confirmed template identifier.
    pub const fn confirmed_template(&self) -> TemplateId {
        self.confirmed_template
    }

    /// Returns the entry's rotation state (`Idle` or `Pending`).
    pub const fn rotation_state(&self) -> RotationState {
        self.rotation_state
    }
}

impl fmt::Debug for ManifestEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ManifestEntry")
            .field("entry_id_len", &ENTRY_ID_LEN)
            .field("key", &self.key)
            .field("confirmed_revision", &self.confirmed_revision)
            .field("confirmed_template", &self.confirmed_template.as_str())
            .field("rotation_state", &self.rotation_state)
            .finish()
    }
}

/// Logical representation of a CriptyKey schema v1 manifest (no timestamps, `D-038`).
#[derive(Clone, PartialEq, Eq)]
pub struct Manifest {
    schema_version: u16,
    manifest_id: [u8; MANIFEST_ID_LEN],
    pub(crate) manifest_generation: u64,
    pub(crate) entries: Vec<ManifestEntry>,
}

impl Manifest {
    /// Creates an empty schema v1 manifest with a fresh random 16-byte `manifest_id`
    /// and `manifest_generation = 0`.
    pub fn new() -> Result<Self, ManifestError> {
        Ok(Self {
            schema_version: MANIFEST_SCHEMA_VERSION,
            manifest_id: random_id_16()?,
            manifest_generation: 0,
            entries: Vec::new(),
        })
    }

    /// Constructs a validated schema v1 manifest from explicit parts, sorting entries
    /// canonically and rejecting duplicates or exceeding `MAX_MANIFEST_ENTRIES`.
    pub fn from_parts(
        manifest_id: [u8; MANIFEST_ID_LEN],
        manifest_generation: u64,
        mut entries: Vec<ManifestEntry>,
    ) -> Result<Self, ManifestError> {
        if entries.len() > MAX_MANIFEST_ENTRIES {
            return Err(ManifestError::LimitExceeded("too many manifest entries"));
        }

        entries.sort_by(|a, b| a.key.cmp(&b.key));
        let mut seen_ids = BTreeSet::new();
        for pair in entries.windows(2) {
            if pair[0].key == pair[1].key {
                return Err(ManifestError::DuplicateEntry);
            }
        }
        for entry in &entries {
            if !seen_ids.insert(entry.entry_id) {
                return Err(ManifestError::DuplicateEntryId);
            }
            if let RotationState::Pending(pending) = entry.rotation_state {
                let _ = PendingRotation::new(
                    entry.confirmed_revision,
                    pending.pending_revision(),
                    pending.pending_template(),
                )?;
            }
        }

        Ok(Self {
            schema_version: MANIFEST_SCHEMA_VERSION,
            manifest_id,
            manifest_generation,
            entries,
        })
    }

    /// Returns the manifest schema version (`1`).
    pub const fn schema_version(&self) -> u16 {
        self.schema_version
    }

    /// Returns the non-secret 16-byte manifest lineage identifier.
    pub const fn manifest_id(&self) -> &[u8; MANIFEST_ID_LEN] {
        &self.manifest_id
    }

    /// Returns the logical monotonic `manifest_generation` counter.
    pub const fn generation(&self) -> u64 {
        self.manifest_generation
    }

    /// Returns the canonically sorted slice of manifest entries.
    pub fn entries(&self) -> &[ManifestEntry] {
        &self.entries
    }

    /// Looks up an entry by its unique canonical key.
    pub fn find_entry(&self, key: &EntryKey) -> Option<&ManifestEntry> {
        self.entries
            .binary_search_by(|entry| entry.key.cmp(key))
            .ok()
            .map(|idx| &self.entries[idx])
    }
}

impl fmt::Debug for Manifest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Manifest")
            .field("schema_version", &self.schema_version)
            .field("manifest_id_len", &MANIFEST_ID_LEN)
            .field("manifest_generation", &self.manifest_generation)
            .field("entry_count", &self.entries.len())
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use criptykey_core::{
        MANIFEST_AEAD_ID, MANIFEST_AEAD_NONCE_LEN, MANIFEST_AEAD_TAG_LEN, MANIFEST_KDF_ID,
        MANIFEST_KDF_SALT_LEN, MANIFEST_PROTOCOL_V1,
    };

    #[test]
    fn envelope_overhead_matches_core_constants() {
        let computed = 4 // magic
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
            + 4 // ct_len
            + MANIFEST_AEAD_TAG_LEN;
        assert_eq!(MANIFEST_ENVELOPE_OVERHEAD, computed);
        assert_eq!(MAX_MANIFEST_PLAINTEXT_SIZE, 4_194_176);
    }

    #[test]
    fn debug_redacts_manifest_plaintext_identifiers() {
        let key = EntryKey::new("Example.COM", "alice@example.com", "ck-cred-v1").unwrap();
        let entry = ManifestEntry::new_idle(key.clone(), 0, TemplateId::StandardV1).unwrap();
        let manifest = Manifest::from_parts([1u8; 16], 7, vec![entry.clone()]).unwrap();

        let key_dbg = format!("{key:?}");
        let entry_dbg = format!("{entry:?}");
        let manifest_dbg = format!("{manifest:?}");

        for rendered in [&key_dbg, &entry_dbg, &manifest_dbg] {
            assert!(!rendered.contains("example.com"));
            assert!(!rendered.contains("alice@example.com"));
        }
        assert!(manifest_dbg.contains("entry_count: 1"));
        assert!(manifest_dbg.contains("manifest_generation: 7"));
    }

    #[test]
    fn rejects_invalid_pending_revision_and_duplicates() {
        let key = EntryKey::new("example.com", "alice", "ck-cred-v1").unwrap();
        assert!(PendingRotation::new(0, 2, TemplateId::StandardV1).is_err());
        assert!(PendingRotation::new(0, 0, TemplateId::StandardV1).is_err());
        assert!(PendingRotation::new(u64::MAX, u64::MAX, TemplateId::StandardV1).is_err());

        let e1 = ManifestEntry::new_idle(key.clone(), 0, TemplateId::StandardV1).unwrap();
        let e2 = ManifestEntry::new_idle(key, 1, TemplateId::NumericV1).unwrap();
        assert_eq!(
            Manifest::from_parts([1u8; 16], 0, vec![e1.clone(), e2]).unwrap_err(),
            ManifestError::DuplicateEntry
        );

        let key2 = EntryKey::new("other.com", "bob", "ck-cred-v1").unwrap();
        let same_id = ManifestEntry::new(
            *e1.entry_id(),
            key2,
            0,
            TemplateId::StandardV1,
            RotationState::Idle,
        )
        .unwrap();
        assert_eq!(
            Manifest::from_parts([1u8; 16], 0, vec![e1, same_id]).unwrap_err(),
            ManifestError::DuplicateEntryId
        );
    }
}
