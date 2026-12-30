//! Rotation state machine, revision tracking, and persistence-ordered helpers
//! (`D-039`, `D-040`, `D-044`).
//!
//! Enforced invariants:
//! - Entries are uniquely keyed by `(service_id, account_id, credential_protocol_id)`.
//! - At most one pending rotation per entry.
//! - `pending_revision == confirmed_revision.checked_add(1)` with explicit overflow errors.
//! - No automatic expiration or silent promotion of pending rotations.
//! - Cancellation retains `confirmed_revision` and `confirmed_template`, allowing
//!   `confirmed_revision + 1` to be reused by a subsequent rotation.
//! - Changing `template_id` on an existing entry is only possible by starting a
//!   pending rotation; confirmed metadata is never mutated in place.
//! - `manifest_generation` increments strictly by `+1` on every accepted state change.
//! - Pending derivation readiness (`PendingDerivationReady`) is only produced after
//!   persistence succeeds or when recovering from an authenticated loaded manifest.

use std::path::Path;

use criptykey_core::{
    CredentialContext, CredentialProtocol, CredentialSession, GeneratedCredential, TemplateId,
};
use zeroize::Zeroizing;

use crate::error::ManifestError;
use crate::model::{
    random_id_16, EntryKey, Manifest, ManifestEntry, PendingRotation, RotationState, ENTRY_ID_LEN,
    MAX_MANIFEST_ENTRIES,
};
use crate::storage::{save_manifest, LoadedManifest};

/// Target derivation metadata for a single credential revision.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RevisionTarget {
    protocol: CredentialProtocol,
    revision: u64,
    template: TemplateId,
}

impl RevisionTarget {
    /// Creates a new revision target from non-secret derivation metadata.
    pub(crate) const fn new(
        protocol: CredentialProtocol,
        revision: u64,
        template: TemplateId,
    ) -> Self {
        Self {
            protocol,
            revision,
            template,
        }
    }

    /// Returns the credential derivation protocol identifier.
    pub const fn protocol(self) -> CredentialProtocol {
        self.protocol
    }

    /// Returns the credential revision counter.
    pub const fn revision(self) -> u64 {
        self.revision
    }

    /// Returns the template identifier for this revision.
    pub const fn template(self) -> TemplateId {
        self.template
    }
}

/// Explicit view of both confirmed and optional pending targets for an entry,
/// supporting unambiguous recovery after interruption.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EntryRecoveryView {
    confirmed: RevisionTarget,
    pending: Option<RevisionTarget>,
}

impl EntryRecoveryView {
    /// Returns the currently confirmed derivation target.
    pub const fn confirmed(self) -> RevisionTarget {
        self.confirmed
    }

    /// Returns the active pending derivation target, if any.
    pub const fn pending(self) -> Option<RevisionTarget> {
        self.pending
    }
}

/// Token signaling that a pending rotation has been durably persisted (or loaded
/// from an authenticated manifest) and its pending credential may now be derived
/// or displayed (`D-040`).
///
/// This type has no public constructor so callers cannot obtain it before a
/// successful `save_manifest` or `load_manifest`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingDerivationReady {
    key: EntryKey,
    target: RevisionTarget,
    manifest_generation: u64,
}

impl PendingDerivationReady {
    /// Reconstructs a pending derivation token from an already-loaded,
    /// authenticated manifest during recovery after interruption.
    pub fn from_loaded(loaded: &LoadedManifest, key: &EntryKey) -> Result<Self, ManifestError> {
        let entry = loaded
            .manifest()
            .find_entry(key)
            .ok_or(ManifestError::InvalidInput("manifest entry not found"))?;
        let target = entry
            .pending_target()
            .ok_or(ManifestError::InvalidState("entry has no pending rotation"))?;
        Ok(Self {
            key: key.clone(),
            target,
            manifest_generation: loaded.loaded_generation(),
        })
    }

    /// Returns the canonical entry key for the pending credential.
    pub fn key(&self) -> &EntryKey {
        &self.key
    }

    /// Returns the pending revision target (protocol, revision, template).
    pub const fn target(&self) -> RevisionTarget {
        self.target
    }

    /// Returns the credential derivation protocol identifier.
    pub const fn protocol(&self) -> CredentialProtocol {
        self.target.protocol()
    }

    /// Returns the persisted pending credential revision.
    pub const fn revision(&self) -> u64 {
        self.target.revision()
    }

    /// Returns the persisted pending template identifier.
    pub const fn template(&self) -> TemplateId {
        self.target.template()
    }

    /// Returns the `manifest_generation` at which this pending rotation was persisted.
    pub const fn manifest_generation(&self) -> u64 {
        self.manifest_generation
    }
}

impl ManifestEntry {
    /// Returns `true` if a rotation is currently pending for this entry.
    pub const fn has_pending_rotation(&self) -> bool {
        matches!(self.rotation_state, RotationState::Pending(_))
    }

    /// Returns the confirmed derivation target (protocol, revision, template).
    pub fn confirmed_target(&self) -> RevisionTarget {
        RevisionTarget::new(
            self.key().protocol(),
            self.confirmed_revision,
            self.confirmed_template,
        )
    }

    /// Returns the pending derivation target if a rotation is active.
    pub fn pending_target(&self) -> Option<RevisionTarget> {
        match self.rotation_state {
            RotationState::Idle => None,
            RotationState::Pending(pending) => Some(RevisionTarget::new(
                self.key().protocol(),
                pending.pending_revision(),
                pending.pending_template(),
            )),
        }
    }

    /// Returns both confirmed and optional pending targets for recovery inspection.
    pub fn recovery_view(&self) -> EntryRecoveryView {
        EntryRecoveryView {
            confirmed: self.confirmed_target(),
            pending: self.pending_target(),
        }
    }
}

fn generate_unique_entry_id(
    entries: &[ManifestEntry],
) -> Result<[u8; ENTRY_ID_LEN], ManifestError> {
    for _ in 0..8 {
        let candidate = random_id_16()?;
        if entries.iter().all(|entry| entry.entry_id() != &candidate) {
            return Ok(candidate);
        }
    }
    Err(ManifestError::InvalidState(
        "unable to generate unique entry identifier",
    ))
}

impl Manifest {
    fn checked_next_generation(&self) -> Result<u64, ManifestError> {
        self.manifest_generation
            .checked_add(1)
            .ok_or(ManifestError::InvalidState("manifest generation overflow"))
    }

    fn find_entry_index(&self, key: &EntryKey) -> Result<usize, ManifestError> {
        self.entries
            .binary_search_by(|entry| entry.key().cmp(key))
            .map_err(|_| ManifestError::InvalidInput("manifest entry not found"))
    }

    /// Adds a new idle entry keyed by `(service_id, account_id, credential_protocol_id)`.
    ///
    /// Preserves canonical sort order, generates a unique non-secret `entry_id`,
    /// rejects duplicates and entries exceeding `MAX_MANIFEST_ENTRIES`, and
    /// increments `manifest_generation` by 1 on success.
    pub fn add_entry(
        &mut self,
        key: EntryKey,
        initial_revision: u64,
        template: TemplateId,
    ) -> Result<&ManifestEntry, ManifestError> {
        if self.entries.len() >= MAX_MANIFEST_ENTRIES {
            return Err(ManifestError::LimitExceeded("too many manifest entries"));
        }
        let insert_idx = match self.entries.binary_search_by(|entry| entry.key().cmp(&key)) {
            Ok(_) => return Err(ManifestError::DuplicateEntry),
            Err(idx) => idx,
        };
        let next_generation = self.checked_next_generation()?;
        let entry_id = generate_unique_entry_id(&self.entries)?;
        let entry = ManifestEntry::new(
            entry_id,
            key,
            initial_revision,
            template,
            RotationState::Idle,
        )?;
        self.entries.insert(insert_idx, entry);
        self.manifest_generation = next_generation;
        Ok(&self.entries[insert_idx])
    }

    /// Starts a pending rotation for an existing idle entry.
    ///
    /// Passing `new_template = None` keeps `confirmed_template`; passing
    /// `Some(template)` requests a template change via the pending rotation
    /// without mutating `confirmed_template` (`D-044`).
    ///
    /// Rejects entries that already have a pending rotation (`D-039`), rejects
    /// `confirmed_revision == u64::MAX`, and increments `manifest_generation`
    /// by 1 only on success.
    pub fn start_rotation(
        &mut self,
        key: &EntryKey,
        new_template: Option<TemplateId>,
    ) -> Result<PendingRotation, ManifestError> {
        let idx = self.find_entry_index(key)?;
        if self.entries[idx].rotation_state != RotationState::Idle {
            return Err(ManifestError::InvalidState(
                "entry already has a pending rotation",
            ));
        }
        let confirmed_revision = self.entries[idx].confirmed_revision;
        let pending_revision = confirmed_revision
            .checked_add(1)
            .ok_or(ManifestError::InvalidState("revision overflow"))?;
        let pending_template = new_template.unwrap_or(self.entries[idx].confirmed_template);
        let pending = PendingRotation::new(confirmed_revision, pending_revision, pending_template)?;
        let next_generation = self.checked_next_generation()?;

        self.entries[idx].rotation_state = RotationState::Pending(pending);
        self.manifest_generation = next_generation;
        Ok(pending)
    }

    /// Explicitly confirms an active pending rotation, promoting `pending_revision`
    /// and `pending_template` to confirmed and clearing the pending state.
    ///
    /// Fails if the entry does not exist or is `Idle`. Never auto-promotes.
    pub fn confirm_rotation(&mut self, key: &EntryKey) -> Result<u64, ManifestError> {
        let idx = self.find_entry_index(key)?;
        let pending = match self.entries[idx].rotation_state {
            RotationState::Idle => {
                return Err(ManifestError::InvalidState(
                    "no pending rotation to confirm",
                ));
            }
            RotationState::Pending(p) => p,
        };
        let next_generation = self.checked_next_generation()?;

        self.entries[idx].confirmed_revision = pending.pending_revision();
        self.entries[idx].confirmed_template = pending.pending_template();
        self.entries[idx].rotation_state = RotationState::Idle;
        self.manifest_generation = next_generation;
        Ok(pending.pending_revision())
    }

    /// Explicitly cancels an active pending rotation, clearing the pending state
    /// while preserving `confirmed_revision` and `confirmed_template` (`D-040`).
    ///
    /// After cancellation, a future [`Self::start_rotation`] may reuse
    /// `confirmed_revision + 1`. Fails if the entry does not exist or is `Idle`.
    pub fn cancel_rotation(&mut self, key: &EntryKey) -> Result<u64, ManifestError> {
        let idx = self.find_entry_index(key)?;
        if self.entries[idx].rotation_state == RotationState::Idle {
            return Err(ManifestError::InvalidState("no pending rotation to cancel"));
        }
        let next_generation = self.checked_next_generation()?;

        self.entries[idx].rotation_state = RotationState::Idle;
        self.manifest_generation = next_generation;
        Ok(self.entries[idx].confirmed_revision)
    }

    /// Returns the confirmed derivation target for `key`.
    pub fn confirmed_target(&self, key: &EntryKey) -> Result<RevisionTarget, ManifestError> {
        let entry = self
            .find_entry(key)
            .ok_or(ManifestError::InvalidInput("manifest entry not found"))?;
        Ok(entry.confirmed_target())
    }

    /// Returns the pending derivation target for `key`, if a rotation is active.
    pub fn pending_target(&self, key: &EntryKey) -> Result<Option<RevisionTarget>, ManifestError> {
        let entry = self
            .find_entry(key)
            .ok_or(ManifestError::InvalidInput("manifest entry not found"))?;
        Ok(entry.pending_target())
    }

    /// Returns both confirmed and optional pending derivation targets for `key`.
    pub fn recovery_view(&self, key: &EntryKey) -> Result<EntryRecoveryView, ManifestError> {
        let entry = self
            .find_entry(key)
            .ok_or(ManifestError::InvalidInput("manifest entry not found"))?;
        Ok(entry.recovery_view())
    }

    /// Lists all entries currently holding an unresolved pending rotation.
    pub fn pending_entries(&self) -> Vec<&ManifestEntry> {
        self.entries
            .iter()
            .filter(|entry| entry.has_pending_rotation())
            .collect()
    }
}

/// Starts a pending rotation and atomically persists it **before** returning a
/// [`PendingDerivationReady`] token authorizing derivation/display of the new
/// pending credential (`D-040`, `D-042`, `D-043`).
///
/// If validation, encryption, optimistic conflict detection, or atomic write
/// fails, no token is returned and the previous on-disk manifest is left intact.
pub fn start_and_persist_rotation(
    path: &Path,
    loaded: &LoadedManifest,
    key: &EntryKey,
    new_template: Option<TemplateId>,
    master_passphrase: Zeroizing<Vec<u8>>,
) -> Result<(LoadedManifest, PendingDerivationReady), ManifestError> {
    let mut updated = loaded.manifest().clone();
    let _ = updated.start_rotation(key, new_template)?;
    let saved = save_manifest(path, &updated, loaded.file_sha256(), master_passphrase)?;
    let ready = PendingDerivationReady::from_loaded(&saved, key)?;
    Ok((saved, ready))
}

/// Explicitly confirms an active pending rotation and atomically persists the
/// updated manifest before returning the promoted revision (`D-040`, `D-042`, `D-043`).
///
/// If validation, encryption, optimistic conflict detection, or atomic write
/// fails, the previous on-disk manifest is left intact (or
/// [`ManifestError::UncertainPersistence`] is returned on post-rename sync failure).
pub fn confirm_and_persist_rotation(
    path: &Path,
    loaded: &LoadedManifest,
    key: &EntryKey,
    master_passphrase: Zeroizing<Vec<u8>>,
) -> Result<(LoadedManifest, u64), ManifestError> {
    let mut updated = loaded.manifest().clone();
    let confirmed_revision = updated.confirm_rotation(key)?;
    let saved = save_manifest(path, &updated, loaded.file_sha256(), master_passphrase)?;
    Ok((saved, confirmed_revision))
}

/// Explicitly cancels an active pending rotation and atomically persists the
/// cleared state before reporting the retained confirmed revision (`D-040`, `D-042`, `D-043`).
///
/// The confirmed revision and confirmed template remain unchanged, allowing
/// `confirmed_revision + 1` to be reused by a subsequent rotation.
pub fn cancel_and_persist_rotation(
    path: &Path,
    loaded: &LoadedManifest,
    key: &EntryKey,
    master_passphrase: Zeroizing<Vec<u8>>,
) -> Result<(LoadedManifest, u64), ManifestError> {
    let mut updated = loaded.manifest().clone();
    let confirmed_revision = updated.cancel_rotation(key)?;
    let saved = save_manifest(path, &updated, loaded.file_sha256(), master_passphrase)?;
    Ok((saved, confirmed_revision))
}

fn context_for_target(key: &EntryKey, target: RevisionTarget) -> CredentialContext {
    CredentialContext {
        service: key.service_id().to_owned(),
        account: key.account_id().to_owned(),
        revision: target.revision(),
        template: target.template().as_str().to_owned(),
        protocol_version: target.protocol().as_str().to_owned(),
    }
}

/// Derives the pending credential using an opaque [`CredentialSession`] only when
/// the caller presents a [`PendingDerivationReady`] token proving the pending
/// revision was persisted or recovered from an authenticated manifest (`D-040`).
///
/// `criptykey-manifest` never inspects, stores, or receives derived keys.
pub fn derive_pending_credential(
    session: &CredentialSession,
    ready: &PendingDerivationReady,
) -> Result<GeneratedCredential, ManifestError> {
    let ctx = context_for_target(ready.key(), ready.target());
    Ok(session.generate_credential(&ctx)?)
}

/// Derives the currently confirmed credential for `key` from `manifest` using an
/// opaque [`CredentialSession`].
///
/// `criptykey-manifest` never inspects, stores, or receives derived keys.
pub fn derive_confirmed_credential(
    session: &CredentialSession,
    manifest: &Manifest,
    key: &EntryKey,
) -> Result<GeneratedCredential, ManifestError> {
    let target = manifest.confirmed_target(key)?;
    let ctx = context_for_target(key, target);
    Ok(session.generate_credential(&ctx)?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use criptykey_core::CredentialProtocol;

    fn make_key(service: &str, account: &str) -> EntryKey {
        EntryKey::new(service, account, "ck-cred-v1").unwrap()
    }

    #[test]
    fn add_entry_maintains_sorted_order_and_rejects_duplicates() {
        let mut manifest = Manifest::new().unwrap();
        let k_b = make_key("b.example", "bob");
        let k_a = make_key("a.example", "alice");

        let e_b = manifest
            .add_entry(k_b.clone(), 0, TemplateId::StandardV1)
            .unwrap();
        let id_b = *e_b.entry_id();
        assert_eq!(manifest.generation(), 1);

        let e_a = manifest
            .add_entry(k_a.clone(), 5, TemplateId::NumericV1)
            .unwrap();
        let id_a = *e_a.entry_id();
        assert_eq!(manifest.generation(), 2);
        assert_ne!(id_a, id_b);

        // Entries remain strictly sorted by canonical key.
        assert_eq!(manifest.entries()[0].key(), &k_a);
        assert_eq!(manifest.entries()[1].key(), &k_b);

        // Duplicate key rejected without mutating state or generation.
        let before = manifest.clone();
        assert_eq!(
            manifest
                .add_entry(k_a, 9, TemplateId::AlphanumericV1)
                .unwrap_err(),
            ManifestError::DuplicateEntry
        );
        assert_eq!(manifest, before);
    }

    #[test]
    fn add_entry_enforces_max_entries_limit() {
        let entries: Vec<ManifestEntry> = (0..MAX_MANIFEST_ENTRIES)
            .map(|i| {
                let key = make_key("example.com", &format!("user-{i:04}"));
                let mut id = [0u8; ENTRY_ID_LEN];
                id[..8].copy_from_slice(&(i as u64).to_be_bytes());
                ManifestEntry::new(id, key, 0, TemplateId::StandardV1, RotationState::Idle).unwrap()
            })
            .collect();
        let mut manifest = Manifest::from_parts([0x01; 16], 10, entries).unwrap();
        let before_gen = manifest.generation();

        let extra_key = make_key("zzz.example", "overflow");
        assert!(matches!(
            manifest.add_entry(extra_key, 0, TemplateId::StandardV1),
            Err(ManifestError::LimitExceeded(_))
        ));
        assert_eq!(manifest.entries().len(), MAX_MANIFEST_ENTRIES);
        assert_eq!(manifest.generation(), before_gen);
    }

    #[test]
    fn full_rotation_lifecycle_and_template_change() {
        let mut manifest = Manifest::new().unwrap();
        let key = make_key("service.example", "alice");
        manifest
            .add_entry(key.clone(), 0, TemplateId::StandardV1)
            .unwrap();

        // Start rotation keeping the same template.
        let pending = manifest.start_rotation(&key, None).unwrap();
        assert_eq!(pending.pending_revision(), 1);
        assert_eq!(pending.pending_template(), TemplateId::StandardV1);
        assert_eq!(manifest.generation(), 2);

        let view = manifest.recovery_view(&key).unwrap();
        assert_eq!(view.confirmed().revision(), 0);
        assert_eq!(view.confirmed().template(), TemplateId::StandardV1);
        assert_eq!(view.confirmed().protocol(), CredentialProtocol::V1);
        assert_eq!(view.pending().unwrap().revision(), 1);
        assert_eq!(view.pending().unwrap().template(), TemplateId::StandardV1);
        assert_eq!(manifest.pending_entries().len(), 1);

        // Confirm promotes revision and clears pending.
        let confirmed = manifest.confirm_rotation(&key).unwrap();
        assert_eq!(confirmed, 1);
        assert_eq!(manifest.generation(), 3);
        assert_eq!(manifest.pending_target(&key).unwrap(), None);
        assert!(manifest.pending_entries().is_empty());

        // Template change is allowed only via a new pending rotation (D-044).
        let pending_tpl = manifest
            .start_rotation(&key, Some(TemplateId::AlphanumericV1))
            .unwrap();
        assert_eq!(pending_tpl.pending_revision(), 2);
        assert_eq!(pending_tpl.pending_template(), TemplateId::AlphanumericV1);
        // Confirmed template remains unchanged until explicit confirmation.
        let confirmed_target = manifest.confirmed_target(&key).unwrap();
        assert_eq!(confirmed_target.revision(), 1);
        assert_eq!(confirmed_target.template(), TemplateId::StandardV1);

        assert_eq!(manifest.confirm_rotation(&key).unwrap(), 2);
        let after = manifest.confirmed_target(&key).unwrap();
        assert_eq!(after.revision(), 2);
        assert_eq!(after.template(), TemplateId::AlphanumericV1);
        assert_eq!(manifest.generation(), 5);
    }

    #[test]
    fn cancel_retains_confirmed_and_allows_reusing_next_revision() {
        let mut manifest = Manifest::new().unwrap();
        let key = make_key("service.example", "alice");
        manifest
            .add_entry(key.clone(), 3, TemplateId::StandardV1)
            .unwrap();

        // Start rotation with a new template, then cancel.
        let p1 = manifest
            .start_rotation(&key, Some(TemplateId::NumericV1))
            .unwrap();
        assert_eq!(p1.pending_revision(), 4);
        assert_eq!(manifest.cancel_rotation(&key).unwrap(), 3);
        assert_eq!(manifest.generation(), 3);

        // Confirmed revision and template are untouched; pending is cleared.
        let view = manifest.recovery_view(&key).unwrap();
        assert_eq!(view.confirmed().revision(), 3);
        assert_eq!(view.confirmed().template(), TemplateId::StandardV1);
        assert_eq!(view.pending(), None);

        // Next rotation reuses confirmed_revision + 1 (= 4) with a new choice of template.
        let p2 = manifest
            .start_rotation(&key, Some(TemplateId::AlphanumericV1))
            .unwrap();
        assert_eq!(p2.pending_revision(), 4);
        assert_eq!(p2.pending_template(), TemplateId::AlphanumericV1);
        assert_eq!(manifest.generation(), 4);
    }

    #[test]
    fn forbidden_transitions_leave_state_unchanged() {
        let mut manifest = Manifest::new().unwrap();
        let key = make_key("service.example", "alice");
        let missing = make_key("missing.example", "nobody");
        manifest
            .add_entry(key.clone(), 0, TemplateId::StandardV1)
            .unwrap();

        // Cannot confirm or cancel while Idle.
        let snap_idle = manifest.clone();
        assert!(matches!(
            manifest.confirm_rotation(&key),
            Err(ManifestError::InvalidState(_))
        ));
        assert!(matches!(
            manifest.cancel_rotation(&key),
            Err(ManifestError::InvalidState(_))
        ));
        assert_eq!(manifest, snap_idle);

        // Unknown entry rejected across all operations.
        assert!(matches!(
            manifest.start_rotation(&missing, None),
            Err(ManifestError::InvalidInput(_))
        ));
        assert!(matches!(
            manifest.confirm_rotation(&missing),
            Err(ManifestError::InvalidInput(_))
        ));
        assert!(matches!(
            manifest.cancel_rotation(&missing),
            Err(ManifestError::InvalidInput(_))
        ));
        assert!(matches!(
            manifest.confirmed_target(&missing),
            Err(ManifestError::InvalidInput(_))
        ));
        assert!(matches!(
            manifest.pending_target(&missing),
            Err(ManifestError::InvalidInput(_))
        ));
        assert!(matches!(
            manifest.recovery_view(&missing),
            Err(ManifestError::InvalidInput(_))
        ));
        assert_eq!(manifest, snap_idle);

        // Start a rotation; starting a second pending rotation must be rejected.
        manifest.start_rotation(&key, None).unwrap();
        let snap_pending = manifest.clone();
        assert!(matches!(
            manifest.start_rotation(&key, None),
            Err(ManifestError::InvalidState(_))
        ));
        assert!(matches!(
            manifest.start_rotation(&key, Some(TemplateId::NumericV1)),
            Err(ManifestError::InvalidState(_))
        ));
        assert_eq!(manifest, snap_pending);
    }

    #[test]
    fn revision_and_generation_overflows_are_rejected_without_mutation() {
        let key = make_key("service.example", "alice");
        let max_rev_entry = ManifestEntry::new(
            [0xaa; 16],
            key.clone(),
            u64::MAX,
            TemplateId::StandardV1,
            RotationState::Idle,
        )
        .unwrap();
        let mut manifest = Manifest::from_parts([0xbb; 16], 1, vec![max_rev_entry]).unwrap();
        let snap = manifest.clone();

        assert!(matches!(
            manifest.start_rotation(&key, None),
            Err(ManifestError::InvalidState("revision overflow"))
        ));
        assert_eq!(manifest, snap);

        // Generation overflow across all mutating operations.
        let idle_entry = ManifestEntry::new(
            [0xcc; 16],
            key.clone(),
            0,
            TemplateId::StandardV1,
            RotationState::Idle,
        )
        .unwrap();
        let mut max_gen_idle =
            Manifest::from_parts([0xdd; 16], u64::MAX, vec![idle_entry]).unwrap();
        let snap_idle = max_gen_idle.clone();
        assert!(matches!(
            max_gen_idle.add_entry(make_key("other.example", "bob"), 0, TemplateId::StandardV1),
            Err(ManifestError::InvalidState("manifest generation overflow"))
        ));
        assert!(matches!(
            max_gen_idle.start_rotation(&key, None),
            Err(ManifestError::InvalidState("manifest generation overflow"))
        ));
        assert_eq!(max_gen_idle, snap_idle);

        let pending_entry = ManifestEntry::new(
            [0xee; 16],
            key.clone(),
            0,
            TemplateId::StandardV1,
            RotationState::Pending(PendingRotation::new(0, 1, TemplateId::StandardV1).unwrap()),
        )
        .unwrap();
        let mut max_gen_pending =
            Manifest::from_parts([0xff; 16], u64::MAX, vec![pending_entry]).unwrap();
        let snap_pending = max_gen_pending.clone();
        assert!(matches!(
            max_gen_pending.confirm_rotation(&key),
            Err(ManifestError::InvalidState("manifest generation overflow"))
        ));
        assert!(matches!(
            max_gen_pending.cancel_rotation(&key),
            Err(ManifestError::InvalidState("manifest generation overflow"))
        ));
        assert_eq!(max_gen_pending, snap_pending);
    }

    #[test]
    fn rotation_types_redact_identifiers_in_debug() {
        let mut manifest = Manifest::new().unwrap();
        let key = make_key("private.example", "secret-user@example.com");
        manifest
            .add_entry(key.clone(), 0, TemplateId::StandardV1)
            .unwrap();
        manifest
            .start_rotation(&key, Some(TemplateId::NumericV1))
            .unwrap();

        let view = manifest.recovery_view(&key).unwrap();
        let ready = PendingDerivationReady {
            key,
            target: view.pending().unwrap(),
            manifest_generation: manifest.generation(),
        };

        for rendered in [
            format!("{view:?}"),
            format!("{:?}", view.confirmed()),
            format!("{ready:?}"),
        ] {
            assert!(!rendered.contains("private.example"));
            assert!(!rendered.contains("secret-user@example.com"));
        }
    }
}
