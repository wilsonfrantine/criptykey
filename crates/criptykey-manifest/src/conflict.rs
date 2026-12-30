//! Optimistic conflict reporting, authenticated manifest comparison, and explicit
//! per-entry conflict resolution (`D-041`, `D-043`).
//!
//! Design invariants:
//! - File timestamps are never consulted (`D-038`).
//! - `manifest_generation` is surfaced for inspection only; automatic
//!   last-write-wins selection is prohibited (`D-041`).
//! - Every conflicting entry requires an explicit caller-supplied decision.
//! - Discarding an active pending rotation requires explicit acknowledgement.
//! - Merging two manifests with different `manifest_id` lineages requires
//!   explicit lineage selection.
//! - All conflict reports and errors avoid exposing `service_id`, `account_id`,
//!   file paths, master passphrases, or generated credentials in `Debug`/`Display`.

use core::fmt;
use std::collections::BTreeMap;
use std::path::Path;

use zeroize::Zeroizing;

use crate::error::ManifestError;
use crate::model::{EntryKey, Manifest, ManifestEntry, RotationState};
use crate::storage::{load_manifest, LoadedManifest};

/// Reason an optimistic save aborted before writing (`D-041`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConflictReason {
    /// The on-disk manifest bytes no longer match the loaded `SHA-256` digest.
    ChangedOnDisk,
    /// The manifest file disappeared from the target path before save committed.
    Disappeared,
}

impl fmt::Display for ConflictReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ChangedOnDisk => f.write_str("manifest file changed on disk"),
            Self::Disappeared => f.write_str("manifest file disappeared before commit"),
        }
    }
}

/// Structured report returned when an optimistic save detects a conflict (`D-041`).
///
/// Contains only non-secret fingerprints, logical generation counters, and the
/// static conflict reason; never contains paths, passphrases, or entry identifiers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SaveConflictReport {
    expected_sha256: [u8; 32],
    observed_sha256: Option<[u8; 32]>,
    expected_generation: u64,
    local_generation: u64,
    reason: ConflictReason,
}

impl SaveConflictReport {
    /// Constructs a conflict report for an aborted optimistic save.
    pub(crate) const fn new(
        expected_sha256: [u8; 32],
        observed_sha256: Option<[u8; 32]>,
        expected_generation: u64,
        local_generation: u64,
        reason: ConflictReason,
    ) -> Self {
        Self {
            expected_sha256,
            observed_sha256,
            expected_generation,
            local_generation,
            reason,
        }
    }

    /// Returns the `SHA-256` digest expected from the previously loaded/saved file.
    pub const fn expected_sha256(&self) -> &[u8; 32] {
        &self.expected_sha256
    }

    /// Returns the `SHA-256` digest observed on disk, or `None` if the file disappeared.
    pub const fn observed_sha256(&self) -> Option<&[u8; 32]> {
        self.observed_sha256.as_ref()
    }

    /// Returns the `manifest_generation` recorded when the base file was loaded.
    pub const fn expected_generation(&self) -> u64 {
        self.expected_generation
    }

    /// Returns the `manifest_generation` of the local manifest the caller attempted to save.
    pub const fn local_generation(&self) -> u64 {
        self.local_generation
    }

    /// Returns the reason the optimistic save aborted.
    pub const fn reason(&self) -> ConflictReason {
        self.reason
    }

    /// Returns a static message suitable for mapping into [`ManifestError::Conflict`].
    pub const fn reason_message(&self) -> &'static str {
        match self.reason {
            ConflictReason::ChangedOnDisk => "manifest file changed on disk",
            ConflictReason::Disappeared => "manifest file disappeared before commit",
        }
    }
}

impl fmt::Display for SaveConflictReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "manifest save conflict ({}, expected_gen={}, local_gen={}, observed_present={})",
            self.reason,
            self.expected_generation,
            self.local_generation,
            self.observed_sha256.is_some()
        )
    }
}

/// Error returned by checked optimistic save operations that carry a structured
/// [`SaveConflictReport`] when a concurrent edit or deletion is detected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SaveFailure {
    /// Optimistic conflict check failed; both the on-disk file and caller state are intact.
    Conflict(SaveConflictReport),
    /// Non-conflict failure (crypto, encoding, limit, I/O, or uncertain persistence).
    Error(ManifestError),
}

impl From<ManifestError> for SaveFailure {
    fn from(err: ManifestError) -> Self {
        Self::Error(err)
    }
}

impl fmt::Display for SaveFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Conflict(report) => write!(f, "{report}"),
            Self::Error(err) => write!(f, "{err}"),
        }
    }
}

impl std::error::Error for SaveFailure {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Conflict(_) => None,
            Self::Error(err) => Some(err),
        }
    }
}

/// Informational relationship between two manifests' logical generation counters.
///
/// This is never used to auto-select a winning manifest (`D-041`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GenerationRelation {
    /// Both manifests have the same `manifest_generation`.
    Equal,
    /// `local` has a strictly higher `manifest_generation` than `remote`.
    LocalAhead,
    /// `remote` has a strictly higher `manifest_generation` than `local`.
    RemoteAhead,
}

/// Field-level breakdown of differences for an entry present in both manifests.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EntryFieldDiff {
    /// `confirmed_revision` differs between `local` and `remote`.
    pub confirmed_revision_differs: bool,
    /// `confirmed_template` differs between `local` and `remote`.
    pub confirmed_template_differs: bool,
    /// `rotation_state` (idle vs. pending, or pending revision/template) differs.
    pub pending_state_differs: bool,
    /// The non-secret 16-byte `entry_id` differs despite sharing the same canonical key.
    pub entry_id_differs: bool,
}

impl EntryFieldDiff {
    /// Returns `true` if any field differs between the two entries.
    pub const fn any(self) -> bool {
        self.confirmed_revision_differs
            || self.confirmed_template_differs
            || self.pending_state_differs
            || self.entry_id_differs
    }
}

/// Classification of a per-entry divergence between `local` and `remote`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntryDiffKind {
    /// Entry exists only in `local` (added locally or removed remotely).
    OnlyInLocal,
    /// Entry exists only in `remote` (added remotely or removed locally).
    OnlyInRemote,
    /// Entry exists in both manifests with differing metadata.
    Modified(EntryFieldDiff),
}

/// Structured divergence record for a single canonical entry key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EntryConflict {
    key: EntryKey,
    kind: EntryDiffKind,
    local_entry: Option<ManifestEntry>,
    remote_entry: Option<ManifestEntry>,
}

impl EntryConflict {
    /// Returns the canonical entry key `(service_id, account_id, credential_protocol_id)`.
    pub fn key(&self) -> &EntryKey {
        &self.key
    }

    /// Returns the classification of the divergence.
    pub const fn kind(&self) -> EntryDiffKind {
        self.kind
    }

    /// Returns the entry from `local`, if present.
    pub const fn local_entry(&self) -> Option<&ManifestEntry> {
        self.local_entry.as_ref()
    }

    /// Returns the entry from `remote`, if present.
    pub const fn remote_entry(&self) -> Option<&ManifestEntry> {
        self.remote_entry.as_ref()
    }

    /// Returns `true` if the `local` entry currently has an active pending rotation.
    pub fn local_has_pending(&self) -> bool {
        matches!(self.local_entry.as_ref(), Some(e) if e.has_pending_rotation())
    }

    /// Returns `true` if the `remote` entry currently has an active pending rotation.
    pub fn remote_has_pending(&self) -> bool {
        matches!(self.remote_entry.as_ref(), Some(e) if e.has_pending_rotation())
    }
}

/// Structured comparison between two authenticated manifests (`D-041`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManifestDiff {
    same_manifest_id: bool,
    local_generation: u64,
    remote_generation: u64,
    generation_relation: GenerationRelation,
    unchanged_count: usize,
    conflicts: Vec<EntryConflict>,
}

impl ManifestDiff {
    /// Returns `true` if both manifests share the same 16-byte `manifest_id` lineage.
    pub const fn same_manifest_id(&self) -> bool {
        self.same_manifest_id
    }

    /// Returns `local`'s `manifest_generation`.
    pub const fn local_generation(&self) -> u64 {
        self.local_generation
    }

    /// Returns `remote`'s `manifest_generation`.
    pub const fn remote_generation(&self) -> u64 {
        self.remote_generation
    }

    /// Returns the informational relation between generation counters.
    pub const fn generation_relation(&self) -> GenerationRelation {
        self.generation_relation
    }

    /// Returns the number of entries that match identically in both manifests.
    pub const fn unchanged_count(&self) -> usize {
        self.unchanged_count
    }

    /// Returns all divergent entries in strict canonical key order.
    pub fn conflicts(&self) -> &[EntryConflict] {
        &self.conflicts
    }

    /// Returns `true` if there is any entry conflict or lineage mismatch.
    pub fn has_conflicts(&self) -> bool {
        !self.same_manifest_id || !self.conflicts.is_empty()
    }
}

/// Explicit per-entry resolution action selected by the user.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntryResolution {
    /// Keep the entry as recorded in `local`.
    KeepLocal,
    /// Keep the entry as recorded in `remote`.
    KeepRemote,
    /// Explicitly omit an entry that exists in only one manifest.
    Remove,
}

/// Explicit decision for a single conflicting entry, including whether the user
/// explicitly acknowledged discarding an active pending rotation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResolutionDecision {
    choice: EntryResolution,
    acknowledge_pending_discard: bool,
}

impl ResolutionDecision {
    /// Keeps the `local` version of the conflicting entry.
    pub const fn keep_local() -> Self {
        Self {
            choice: EntryResolution::KeepLocal,
            acknowledge_pending_discard: false,
        }
    }

    /// Keeps the `remote` version of the conflicting entry.
    pub const fn keep_remote() -> Self {
        Self {
            choice: EntryResolution::KeepRemote,
            acknowledge_pending_discard: false,
        }
    }

    /// Explicitly removes an entry that appears in only one of the two manifests.
    pub const fn remove() -> Self {
        Self {
            choice: EntryResolution::Remove,
            acknowledge_pending_discard: false,
        }
    }

    /// Marks this decision as explicitly acknowledging that an active pending
    /// rotation on the rejected side will be discarded.
    pub const fn acknowledging_pending_discard(mut self) -> Self {
        self.acknowledge_pending_discard = true;
        self
    }

    /// Returns the chosen resolution action.
    pub const fn choice(self) -> EntryResolution {
        self.choice
    }

    /// Returns `true` if discarding a pending rotation was explicitly acknowledged.
    pub const fn acknowledges_pending_discard(self) -> bool {
        self.acknowledge_pending_discard
    }
}

/// Explicit lineage selection when merging two manifests with different `manifest_id` values.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LineageChoice {
    /// Retain `local.manifest_id()`.
    KeepLocal,
    /// Adopt `remote.manifest_id()`.
    KeepRemote,
}

/// Compares two authenticated manifests entry by entry in canonical key order (`D-041`).
///
/// Uses no timestamps and performs no automatic selection.
pub fn compare_manifests(local: &Manifest, remote: &Manifest) -> ManifestDiff {
    let same_manifest_id = local.manifest_id() == remote.manifest_id();
    let local_generation = local.generation();
    let remote_generation = remote.generation();
    let generation_relation = match local_generation.cmp(&remote_generation) {
        core::cmp::Ordering::Equal => GenerationRelation::Equal,
        core::cmp::Ordering::Greater => GenerationRelation::LocalAhead,
        core::cmp::Ordering::Less => GenerationRelation::RemoteAhead,
    };

    let local_entries = local.entries();
    let remote_entries = remote.entries();
    let mut i = 0;
    let mut j = 0;
    let mut unchanged_count = 0;
    let mut conflicts = Vec::new();

    while i < local_entries.len() && j < remote_entries.len() {
        let le = &local_entries[i];
        let re = &remote_entries[j];
        match le.key().cmp(re.key()) {
            core::cmp::Ordering::Less => {
                conflicts.push(EntryConflict {
                    key: le.key().clone(),
                    kind: EntryDiffKind::OnlyInLocal,
                    local_entry: Some(le.clone()),
                    remote_entry: None,
                });
                i += 1;
            }
            core::cmp::Ordering::Greater => {
                conflicts.push(EntryConflict {
                    key: re.key().clone(),
                    kind: EntryDiffKind::OnlyInRemote,
                    local_entry: None,
                    remote_entry: Some(re.clone()),
                });
                j += 1;
            }
            core::cmp::Ordering::Equal => {
                let field_diff = EntryFieldDiff {
                    confirmed_revision_differs: le.confirmed_revision() != re.confirmed_revision(),
                    confirmed_template_differs: le.confirmed_template() != re.confirmed_template(),
                    pending_state_differs: le.rotation_state() != re.rotation_state(),
                    entry_id_differs: le.entry_id() != re.entry_id(),
                };
                if field_diff.any() {
                    conflicts.push(EntryConflict {
                        key: le.key().clone(),
                        kind: EntryDiffKind::Modified(field_diff),
                        local_entry: Some(le.clone()),
                        remote_entry: Some(re.clone()),
                    });
                } else {
                    unchanged_count += 1;
                }
                i += 1;
                j += 1;
            }
        }
    }

    for le in &local_entries[i..] {
        conflicts.push(EntryConflict {
            key: le.key().clone(),
            kind: EntryDiffKind::OnlyInLocal,
            local_entry: Some(le.clone()),
            remote_entry: None,
        });
    }
    for re in &remote_entries[j..] {
        conflicts.push(EntryConflict {
            key: re.key().clone(),
            kind: EntryDiffKind::OnlyInRemote,
            local_entry: None,
            remote_entry: Some(re.clone()),
        });
    }

    ManifestDiff {
        same_manifest_id,
        local_generation,
        remote_generation,
        generation_relation,
        unchanged_count,
        conflicts,
    }
}

/// Authenticates an external or on-disk manifest copy and compares it against `local`
/// without modifying either file (`D-041`, `D-043`).
pub fn inspect_on_disk_conflict(
    path: &Path,
    local: &Manifest,
    master_passphrase: Zeroizing<Vec<u8>>,
) -> Result<(LoadedManifest, ManifestDiff), ManifestError> {
    let loaded = load_manifest(path, master_passphrase)?;
    let diff = compare_manifests(local, loaded.manifest());
    Ok((loaded, diff))
}

fn discards_pending_state(kept: Option<RotationState>, rejected: Option<RotationState>) -> bool {
    match rejected {
        Some(RotationState::Pending(rejected_pending)) => match kept {
            Some(RotationState::Pending(kept_pending)) => kept_pending != rejected_pending,
            _ => true,
        },
        _ => false,
    }
}

/// Resolves conflicts between two manifests sharing the same `manifest_id` using
/// explicit per-entry user decisions (`D-041`).
///
/// Fails if:
/// - The two manifests have different `manifest_id` lineages (use
///   [`resolve_manifest_conflicts_with_lineage`] for explicit cross-lineage merges).
/// - Any conflicting entry lacks an explicit decision.
/// - Any decision references a non-conflicting entry.
/// - A decision is invalid for the conflict kind (e.g., `KeepRemote` for `OnlyInLocal`,
///   or `Remove` for `Modified`).
/// - A decision would discard an active pending rotation without
///   [`ResolutionDecision::acknowledging_pending_discard`].
/// - The resulting manifest would contain duplicate `entry_id` values, exceed
///   `MAX_MANIFEST_ENTRIES`, or overflow `manifest_generation`.
pub fn resolve_manifest_conflicts(
    local: &Manifest,
    remote: &Manifest,
    resolutions: &BTreeMap<EntryKey, ResolutionDecision>,
) -> Result<Manifest, ManifestError> {
    if local.manifest_id() != remote.manifest_id() {
        return Err(ManifestError::Conflict(
            "manifests have different manifest_id lineages",
        ));
    }
    resolve_manifest_conflicts_with_lineage(local, remote, LineageChoice::KeepLocal, resolutions)
}

/// Resolves conflicts between two authenticated manifests with an explicit lineage choice
/// for the resulting `manifest_id` (`D-041`).
///
/// Advances `manifest_generation` to `max(local.generation(), remote.generation()) + 1`
/// (failing closed on `u64::MAX` overflow). Never mutates `local` or `remote`.
pub fn resolve_manifest_conflicts_with_lineage(
    local: &Manifest,
    remote: &Manifest,
    lineage: LineageChoice,
    resolutions: &BTreeMap<EntryKey, ResolutionDecision>,
) -> Result<Manifest, ManifestError> {
    let diff = compare_manifests(local, remote);

    // Reject extraneous decisions that do not correspond to any conflict.
    if resolutions.len() != diff.conflicts.len() {
        if resolutions.len() < diff.conflicts.len() {
            return Err(ManifestError::InvalidState(
                "missing resolution decision for conflicting entry",
            ));
        }
        return Err(ManifestError::InvalidInput(
            "resolution references non-conflicting entry",
        ));
    }

    let mut conflict_decisions = BTreeMap::new();
    for conflict in &diff.conflicts {
        let decision =
            resolutions
                .get(conflict.key())
                .copied()
                .ok_or(ManifestError::InvalidState(
                    "missing resolution decision for conflicting entry",
                ))?;
        conflict_decisions.insert(conflict.key(), (conflict, decision));
    }

    // Collect unchanged entries from local (identical in both manifests).
    let mut merged: Vec<ManifestEntry> = local
        .entries()
        .iter()
        .filter(|entry| !conflict_decisions.contains_key(entry.key()))
        .cloned()
        .collect();

    for conflict in &diff.conflicts {
        let decision = conflict_decisions[conflict.key()].1;
        match conflict.kind {
            EntryDiffKind::OnlyInLocal => {
                let local_entry = conflict
                    .local_entry
                    .as_ref()
                    .ok_or(ManifestError::InvalidState("missing local entry in diff"))?;
                match decision.choice {
                    EntryResolution::KeepLocal => merged.push(local_entry.clone()),
                    EntryResolution::Remove => {
                        if discards_pending_state(None, Some(local_entry.rotation_state()))
                            && !decision.acknowledge_pending_discard
                        {
                            return Err(ManifestError::InvalidState(
                                "cannot discard pending rotation without explicit acknowledgement",
                            ));
                        }
                    }
                    EntryResolution::KeepRemote => {
                        return Err(ManifestError::InvalidInput(
                            "cannot keep remote for entry present only in local manifest",
                        ));
                    }
                }
            }
            EntryDiffKind::OnlyInRemote => {
                let remote_entry = conflict
                    .remote_entry
                    .as_ref()
                    .ok_or(ManifestError::InvalidState("missing remote entry in diff"))?;
                match decision.choice {
                    EntryResolution::KeepRemote => merged.push(remote_entry.clone()),
                    EntryResolution::Remove => {
                        if discards_pending_state(None, Some(remote_entry.rotation_state()))
                            && !decision.acknowledge_pending_discard
                        {
                            return Err(ManifestError::InvalidState(
                                "cannot discard pending rotation without explicit acknowledgement",
                            ));
                        }
                    }
                    EntryResolution::KeepLocal => {
                        return Err(ManifestError::InvalidInput(
                            "cannot keep local for entry present only in remote manifest",
                        ));
                    }
                }
            }
            EntryDiffKind::Modified(_) => {
                let local_entry = conflict
                    .local_entry
                    .as_ref()
                    .ok_or(ManifestError::InvalidState("missing local entry in diff"))?;
                let remote_entry = conflict
                    .remote_entry
                    .as_ref()
                    .ok_or(ManifestError::InvalidState("missing remote entry in diff"))?;
                match decision.choice {
                    EntryResolution::KeepLocal => {
                        if discards_pending_state(
                            Some(local_entry.rotation_state()),
                            Some(remote_entry.rotation_state()),
                        ) && !decision.acknowledge_pending_discard
                        {
                            return Err(ManifestError::InvalidState(
                                "cannot discard pending rotation without explicit acknowledgement",
                            ));
                        }
                        merged.push(local_entry.clone());
                    }
                    EntryResolution::KeepRemote => {
                        if discards_pending_state(
                            Some(remote_entry.rotation_state()),
                            Some(local_entry.rotation_state()),
                        ) && !decision.acknowledge_pending_discard
                        {
                            return Err(ManifestError::InvalidState(
                                "cannot discard pending rotation without explicit acknowledgement",
                            ));
                        }
                        merged.push(remote_entry.clone());
                    }
                    EntryResolution::Remove => {
                        return Err(ManifestError::InvalidInput(
                            "cannot remove a modified entry during conflict resolution",
                        ));
                    }
                }
            }
        }
    }

    let next_generation = local
        .generation()
        .max(remote.generation())
        .checked_add(1)
        .ok_or(ManifestError::InvalidState("manifest generation overflow"))?;
    let manifest_id = match lineage {
        LineageChoice::KeepLocal => *local.manifest_id(),
        LineageChoice::KeepRemote => *remote.manifest_id(),
    };

    Manifest::from_parts(manifest_id, next_generation, merged)
}
