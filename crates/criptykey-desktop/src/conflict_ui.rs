//! Explicit manifest conflict inspection and per-entry resolution state (`D-041`).
//!
//! All conflict decisions must be supplied explicitly by the user:
//! - Never auto-selects by timestamp or `manifest_generation`.
//! - Never discards an active pending rotation without explicit acknowledgement.
//! - Requires explicit `LineageChoice` when `manifest_id` values differ.
//! - Redacts entry identifiers, file paths, and passphrases from `Debug`.

use core::fmt;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use criptykey_manifest::{
    EntryConflict, EntryDiffKind, EntryKey, EntryResolution, GenerationRelation, LineageChoice,
    LoadedManifest, Manifest, ManifestDiff, ResolutionDecision, RotationState,
};

use crate::error::DesktopError;

/// Non-secret summary of one manifest entry for UI rendering.
#[derive(Clone, PartialEq, Eq)]
pub struct EntrySummary {
    /// Canonical entry key.
    pub key: EntryKey,
    /// Confirmed credential revision.
    pub confirmed_revision: u64,
    /// Confirmed template identifier string.
    pub confirmed_template: String,
    /// Optional active pending revision.
    pub pending_revision: Option<u64>,
    /// Optional active pending template identifier string.
    pub pending_template: Option<String>,
}

impl fmt::Debug for EntrySummary {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EntrySummary")
            .field("confirmed_revision", &self.confirmed_revision)
            .field("confirmed_template", &self.confirmed_template)
            .field("has_pending", &self.pending_revision.is_some())
            .field("pending_revision", &self.pending_revision)
            .field("pending_template", &self.pending_template)
            .finish()
    }
}

/// Active interactive conflict-resolution session holding two authenticated
/// manifests (local in memory and remote loaded for inspection) and the user's
/// explicit per-entry decisions.
pub struct ConflictSession {
    remote_path: PathBuf,
    same_path_as_local: bool,
    remote_loaded: LoadedManifest,
    diff: ManifestDiff,
    lineage_choice: Option<LineageChoice>,
    decisions: BTreeMap<EntryKey, ResolutionDecision>,
}

impl ConflictSession {
    /// Starts a new conflict-resolution session from `local` and an
    /// authenticated `remote_loaded` manifest loaded from `remote_path`.
    pub fn new(
        local: &Manifest,
        remote_path: PathBuf,
        same_path_as_local: bool,
        remote_loaded: LoadedManifest,
        diff: ManifestDiff,
    ) -> Self {
        let lineage_choice = if diff.same_manifest_id() {
            Some(LineageChoice::KeepLocal)
        } else {
            None
        };
        let _ = local;
        Self {
            remote_path,
            same_path_as_local,
            remote_loaded,
            diff,
            lineage_choice,
            decisions: BTreeMap::new(),
        }
    }

    /// Returns the path of the inspected remote/on-disk manifest file.
    pub fn remote_path(&self) -> &Path {
        &self.remote_path
    }

    /// Returns `true` when the inspected file is the same path as the active manifest.
    pub fn same_path_as_local(&self) -> bool {
        self.same_path_as_local
    }

    /// Returns the authenticated remote manifest snapshot.
    pub fn remote_loaded(&self) -> &LoadedManifest {
        &self.remote_loaded
    }

    /// Returns the structured diff between local and remote.
    pub fn diff(&self) -> &ManifestDiff {
        &self.diff
    }

    /// Returns the currently selected lineage choice, if any.
    pub fn lineage_choice(&self) -> Option<LineageChoice> {
        self.lineage_choice
    }

    /// Explicitly sets the lineage choice for cross-lineage merges (`D-041`).
    pub fn set_lineage_choice(&mut self, choice: LineageChoice) {
        self.lineage_choice = Some(choice);
    }

    /// Returns the currently recorded decision for `key`, if any.
    pub fn decision_for(&self, key: &EntryKey) -> Option<ResolutionDecision> {
        self.decisions.get(key).copied()
    }

    /// Returns all currently recorded per-entry decisions.
    pub fn decisions(&self) -> &BTreeMap<EntryKey, ResolutionDecision> {
        &self.decisions
    }

    /// Records an explicit decision for a conflicting entry, validating that the
    /// choice is permitted for that entry's diff kind.
    pub fn set_decision(
        &mut self,
        key: &EntryKey,
        choice: EntryResolution,
        acknowledge_pending_discard: bool,
    ) -> Result<(), DesktopError> {
        let conflict = self
            .diff
            .conflicts()
            .iter()
            .find(|c| c.key() == key)
            .ok_or(DesktopError::InvalidInput(
                "entry is not part of the active conflict diff",
            ))?;

        match (conflict.kind(), choice) {
            (EntryDiffKind::OnlyInLocal, EntryResolution::KeepRemote) => {
                return Err(DesktopError::InvalidInput(
                    "cannot keep remote for entry present only in local manifest",
                ));
            }
            (EntryDiffKind::OnlyInRemote, EntryResolution::KeepLocal) => {
                return Err(DesktopError::InvalidInput(
                    "cannot keep local for entry present only in remote manifest",
                ));
            }
            (EntryDiffKind::Modified(_), EntryResolution::Remove) => {
                return Err(DesktopError::InvalidInput(
                    "cannot remove a modified entry during conflict resolution",
                ));
            }
            _ => {}
        }

        let mut decision = match choice {
            EntryResolution::KeepLocal => ResolutionDecision::keep_local(),
            EntryResolution::KeepRemote => ResolutionDecision::keep_remote(),
            EntryResolution::Remove => ResolutionDecision::remove(),
        };
        if acknowledge_pending_discard {
            decision = decision.acknowledging_pending_discard();
        }
        self.decisions.insert(key.clone(), decision);
        Ok(())
    }

    /// Returns `true` if `decision` would discard an active pending rotation on
    /// the rejected side of `conflict`.
    pub fn would_discard_pending(conflict: &EntryConflict, choice: EntryResolution) -> bool {
        let local_state = conflict.local_entry().map(|e| e.rotation_state());
        let remote_state = conflict.remote_entry().map(|e| e.rotation_state());
        let (kept, rejected) = match choice {
            EntryResolution::KeepLocal => (local_state, remote_state),
            EntryResolution::KeepRemote => (remote_state, local_state),
            EntryResolution::Remove => match conflict.kind() {
                EntryDiffKind::OnlyInLocal => (None, local_state),
                EntryDiffKind::OnlyInRemote => (None, remote_state),
                EntryDiffKind::Modified(_) => (None, None),
            },
        };
        match rejected {
            Some(RotationState::Pending(rejected_pending)) => match kept {
                Some(RotationState::Pending(kept_pending)) => kept_pending != rejected_pending,
                _ => true,
            },
            _ => false,
        }
    }

    /// Returns `true` when every conflict has an explicit valid decision, every
    /// pending-rotation discard is explicitly acknowledged, and a lineage choice
    /// is set when `manifest_id` differs.
    pub fn is_ready_to_apply(&self) -> bool {
        if !self.diff.same_manifest_id() && self.lineage_choice.is_none() {
            return false;
        }
        for conflict in self.diff.conflicts() {
            let Some(decision) = self.decisions.get(conflict.key()).copied() else {
                return false;
            };
            if Self::would_discard_pending(conflict, decision.choice())
                && !decision.acknowledges_pending_discard()
            {
                return false;
            }
        }
        true
    }

    /// Returns a human-readable Portuguese label describing the informational
    /// `GenerationRelation` without implying automatic selection.
    pub fn generation_relation_label(relation: GenerationRelation) -> &'static str {
        match relation {
            GenerationRelation::Equal => "Gerações iguais (informativo)",
            GenerationRelation::LocalAhead => {
                "Local à frente (informativo — sem escolha automática)"
            }
            GenerationRelation::RemoteAhead => {
                "Remoto à frente (informativo — sem escolha automática)"
            }
        }
    }
}

impl fmt::Debug for ConflictSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConflictSession")
            .field("same_path_as_local", &self.same_path_as_local)
            .field("same_manifest_id", &self.diff.same_manifest_id())
            .field("conflict_count", &self.diff.conflicts().len())
            .field("decided_count", &self.decisions.len())
            .field("has_lineage_choice", &self.lineage_choice.is_some())
            .field("ready_to_apply", &self.is_ready_to_apply())
            .finish()
    }
}

/// Formats a `SHA-256` digest as a short non-secret hex prefix for conflict UI.
pub fn short_sha256_hex(digest: &[u8; 32]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(12);
    for &b in &digest[..6] {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}
