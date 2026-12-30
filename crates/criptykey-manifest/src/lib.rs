//! Optional encrypted manifest management for CriptyKey v2 Managed Rotation Mode.
//!
//! This crate isolates manifest plaintext serialization, validation, and
//! filesystem I/O from both `criptykey-core` and Stateless Mode (`criptykey-app`).
//!
//! It never derives, caches, or receives credential keys or manifest keys, and
//! never persists master passphrases or generated credentials.

#![forbid(unsafe_code)]
#![deny(missing_debug_implementations)]

pub mod codec;
pub mod conflict;
pub mod error;
pub mod model;
pub mod rotation;
pub mod storage;

pub use codec::{
    decode_manifest, encode_manifest, ENTRY_TAG_ACCOUNT_ID, ENTRY_TAG_CONFIRMED_REVISION,
    ENTRY_TAG_CONFIRMED_TEMPLATE_ID, ENTRY_TAG_ENTRY_ID, ENTRY_TAG_PENDING_ROTATION,
    ENTRY_TAG_PROTOCOL_ID, ENTRY_TAG_SERVICE_ID, MANIFEST_TAG_ENTRIES, MANIFEST_TAG_GENERATION,
    MANIFEST_TAG_MANIFEST_ID, MANIFEST_TAG_SCHEMA_VERSION, PENDING_TAG_REVISION,
    PENDING_TAG_TEMPLATE_ID,
};
pub use conflict::{
    compare_manifests, inspect_on_disk_conflict, resolve_manifest_conflicts,
    resolve_manifest_conflicts_with_lineage, ConflictReason, EntryConflict, EntryDiffKind,
    EntryFieldDiff, EntryResolution, GenerationRelation, LineageChoice, ManifestDiff,
    ResolutionDecision, SaveConflictReport, SaveFailure,
};
pub use error::ManifestError;
pub use model::{
    EntryKey, Manifest, ManifestEntry, PendingRotation, RotationState, ENTRY_ID_LEN,
    MANIFEST_ENVELOPE_OVERHEAD, MANIFEST_ID_LEN, MANIFEST_SCHEMA_VERSION, MAX_MANIFEST_ENTRIES,
    MAX_MANIFEST_PLAINTEXT_SIZE,
};
pub use rotation::{
    cancel_and_persist_rotation, confirm_and_persist_rotation, derive_confirmed_credential,
    derive_pending_credential, start_and_persist_rotation, EntryRecoveryView,
    PendingDerivationReady, RevisionTarget,
};
pub use storage::{
    load_manifest, save_manifest, save_manifest_checked, save_new_manifest, LoadedManifest,
};
