//! Decoupled desktop application controller coordinating Stateless Mode
//! (`criptykey-app`) and optional Managed Rotation (`criptykey-manifest`).
//!
//! This module contains no Slint window code and is fully testable without
//! opening a graphical window. It enforces:
//! - Stateless Mode as the default mode (never touches manifest files).
//! - Immediate UI passphrase buffer conversion to `Zeroizing<Vec<u8>>` and
//!   zeroization/clearing of the source buffer (`D-035`, `D-043`).
//! - Observation of `clipboard.clear()` failures across manual clear, lock,
//!   expiration, and 30-second auto-clear without modifying `criptykey-app`'s
//!   non-looping behavior (`D-048`).
//! - Persistence-before-derivation ordering for Managed Rotation (`D-040`).
//! - Redacted `Debug` output with zero secrets, identifiers, or paths.

use core::fmt;
use std::cell::Cell;
use std::path::{Path, PathBuf};
use std::rc::Rc;

use criptykey_app::{
    AppError, AppState, ClipboardPort, Clock, SessionPolicy, SessionStatus, StatelessRequest,
    SystemClock,
};
use criptykey_core::{GeneratedCredential, TemplateId};
use criptykey_manifest::{
    inspect_on_disk_conflict, load_manifest, resolve_manifest_conflicts,
    resolve_manifest_conflicts_with_lineage, save_manifest_checked, save_new_manifest, EntryKey,
    EntryRecoveryView, EntryResolution, LineageChoice, LoadedManifest, Manifest,
    PendingDerivationReady, RevisionTarget, SaveConflictReport, SaveFailure,
};
use zeroize::Zeroizing;

use crate::clipboard::NativeClipboard;
use crate::conflict_ui::{ConflictSession, EntrySummary};
use crate::error::DesktopError;
use crate::passphrase::take_passphrase_buffer;

/// Explicit operating mode of the desktop application.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum AppMode {
    /// Default mode: pure deterministic derivation without manifest filesystem access.
    #[default]
    Stateless,
    /// Optional mode: encrypted manifest metadata and rotation state machine.
    ManagedRotation,
}

/// Persistent non-secret alert shown when `clipboard.clear()` fails (`D-048`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClipboardAlert {
    /// Static/non-secret error reported by the clipboard clear attempt.
    pub error: AppError,
}

/// Internal write-only wrapper around a [`ClipboardPort`] that records the last
/// `clear()` error without altering `criptykey-app`'s non-looping semantics.
struct ObservingClipboard<B> {
    inner: B,
    last_clear_error: Rc<Cell<Option<AppError>>>,
}

impl<B: ClipboardPort> ClipboardPort for ObservingClipboard<B> {
    fn copy(&mut self, text: &str) -> Result<(), AppError> {
        self.inner.copy(text)
    }

    fn clear(&mut self) -> Result<(), AppError> {
        match self.inner.clear() {
            Ok(()) => {
                self.last_clear_error.set(None);
                Ok(())
            }
            Err(err) => {
                self.last_clear_error.set(Some(err));
                Err(err)
            }
        }
    }
}

impl<B> fmt::Debug for ObservingClipboard<B> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ObservingClipboard")
            .field("has_clear_error", &self.last_clear_error.get().is_some())
            .finish()
    }
}

#[derive(Default)]
struct ManagedState {
    path: Option<PathBuf>,
    loaded: Option<LoadedManifest>,
    last_conflict: Option<SaveConflictReport>,
    conflict_session: Option<ConflictSession>,
}

/// Production type alias binding [`DesktopController`] to [`SystemClock`] and
/// [`NativeClipboard`].
pub type DefaultDesktopController = DesktopController<SystemClock, NativeClipboard>;

/// Headless controller coordinating `AppState` and on-demand `criptykey-manifest`
/// operations for the Slint desktop UI.
pub struct DesktopController<C: Clock, B: ClipboardPort> {
    mode: AppMode,
    app: AppState<C, ObservingClipboard<B>>,
    last_clear_error: Rc<Cell<Option<AppError>>>,
    credential_visible: bool,
    clipboard_countdown_active: bool,
    managed: ManagedState,
}

impl DefaultDesktopController {
    /// Creates a new desktop controller using [`SystemClock`], [`NativeClipboard`],
    /// and the default [`SessionPolicy`] (5 min inactivity, 30 s clipboard clear).
    pub fn new_native() -> Self {
        Self::new(
            SessionPolicy::default(),
            SystemClock,
            NativeClipboard::new(),
        )
    }
}

impl<C: Clock, B: ClipboardPort> DesktopController<C, B> {
    /// Creates a new locked controller in [`AppMode::Stateless`] with injected
    /// clock and write-only clipboard adapters.
    pub fn new(policy: SessionPolicy, clock: C, clipboard: B) -> Self {
        let last_clear_error = Rc::new(Cell::new(None));
        let wrapped = ObservingClipboard {
            inner: clipboard,
            last_clear_error: Rc::clone(&last_clear_error),
        };
        Self {
            mode: AppMode::Stateless,
            app: AppState::new(policy, clock, wrapped),
            last_clear_error,
            credential_visible: false,
            clipboard_countdown_active: false,
            managed: ManagedState::default(),
        }
    }

    /// Returns the active operating mode (defaults to [`AppMode::Stateless`]).
    pub fn mode(&self) -> AppMode {
        self.mode
    }

    /// Switches between [`AppMode::Stateless`] and [`AppMode::ManagedRotation`]
    /// without touching the filesystem.
    pub fn set_mode(&mut self, mode: AppMode) {
        self.mode = mode;
    }

    /// Returns the current session lifecycle status.
    pub fn status(&self) -> SessionStatus {
        self.app.status()
    }

    /// Returns the configured session policy.
    pub fn policy(&self) -> SessionPolicy {
        self.app.policy()
    }

    /// Returns a shared reference to the injected clock.
    pub fn clock(&self) -> &C {
        self.app.clock()
    }

    /// Returns a shared reference to the underlying clipboard adapter.
    pub fn clipboard(&self) -> &B {
        &self.app.clipboard().inner
    }

    /// Evaluates session expiration and scheduled clipboard auto-clear (`D-035`).
    ///
    /// If an automatic or expiration-triggered `clipboard.clear()` fails, the
    /// failure is recorded in [`Self::clipboard_clear_alert`] without looping
    /// on subsequent ticks (`D-048`).
    pub fn tick(&mut self) {
        self.app.tick();
        if self.app.status() != SessionStatus::Unlocked {
            self.credential_visible = false;
            self.clipboard_countdown_active = false;
        } else if self.clipboard_countdown_active && self.app.clipboard_clear_remaining().is_none()
        {
            // Synchronized 30-second countdown expired: clear the credential
            // from the screen/memory as well as the clipboard (D-033/D-035).
            self.clear_credential();
        }
    }

    /// Returns the remaining whole seconds (rounded up) before the scheduled
    /// clipboard auto-clear fires, or `None` if no countdown is active.
    pub fn clipboard_clear_remaining_secs(&self) -> Option<u64> {
        if !self.clipboard_countdown_active {
            return None;
        }
        let remaining = self.app.clipboard_clear_remaining()?;
        if remaining.is_zero() {
            return None;
        }
        let secs = remaining.as_secs() + u64::from(remaining.subsec_nanos() > 0);
        Some(secs)
    }

    /// Returns the configured clipboard auto-clear duration in whole seconds,
    /// if auto-clear is enabled by the session policy.
    pub fn clipboard_clear_total_secs(&self) -> Option<u64> {
        self.app
            .policy()
            .clipboard_clear_after
            .map(|d| d.as_secs().max(1))
    }

    /// Returns an alert if the most recent `clipboard.clear()` failed (`D-048`).
    pub fn clipboard_clear_alert(&self) -> Option<ClipboardAlert> {
        self.last_clear_error
            .get()
            .map(|error| ClipboardAlert { error })
    }

    /// Unlocks the Stateless/derivation session from an already-`Zeroizing`
    /// UTF-8 passphrase byte buffer without creating an intermediate plain
    /// `String` copy (`D-035`).
    pub fn unlock_from_zeroizing(
        &mut self,
        passphrase: Zeroizing<Vec<u8>>,
    ) -> Result<(), DesktopError> {
        self.credential_visible = false;
        self.clipboard_countdown_active = false;
        self.app.unlock(passphrase)?;
        Ok(())
    }

    /// Unlocks the Stateless/derivation session from a mutable UI passphrase
    /// buffer, immediately converting it to `Zeroizing<Vec<u8>>` and zeroizing
    /// the caller's `String` before derivation (`D-035`).
    pub fn unlock_from_buffer(&mut self, passphrase_buf: &mut String) -> Result<(), DesktopError> {
        let passphrase = take_passphrase_buffer(passphrase_buf);
        self.unlock_from_zeroizing(passphrase)
    }

    /// Locks the active session, clears the retained credential, hides
    /// credential visibility, and triggers best-effort clipboard clearing.
    pub fn lock(&mut self) {
        self.credential_visible = false;
        self.clipboard_countdown_active = false;
        self.app.lock();
    }

    /// Records explicit user activity, refreshing the inactivity timer if unlocked.
    pub fn record_activity(&mut self) -> Result<(), DesktopError> {
        self.app.record_activity()?;
        Ok(())
    }

    /// Derives a credential in Stateless Mode and resets visibility to hidden so
    /// secrets are only revealed on explicit user action.
    ///
    /// Never copies to the clipboard and never accesses manifest files.
    pub fn generate_stateless(
        &mut self,
        request: &StatelessRequest,
    ) -> Result<&GeneratedCredential, DesktopError> {
        self.credential_visible = false;
        self.clipboard_countdown_active = false;
        let cred = self.app.generate_credential(request)?;
        Ok(cred)
    }

    /// Returns the currently retained generated credential, if unlocked and present.
    pub fn current_credential(&mut self) -> Result<Option<&GeneratedCredential>, DesktopError> {
        let cred = self.app.current_credential()?;
        if cred.is_none() {
            self.credential_visible = false;
        }
        Ok(cred)
    }

    /// Returns whether the UI should currently display the generated credential
    /// in plaintext.
    pub fn is_credential_visible(&self) -> bool {
        self.credential_visible
    }

    /// Explicitly toggles plaintext visibility for the retained credential.
    pub fn set_credential_visible(&mut self, visible: bool) {
        self.credential_visible = visible;
    }

    /// Clears and zeroizes the retained generated credential while keeping the
    /// session unlocked.
    pub fn clear_credential(&mut self) {
        self.credential_visible = false;
        self.clipboard_countdown_active = false;
        self.app.clear_credential();
    }

    /// Explicitly copies the currently retained credential to the clipboard.
    pub fn copy_current_credential(&mut self) -> Result<(), DesktopError> {
        self.app.copy_current_credential()?;
        self.clipboard_countdown_active = self.app.clipboard_clear_remaining().is_some();
        Ok(())
    }

    /// Executes an immediate manual clipboard clear (**"Limpar agora"**, `D-048`).
    ///
    /// Clears [`Self::clipboard_clear_alert`] only when the underlying adapter
    /// succeeds.
    pub fn clear_clipboard_now(&mut self) -> Result<(), DesktopError> {
        self.clipboard_countdown_active = false;
        self.app.clear_clipboard()?;
        Ok(())
    }

    // ---- Managed Rotation coordination (on-demand via criptykey-manifest) ----

    /// Sets or clears the selected manifest file path without reading or writing disk.
    pub fn set_manifest_path(&mut self, path: Option<PathBuf>) {
        self.managed.path = path;
    }

    /// Returns the currently selected manifest file path, if any.
    pub fn manifest_path(&self) -> Option<&Path> {
        self.managed.path.as_deref()
    }

    /// Returns the currently loaded authenticated manifest, if any.
    pub fn loaded_manifest(&self) -> Option<&LoadedManifest> {
        self.managed.loaded.as_ref()
    }

    /// Returns the most recent structured optimistic save conflict report, if any.
    pub fn last_conflict(&self) -> Option<&SaveConflictReport> {
        self.managed.last_conflict.as_ref()
    }

    /// Clears the last saved conflict report banner without touching any file.
    pub fn clear_last_conflict(&mut self) {
        self.managed.last_conflict = None;
    }

    /// Returns the active interactive conflict-resolution session, if any.
    pub fn conflict_session(&self) -> Option<&ConflictSession> {
        self.managed.conflict_session.as_ref()
    }

    /// Returns non-secret summaries of all entries in the loaded manifest.
    pub fn manifest_entries(&self) -> Vec<EntrySummary> {
        let Some(loaded) = self.managed.loaded.as_ref() else {
            return Vec::new();
        };
        loaded
            .manifest()
            .entries()
            .iter()
            .map(|entry| {
                let pending = entry.pending_target();
                EntrySummary {
                    key: entry.key().clone(),
                    confirmed_revision: entry.confirmed_revision(),
                    confirmed_template: entry.confirmed_template().as_str().to_owned(),
                    pending_revision: pending.map(|p| p.revision()),
                    pending_template: pending.map(|p| p.template().as_str().to_owned()),
                }
            })
            .collect()
    }

    /// Returns the count of entries with an unresolved pending rotation.
    pub fn pending_entry_count(&self) -> usize {
        self.managed
            .loaded
            .as_ref()
            .map(|loaded| loaded.manifest().pending_entries().len())
            .unwrap_or(0)
    }

    /// Clears in-memory manifest metadata, path selection, and conflict report
    /// without modifying any file on disk.
    pub fn close_manifest(&mut self) {
        self.managed = ManagedState::default();
    }

    /// Creates and persists a brand-new empty encrypted manifest at `path`,
    /// refusing to overwrite an existing file (`D-042`, `D-043`).
    pub fn create_manifest_from_zeroizing(
        &mut self,
        path: PathBuf,
        passphrase: Zeroizing<Vec<u8>>,
    ) -> Result<&LoadedManifest, DesktopError> {
        let manifest = Manifest::new()?;
        let loaded = save_new_manifest(&path, &manifest, passphrase)?;
        self.managed.path = Some(path);
        self.managed.loaded = Some(loaded);
        self.managed.last_conflict = None;
        self.managed.conflict_session = None;
        Ok(self.managed.loaded.as_ref().expect("just inserted"))
    }

    /// Creates and persists a brand-new encrypted manifest containing one
    /// initial account entry in a single atomic write (`D-042`, `D-043`).
    pub fn create_manifest_with_entry_from_zeroizing(
        &mut self,
        path: PathBuf,
        key: EntryKey,
        initial_revision: u64,
        template: TemplateId,
        passphrase: Zeroizing<Vec<u8>>,
    ) -> Result<&LoadedManifest, DesktopError> {
        let mut manifest = Manifest::new()?;
        let _ = manifest.add_entry(key, initial_revision, template)?;
        let loaded = save_new_manifest(&path, &manifest, passphrase)?;
        self.managed.path = Some(path);
        self.managed.loaded = Some(loaded);
        self.managed.last_conflict = None;
        self.managed.conflict_session = None;
        Ok(self.managed.loaded.as_ref().expect("just inserted"))
    }

    /// Creates and persists a brand-new empty encrypted manifest at `path`,
    /// refusing to overwrite an existing file (`D-042`, `D-043`).
    ///
    /// Immediately converts `passphrase_buf` to `Zeroizing<Vec<u8>>` and clears
    /// the UI buffer before encryption. Never retains the passphrase.
    pub fn create_manifest_from_buffer(
        &mut self,
        path: PathBuf,
        passphrase_buf: &mut String,
    ) -> Result<&LoadedManifest, DesktopError> {
        let passphrase = take_passphrase_buffer(passphrase_buf);
        self.create_manifest_from_zeroizing(path, passphrase)
    }

    /// Loads and authenticates an encrypted manifest from `path` on demand
    /// (`D-043`) using an already-`Zeroizing` passphrase buffer.
    pub fn load_manifest_from_zeroizing(
        &mut self,
        path: PathBuf,
        passphrase: Zeroizing<Vec<u8>>,
    ) -> Result<&LoadedManifest, DesktopError> {
        let loaded = load_manifest(&path, passphrase)?;
        self.managed.path = Some(path);
        self.managed.loaded = Some(loaded);
        self.managed.last_conflict = None;
        self.managed.conflict_session = None;
        Ok(self.managed.loaded.as_ref().expect("just inserted"))
    }

    /// Loads and authenticates an encrypted manifest from `path` on demand
    /// (`D-043`). Clears `passphrase_buf` immediately before decryption.
    pub fn load_manifest_from_buffer(
        &mut self,
        path: PathBuf,
        passphrase_buf: &mut String,
    ) -> Result<&LoadedManifest, DesktopError> {
        let passphrase = take_passphrase_buffer(passphrase_buf);
        self.load_manifest_from_zeroizing(path, passphrase)
    }

    /// Exports/backs up the currently loaded manifest to a new file at
    /// `destination` without creating automatic `.bak` files (`D-042`, `D-043`).
    pub fn export_manifest_from_zeroizing(
        &self,
        destination: &Path,
        passphrase: Zeroizing<Vec<u8>>,
    ) -> Result<(), DesktopError> {
        let loaded = self
            .managed
            .loaded
            .as_ref()
            .ok_or(DesktopError::NoManifestLoaded)?;
        let _ = save_new_manifest(destination, loaded.manifest(), passphrase)?;
        Ok(())
    }

    /// Exports/backs up the currently loaded manifest to a new file at
    /// `destination` without creating automatic `.bak` files (`D-042`, `D-043`).
    pub fn export_manifest_from_buffer(
        &self,
        destination: &Path,
        passphrase_buf: &mut String,
    ) -> Result<(), DesktopError> {
        let passphrase = take_passphrase_buffer(passphrase_buf);
        self.export_manifest_from_zeroizing(destination, passphrase)
    }

    /// Adds a new entry to the loaded manifest and persists it atomically using
    /// optimistic conflict checking (`D-041`, `D-042`, `D-043`).
    pub fn add_entry_and_save_from_zeroizing(
        &mut self,
        key: EntryKey,
        initial_revision: u64,
        template: TemplateId,
        passphrase: Zeroizing<Vec<u8>>,
    ) -> Result<(), DesktopError> {
        let path = self
            .managed
            .path
            .as_deref()
            .ok_or(DesktopError::NoManifestPath)?;
        let loaded = self
            .managed
            .loaded
            .as_ref()
            .ok_or(DesktopError::NoManifestLoaded)?;

        let mut updated = loaded.manifest().clone();
        let _ = updated.add_entry(key, initial_revision, template)?;

        match save_manifest_checked(path, &updated, loaded, passphrase) {
            Ok(saved) => {
                self.managed.loaded = Some(saved);
                self.managed.last_conflict = None;
                Ok(())
            }
            Err(SaveFailure::Conflict(report)) => {
                self.managed.last_conflict = Some(report);
                Err(DesktopError::SaveConflict(report))
            }
            Err(SaveFailure::Error(err)) => Err(DesktopError::Manifest(err)),
        }
    }

    /// Adds a new entry to the loaded manifest and persists it atomically using
    /// optimistic conflict checking (`D-041`, `D-042`, `D-043`).
    pub fn add_entry_and_save_from_buffer(
        &mut self,
        key: EntryKey,
        initial_revision: u64,
        template: TemplateId,
        passphrase_buf: &mut String,
    ) -> Result<(), DesktopError> {
        let passphrase = take_passphrase_buffer(passphrase_buf);
        self.add_entry_and_save_from_zeroizing(key, initial_revision, template, passphrase)
    }

    /// Starts a pending rotation and persists it **before** returning the
    /// [`PendingDerivationReady`] token (`D-040`, `D-043`, `D-044`).
    pub fn start_rotation_from_zeroizing(
        &mut self,
        key: &EntryKey,
        new_template: Option<TemplateId>,
        passphrase: Zeroizing<Vec<u8>>,
    ) -> Result<PendingDerivationReady, DesktopError> {
        let path = self
            .managed
            .path
            .as_deref()
            .ok_or(DesktopError::NoManifestPath)?;
        let loaded = self
            .managed
            .loaded
            .as_ref()
            .ok_or(DesktopError::NoManifestLoaded)?;

        let mut updated = loaded.manifest().clone();
        let _ = updated.start_rotation(key, new_template)?;
        match save_manifest_checked(path, &updated, loaded, passphrase) {
            Ok(saved) => {
                let ready = PendingDerivationReady::from_loaded(&saved, key)?;
                self.managed.loaded = Some(saved);
                self.managed.last_conflict = None;
                Ok(ready)
            }
            Err(SaveFailure::Conflict(report)) => {
                self.managed.last_conflict = Some(report);
                Err(DesktopError::SaveConflict(report))
            }
            Err(SaveFailure::Error(err)) => Err(DesktopError::Manifest(err)),
        }
    }

    /// Starts a pending rotation and persists it **before** returning the
    /// [`PendingDerivationReady`] token authorizing pending credential
    /// derivation (`D-040`, `D-043`, `D-044`). Preserves structured
    /// [`SaveConflictReport`] if the on-disk manifest diverged (`D-041`).
    pub fn start_rotation_from_buffer(
        &mut self,
        key: &EntryKey,
        new_template: Option<TemplateId>,
        passphrase_buf: &mut String,
    ) -> Result<PendingDerivationReady, DesktopError> {
        let passphrase = take_passphrase_buffer(passphrase_buf);
        self.start_rotation_from_zeroizing(key, new_template, passphrase)
    }

    /// Confirms an active pending rotation and persists the promoted revision
    /// atomically (`D-040`, `D-043`).
    pub fn confirm_rotation_from_zeroizing(
        &mut self,
        key: &EntryKey,
        passphrase: Zeroizing<Vec<u8>>,
    ) -> Result<u64, DesktopError> {
        let path = self
            .managed
            .path
            .as_deref()
            .ok_or(DesktopError::NoManifestPath)?;
        let loaded = self
            .managed
            .loaded
            .as_ref()
            .ok_or(DesktopError::NoManifestLoaded)?;

        let mut updated = loaded.manifest().clone();
        let confirmed_revision = updated.confirm_rotation(key)?;
        match save_manifest_checked(path, &updated, loaded, passphrase) {
            Ok(saved) => {
                self.managed.loaded = Some(saved);
                self.managed.last_conflict = None;
                Ok(confirmed_revision)
            }
            Err(SaveFailure::Conflict(report)) => {
                self.managed.last_conflict = Some(report);
                Err(DesktopError::SaveConflict(report))
            }
            Err(SaveFailure::Error(err)) => Err(DesktopError::Manifest(err)),
        }
    }

    /// Confirms an active pending rotation and persists the promoted revision
    /// atomically (`D-040`, `D-043`). Preserves structured
    /// [`SaveConflictReport`] if the on-disk manifest diverged (`D-041`).
    pub fn confirm_rotation_from_buffer(
        &mut self,
        key: &EntryKey,
        passphrase_buf: &mut String,
    ) -> Result<u64, DesktopError> {
        let passphrase = take_passphrase_buffer(passphrase_buf);
        self.confirm_rotation_from_zeroizing(key, passphrase)
    }

    /// Cancels an active pending rotation and persists the cleared state
    /// atomically while keeping the confirmed revision and template (`D-040`).
    pub fn cancel_rotation_from_zeroizing(
        &mut self,
        key: &EntryKey,
        passphrase: Zeroizing<Vec<u8>>,
    ) -> Result<u64, DesktopError> {
        let path = self
            .managed
            .path
            .as_deref()
            .ok_or(DesktopError::NoManifestPath)?;
        let loaded = self
            .managed
            .loaded
            .as_ref()
            .ok_or(DesktopError::NoManifestLoaded)?;

        let mut updated = loaded.manifest().clone();
        let retained_revision = updated.cancel_rotation(key)?;
        match save_manifest_checked(path, &updated, loaded, passphrase) {
            Ok(saved) => {
                self.managed.loaded = Some(saved);
                self.managed.last_conflict = None;
                Ok(retained_revision)
            }
            Err(SaveFailure::Conflict(report)) => {
                self.managed.last_conflict = Some(report);
                Err(DesktopError::SaveConflict(report))
            }
            Err(SaveFailure::Error(err)) => Err(DesktopError::Manifest(err)),
        }
    }

    /// Cancels an active pending rotation and persists the cleared state
    /// atomically while keeping the confirmed revision and template (`D-040`).
    /// Preserves structured [`SaveConflictReport`] if the on-disk manifest
    /// diverged (`D-041`).
    pub fn cancel_rotation_from_buffer(
        &mut self,
        key: &EntryKey,
        passphrase_buf: &mut String,
    ) -> Result<u64, DesktopError> {
        let passphrase = take_passphrase_buffer(passphrase_buf);
        self.cancel_rotation_from_zeroizing(key, passphrase)
    }

    // ---- Explicit conflict inspection and resolution (D-041) ----

    /// Authenticates another manifest file and compares it against the loaded
    /// manifest without modifying either file (`D-041`, `D-043`).
    pub fn inspect_conflict_from_zeroizing(
        &mut self,
        other_path: PathBuf,
        passphrase: Zeroizing<Vec<u8>>,
    ) -> Result<&ConflictSession, DesktopError> {
        let local_path = self.managed.path.as_deref();
        let loaded = self
            .managed
            .loaded
            .as_ref()
            .ok_or(DesktopError::NoManifestLoaded)?;

        let (remote_loaded, diff) =
            inspect_on_disk_conflict(&other_path, loaded.manifest(), passphrase)?;
        let same_path_as_local = local_path.is_some_and(|p| p == other_path.as_path());
        let session = ConflictSession::new(
            loaded.manifest(),
            other_path,
            same_path_as_local,
            remote_loaded,
            diff,
        );
        self.managed.conflict_session = Some(session);
        Ok(self
            .managed
            .conflict_session
            .as_ref()
            .expect("just inserted"))
    }

    /// Authenticates another manifest file (either the conflicted on-disk copy
    /// or a second externally synced copy) and compares it against the loaded
    /// manifest without modifying either file (`D-041`, `D-043`).
    pub fn inspect_conflict_from_buffer(
        &mut self,
        other_path: PathBuf,
        passphrase_buf: &mut String,
    ) -> Result<&ConflictSession, DesktopError> {
        let passphrase = take_passphrase_buffer(passphrase_buf);
        self.inspect_conflict_from_zeroizing(other_path, passphrase)
    }

    /// Sets the explicit lineage choice (`KeepLocal` / `KeepRemote`) during a
    /// cross-lineage conflict resolution session (`D-041`).
    pub fn set_conflict_lineage(&mut self, choice: LineageChoice) -> Result<(), DesktopError> {
        let session = self
            .managed
            .conflict_session
            .as_mut()
            .ok_or(DesktopError::InvalidInput("no active conflict session"))?;
        session.set_lineage_choice(choice);
        Ok(())
    }

    /// Records an explicit user decision for one conflicting entry (`D-041`).
    pub fn set_conflict_decision(
        &mut self,
        key: &EntryKey,
        choice: EntryResolution,
        acknowledge_pending_discard: bool,
    ) -> Result<(), DesktopError> {
        let session = self
            .managed
            .conflict_session
            .as_mut()
            .ok_or(DesktopError::InvalidInput("no active conflict session"))?;
        session.set_decision(key, choice, acknowledge_pending_discard)
    }

    /// Applies all explicit conflict decisions and atomically persists the
    /// merged manifest (`D-041`, `D-042`, `D-043`).
    pub fn apply_conflict_resolution_from_zeroizing(
        &mut self,
        passphrase: Zeroizing<Vec<u8>>,
    ) -> Result<&LoadedManifest, DesktopError> {
        let path = self
            .managed
            .path
            .as_deref()
            .ok_or(DesktopError::NoManifestPath)?;
        let local_loaded = self
            .managed
            .loaded
            .as_ref()
            .ok_or(DesktopError::NoManifestLoaded)?;
        let session = self
            .managed
            .conflict_session
            .as_ref()
            .ok_or(DesktopError::InvalidInput("no active conflict session"))?;

        let merged = if session.diff().same_manifest_id() {
            resolve_manifest_conflicts(
                local_loaded.manifest(),
                session.remote_loaded().manifest(),
                session.decisions(),
            )?
        } else {
            let lineage = session.lineage_choice().ok_or(DesktopError::InvalidInput(
                "lineage selection required when manifest_id differs",
            ))?;
            resolve_manifest_conflicts_with_lineage(
                local_loaded.manifest(),
                session.remote_loaded().manifest(),
                lineage,
                session.decisions(),
            )?
        };

        // When resolving against the same path, validate against the inspected
        // on-disk snapshot so concurrent changes during resolution abort safely.
        // When comparing an external second file, protect the primary manifest path.
        let optimistic_base = if session.same_path_as_local() {
            session.remote_loaded()
        } else {
            local_loaded
        };

        match save_manifest_checked(path, &merged, optimistic_base, passphrase) {
            Ok(saved) => {
                self.managed.loaded = Some(saved);
                self.managed.last_conflict = None;
                self.managed.conflict_session = None;
                Ok(self.managed.loaded.as_ref().expect("just updated"))
            }
            Err(SaveFailure::Conflict(report)) => {
                self.managed.last_conflict = Some(report);
                Err(DesktopError::SaveConflict(report))
            }
            Err(SaveFailure::Error(err)) => Err(DesktopError::Manifest(err)),
        }
    }

    /// Applies all explicit conflict decisions and atomically persists the
    /// merged manifest (`D-041`, `D-042`, `D-043`).
    ///
    /// Fails without touching either original file if any conflict remains
    /// unresolved, any pending discard lacks acknowledgement, lineage selection
    /// is missing, or disk changed again while resolving.
    pub fn apply_conflict_resolution_from_buffer(
        &mut self,
        passphrase_buf: &mut String,
    ) -> Result<&LoadedManifest, DesktopError> {
        let passphrase = take_passphrase_buffer(passphrase_buf);
        self.apply_conflict_resolution_from_zeroizing(passphrase)
    }

    /// Cancels the active conflict-resolution session, leaving both manifest
    /// files untouched (`D-041`).
    pub fn cancel_conflict_resolution(&mut self) {
        self.managed.conflict_session = None;
    }

    /// Returns the recovery view (confirmed + optional pending targets) for `key`.
    pub fn entry_recovery_view(&self, key: &EntryKey) -> Result<EntryRecoveryView, DesktopError> {
        let loaded = self
            .managed
            .loaded
            .as_ref()
            .ok_or(DesktopError::NoManifestLoaded)?;
        Ok(loaded.manifest().recovery_view(key)?)
    }

    /// Reconstructs a [`PendingDerivationReady`] token for an active pending
    /// rotation from the currently loaded authenticated manifest (`D-040`).
    pub fn pending_ready_for_entry(
        &self,
        key: &EntryKey,
    ) -> Result<PendingDerivationReady, DesktopError> {
        let loaded = self
            .managed
            .loaded
            .as_ref()
            .ok_or(DesktopError::NoManifestLoaded)?;
        Ok(PendingDerivationReady::from_loaded(loaded, key)?)
    }

    /// Derives the currently confirmed credential for `key` through `AppState`'s
    /// single retention slot (requires an unlocked session).
    pub fn derive_confirmed_for_entry(
        &mut self,
        key: &EntryKey,
    ) -> Result<&GeneratedCredential, DesktopError> {
        let target = {
            let loaded = self
                .managed
                .loaded
                .as_ref()
                .ok_or(DesktopError::NoManifestLoaded)?;
            loaded.manifest().confirmed_target(key)?
        };
        let req = request_from_target(key, target);
        self.credential_visible = false;
        self.clipboard_countdown_active = false;
        Ok(self.app.generate_credential(&req)?)
    }

    /// Derives the pending credential authorized by `ready` through `AppState`'s
    /// single retention slot, enforcing persistence-before-derivation (`D-040`).
    pub fn derive_pending_for_ready(
        &mut self,
        ready: &PendingDerivationReady,
    ) -> Result<&GeneratedCredential, DesktopError> {
        let req = request_from_target(ready.key(), ready.target());
        self.credential_visible = false;
        self.clipboard_countdown_active = false;
        Ok(self.app.generate_credential(&req)?)
    }
}

fn request_from_target(key: &EntryKey, target: RevisionTarget) -> StatelessRequest {
    StatelessRequest {
        service: key.service_id().to_owned(),
        account: key.account_id().to_owned(),
        revision: target.revision(),
        template: target.template().as_str().to_owned(),
        protocol_version: target.protocol().as_str().to_owned(),
    }
}

impl<C: Clock, B: ClipboardPort> fmt::Debug for DesktopController<C, B> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DesktopController")
            .field("mode", &self.mode)
            .field("app", &self.app)
            .field("credential_visible", &self.credential_visible)
            .field("clipboard_clear_alert", &self.clipboard_clear_alert())
            .field("has_manifest_path", &self.managed.path.is_some())
            .field("has_loaded_manifest", &self.managed.loaded.is_some())
            .field(
                "loaded_generation",
                &self.managed.loaded.as_ref().map(|m| m.loaded_generation()),
            )
            .field("has_conflict", &self.managed.last_conflict.is_some())
            .field(
                "has_conflict_session",
                &self.managed.conflict_session.is_some(),
            )
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;
    use std::fs;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{Duration, Instant};

    use criptykey_app::{
        InMemoryClipboard, DEFAULT_CLIPBOARD_CLEAR_AFTER, DEFAULT_INACTIVITY_TIMEOUT,
    };
    use criptykey_core::{CREDENTIAL_PROTOCOL_V1, TEMPLATE_ALPHANUMERIC_V1};
    use criptykey_manifest::ManifestError;

    static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

    #[derive(Debug, Clone)]
    struct TestClock {
        now: Cell<Instant>,
    }

    impl TestClock {
        fn new() -> Self {
            Self {
                now: Cell::new(Instant::now()),
            }
        }

        fn advance(&self, duration: Duration) {
            self.now.set(self.now.get() + duration);
        }
    }

    impl Clock for TestClock {
        fn now(&self) -> Instant {
            self.now.get()
        }
    }

    fn temp_dir(prefix: &str) -> PathBuf {
        let id = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "criptykey-desktop-{prefix}-{}-{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn new_test_controller(
        clipboard: InMemoryClipboard,
    ) -> DesktopController<TestClock, InMemoryClipboard> {
        DesktopController::new(SessionPolicy::default(), TestClock::new(), clipboard)
    }

    #[test]
    fn default_controller_starts_stateless_and_locked() {
        let ctrl = DefaultDesktopController::new_native();
        assert_eq!(ctrl.mode(), AppMode::Stateless);
        assert_eq!(ctrl.status(), SessionStatus::Locked);
        assert!(!ctrl.is_credential_visible());
        assert!(ctrl.manifest_path().is_none());
        assert!(ctrl.loaded_manifest().is_none());
        assert!(ctrl.clipboard_clear_alert().is_none());
        assert_eq!(crate::TICK_INTERVAL, Duration::from_secs(1));
    }

    #[test]
    fn unlock_clears_ui_buffer_even_on_failure() {
        let mut ctrl = new_test_controller(InMemoryClipboard::new());

        let mut empty = String::new();
        assert!(matches!(
            ctrl.unlock_from_buffer(&mut empty),
            Err(DesktopError::App(AppError::Crypto(_)))
        ));
        assert!(empty.is_empty());
        assert_eq!(ctrl.status(), SessionStatus::Locked);

        let mut pass = String::from("correct-horse-battery-staple");
        ctrl.unlock_from_buffer(&mut pass).unwrap();
        assert!(pass.is_empty());
        assert_eq!(ctrl.status(), SessionStatus::Unlocked);
    }

    #[test]
    fn stateless_flow_never_touches_manifest_and_respects_visibility_and_copy() {
        let mut ctrl = new_test_controller(InMemoryClipboard::new());
        let mut pass = String::from("stateless-master-passphrase");
        ctrl.unlock_from_buffer(&mut pass).unwrap();

        let req = StatelessRequest::new("example.com", "alice");
        let cred = ctrl.generate_stateless(&req).unwrap().as_str().to_owned();

        // Generating never reveals or copies automatically.
        assert!(!ctrl.is_credential_visible());
        assert_eq!(ctrl.clipboard().copy_count(), 0);
        assert!(ctrl.manifest_path().is_none());
        assert!(ctrl.loaded_manifest().is_none());

        ctrl.set_credential_visible(true);
        assert!(ctrl.is_credential_visible());

        ctrl.copy_current_credential().unwrap();
        assert_eq!(ctrl.clipboard().contents(), Some(cred.as_str()));

        // Debug redacts passphrase, credential, and identifiers.
        let dbg = format!("{ctrl:?}");
        assert!(!dbg.contains("stateless-master-passphrase"));
        assert!(!dbg.contains(&cred));
        assert!(!dbg.contains("example.com"));
        assert!(!dbg.contains("alice"));

        // Clearing credential hides visibility and preserves session unlock.
        ctrl.clear_credential();
        assert!(!ctrl.is_credential_visible());
        assert_eq!(ctrl.status(), SessionStatus::Unlocked);
        assert!(ctrl.current_credential().unwrap().is_none());

        // Auto-clear fires on tick at 30s without user interaction.
        ctrl.clock().advance(DEFAULT_CLIPBOARD_CLEAR_AFTER);
        ctrl.tick();
        assert_eq!(ctrl.clipboard().contents(), None);
        assert!(ctrl.clipboard_clear_alert().is_none());

        // Inactivity expiration triggers Expired and hides visibility.
        ctrl.clock().advance(DEFAULT_INACTIVITY_TIMEOUT);
        ctrl.tick();
        assert_eq!(ctrl.status(), SessionStatus::Expired);
        assert!(!ctrl.is_credential_visible());
    }

    #[test]
    fn clear_clipboard_failure_sets_alert_without_infinite_retry_and_manual_clear_recovers() {
        let mut cb = InMemoryClipboard::new();
        cb.set_fail_clear(Some("backend busy"));
        let mut ctrl = new_test_controller(cb);

        let mut pass = String::from("alert-master-passphrase");
        ctrl.unlock_from_buffer(&mut pass).unwrap();
        let req = StatelessRequest::new("example.com", "alice");
        let _ = ctrl.generate_stateless(&req).unwrap();
        ctrl.copy_current_credential().unwrap();

        // Advance to auto-clear; clear fails once and raises alert.
        ctrl.clock().advance(DEFAULT_CLIPBOARD_CLEAR_AFTER);
        ctrl.tick();
        assert_eq!(ctrl.clipboard().clear_count(), 1);
        assert_eq!(
            ctrl.clipboard_clear_alert(),
            Some(ClipboardAlert {
                error: AppError::ClipboardFailure("backend busy")
            })
        );

        // Subsequent 1s ticks must NOT retry endlessly (D-048 / P6-4).
        for _ in 0..5 {
            ctrl.clock().advance(crate::TICK_INTERVAL);
            ctrl.tick();
        }
        assert_eq!(ctrl.clipboard().clear_count(), 1);
        assert!(ctrl.clipboard_clear_alert().is_some());

        // Manual "Limpar agora" retries once and stays alerted while failing.
        assert_eq!(
            ctrl.clear_clipboard_now(),
            Err(DesktopError::App(AppError::ClipboardFailure(
                "backend busy"
            )))
        );
        assert_eq!(ctrl.clipboard().clear_count(), 2);
        assert!(ctrl.clipboard_clear_alert().is_some());

        // Test lock() failure path with a fresh clipboard configured to fail clear.
        let mut cb2 = InMemoryClipboard::new();
        cb2.set_fail_clear(Some("lock clear failed"));
        let mut ctrl2 = new_test_controller(cb2);
        let mut pass2 = String::from("lock-fail-master-passphrase");
        ctrl2.unlock_from_buffer(&mut pass2).unwrap();
        let _ = ctrl2.generate_stateless(&req).unwrap();
        ctrl2.copy_current_credential().unwrap();
        ctrl2.lock();
        assert_eq!(ctrl2.status(), SessionStatus::Locked);
        assert_eq!(
            ctrl2.clipboard_clear_alert(),
            Some(ClipboardAlert {
                error: AppError::ClipboardFailure("lock clear failed")
            })
        );
    }

    #[test]
    fn clear_clipboard_now_clears_alert_once_backend_succeeds() {
        let mut ctrl = new_test_controller(InMemoryClipboard::new());
        let mut pass = String::from("recover-master-passphrase");
        ctrl.unlock_from_buffer(&mut pass).unwrap();
        let req = StatelessRequest::new("example.com", "alice");
        let _ = ctrl.generate_stateless(&req).unwrap();
        ctrl.copy_current_credential().unwrap();
        ctrl.clear_clipboard_now().unwrap();
        assert_eq!(ctrl.clipboard().contents(), None);
        assert!(ctrl.clipboard_clear_alert().is_none());
    }

    #[test]
    fn managed_rotation_lifecycle_clears_passphrase_buffers_and_orders_persistence() {
        let dir = temp_dir("managed-flow");
        let path = dir.join("vault.ckmf");
        let export_path = dir.join("export.ckmf");
        let secret_pass = "managed-master-passphrase";

        let mut ctrl = new_test_controller(InMemoryClipboard::new());
        ctrl.set_mode(AppMode::ManagedRotation);

        // Create manifest and verify buffer cleared immediately.
        let mut pass = secret_pass.to_owned();
        ctrl.create_manifest_from_buffer(path.clone(), &mut pass)
            .unwrap();
        assert!(pass.is_empty());
        assert_eq!(ctrl.loaded_manifest().unwrap().loaded_generation(), 0);

        // Debug must not leak manifest path or passphrase.
        let dbg = format!("{ctrl:?}");
        assert!(!dbg.contains("vault.ckmf"));
        assert!(!dbg.contains(secret_pass));
        assert!(dbg.contains("has_manifest_path: true"));
        assert!(dbg.contains("has_loaded_manifest: true"));

        // Add entry with explicit passphrase per operation.
        let key = EntryKey::new("git.example", "alice", CREDENTIAL_PROTOCOL_V1).unwrap();
        let mut pass = secret_pass.to_owned();
        ctrl.add_entry_and_save_from_buffer(key.clone(), 0, TemplateId::StandardV1, &mut pass)
            .unwrap();
        assert!(pass.is_empty());
        assert_eq!(ctrl.loaded_manifest().unwrap().loaded_generation(), 1);

        // Unlock session to derive confirmed & pending credentials.
        let mut pass = secret_pass.to_owned();
        ctrl.unlock_from_buffer(&mut pass).unwrap();
        assert!(pass.is_empty());

        let rev0 = ctrl
            .derive_confirmed_for_entry(&key)
            .unwrap()
            .as_str()
            .to_owned();

        // Start rotation (including template change D-044); persisted before returning ready token.
        let mut pass = secret_pass.to_owned();
        let ready = ctrl
            .start_rotation_from_buffer(&key, Some(TemplateId::AlphanumericV1), &mut pass)
            .unwrap();
        assert!(pass.is_empty());
        assert_eq!(ready.revision(), 1);
        assert_eq!(ready.template(), TemplateId::AlphanumericV1);

        let rev1_pending = ctrl
            .derive_pending_for_ready(&ready)
            .unwrap()
            .as_str()
            .to_owned();
        assert_ne!(rev0, rev1_pending);

        // Simulate restart: close and reload from disk, recover pending ready token.
        ctrl.close_manifest();
        assert!(ctrl.loaded_manifest().is_none());

        let mut pass = secret_pass.to_owned();
        ctrl.load_manifest_from_buffer(path.clone(), &mut pass)
            .unwrap();
        assert!(pass.is_empty());
        let recovered = ctrl.pending_ready_for_entry(&key).unwrap();
        assert_eq!(recovered.revision(), 1);
        assert_eq!(recovered.template(), TemplateId::AlphanumericV1);

        // Confirm rotation and verify confirmed credential matches rev1_pending.
        let mut pass = secret_pass.to_owned();
        let confirmed_rev = ctrl.confirm_rotation_from_buffer(&key, &mut pass).unwrap();
        assert!(pass.is_empty());
        assert_eq!(confirmed_rev, 1);

        let rev1_confirmed = ctrl
            .derive_confirmed_for_entry(&key)
            .unwrap()
            .as_str()
            .to_owned();
        assert_eq!(rev1_confirmed, rev1_pending);

        // Export creates a separate file without overwriting existing files.
        let mut pass = secret_pass.to_owned();
        ctrl.export_manifest_from_buffer(&export_path, &mut pass)
            .unwrap();
        assert!(pass.is_empty());
        assert!(export_path.is_file());

        let mut pass = secret_pass.to_owned();
        assert!(matches!(
            ctrl.export_manifest_from_buffer(&export_path, &mut pass),
            Err(DesktopError::Manifest(ManifestError::Conflict(_)))
        ));
        assert!(pass.is_empty());

        // Start and cancel a rotation; confirmed revision stays 1.
        let mut pass = secret_pass.to_owned();
        let _ = ctrl
            .start_rotation_from_buffer(&key, Some(TemplateId::NumericV1), &mut pass)
            .unwrap();
        assert!(pass.is_empty());
        let mut pass = secret_pass.to_owned();
        let retained = ctrl.cancel_rotation_from_buffer(&key, &mut pass).unwrap();
        assert!(pass.is_empty());
        assert_eq!(retained, 1);

        let view = ctrl.entry_recovery_view(&key).unwrap();
        assert_eq!(view.confirmed().revision(), 1);
        assert_eq!(view.confirmed().template(), TemplateId::AlphanumericV1);
        assert!(view.pending().is_none());

        // Ensure deterministic match against StatelessRequest with rev 1 and alphanumeric template.
        let mut stateless_req = StatelessRequest::new("git.example", "alice");
        stateless_req.revision = 1;
        stateless_req.template = TEMPLATE_ALPHANUMERIC_V1.to_owned();
        let stateless_cred = ctrl
            .generate_stateless(&stateless_req)
            .unwrap()
            .as_str()
            .to_owned();
        assert_eq!(stateless_cred, rev1_confirmed);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn add_entry_surfaces_structured_save_conflict_without_overwriting() {
        let dir = temp_dir("conflict-flow");
        let path = dir.join("vault.ckmf");
        let secret_pass = "conflict-master-passphrase";

        let mut ctrl = new_test_controller(InMemoryClipboard::new());
        let mut pass = secret_pass.to_owned();
        ctrl.create_manifest_from_buffer(path.clone(), &mut pass)
            .unwrap();

        // Simulate external modification on disk.
        let mut external = ctrl.loaded_manifest().unwrap().manifest().clone();
        let ext_key = EntryKey::new("external.example", "bob", CREDENTIAL_PROTOCOL_V1).unwrap();
        external
            .add_entry(ext_key, 0, TemplateId::StandardV1)
            .unwrap();
        let expected_sha = *ctrl.loaded_manifest().unwrap().file_sha256();
        let _ = criptykey_manifest::save_manifest(
            &path,
            &external,
            &expected_sha,
            zeroize::Zeroizing::new(secret_pass.as_bytes().to_vec()),
        )
        .unwrap();

        let local_key = EntryKey::new("local.example", "alice", CREDENTIAL_PROTOCOL_V1).unwrap();
        let mut pass = secret_pass.to_owned();
        let err = ctrl
            .add_entry_and_save_from_buffer(local_key, 0, TemplateId::StandardV1, &mut pass)
            .unwrap_err();
        assert!(pass.is_empty());
        assert!(matches!(err, DesktopError::SaveConflict(_)));
        assert!(ctrl.last_conflict().is_some());

        let formatted_conflict = crate::format_user_error(&err);
        assert!(formatted_conflict.contains("alterada em outro lugar"));
        assert!(formatted_conflict.contains("Nada foi sobrescrito"));
        assert!(!formatted_conflict.to_lowercase().contains("sha-256"));
        assert!(!formatted_conflict.to_lowercase().contains("expected_gen"));
        assert!(!formatted_conflict.to_lowercase().contains("manifest"));

        // On-disk external manifest remains intact.
        let reloaded = load_manifest(
            &path,
            zeroize::Zeroizing::new(secret_pass.as_bytes().to_vec()),
        )
        .unwrap();
        assert_eq!(reloaded.manifest().entries().len(), 1);
        assert_eq!(
            reloaded.manifest().entries()[0].key().service_id(),
            "external.example"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn rotation_saves_preserve_structured_conflict_report() {
        let dir = temp_dir("rotation-conflict");
        let path = dir.join("vault.ckmf");
        let secret_pass = "rot-conflict-passphrase";

        let mut ctrl = new_test_controller(InMemoryClipboard::new());
        let mut pass = secret_pass.to_owned();
        ctrl.create_manifest_from_buffer(path.clone(), &mut pass)
            .unwrap();

        let key = EntryKey::new("app.example", "alice", CREDENTIAL_PROTOCOL_V1).unwrap();
        let mut pass = secret_pass.to_owned();
        ctrl.add_entry_and_save_from_buffer(key.clone(), 0, TemplateId::StandardV1, &mut pass)
            .unwrap();

        // Modify file on disk externally to trigger conflict on start_rotation.
        let mut external = ctrl.loaded_manifest().unwrap().manifest().clone();
        let _ = external
            .start_rotation(&key, Some(TemplateId::NumericV1))
            .unwrap();
        let expected_sha = *ctrl.loaded_manifest().unwrap().file_sha256();
        let _ = criptykey_manifest::save_manifest(
            &path,
            &external,
            &expected_sha,
            zeroize::Zeroizing::new(secret_pass.as_bytes().to_vec()),
        )
        .unwrap();

        let mut pass = secret_pass.to_owned();
        let err = ctrl
            .start_rotation_from_buffer(&key, Some(TemplateId::AlphanumericV1), &mut pass)
            .unwrap_err();
        assert!(pass.is_empty());
        assert!(matches!(err, DesktopError::SaveConflict(_)));
        assert!(ctrl.last_conflict().is_some());

        let formatted_conflict = crate::format_user_error(&err);
        assert!(formatted_conflict.contains("alterada em outro lugar"));
        assert!(formatted_conflict.contains("Nada foi sobrescrito"));
        assert!(!formatted_conflict.to_lowercase().contains("sha-256"));
        assert!(!formatted_conflict.to_lowercase().contains("expected_gen"));
        assert!(!formatted_conflict.to_lowercase().contains("manifest"));

        // Reload external state (which has pending rotation) and simulate another change on disk.
        let mut pass = secret_pass.to_owned();
        ctrl.load_manifest_from_buffer(path.clone(), &mut pass)
            .unwrap();
        let mut external2 = ctrl.loaded_manifest().unwrap().manifest().clone();
        let other = EntryKey::new("other.example", "bob", CREDENTIAL_PROTOCOL_V1).unwrap();
        external2
            .add_entry(other, 0, TemplateId::StandardV1)
            .unwrap();
        let expected_sha2 = *ctrl.loaded_manifest().unwrap().file_sha256();
        let _ = criptykey_manifest::save_manifest(
            &path,
            &external2,
            &expected_sha2,
            zeroize::Zeroizing::new(secret_pass.as_bytes().to_vec()),
        )
        .unwrap();

        // confirm_rotation and cancel_rotation also preserve SaveConflictReport.
        let mut pass = secret_pass.to_owned();
        let err = ctrl
            .confirm_rotation_from_buffer(&key, &mut pass)
            .unwrap_err();
        assert!(pass.is_empty());
        assert!(matches!(err, DesktopError::SaveConflict(_)));

        let mut pass = secret_pass.to_owned();
        let err = ctrl
            .cancel_rotation_from_buffer(&key, &mut pass)
            .unwrap_err();
        assert!(pass.is_empty());
        assert!(matches!(err, DesktopError::SaveConflict(_)));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn explicit_conflict_resolution_handles_pending_ack_and_cancel_preserves_files() {
        let dir = temp_dir("explicit-resolve");
        let primary_path = dir.join("primary.ckmf");
        let external_path = dir.join("external.ckmf");
        let secret_pass = "resolve-passphrase";

        let mut ctrl = new_test_controller(InMemoryClipboard::new());
        let mut pass = secret_pass.to_owned();
        ctrl.create_manifest_from_buffer(primary_path.clone(), &mut pass)
            .unwrap();

        let shared_key = EntryKey::new("shared.example", "alice", CREDENTIAL_PROTOCOL_V1).unwrap();
        let mut pass = secret_pass.to_owned();
        ctrl.add_entry_and_save_from_buffer(
            shared_key.clone(),
            0,
            TemplateId::StandardV1,
            &mut pass,
        )
        .unwrap();

        // Fork an external synced copy starting from the same manifest_id lineage.
        let mut remote = ctrl.loaded_manifest().unwrap().manifest().clone();
        let _ = remote
            .start_rotation(&shared_key, Some(TemplateId::NumericV1))
            .unwrap();
        let remote_only_key =
            EntryKey::new("remote.example", "bob", CREDENTIAL_PROTOCOL_V1).unwrap();
        remote
            .add_entry(remote_only_key.clone(), 2, TemplateId::AlphanumericV1)
            .unwrap();
        let _ = save_new_manifest(
            &external_path,
            &remote,
            zeroize::Zeroizing::new(secret_pass.as_bytes().to_vec()),
        )
        .unwrap();
        let original_ext_bytes = fs::read(&external_path).unwrap();

        // Inspect conflict against the second external file (clears passphrase immediately).
        let mut pass = secret_pass.to_owned();
        let session = ctrl
            .inspect_conflict_from_buffer(external_path.clone(), &mut pass)
            .unwrap();
        assert!(pass.is_empty());
        assert!(session.diff().same_manifest_id());
        assert_eq!(session.diff().conflicts().len(), 2);
        assert!(!session.is_ready_to_apply());

        // Redacted Debug must not leak entry IDs or file paths.
        let dbg = format!("{session:?}");
        assert!(!dbg.contains("shared.example"));
        assert!(!dbg.contains("remote.example"));
        assert!(!dbg.contains("external.ckmf"));

        // Invalid choice for OnlyInRemote rejected.
        assert!(ctrl
            .set_conflict_decision(&remote_only_key, EntryResolution::KeepLocal, false)
            .is_err());

        // Choosing KeepLocal on shared_key would discard remote pending rotation:
        // applying without acknowledgement must fail cleanly without touching disk.
        ctrl.set_conflict_decision(&remote_only_key, EntryResolution::KeepRemote, false)
            .unwrap();
        ctrl.set_conflict_decision(&shared_key, EntryResolution::KeepLocal, false)
            .unwrap();
        assert!(!ctrl.conflict_session().unwrap().is_ready_to_apply());

        let mut pass = secret_pass.to_owned();
        assert!(ctrl
            .apply_conflict_resolution_from_buffer(&mut pass)
            .is_err());
        assert!(pass.is_empty());

        // Cancel leaves both files untouched.
        ctrl.cancel_conflict_resolution();
        assert!(ctrl.conflict_session().is_none());
        assert_eq!(fs::read(&external_path).unwrap(), original_ext_bytes);

        // Re-inspect, explicitly acknowledge pending discard, and apply.
        let mut pass = secret_pass.to_owned();
        let _ = ctrl
            .inspect_conflict_from_buffer(external_path.clone(), &mut pass)
            .unwrap();
        ctrl.set_conflict_decision(&remote_only_key, EntryResolution::KeepRemote, false)
            .unwrap();
        ctrl.set_conflict_decision(&shared_key, EntryResolution::KeepLocal, true)
            .unwrap();
        assert!(ctrl.conflict_session().unwrap().is_ready_to_apply());

        let mut pass = secret_pass.to_owned();
        let saved = ctrl
            .apply_conflict_resolution_from_buffer(&mut pass)
            .unwrap();
        assert!(pass.is_empty());
        assert_eq!(saved.loaded_generation(), 4);
        assert_eq!(saved.manifest().entries().len(), 2);
        assert!(saved.manifest().pending_entries().is_empty());
        assert!(ctrl.conflict_session().is_none());
        // External file remained completely unmodified.
        assert_eq!(fs::read(&external_path).unwrap(), original_ext_bytes);

        // Summary Debug redacts identifiers.
        let entries = ctrl.manifest_entries();
        assert_eq!(entries.len(), 2);
        let summary_dbg = format!("{entries:?}");
        assert!(!summary_dbg.contains("shared.example"));
        assert!(!summary_dbg.contains("remote.example"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn cross_lineage_conflict_requires_explicit_lineage_choice() {
        let dir = temp_dir("cross-lineage");
        let primary_path = dir.join("primary.ckmf");
        let other_path = dir.join("other.ckmf");
        let secret_pass = "lineage-passphrase";

        let mut ctrl = new_test_controller(InMemoryClipboard::new());
        let mut pass = secret_pass.to_owned();
        ctrl.create_manifest_from_buffer(primary_path, &mut pass)
            .unwrap();

        let other_manifest = Manifest::new().unwrap();
        let _ = save_new_manifest(
            &other_path,
            &other_manifest,
            zeroize::Zeroizing::new(secret_pass.as_bytes().to_vec()),
        )
        .unwrap();
        let other_id = *other_manifest.manifest_id();

        let mut pass = secret_pass.to_owned();
        let session = ctrl
            .inspect_conflict_from_buffer(other_path, &mut pass)
            .unwrap();
        assert!(!session.diff().same_manifest_id());
        assert!(session.lineage_choice().is_none());
        assert!(!session.is_ready_to_apply());

        // Cannot apply without selecting lineage.
        let mut pass = secret_pass.to_owned();
        assert!(ctrl
            .apply_conflict_resolution_from_buffer(&mut pass)
            .is_err());

        // Select remote lineage explicitly and apply.
        ctrl.set_conflict_lineage(LineageChoice::KeepRemote)
            .unwrap();
        assert!(ctrl.conflict_session().unwrap().is_ready_to_apply());

        let mut pass = secret_pass.to_owned();
        let saved = ctrl
            .apply_conflict_resolution_from_buffer(&mut pass)
            .unwrap();
        assert_eq!(saved.manifest().manifest_id(), &other_id);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn error_formatting_covers_sensitive_cases_without_leaking_secrets() {
        let auth = crate::format_user_error(&DesktopError::Manifest(ManifestError::Crypto(
            criptykey_core::CryptoError::AuthenticationFailure,
        )));
        assert!(auth.to_lowercase().contains("frase mestre incorreta"));
        assert!(auth.contains("Nenhuma alteração foi feita"));

        let schema = crate::format_user_error(&DesktopError::Manifest(
            ManifestError::UnsupportedSchemaVersion(99),
        ));
        assert!(schema.contains("versão mais nova ou incompatível"));
        assert!(!schema.to_lowercase().contains("schema"));
        assert!(!schema.to_lowercase().contains("manifest"));

        let uncertain = crate::format_user_error(&DesktopError::Manifest(
            ManifestError::UncertainPersistence("sync failed"),
        ));
        assert!(uncertain.contains("Reabra a lista"));
        assert!(!uncertain.contains("sync failed"));
        assert!(!uncertain.to_lowercase().contains("manifest"));

        let locked = crate::format_user_error(&DesktopError::App(AppError::SessionLocked));
        assert!(locked.contains("bloqueada"));

        let expired = crate::format_user_error(&DesktopError::App(AppError::SessionExpired));
        assert!(expired.contains("expirada"));

        let clip = crate::format_user_error(&DesktopError::App(AppError::ClipboardFailure(
            "clipboard helper exited with error",
        )));
        assert!(clip.contains("Limpar agora"));
        assert!(!clip.to_lowercase().contains("clipboard"));
        assert!(!clip.contains("exited with error"));

        let io = crate::format_user_error(&DesktopError::Manifest(ManifestError::Io {
            operation: "open",
            kind: std::io::ErrorKind::PermissionDenied,
        }));
        assert!(io.contains("Sem permissão"));
        assert!(!io.contains("PermissionDenied"));
        assert!(!io.contains("E/S"));
    }

    #[test]
    fn synchronized_clipboard_countdown_clears_screen_credential_on_auto_clear() {
        let clock = TestClock::new();
        let mut ctrl =
            DesktopController::new(SessionPolicy::default(), clock, InMemoryClipboard::new());
        let mut pass = "minha-frase-mestre-teste".to_owned();
        ctrl.unlock_from_buffer(&mut pass).unwrap();

        let req = StatelessRequest::new("example.com", "alice");
        let _ = ctrl.generate_stateless(&req).unwrap();
        assert_eq!(ctrl.clipboard_clear_remaining_secs(), None);
        assert_eq!(ctrl.clipboard_clear_total_secs(), Some(30));

        ctrl.copy_current_credential().unwrap();
        assert_eq!(ctrl.clipboard_clear_remaining_secs(), Some(30));
        assert!(ctrl.current_credential().unwrap().is_some());

        ctrl.clock().advance(Duration::from_secs(12));
        ctrl.tick();
        assert_eq!(ctrl.clipboard_clear_remaining_secs(), Some(18));
        assert!(ctrl.current_credential().unwrap().is_some());

        ctrl.clock().advance(Duration::from_secs(18));
        ctrl.tick();
        assert_eq!(ctrl.clipboard_clear_remaining_secs(), None);
        assert!(ctrl.current_credential().unwrap().is_none());
        assert!(!ctrl.is_credential_visible());
        assert_eq!(ctrl.status(), SessionStatus::Unlocked);
    }

    #[test]
    fn manual_clipboard_clear_cancels_countdown_without_clearing_screen_credential() {
        let clock = TestClock::new();
        let mut ctrl =
            DesktopController::new(SessionPolicy::default(), clock, InMemoryClipboard::new());
        let mut pass = "minha-frase-mestre-teste".to_owned();
        ctrl.unlock_from_buffer(&mut pass).unwrap();

        let req = StatelessRequest::new("example.com", "alice");
        let _ = ctrl.generate_stateless(&req).unwrap();
        ctrl.copy_current_credential().unwrap();
        assert_eq!(ctrl.clipboard_clear_remaining_secs(), Some(30));

        ctrl.clear_clipboard_now().unwrap();
        assert_eq!(ctrl.clipboard_clear_remaining_secs(), None);
        assert!(ctrl.current_credential().unwrap().is_some());

        ctrl.clock().advance(Duration::from_secs(30));
        ctrl.tick();
        assert!(ctrl.current_credential().unwrap().is_some());
    }

    #[test]
    fn create_manifest_with_initial_entry_persists_atomically_in_one_save() {
        let dir = temp_dir("create-with-entry");
        let path = dir.join("initial.ckmf");
        let secret_pass = "initial-entry-passphrase";

        let mut ctrl = new_test_controller(InMemoryClipboard::new());
        let key =
            EntryKey::new("bank.example", "alice@example.com", CREDENTIAL_PROTOCOL_V1).unwrap();
        let saved = ctrl
            .create_manifest_with_entry_from_zeroizing(
                path.clone(),
                key.clone(),
                1,
                TemplateId::AlphanumericV1,
                Zeroizing::new(secret_pass.as_bytes().to_vec()),
            )
            .unwrap();
        assert_eq!(saved.manifest().entries().len(), 1);
        assert_eq!(saved.manifest().entries()[0].key(), &key);
        assert_eq!(saved.manifest().entries()[0].confirmed_revision(), 1);
        assert_eq!(
            saved.manifest().entries()[0].confirmed_template(),
            TemplateId::AlphanumericV1
        );

        let reloaded =
            load_manifest(&path, Zeroizing::new(secret_pass.as_bytes().to_vec())).unwrap();
        assert_eq!(reloaded.manifest().entries().len(), 1);
        assert_eq!(reloaded.manifest().entries()[0].confirmed_revision(), 1);

        let _ = fs::remove_dir_all(&dir);
    }
}
