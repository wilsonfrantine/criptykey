//! Stateless Mode application state and session lifecycle management.

use core::fmt;
use std::time::Instant;

use criptykey_core::{
    unlock_session, CredentialContext, CredentialSession, GeneratedCredential,
    CREDENTIAL_PROTOCOL_V1, TEMPLATE_STANDARD_V1,
};
use zeroize::Zeroizing;

use crate::clipboard::ClipboardPort;
use crate::clock::Clock;
use crate::error::AppError;
use crate::policy::SessionPolicy;

/// Input request for Stateless Mode deterministic credential derivation.
///
/// Defaults match the approved Stateless Mode baseline: `ck-cred-v1`,
/// `ck-template-standard-v1`, and `revision = 0`. All canonicalization and
/// validation are delegated to `criptykey-core`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StatelessRequest {
    /// Service identifier (normalized by `criptykey-core`).
    pub service: String,
    /// Account identifier (case- and whitespace-preserving, NFC-normalized by `criptykey-core`).
    pub account: String,
    /// Credential revision number (defaults to `0`).
    pub revision: u64,
    /// Template identifier (defaults to `ck-template-standard-v1`).
    pub template: String,
    /// Protocol version identifier (defaults to `ck-cred-v1`).
    pub protocol_version: String,
}

impl StatelessRequest {
    /// Creates a new request for `service` and `account` with Stateless Mode defaults.
    pub fn new(service: impl Into<String>, account: impl Into<String>) -> Self {
        Self {
            service: service.into(),
            account: account.into(),
            revision: 0,
            template: TEMPLATE_STANDARD_V1.to_owned(),
            protocol_version: CREDENTIAL_PROTOCOL_V1.to_owned(),
        }
    }

    /// Explicitly converts this request into a `criptykey_core::CredentialContext`.
    pub fn to_credential_context(&self) -> CredentialContext {
        CredentialContext {
            service: self.service.clone(),
            account: self.account.clone(),
            revision: self.revision,
            template: self.template.clone(),
            protocol_version: self.protocol_version.clone(),
        }
    }
}

impl Default for StatelessRequest {
    fn default() -> Self {
        Self::new(String::new(), String::new())
    }
}

impl From<&StatelessRequest> for CredentialContext {
    fn from(request: &StatelessRequest) -> Self {
        request.to_credential_context()
    }
}

impl From<StatelessRequest> for CredentialContext {
    fn from(request: StatelessRequest) -> Self {
        Self {
            service: request.service,
            account: request.account,
            revision: request.revision,
            template: request.template,
            protocol_version: request.protocol_version,
        }
    }
}

/// Lifecycle state of the application session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionStatus {
    /// No active session (never unlocked or explicitly locked).
    Locked,
    /// Session is unlocked and ready for credential derivation.
    Unlocked,
    /// Session expired due to inactivity or absolute lifetime limits.
    Expired,
}

/// Headless synchronous application state for Stateless Mode.
///
/// Retains at most one unlocked `CredentialSession` and at most the last
/// `GeneratedCredential`. Never copies generated credentials to the clipboard
/// implicitly and clears sensitive state on lock, expiration, failed re-unlock,
/// and drop on a best-effort basis.
pub struct AppState<C: Clock, B: ClipboardPort> {
    policy: SessionPolicy,
    clock: C,
    clipboard: B,
    status: SessionStatus,
    session: Option<CredentialSession>,
    current_credential: Option<GeneratedCredential>,
    unlocked_at: Option<Instant>,
    last_activity_at: Option<Instant>,
    clipboard_dirty: bool,
    clipboard_clear_at: Option<Instant>,
}

impl<C: Clock, B: ClipboardPort> AppState<C, B> {
    /// Creates a new locked `AppState` with no active session or credential.
    pub fn new(policy: SessionPolicy, clock: C, clipboard: B) -> Self {
        Self {
            policy,
            clock,
            clipboard,
            status: SessionStatus::Locked,
            session: None,
            current_credential: None,
            unlocked_at: None,
            last_activity_at: None,
            clipboard_dirty: false,
            clipboard_clear_at: None,
        }
    }

    /// Returns the current cached session status.
    ///
    /// Call [`tick`](Self::tick) first if you need to evaluate time-based
    /// expiration without invoking another session method.
    pub fn status(&self) -> SessionStatus {
        self.status
    }

    /// Returns the configured session policy.
    pub fn policy(&self) -> SessionPolicy {
        self.policy
    }

    /// Returns a shared reference to the injected clock.
    pub fn clock(&self) -> &C {
        &self.clock
    }

    /// Returns a shared reference to the injected clipboard adapter.
    pub fn clipboard(&self) -> &B {
        &self.clipboard
    }

    /// Unlocks a session from `passphrase` using fail-closed replacement.
    ///
    /// Any previously unlocked session and retained credential are cleared
    /// (and any pending clipboard copy is cleared on a best-effort basis)
    /// before deriving the new session. `passphrase` is zeroized on drop
    /// regardless of whether unlocking succeeds or fails.
    pub fn unlock(&mut self, passphrase: Zeroizing<Vec<u8>>) -> Result<(), AppError> {
        self.lock();
        let session = unlock_session(&passphrase)?;
        drop(passphrase);

        let now = self.clock.now();
        self.session = Some(session);
        self.unlocked_at = Some(now);
        self.last_activity_at = Some(now);
        self.status = SessionStatus::Unlocked;
        Ok(())
    }

    /// Explicitly locks the session, clears the retained credential, and
    /// attempts best-effort cleanup of any pending clipboard copy.
    ///
    /// Clipboard errors never prevent locking or zeroizing in-memory state.
    pub fn lock(&mut self) {
        self.clear_sensitive_state();
        self.status = SessionStatus::Locked;
    }

    /// Evaluates session expiration and scheduled clipboard auto-clear.
    ///
    /// If the session expires due to inactivity or its absolute lifetime cap,
    /// the session PRK and retained credential are cleared, any pending
    /// clipboard copy is cleared on a best-effort basis, and status becomes
    /// [`SessionStatus::Expired`].
    pub fn tick(&mut self) {
        let _ = self.tick_at_now();
    }

    /// Checks expiration and, if the session is active, refreshes the
    /// inactivity timer.
    pub fn record_activity(&mut self) -> Result<(), AppError> {
        let now = self.ensure_active()?;
        self.last_activity_at = Some(now);
        Ok(())
    }

    /// Derives a credential for `request` using `criptykey-core`.
    ///
    /// Checks expiration first, clears any previously retained credential
    /// before derivation, refreshes the inactivity timer on success, and
    /// retains only the newly generated credential. Never copies to clipboard.
    pub fn generate_credential(
        &mut self,
        request: &StatelessRequest,
    ) -> Result<&GeneratedCredential, AppError> {
        let now = self.ensure_active()?;
        self.current_credential = None;

        let context = request.to_credential_context();
        let session = self.session.as_ref().ok_or(AppError::SessionLocked)?;
        let credential = session.generate_credential(&context)?;

        self.last_activity_at = Some(now);
        Ok(self.current_credential.insert(credential))
    }

    /// Checks expiration and returns the currently retained credential, if any.
    pub fn current_credential(&mut self) -> Result<Option<&GeneratedCredential>, AppError> {
        self.ensure_active()?;
        Ok(self.current_credential.as_ref())
    }

    /// Drops and zeroizes the retained credential while keeping the session unlocked.
    pub fn clear_credential(&mut self) {
        self.current_credential = None;
    }

    /// Copies the currently retained credential to the clipboard explicitly.
    ///
    /// Checks expiration, requires an active credential, schedules best-effort
    /// auto-clear according to [`SessionPolicy::clipboard_clear_after`], and
    /// refreshes the inactivity timer on success.
    pub fn copy_current_credential(&mut self) -> Result<(), AppError> {
        let now = self.ensure_active()?;
        let cred = self
            .current_credential
            .as_ref()
            .ok_or(AppError::NoActiveCredential)?;

        self.clipboard.copy(cred.as_str())?;
        self.clipboard_dirty = true;
        self.clipboard_clear_at = self
            .policy
            .clipboard_clear_after
            .and_then(|delay| now.checked_add(delay));
        self.last_activity_at = Some(now);
        Ok(())
    }

    /// Clears the clipboard via the configured adapter and removes any pending
    /// auto-clear schedule.
    pub fn clear_clipboard(&mut self) -> Result<(), AppError> {
        self.clipboard_dirty = false;
        self.clipboard_clear_at = None;
        self.clipboard.clear()
    }

    fn tick_at_now(&mut self) -> Instant {
        let now = self.clock.now();
        if self.is_expired_at(now) {
            self.clear_sensitive_state();
            self.status = SessionStatus::Expired;
        } else if self.clipboard_dirty {
            if let Some(clear_at) = self.clipboard_clear_at {
                if now >= clear_at {
                    let _ = self.clear_clipboard();
                }
            }
        }
        now
    }

    fn ensure_active(&mut self) -> Result<Instant, AppError> {
        let now = self.tick_at_now();
        match self.status {
            SessionStatus::Unlocked => Ok(now),
            SessionStatus::Locked => Err(AppError::SessionLocked),
            SessionStatus::Expired => Err(AppError::SessionExpired),
        }
    }

    fn is_expired_at(&self, now: Instant) -> bool {
        if self.status != SessionStatus::Unlocked {
            return false;
        }
        if let (Some(limit), Some(unlocked_at)) = (self.policy.absolute_timeout, self.unlocked_at) {
            if now.saturating_duration_since(unlocked_at) >= limit {
                return true;
            }
        }
        if let (Some(limit), Some(last_activity)) =
            (self.policy.inactivity_timeout, self.last_activity_at)
        {
            if now.saturating_duration_since(last_activity) >= limit {
                return true;
            }
        }
        false
    }

    fn clear_sensitive_state(&mut self) {
        if let Some(session) = self.session.take() {
            session.lock();
        }
        self.current_credential = None;
        self.unlocked_at = None;
        self.last_activity_at = None;
        self.clear_clipboard_if_pending();
    }

    fn clear_clipboard_if_pending(&mut self) {
        if self.clipboard_dirty {
            let _ = self.clear_clipboard();
        }
    }
}

impl<C: Clock, B: ClipboardPort> fmt::Debug for AppState<C, B> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AppState")
            .field("status", &self.status)
            .field("policy", &self.policy)
            .field("has_session", &self.session.is_some())
            .field("has_credential", &self.current_credential.is_some())
            .field("clipboard_pending", &self.clipboard_dirty)
            .field(
                "clipboard_clear_scheduled",
                &self.clipboard_clear_at.is_some(),
            )
            .finish()
    }
}

impl<C: Clock, B: ClipboardPort> Drop for AppState<C, B> {
    fn drop(&mut self) {
        self.clear_sensitive_state();
        self.status = SessionStatus::Locked;
    }
}
