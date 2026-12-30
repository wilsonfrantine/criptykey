//! Stateless Mode application state and session lifecycle management.

use core::fmt;
use std::time::{Duration, Instant};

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

    /// Returns the remaining duration before the scheduled clipboard auto-clear
    /// fires, or `None` when no auto-clear is pending.
    pub fn clipboard_clear_remaining(&self) -> Option<Duration> {
        if !self.clipboard_dirty {
            return None;
        }
        let clear_at = self.clipboard_clear_at?;
        let now = self.clock.now();
        Some(clear_at.saturating_duration_since(now))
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

#[cfg(test)]
mod tests {
    use super::{AppState, SessionStatus, StatelessRequest};
    use crate::clipboard::{ClipboardPort, InMemoryClipboard};
    use crate::clock::test_clock::FakeClock;
    use crate::error::AppError;
    use crate::policy::{SessionPolicy, DEFAULT_CLIPBOARD_CLEAR_AFTER, DEFAULT_INACTIVITY_TIMEOUT};
    use criptykey_core::{
        unlock_session, CredentialContext, CryptoError, CREDENTIAL_PROTOCOL_V1,
        TEMPLATE_ALPHANUMERIC_V1, TEMPLATE_STANDARD_V1,
    };
    use std::cell::RefCell;
    use std::rc::Rc;
    use std::time::Duration;
    use zeroize::Zeroizing;

    fn pass(bytes: &[u8]) -> Zeroizing<Vec<u8>> {
        Zeroizing::new(bytes.to_vec())
    }

    fn new_app(policy: SessionPolicy) -> AppState<FakeClock, InMemoryClipboard> {
        AppState::new(policy, FakeClock::new(), InMemoryClipboard::new())
    }

    #[derive(Debug, Default)]
    struct SpyState {
        copies: Vec<Zeroizing<String>>,
        clear_calls: usize,
        fail_clear: Option<&'static str>,
    }

    #[derive(Debug, Clone)]
    struct SpyClipboard(Rc<RefCell<SpyState>>);

    impl ClipboardPort for SpyClipboard {
        fn copy(&mut self, text: &str) -> Result<(), AppError> {
            self.0
                .borrow_mut()
                .copies
                .push(Zeroizing::new(text.to_owned()));
            Ok(())
        }

        fn clear(&mut self) -> Result<(), AppError> {
            let mut state = self.0.borrow_mut();
            state.clear_calls += 1;
            if let Some(msg) = state.fail_clear {
                return Err(AppError::ClipboardFailure(msg));
            }
            state.copies.clear();
            Ok(())
        }
    }

    #[test]
    fn stateless_request_defaults_and_conversions() {
        let req = StatelessRequest::new("GitHub.COM", "Alice");
        assert_eq!(req.service, "GitHub.COM");
        assert_eq!(req.account, "Alice");
        assert_eq!(req.revision, 0);
        assert_eq!(req.template, TEMPLATE_STANDARD_V1);
        assert_eq!(req.protocol_version, CREDENTIAL_PROTOCOL_V1);

        let default_req = StatelessRequest::default();
        assert_eq!(default_req.service, "");
        assert_eq!(default_req.account, "");
        assert_eq!(default_req.revision, 0);
        assert_eq!(default_req.template, TEMPLATE_STANDARD_V1);
        assert_eq!(default_req.protocol_version, CREDENTIAL_PROTOCOL_V1);

        let expected = CredentialContext {
            service: "GitHub.COM".to_owned(),
            account: "Alice".to_owned(),
            revision: 0,
            template: TEMPLATE_STANDARD_V1.to_owned(),
            protocol_version: CREDENTIAL_PROTOCOL_V1.to_owned(),
        };
        assert_eq!(req.to_credential_context(), expected);
        assert_eq!(CredentialContext::from(&req), expected);
        assert_eq!(CredentialContext::from(req), expected);
    }

    #[test]
    fn initial_state_is_locked_and_rejects_operations() {
        let mut app = new_app(SessionPolicy::default());
        let req = StatelessRequest::new("example.com", "alice");

        assert_eq!(app.status(), SessionStatus::Locked);
        assert_eq!(app.record_activity(), Err(AppError::SessionLocked));
        assert_eq!(
            app.generate_credential(&req).unwrap_err(),
            AppError::SessionLocked
        );
        assert_eq!(
            app.current_credential().unwrap_err(),
            AppError::SessionLocked
        );
        assert_eq!(app.copy_current_credential(), Err(AppError::SessionLocked));
        assert_eq!(app.clipboard().copy_count(), 0);
    }

    #[test]
    fn unlock_valid_invalid_and_debug_redaction() {
        let mut app = new_app(SessionPolicy::default());

        let err = app.unlock(pass(b"")).unwrap_err();
        assert_eq!(
            err,
            AppError::Crypto(CryptoError::InvalidInput("empty master passphrase"))
        );
        assert_eq!(app.status(), SessionStatus::Locked);

        let secret_pass = b"correct-horse-battery-staple";
        app.unlock(pass(secret_pass)).unwrap();
        assert_eq!(app.status(), SessionStatus::Unlocked);

        let req = StatelessRequest::new("example.com", "user@example.com");
        let cred_value = app.generate_credential(&req).unwrap().as_str().to_owned();
        app.copy_current_credential().unwrap();

        let state_debug = format!("{app:?}");
        assert!(!state_debug.contains("correct-horse-battery-staple"));
        assert!(!state_debug.contains(&cred_value));
        assert!(state_debug.contains("has_session: true"));
        assert!(state_debug.contains("has_credential: true"));
        assert!(state_debug.contains("clipboard_pending: true"));

        let err_debug = format!("{err:?}");
        assert!(!err_debug.contains("correct-horse-battery-staple"));
        assert!(!err_debug.contains(&cred_value));
    }

    #[test]
    fn unlock_is_fail_closed_when_already_unlocked() {
        let mut app = new_app(SessionPolicy::default());
        let req = StatelessRequest::new("example.com", "alice");

        app.unlock(pass(b"first-passphrase")).unwrap();
        let cred_a = app.generate_credential(&req).unwrap().as_str().to_owned();
        app.copy_current_credential().unwrap();
        assert_eq!(app.clipboard().contents(), Some(cred_a.as_str()));

        // Failed re-unlock must clear the previous session, credential, and clipboard.
        assert_eq!(
            app.unlock(pass(b"")).unwrap_err(),
            AppError::Crypto(CryptoError::InvalidInput("empty master passphrase"))
        );
        assert_eq!(app.status(), SessionStatus::Locked);
        assert_eq!(app.clipboard().contents(), None);
        assert_eq!(
            app.current_credential().unwrap_err(),
            AppError::SessionLocked
        );

        // Unlock with A again, then replace successfully with B.
        app.unlock(pass(b"first-passphrase")).unwrap();
        let _ = app.generate_credential(&req).unwrap();
        app.copy_current_credential().unwrap();

        app.unlock(pass(b"second-passphrase")).unwrap();
        assert_eq!(app.status(), SessionStatus::Unlocked);
        assert!(app.current_credential().unwrap().is_none());
        assert_eq!(app.clipboard().contents(), None);

        let cred_b = app.generate_credential(&req).unwrap().as_str().to_owned();
        assert_ne!(cred_a, cred_b);

        let direct_b = unlock_session(b"second-passphrase")
            .unwrap()
            .generate_credential(&req.to_credential_context())
            .unwrap();
        assert_eq!(cred_b, direct_b.as_str());
    }

    #[test]
    fn inactivity_timeout_transitions_to_expired_and_clears_state() {
        let mut app = new_app(SessionPolicy::default());
        let req = StatelessRequest::new("example.com", "alice");

        app.unlock(pass(b"session-passphrase")).unwrap();
        let _ = app.generate_credential(&req).unwrap();
        app.copy_current_credential().unwrap();

        app.clock()
            .advance(DEFAULT_INACTIVITY_TIMEOUT - Duration::from_secs(1));
        app.tick();
        assert_eq!(app.status(), SessionStatus::Unlocked);
        assert!(app.current_credential().unwrap().is_some());
        // Clipboard auto-clear should have fired after 30s already.
        assert_eq!(app.clipboard().contents(), None);

        // Copy again right before expiration to verify expiration also clears pending clipboard.
        app.copy_current_credential().unwrap();
        assert!(app.clipboard().contents().is_some());

        // `copy_current_credential` renewed inactivity, so advance full timeout.
        app.clock().advance(DEFAULT_INACTIVITY_TIMEOUT);
        app.tick();
        assert_eq!(app.status(), SessionStatus::Expired);
        assert_eq!(app.clipboard().contents(), None);

        assert_eq!(app.record_activity(), Err(AppError::SessionExpired));
        assert_eq!(
            app.current_credential().unwrap_err(),
            AppError::SessionExpired
        );
        assert_eq!(
            app.generate_credential(&req).unwrap_err(),
            AppError::SessionExpired
        );
        assert_eq!(app.copy_current_credential(), Err(AppError::SessionExpired));
    }

    #[test]
    fn activity_is_renewed_by_record_generate_and_copy() {
        let mut app = new_app(SessionPolicy::default());
        let req = StatelessRequest::new("example.com", "alice");
        let step = Duration::from_secs(250);

        app.unlock(pass(b"activity-passphrase")).unwrap();

        app.clock().advance(step);
        app.record_activity().unwrap();

        app.clock().advance(step);
        let _ = app.generate_credential(&req).unwrap();

        app.clock().advance(step);
        app.copy_current_credential().unwrap();

        // Total elapsed is 750s, but last activity was just now.
        app.clock()
            .advance(DEFAULT_INACTIVITY_TIMEOUT - Duration::from_secs(1));
        app.tick();
        assert_eq!(app.status(), SessionStatus::Unlocked);

        app.clock().advance(Duration::from_secs(1));
        app.tick();
        assert_eq!(app.status(), SessionStatus::Expired);
    }

    #[test]
    fn absolute_timeout_expires_even_with_continuous_activity() {
        let policy = SessionPolicy {
            inactivity_timeout: Some(DEFAULT_INACTIVITY_TIMEOUT),
            absolute_timeout: Some(Duration::from_secs(600)),
            clipboard_clear_after: Some(DEFAULT_CLIPBOARD_CLEAR_AFTER),
        };
        let mut app = new_app(policy);
        let req = StatelessRequest::new("example.com", "alice");

        app.unlock(pass(b"absolute-passphrase")).unwrap();

        app.clock().advance(Duration::from_secs(200));
        app.record_activity().unwrap();
        assert_eq!(app.status(), SessionStatus::Unlocked);

        app.clock().advance(Duration::from_secs(200));
        let _ = app.generate_credential(&req).unwrap();
        assert_eq!(app.status(), SessionStatus::Unlocked);

        app.clock().advance(Duration::from_secs(199));
        app.record_activity().unwrap();
        assert_eq!(app.status(), SessionStatus::Unlocked);

        app.clock().advance(Duration::from_secs(1));
        assert_eq!(app.record_activity(), Err(AppError::SessionExpired));
        assert_eq!(app.status(), SessionStatus::Expired);
    }

    #[test]
    fn credential_retention_and_clearing_rules() {
        let mut app = new_app(SessionPolicy::default());
        app.unlock(pass(b"retention-passphrase")).unwrap();

        let req_std = StatelessRequest::new("example.com", "alice");
        let cred_std = app
            .generate_credential(&req_std)
            .unwrap()
            .as_str()
            .to_owned();
        assert_eq!(
            app.current_credential().unwrap().map(|c| c.as_str()),
            Some(cred_std.as_str())
        );

        // Generating a new credential replaces the previous one.
        let mut req_alnum = StatelessRequest::new("example.com", "alice");
        req_alnum.template = TEMPLATE_ALPHANUMERIC_V1.to_owned();
        let cred_alnum = app
            .generate_credential(&req_alnum)
            .unwrap()
            .as_str()
            .to_owned();
        assert_ne!(cred_std, cred_alnum);
        assert_eq!(
            app.current_credential().unwrap().map(|c| c.as_str()),
            Some(cred_alnum.as_str())
        );

        // Failing generation still clears the previously retained credential.
        let mut bad_req = StatelessRequest::new("example.com", "alice");
        bad_req.template = "unknown-template".to_owned();
        assert_eq!(
            app.generate_credential(&bad_req).unwrap_err(),
            AppError::Crypto(CryptoError::UnsupportedTemplate)
        );
        assert!(app.current_credential().unwrap().is_none());

        // `clear_credential()` clears only the credential, leaving session unlocked.
        let _ = app.generate_credential(&req_std).unwrap();
        app.clear_credential();
        assert_eq!(app.status(), SessionStatus::Unlocked);
        assert!(app.current_credential().unwrap().is_none());

        // `lock()` clears the credential and transitions to `Locked`.
        let _ = app.generate_credential(&req_std).unwrap();
        app.lock();
        assert_eq!(app.status(), SessionStatus::Locked);
        assert_eq!(
            app.current_credential().unwrap_err(),
            AppError::SessionLocked
        );
    }

    #[test]
    fn delegates_core_errors_accurately() {
        let mut app = new_app(SessionPolicy::default());
        app.unlock(pass(b"error-delegation-passphrase")).unwrap();

        let mut bad_proto = StatelessRequest::new("example.com", "alice");
        bad_proto.protocol_version = "ck-cred-v2".to_owned();
        assert_eq!(
            app.generate_credential(&bad_proto).unwrap_err(),
            AppError::Crypto(CryptoError::UnsupportedProtocolVersion)
        );

        let mut bad_tpl = StatelessRequest::new("example.com", "alice");
        bad_tpl.template = "custom".to_owned();
        assert_eq!(
            app.generate_credential(&bad_tpl).unwrap_err(),
            AppError::Crypto(CryptoError::UnsupportedTemplate)
        );

        let empty_svc = StatelessRequest::new("", "alice");
        assert!(matches!(
            app.generate_credential(&empty_svc).unwrap_err(),
            AppError::Crypto(CryptoError::InvalidInput(_))
        ));
    }

    #[test]
    fn clipboard_explicit_copy_auto_clear_manual_clear_and_failures() {
        let mut app = new_app(SessionPolicy::default());
        let req = StatelessRequest::new("example.com", "alice");
        app.unlock(pass(b"clipboard-passphrase")).unwrap();

        // Copying without an active credential returns `NoActiveCredential`.
        assert_eq!(
            app.copy_current_credential(),
            Err(AppError::NoActiveCredential)
        );

        // Generating never copies implicitly.
        let cred = app.generate_credential(&req).unwrap().as_str().to_owned();
        assert_eq!(app.clipboard().copy_count(), 0);
        assert_eq!(app.clipboard().contents(), None);

        // Explicit copy stores credential and auto-clears at exactly 30s.
        assert_eq!(app.clipboard_clear_remaining(), None);
        app.copy_current_credential().unwrap();
        assert_eq!(app.clipboard().contents(), Some(cred.as_str()));
        assert_eq!(app.clipboard().copy_count(), 1);
        assert_eq!(
            app.clipboard_clear_remaining(),
            Some(DEFAULT_CLIPBOARD_CLEAR_AFTER)
        );

        app.clock()
            .advance(DEFAULT_CLIPBOARD_CLEAR_AFTER - Duration::from_secs(1));
        assert_eq!(
            app.clipboard_clear_remaining(),
            Some(Duration::from_secs(1))
        );
        app.tick();
        assert_eq!(app.clipboard().contents(), Some(cred.as_str()));
        assert_eq!(app.clipboard().clear_count(), 0);

        app.clock().advance(Duration::from_secs(1));
        assert_eq!(app.clipboard_clear_remaining(), Some(Duration::ZERO));
        app.tick();
        assert_eq!(app.clipboard().contents(), None);
        assert_eq!(app.clipboard().clear_count(), 1);
        assert_eq!(app.clipboard_clear_remaining(), None);

        // Manual `clear_clipboard()` clears immediately and cancels the scheduled auto-clear.
        app.copy_current_credential().unwrap();
        assert!(app.clipboard_clear_remaining().is_some());
        app.clear_clipboard().unwrap();
        assert_eq!(app.clipboard_clear_remaining(), None);
        assert_eq!(app.clipboard().contents(), None);
        assert_eq!(app.clipboard().clear_count(), 2);

        app.clock().advance(DEFAULT_CLIPBOARD_CLEAR_AFTER);
        app.tick();
        assert_eq!(app.clipboard().clear_count(), 2);
    }

    #[test]
    fn clipboard_copy_failure_does_not_schedule_clear() {
        let mut clipboard = InMemoryClipboard::new();
        clipboard.set_fail_copy(Some("blocked"));
        let mut app = AppState::new(SessionPolicy::default(), FakeClock::new(), clipboard);
        let req = StatelessRequest::new("example.com", "alice");

        app.unlock(pass(b"copy-fail-passphrase")).unwrap();
        let _ = app.generate_credential(&req).unwrap();

        assert_eq!(
            app.copy_current_credential(),
            Err(AppError::ClipboardFailure("blocked"))
        );
        app.clock().advance(DEFAULT_CLIPBOARD_CLEAR_AFTER);
        app.tick();
        assert_eq!(app.clipboard().clear_count(), 0);
    }

    #[test]
    fn clipboard_clear_failure_does_not_block_lock_or_expiration() {
        let mut clipboard = InMemoryClipboard::new();
        clipboard.set_fail_clear(Some("clear denied"));
        let mut app = AppState::new(SessionPolicy::default(), FakeClock::new(), clipboard);
        let req = StatelessRequest::new("example.com", "alice");

        // Failure during `lock()` must still lock and clear in-memory state.
        app.unlock(pass(b"resilience-passphrase")).unwrap();
        let _ = app.generate_credential(&req).unwrap();
        app.copy_current_credential().unwrap();
        app.lock();
        assert_eq!(app.status(), SessionStatus::Locked);
        assert_eq!(app.clipboard().clear_count(), 1);
        assert_eq!(
            app.current_credential().unwrap_err(),
            AppError::SessionLocked
        );

        // Failure during expiration must still expire and clear in-memory state.
        app.unlock(pass(b"resilience-passphrase")).unwrap();
        let _ = app.generate_credential(&req).unwrap();
        app.copy_current_credential().unwrap();
        app.clock().advance(DEFAULT_INACTIVITY_TIMEOUT);
        app.tick();
        assert_eq!(app.status(), SessionStatus::Expired);
        assert_eq!(app.clipboard().clear_count(), 2);
        assert_eq!(
            app.current_credential().unwrap_err(),
            AppError::SessionExpired
        );

        // Explicit `clear_clipboard()` surfaces the error and clears pending schedule.
        assert_eq!(
            app.clear_clipboard(),
            Err(AppError::ClipboardFailure("clear denied"))
        );
    }

    #[test]
    fn clipboard_without_auto_clear_still_clears_on_lock_and_drop() {
        let spy_state = Rc::new(RefCell::new(SpyState::default()));
        let policy = SessionPolicy {
            inactivity_timeout: Some(DEFAULT_INACTIVITY_TIMEOUT),
            absolute_timeout: None,
            clipboard_clear_after: None,
        };
        let req = StatelessRequest::new("example.com", "alice");

        let mut app = AppState::new(policy, FakeClock::new(), SpyClipboard(spy_state.clone()));
        app.unlock(pass(b"drop-passphrase")).unwrap();
        let _ = app.generate_credential(&req).unwrap();
        app.copy_current_credential().unwrap();

        // Auto-clear disabled: advancing past 30s does not clear.
        app.clock().advance(Duration::from_secs(60));
        app.tick();
        assert_eq!(spy_state.borrow().clear_calls, 0);

        // `lock()` still performs best-effort clear because clipboard is dirty.
        app.lock();
        assert_eq!(spy_state.borrow().clear_calls, 1);

        // Dropping while clipboard is dirty invokes best-effort clear.
        app.unlock(pass(b"drop-passphrase")).unwrap();
        let _ = app.generate_credential(&req).unwrap();
        app.copy_current_credential().unwrap();
        drop(app);
        assert_eq!(spy_state.borrow().clear_calls, 2);
    }

    #[test]
    fn drop_does_not_clear_clipboard_when_nothing_was_copied() {
        let spy_state = Rc::new(RefCell::new(SpyState::default()));
        {
            let mut app = AppState::new(
                SessionPolicy::default(),
                FakeClock::new(),
                SpyClipboard(spy_state.clone()),
            );
            app.unlock(pass(b"no-copy-passphrase")).unwrap();
            let req = StatelessRequest::new("example.com", "alice");
            let _ = app.generate_credential(&req).unwrap();
        }
        assert_eq!(spy_state.borrow().clear_calls, 0);
    }

    #[test]
    fn zero_clipboard_clear_delay_clears_on_next_tick() {
        let policy = SessionPolicy {
            clipboard_clear_after: Some(Duration::ZERO),
            ..SessionPolicy::default()
        };
        let mut app = new_app(policy);
        let req = StatelessRequest::new("example.com", "alice");
        app.unlock(pass(b"zero-delay-passphrase")).unwrap();
        let _ = app.generate_credential(&req).unwrap();
        app.copy_current_credential().unwrap();
        assert!(app.clipboard().contents().is_some());

        app.tick();
        assert_eq!(app.clipboard().contents(), None);
        assert_eq!(app.clipboard().clear_count(), 1);
    }
}
