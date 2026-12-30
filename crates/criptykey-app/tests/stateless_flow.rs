//! End-to-end offline Stateless Mode flow tests using only the public API.

use std::cell::Cell;
use std::time::{Duration, Instant};

use criptykey_app::{
    AppError, AppState, Clock, InMemoryClipboard, SessionPolicy, SessionStatus, StatelessRequest,
    DEFAULT_CLIPBOARD_CLEAR_AFTER, DEFAULT_INACTIVITY_TIMEOUT,
};
use criptykey_core::unlock_session;
use zeroize::Zeroizing;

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

#[test]
fn offline_stateless_flow_matches_core_determinism() {
    let mut app = AppState::new(
        SessionPolicy::default(),
        TestClock::new(),
        InMemoryClipboard::new(),
    );
    let request = StatelessRequest::new("GitHub.COM", "caf\u{00E9}@example.com");

    // Starts locked.
    assert_eq!(app.status(), SessionStatus::Locked);
    assert_eq!(
        app.generate_credential(&request).unwrap_err(),
        AppError::SessionLocked
    );

    // Unlock with NFC-decomposed passphrase and verify deterministic match with core.
    let nfd_pass = Zeroizing::new("cafe\u{0301}-master-passphrase".as_bytes().to_vec());
    app.unlock(nfd_pass).unwrap();
    assert_eq!(app.status(), SessionStatus::Unlocked);

    let generated = app
        .generate_credential(&request)
        .unwrap()
        .as_str()
        .to_owned();
    let expected = unlock_session("caf\u{00E9}-master-passphrase".as_bytes())
        .unwrap()
        .generate_credential(&request.to_credential_context())
        .unwrap()
        .as_str()
        .to_owned();
    assert_eq!(generated, expected);

    // Generation never touches the clipboard.
    assert_eq!(app.clipboard().copy_count(), 0);
    assert_eq!(app.clipboard().contents(), None);

    // Explicit copy and auto-clear after 30s.
    app.copy_current_credential().unwrap();
    assert_eq!(app.clipboard().contents(), Some(generated.as_str()));

    app.clock()
        .advance(DEFAULT_CLIPBOARD_CLEAR_AFTER - Duration::from_secs(1));
    app.tick();
    assert_eq!(app.clipboard().contents(), Some(generated.as_str()));

    app.clock().advance(Duration::from_secs(1));
    app.tick();
    assert_eq!(app.clipboard().contents(), None);

    // Copy again, then let inactivity expire (5 min).
    app.copy_current_credential().unwrap();
    assert_eq!(app.clipboard().contents(), Some(generated.as_str()));

    app.clock().advance(DEFAULT_INACTIVITY_TIMEOUT);
    app.tick();
    assert_eq!(app.status(), SessionStatus::Expired);
    assert_eq!(app.clipboard().contents(), None);
    assert_eq!(
        app.current_credential().unwrap_err(),
        AppError::SessionExpired
    );

    // Re-unlock reproduces the exact same credential offline.
    app.unlock(Zeroizing::new(
        "caf\u{00E9}-master-passphrase".as_bytes().to_vec(),
    ))
    .unwrap();
    let regenerated = app
        .generate_credential(&request)
        .unwrap()
        .as_str()
        .to_owned();
    assert_eq!(regenerated, generated);

    // Explicit lock clears session and returns to `Locked`.
    app.copy_current_credential().unwrap();
    app.lock();
    assert_eq!(app.status(), SessionStatus::Locked);
    assert_eq!(app.clipboard().contents(), None);
    assert_eq!(
        app.current_credential().unwrap_err(),
        AppError::SessionLocked
    );
}
