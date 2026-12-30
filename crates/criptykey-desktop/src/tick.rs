//! Periodic 1-second timer integration and mandatory clipboard UX notices (`D-035`).

use core::fmt;
use std::time::Duration;

/// Mandatory periodic interval for calling `tick()` even without user input (`D-035`).
pub const TICK_INTERVAL: Duration = Duration::from_secs(1);

/// Explicit user-facing notice explaining unconditional best-effort auto-clear (`D-035`).
pub const AUTO_CLEAR_NOTICE: &str =
    "Por segurança, a área de transferência é limpa automaticamente em 30 segundos — mesmo que você copie outra coisa nesse tempo. Em alguns sistemas, isso pode variar.";

/// Slint-backed repeating 1-second timer driving `DesktopController::tick()`.
///
/// Dropping `TickTimer` stops the underlying repeating timer.
pub struct TickTimer {
    timer: slint::Timer,
}

impl TickTimer {
    /// Starts a repeating [`TICK_INTERVAL`] (1 second) Slint timer that invokes
    /// `on_tick` on the UI event loop even when the user is idle.
    pub fn start(mut on_tick: impl FnMut() + 'static) -> Self {
        let timer = slint::Timer::default();
        timer.start(slint::TimerMode::Repeated, TICK_INTERVAL, move || {
            on_tick();
        });
        Self { timer }
    }

    /// Stops the repeating timer.
    pub fn stop(&self) {
        self.timer.stop();
    }

    /// Returns `true` while the timer is actively scheduled.
    pub fn is_running(&self) -> bool {
        self.timer.running()
    }
}

impl fmt::Debug for TickTimer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TickTimer")
            .field("interval", &TICK_INTERVAL)
            .field("running", &self.timer.running())
            .finish()
    }
}
