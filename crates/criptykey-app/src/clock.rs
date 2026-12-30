//! Injectable monotonic clock abstraction for deterministic session timing.

use std::time::Instant;

/// Monotonic time source used for session timeouts and clipboard auto-clear.
pub trait Clock {
    /// Returns the current monotonic instant.
    fn now(&self) -> Instant;
}

/// Production clock backed by `std::time::Instant::now`.
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> Instant {
        Instant::now()
    }
}

#[cfg(test)]
pub mod test_clock {
    use super::Clock;
    use std::cell::Cell;
    use std::time::{Duration, Instant};

    /// Deterministic test clock whose current instant advances only when asked.
    #[derive(Debug, Clone)]
    pub struct FakeClock {
        now: Cell<Instant>,
    }

    impl FakeClock {
        /// Creates a test clock initialized to `Instant::now()`.
        pub fn new() -> Self {
            Self::with_start(Instant::now())
        }

        /// Creates a test clock initialized to `start`.
        pub fn with_start(start: Instant) -> Self {
            Self {
                now: Cell::new(start),
            }
        }

        /// Advances the clock by `duration`.
        pub fn advance(&self, duration: Duration) {
            self.now.set(self.now.get() + duration);
        }
    }

    impl Default for FakeClock {
        fn default() -> Self {
            Self::new()
        }
    }

    impl Clock for FakeClock {
        fn now(&self) -> Instant {
            self.now.get()
        }
    }

    #[test]
    fn fake_clock_advances_deterministically() {
        let clock = FakeClock::new();
        let t0 = clock.now();
        assert_eq!(clock.now(), t0);

        let step = Duration::from_secs(30);
        clock.advance(step);
        assert_eq!(clock.now(), t0 + step);
    }
}
