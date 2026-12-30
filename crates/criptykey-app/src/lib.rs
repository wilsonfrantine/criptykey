//! Headless synchronous application layer for CriptyKey v2 (Stateless Mode).

#![forbid(unsafe_code)]
#![deny(missing_debug_implementations)]

pub mod clipboard;
pub mod clock;
pub mod error;
pub mod policy;
pub mod state;

pub use clipboard::{ClipboardPort, InMemoryClipboard};
pub use clock::{Clock, SystemClock};
pub use error::AppError;
pub use policy::{SessionPolicy, DEFAULT_CLIPBOARD_CLEAR_AFTER, DEFAULT_INACTIVITY_TIMEOUT};
pub use state::{AppState, SessionStatus, StatelessRequest};
