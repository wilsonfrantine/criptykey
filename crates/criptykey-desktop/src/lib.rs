//! Desktop application crate for CriptyKey v2 (Slint UI + decoupled controller).
//!
//! All cryptographic operations remain inside `criptykey-core`, Stateless Mode
//! session management inside `criptykey-app`, and optional manifest storage
//! inside `criptykey-manifest`. `criptykey-app` and `criptykey-manifest` stay
//! decoupled from each other and from the UI (`D-045`).

#![deny(missing_debug_implementations)]
#![deny(unsafe_code)]

pub mod clipboard;
pub mod controller;
pub mod error;
pub mod passphrase;
pub mod tick;

pub use clipboard::NativeClipboard;
pub use controller::{
    AppMode, ClipboardAlert, DefaultDesktopController, DesktopController,
};
pub use error::DesktopError;
pub use passphrase::{clear_sensitive_string, take_passphrase_buffer};
pub use tick::{TickTimer, AUTO_CLEAR_NOTICE, TICK_INTERVAL};
