//! Optional native file dialog boundary for Managed Rotation (`D-047`, `P6-3`).
//!
//! Manual file path entry is always the primary control in the UI. This module
//! wraps `rfd` behind a small port so native open/save dialogs work on Windows,
//! macOS, and Linux desktops (via `xdg-desktop-portal` with `zenity` fallback,
//! no `libgtk-3-dev` required) while degrading gracefully in headless or
//! portal-less environments such as minimal Linux/WSL2 setups.

use core::fmt;
use std::path::{Path, PathBuf};

/// Purpose of a requested file dialog.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DialogKind {
    /// Select an existing manifest file to open or compare.
    OpenManifest,
    /// Choose a path for creating a new manifest file.
    CreateManifest,
    /// Choose a destination path for explicit backup export (`D-042`).
    ExportManifest,
}

/// Non-fatal outcome when a native file dialog is unavailable or cancelled.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DialogOutcome<T> {
    /// User selected a path.
    Selected(T),
    /// User dismissed the dialog without choosing a path.
    Cancelled,
    /// No native dialog backend is available in this environment (`D-047`).
    Unavailable(&'static str),
}

/// User-facing notice shown when no native file dialog backend is available.
pub const UNAVAILABLE_NOTICE: &str =
    "Não foi possível abrir o explorador de arquivos neste ambiente. Você pode digitar ou colar o caminho completo do arquivo manualmente.";

/// Abstraction over optional native open/save file dialogs.
pub trait FileDialogPort: fmt::Debug {
    /// Prompts the user to pick a file path for `kind`, optionally starting at
    /// `suggested`.
    fn pick_path(&self, kind: DialogKind, suggested: Option<&Path>) -> DialogOutcome<PathBuf>;
}

/// Native file dialog adapter backed by `rfd` (`D-047`).
///
/// Degrades gracefully to [`DialogOutcome::Unavailable`] on Unix environments
/// without an active D-Bus session bus or `zenity` fallback.
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemFileDialog;

impl SystemFileDialog {
    /// Creates a new [`SystemFileDialog`].
    pub const fn new() -> Self {
        Self
    }
}

fn dialog_title(kind: DialogKind) -> &'static str {
    match kind {
        DialogKind::OpenManifest => "Abrir lista de contas",
        DialogKind::CreateManifest => "Criar nova lista de contas",
        DialogKind::ExportManifest => "Exportar cópia da lista de contas",
    }
}

fn build_file_dialog(kind: DialogKind, suggested: Option<&Path>) -> rfd::FileDialog {
    let mut dialog = rfd::FileDialog::new().set_title(dialog_title(kind));
    if let Some(path) = suggested {
        if path.is_dir() {
            dialog = dialog.set_directory(path);
        } else {
            if let Some(parent) = path.parent() {
                if !parent.as_os_str().is_empty() && parent.is_dir() {
                    dialog = dialog.set_directory(parent);
                }
            }
            if matches!(
                kind,
                DialogKind::CreateManifest | DialogKind::ExportManifest
            ) {
                if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
                    if !name.is_empty() {
                        dialog = dialog.set_file_name(name);
                    }
                }
            }
        }
    }
    dialog
}

#[cfg(any(all(unix, not(target_os = "macos")), test))]
fn has_linux_dialog_backend(has_display: bool, has_dbus: bool, has_zenity: bool) -> bool {
    has_display && (has_dbus || has_zenity)
}

#[cfg(all(unix, not(target_os = "macos")))]
fn linux_dialog_backend_available() -> bool {
    let has_display = std::env::var_os("DISPLAY").is_some_and(|v| !v.is_empty())
        || std::env::var_os("WAYLAND_DISPLAY").is_some_and(|v| !v.is_empty());
    let has_dbus = std::env::var_os("DBUS_SESSION_BUS_ADDRESS").is_some_and(|v| !v.is_empty());
    let has_zenity = std::env::var_os("PATH").is_some_and(|paths| {
        std::env::split_paths(&paths).any(|dir| {
            let candidate = dir.join("zenity");
            candidate.is_file()
        })
    });
    has_linux_dialog_backend(has_display, has_dbus, has_zenity)
}

#[cfg(not(all(unix, not(target_os = "macos"))))]
fn linux_dialog_backend_available() -> bool {
    true
}

impl FileDialogPort for SystemFileDialog {
    fn pick_path(&self, kind: DialogKind, suggested: Option<&Path>) -> DialogOutcome<PathBuf> {
        if !linux_dialog_backend_available() {
            return DialogOutcome::Unavailable(UNAVAILABLE_NOTICE);
        }

        let dialog = build_file_dialog(kind, suggested);
        let picked = match kind {
            DialogKind::OpenManifest => dialog.pick_file(),
            DialogKind::CreateManifest | DialogKind::ExportManifest => dialog.save_file(),
        };

        match picked {
            Some(path) => DialogOutcome::Selected(path),
            None => DialogOutcome::Cancelled,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dialog_titles_are_defined_for_all_kinds() {
        for kind in [
            DialogKind::OpenManifest,
            DialogKind::CreateManifest,
            DialogKind::ExportManifest,
        ] {
            assert!(!dialog_title(kind).is_empty());
        }
    }

    #[test]
    fn unavailable_notice_guides_manual_path_entry() {
        assert!(UNAVAILABLE_NOTICE.contains("explorador de arquivos"));
        assert!(UNAVAILABLE_NOTICE.contains("manualmente"));
    }

    #[test]
    fn linux_dialog_backend_requires_display_and_portal_or_zenity() {
        assert!(!has_linux_dialog_backend(false, false, false));
        assert!(!has_linux_dialog_backend(false, true, true));
        assert!(!has_linux_dialog_backend(true, false, false));
        assert!(has_linux_dialog_backend(true, true, false));
        assert!(has_linux_dialog_backend(true, false, true));
        assert!(has_linux_dialog_backend(true, true, true));
    }

    #[test]
    fn build_file_dialog_accepts_missing_and_existing_suggestions() {
        let _ = build_file_dialog(DialogKind::OpenManifest, None);
        let _ = build_file_dialog(
            DialogKind::CreateManifest,
            Some(Path::new("/nonexistent/dir/contas.ck")),
        );
        let _ = build_file_dialog(
            DialogKind::ExportManifest,
            Some(std::env::temp_dir().as_path()),
        );
    }
}
