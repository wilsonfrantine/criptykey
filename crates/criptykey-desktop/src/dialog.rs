//! Optional native file dialog boundary for Managed Rotation (`D-047`, `P6-3`).
//!
//! Manual file path entry is always the primary control in the UI. This module
//! defines a small port so native file dialogs (`rfd` with `xdg-portal` on
//! Linux when enabled and available) can be invoked opportunistically without
//! breaking headless, WSL2, or offline builds.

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

/// Abstraction over optional native open/save file dialogs.
pub trait FileDialogPort: fmt::Debug {
    /// Prompts the user to pick a file path for `kind`, optionally starting at
    /// `suggested`.
    fn pick_path(&self, kind: DialogKind, suggested: Option<&Path>) -> DialogOutcome<PathBuf>;
}

/// Default dialog adapter that degrades gracefully to manual path entry when
/// no native dialog backend (`rfd`/portal) is compiled or available (`D-047`).
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemFileDialog;

impl SystemFileDialog {
    /// Creates a new [`SystemFileDialog`].
    pub const fn new() -> Self {
        Self
    }
}

impl FileDialogPort for SystemFileDialog {
    fn pick_path(&self, _kind: DialogKind, _suggested: Option<&Path>) -> DialogOutcome<PathBuf> {
        DialogOutcome::Unavailable(
            "Diálogo nativo indisponível neste ambiente — informe o caminho manualmente.",
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn system_file_dialog_reports_unavailable_non_fatally() {
        let dialog = SystemFileDialog::new();
        for kind in [
            DialogKind::OpenManifest,
            DialogKind::CreateManifest,
            DialogKind::ExportManifest,
        ] {
            let outcome = dialog.pick_path(kind, None);
            assert!(matches!(outcome, DialogOutcome::Unavailable(_)));
        }
    }
}
