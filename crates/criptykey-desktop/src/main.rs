//! Binary entry point for the CriptyKey Slint desktop application.

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

fn main() -> Result<(), slint::PlatformError> {
    criptykey_desktop::ui::run_desktop()
}
