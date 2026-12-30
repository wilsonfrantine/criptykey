//! Binary entry point for the CriptyKey v2 Slint desktop application.

fn main() -> Result<(), slint::PlatformError> {
    criptykey_desktop::ui::run_desktop()
}
