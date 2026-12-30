//! Build script for embedding the Windows application icon and version metadata.

fn main() {
    #[cfg(windows)]
    {
        if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
            println!("cargo:rerun-if-changed=assets/criptykey.ico");
            let mut res = winresource::WindowsResource::new();
            res.set_icon("assets/criptykey.ico");
            res.set("ProductName", "CriptyKey");
            res.set(
                "FileDescription",
                "CriptyKey - Deterministic Credential Generator",
            );
            res.set("LegalCopyright", "MIT License");
            res.set("OriginalFilename", "criptykey-desktop.exe");
            res.compile()
                .expect("failed to compile Windows icon and version resources");
        }
    }
}
