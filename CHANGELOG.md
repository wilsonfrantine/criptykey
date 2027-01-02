# Changelog

All notable changes to CriptyKey are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project follows [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [1.1.0] - 2027-01-02

### Added
- Streamlined account-list workflow in `criptykey-desktop`: integrated `Carregar lista` / `Criar lista` pills in Stage 2, saved-account picker and autocomplete, compact account-list pill, and on-demand master-passphrase modal supporting word-based and free-text modes (`D-043`).
- Atomic `create_manifest_with_entry_from_zeroizing` and `*_from_zeroizing` controller helpers to avoid unnecessary temporary buffers during modal confirmation.
- Recommended `.ckmf` file extension for encrypted manifest files (`contas.ckmf` default in save dialogs, `*.ckmf` dialog filter with all-files option when opening, and automatic `.ckmf` suffix on manual create/export paths without an extension while continuing to open extensionless files).
- Practical "How it works" guide and FAQ in `README.md` and `site/index.html`, plus updated Layer 1 humanization guidelines in `docs/UX-PHILOSOPHY.md`.

### Changed
- Humanized password revision labels in Layer 1 UI copy (`1ª senha`, `2ª senha`, `Troca em andamento`), reserving numeric indices for **Ajustes** and Layer 2 details.
- Updated desktop UI version copy and workspace application version to `1.1.0` (cryptographic protocol identifiers `ck-cred-v1` and `ck-manifest-v1` remain unchanged).

### Fixed
- Tightened Linux native file dialog availability check in `criptykey-desktop/src/dialog.rs` to require `DISPLAY` or `WAYLAND_DISPLAY` in addition to `DBUS_SESSION_BUS_ADDRESS` or `zenity` (improving fallback behavior on headless/WSL environments).

## [1.0.0] - 2026-12-30

### Added
- CriptyKey foundation (Rust workspace with `criptykey-core`, `criptykey-app`, `criptykey-manifest`, and `criptykey-desktop`).
- Product definition, architecture documentation, threat model, cryptographic specification requirements, development roadmap, architectural decision log, security policy, contribution guidelines, testing strategy, and release process.
- Phase 3 (`criptykey-core`): Argon2id v1.3, HKDF-SHA-256, HMAC-SHA-256 candidate stream, UTS #46 canonicalization, canonical TLV framing, immutable templates (`ck-template-standard-v1`, `ck-template-alphanumeric-v1`, `ck-template-numeric-v1`), `ck-manifest-v1` envelope encryption/authentication, and test vectors in `specs/test-vectors/`.
- Phase 4 (`criptykey-app`): headless synchronous Stateless Mode application layer, monotonic inactivity/absolute timeouts (`D-032`), write-only `ClipboardPort` with unconditional best-effort 30-second auto-clear (`D-033`), and `Locked` vs. `Expired` distinction (`D-034`).
- Phase 5 (`criptykey-manifest`): canonical binary TLV plaintext schema v1 (no timestamps, `D-037`/`D-038`), atomic writes with `0600` Unix permissions and no automatic `.bak` (`D-042`), two-phase rotation state machine (`D-039`/`D-040`/`D-044`), and optimistic `SHA-256` conflict detection with explicit per-entry resolution (`D-041`).
- Phase 6 (`criptykey-desktop`): Slint desktop UI with custom dark design system (zero `std-widgets.slint`), 3-step password generation flow, optional *Minhas contas* rotation view, conflict resolution UI, 1-second periodic `tick()` timer (`D-035`), write-only `NativeClipboard` (`D-046`), persistent clear-failure banner with **"Limpar agora"** (`D-048`), and humanized Portuguese error/UX copy.
- Word-based master passphrase input with opaque per-word pills in `criptykey-desktop` to reduce visual/shoulder-surfing exposure and improve typing feedback.
- Phase 7 (Security and Quality): internal security review and known limitations (`docs/SECURITY-REVIEW-P7.md`), CI workflow (`.github/workflows/ci.yml`), deterministic adversarial/fuzz-style test suites for `criptykey-core` and `criptykey-manifest`, and workspace formatting/clippy cleanup.
- Phase 8 (Distribution): `[profile.release]` in `Cargo.toml` (preserving default `panic = "unwind"` for `ZeroizeOnDrop`), cross-platform release workflow (`.github/workflows/release.yml` with `BUILD-INFO.txt`, sorted `SHA256SUMS.txt`, and GitHub build provenance attestations), installation/verification guide (`docs/INSTALL.md`), support policy (`docs/SUPPORT.md`), release notes (`docs/RELEASE-NOTES-v1.0.0.md`), static download site (`site/`), and Go/No-Go release gates in `docs/RELEASE.md`.
- Windows desktop polish: `windows_subsystem = "windows"` in release builds (prevents opening a background console window), embedded multi-size application icon (`crates/criptykey-desktop/assets/criptykey.ico`), runtime window icon (`criptykey-icon.png`), version metadata via `winresource` (`build.rs`), and per-user Windows `.msi` installer (`wix/criptykey.wxs` with `WixUI_InstallDir` wizard and `wix/LICENSE.rtf`, built with pinned WiX Toolset v5 `5.0.2` in `.github/workflows/release.yml`, alongside the portable `.zip`).
- Native file dialogs in `criptykey-desktop` via `rfd` `0.18` (`xdg-portal` on Linux, native dialogs on Windows/macOS), retaining graceful fallback to manual path entry when no D-Bus session bus or `zenity` is available (`D-047`).

### Changed
- Established a new development direction focused on deterministic credential generation.
- Set workspace application version to `1.0.0` for the first public release line (independent of cryptographic protocol identifiers `ck-cred-v1` and `ck-manifest-v1`).
- Updated `CRYPTO-SPEC.md`, `MANIFEST-SPEC.md`, and `PROTOCOL-VERSIONING.md` to maintainer-approved status for `1.0.0` (with explicit disclosure that no independent third-party audit has been performed, and Windows benchmark / cross-implementation UTS #46 vectors are deferred).
- Updated desktop UI version copy from `"Versão preliminar"` to `"Versão 1.0.0"` and updated Layer 2 protocol status text accordingly.
- Updated MIT copyright holder in `LICENSE`.

### Security
- Defined initial security objectives and threat boundaries.
- Recorded the draft credential and manifest protocol identifiers, canonicalization rules, Argon2id profiles, HKDF/HMAC derivation, initial template catalogue, and manifest envelope field sequence.
- Documented the fixed-salt trade-off for deterministic credential derivation and offline-guessing risks for encrypted manifests.
- Recorded remaining IDNA, field-tag, serialization, benchmark, test-vector, and independent-review gates before implementation.
- Pre-allocated `MAX_PASSPHRASE_BYTES` and enforced per-character NFC expansion bounds in `canonicalize_passphrase` to avoid unzeroized heap reallocation during NFC expansion.
- Hardened Windows clipboard failure cleanup in `criptykey-desktop` to guard against empty `GlobalAlloc` and use `.zeroize()` prior to `GlobalFree`.

## [Legacy] — Archived

The original CriptyKey implementation is preserved in the `legacy/v1` branch.

See the `v1-legacy-archive` Git tag for the archived version. The original release version is not asserted here.

No further maintenance is currently planned for v1.

---

Future releases will document changes under their respective version numbers and release dates.
