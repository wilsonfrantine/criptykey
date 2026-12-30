# Changelog

All notable changes to CriptyKey are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project follows [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added
- CriptyKey v2 foundation.
- Product definition and design principles.
- Architecture documentation.
- Threat model.
- Cryptographic specification requirements.
- Development roadmap.
- Architectural decision log.
- Security policy.
- Contribution guidelines.
- Testing strategy.
- Release process.
- Phase 3 (`criptykey-core`): Argon2id v1.3, HKDF-SHA-256, HMAC-SHA-256 candidate stream, UTS #46 canonicalization, canonical TLV framing, immutable templates (`ck-template-standard-v1`, `ck-template-alphanumeric-v1`, `ck-template-numeric-v1`), `ck-manifest-v1` envelope encryption/authentication, and draft test vectors in `specs/test-vectors/`.
- Phase 4 (`criptykey-app`): headless synchronous Stateless Mode application layer, monotonic inactivity/absolute timeouts (`D-032`), write-only `ClipboardPort` with unconditional best-effort 30-second auto-clear (`D-033`), and `Locked` vs. `Expired` distinction (`D-034`).
- Phase 5 (`criptykey-manifest`): canonical binary TLV plaintext schema v1 (no timestamps, `D-037`/`D-038`), atomic writes with `0600` Unix permissions and no automatic `.bak` (`D-042`), two-phase rotation state machine (`D-039`/`D-040`/`D-044`), and optimistic `SHA-256` conflict detection with explicit per-entry resolution (`D-041`).
- Phase 6 (`criptykey-desktop`): Slint desktop UI with custom dark design system (zero `std-widgets.slint`), 3-step password generation flow, optional *Minhas contas* rotation view, conflict resolution UI, 1-second periodic `tick()` timer (`D-035`), write-only `NativeClipboard` (`D-046`), persistent clear-failure banner with **"Limpar agora"** (`D-048`), and humanized Portuguese error/UX copy.
- Phase 7 (Security and Quality): internal security review and known limitations (`docs/SECURITY-REVIEW-P7.md`), CI workflow (`.github/workflows/ci.yml`), deterministic adversarial/fuzz-style test suites for `criptykey-core` and `criptykey-manifest`, and workspace formatting/clippy cleanup.
- Phase 8 (Distribution preparation): `[profile.release]` in `Cargo.toml` (preserving default `panic = "unwind"` for `ZeroizeOnDrop`), cross-platform draft release workflow (`.github/workflows/release.yml` with `BUILD-INFO.txt`, sorted `SHA256SUMS.txt`, and GitHub build provenance attestations), installation/verification guide (`docs/INSTALL.md`), support policy (`docs/SUPPORT.md`), draft release notes (`docs/RELEASE-NOTES-v1.0.0-DRAFT.md`), and Go/No-Go release gates in `docs/RELEASE.md`.
- Windows desktop polish: `windows_subsystem = "windows"` in release builds (prevents opening a background console window), embedded multi-size application icon (`crates/criptykey-desktop/assets/criptykey.ico`) and version metadata via `winresource` (`build.rs`), and per-user Windows `.msi` installer (`wix/criptykey.wxs` built with pinned WiX Toolset v5 `5.0.2` in `.github/workflows/release.yml`, alongside the portable `.zip`).
- Native file dialogs in `criptykey-desktop` via `rfd` `0.18` (`xdg-portal` on Linux, native dialogs on Windows/macOS), retaining graceful fallback to manual path entry when no D-Bus session bus or `zenity` is available (`D-047`).

### Changed
- Bumped workspace application version from `0.1.0` to `1.0.0` for the first public release line (independent of cryptographic protocol identifiers `ck-cred-v1` and `ck-manifest-v1`).
- Updated `CRYPTO-SPEC.md`, `MANIFEST-SPEC.md`, and `PROTOCOL-VERSIONING.md` to maintainer-approved status for `1.0.0` (with explicit disclosure that no independent third-party audit has been performed, and Windows benchmark / cross-implementation UTS #46 vectors are deferred).
- Updated desktop UI version copy from `"Versão preliminar"` to `"Versão 1.0.0"` and updated Layer 2 protocol status text accordingly.

### Changed
- Established a new development direction focused on deterministic credential generation.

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
