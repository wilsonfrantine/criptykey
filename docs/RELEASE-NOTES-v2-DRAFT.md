# CriptyKey v2 — Draft Release Notes

> **Status: DRAFT — NOT PUBLISHED.**  
> Do **not** publish these notes as a stable release until all Go/No-Go gates in [RELEASE.md](RELEASE.md) are resolved (including `CRYPTO-SPEC.md` approval, independent security review, online dependency advisory audit, native Windows/macOS validation, signing keys, and workspace version bump from `0.1.0`).

- **Planned Application Version:** `<TBD — e.g., 2.0.0 after version bump>`
- **Current Workspace Version:** `0.1.0`
- **Commit / Tag:** `<TBD>`
- **Cryptographic Protocol Identifiers:** `ck-cred-v1` (draft), `ck-manifest-v1` (draft), manifest schema v1

---

## Highlights

CriptyKey v2 is a complete architectural rebuild focused on **deterministic, offline-first credential generation** without storing passwords or requiring any backend.

- **Stateless Mode (Default):** Generate reproducible, independent credentials from a single master passphrase, service identifier, account identifier, template, and revision — with zero filesystem writes and zero network access.
- **Independent Rust Cryptographic Core (`criptykey-core`):**
  - Argon2id v1.3 (`m = 65,536 KiB`, `t = 3`, `p = 1`, 32-byte output) with protocol-defined fixed 16-byte salt `CriptyKey-v1-KDF`.
  - HKDF-SHA-256 context-key derivation and HMAC-SHA-256 candidate stream with unbiased rejection sampling.
  - UTS #46 Non-Transitional service canonicalization and strict canonical TLV encoding.
  - Immutable draft templates: `ck-template-standard-v1`, `ck-template-alphanumeric-v1`, and `ck-template-numeric-v1`.
- **Headless Application Layer (`criptykey-app`):** Monotonic inactivity/absolute session timeouts (`D-032`), explicit `Locked` vs. `Expired` state distinction (`D-034`), and write-only clipboard contract with 30-second best-effort auto-clear (`D-033`).
- **Optional Managed Rotation (`criptykey-manifest`):**
  - Encrypted metadata-only manifest using `ck-manifest-v1` (fresh 16-byte CSPRNG Argon2id salt and 24-byte CSPRNG XChaCha20-Poly1305 nonce per encryption).
  - Canonical binary TLV plaintext schema v1 with no timestamps (`D-037`, `D-038`).
  - Two-phase rotation lifecycle (pending → confirm/cancel), atomic file replacement with `0600` Unix permissions (`D-042`), and optimistic `SHA-256` conflict detection with explicit per-entry resolution (`D-041`).
- **Desktop Interface (`criptykey-desktop`):**
  - Custom dark Slint UI with zero `std-widgets.slint`.
  - 3-step focused flow (Unlock → Service & Account → Generated Password), optional *Minhas contas* rotation view, conflict resolution screen, and technical details sheet.
  - Immediate UI passphrase buffer zeroization, synchronized 30-second clipboard countdown (`D-035`), and persistent clear-failure banner with **"Limpar agora"** (`D-048`).
- **Distribution & Quality Foundations:**
  - Optimized `[profile.release]` configuration preserving default `panic = "unwind"` for `ZeroizeOnDrop`.
  - CI verification (`.github/workflows/ci.yml`) and draft release packaging workflow (`.github/workflows/release.yml`) producing archives, `BUILD-INFO.txt`, `SHA256SUMS.txt`, and GitHub build provenance attestations.
  - Offline deterministic adversarial/fuzz-style test suites (`criptykey-core/tests/adversarial_fuzz.rs`, `criptykey-manifest/tests/adversarial_fuzz.rs`).

## Protocol Versioning Note

Application versions are independent of cryptographic protocol versions. Updating the CriptyKey application version does **not** alter `ck-cred-v1` or `ck-manifest-v1`. Both protocol identifiers remain **draft** until approved and frozen.

## Supported Platforms

- **Linux (x86_64):** `x86_64-unknown-linux-gnu` (`.tar.gz`) — requires `wl-copy` (Wayland) or `xsel` (X11).
- **Windows (x86_64):** `x86_64-pc-windows-msvc` (`.zip`) — native runtime validation pending.
- **macOS (Apple Silicon):** `aarch64-apple-darwin` (`.tar.gz`) — native runtime validation pending.

## Installation & Verification

See [INSTALL.md](INSTALL.md) for SHA-256 checksum checks, GitHub build provenance attestation (`gh attestation verify`), detached signature verification (once signing keys are published), and source-build instructions.

## Security Status & Known Limitations

An **internal** engineering and security review is recorded in [SECURITY-REVIEW-P7.md](SECURITY-REVIEW-P7.md). It is **not** an independent cryptographic or security audit.

Key documented limitations:

1. No independent security audit completed yet; protocol specs remain **draft**.
2. Live online advisory scanning (`cargo audit` / `rustsec/audit-check@v2`) must be executed in CI before release.
3. Argon2id Windows benchmark (`D-018`, `D-026`) and cross-implementation UTS #46 vectors (`D-028`) remain pending.
4. Native Windows (`windows-sys` clipboard, manifest `hard_link`/`rename`/permissions), Wayland multi-MIME hint, `rfd` portal dialogs, and native screen-reader validation remain pending.
5. Unix clipboard helpers (`wl-copy`/`xsel`) are resolved via `PATH` and run without a wait timeout.
6. Local manifest writes have a narrow TOCTOU window without OS lockfiles; offline rollback cannot be detected without an external monotonic anchor.
7. Memory zeroization is best effort across Rust allocators, OS swap/hibernation, IME caches, and Slint text buffers.
8. Fixed protocol salt (`D-019`) is required for deterministic Stateless derivation and exposes weak master passphrases to shared precomputation.

## Legacy v1

The original CriptyKey v1 implementation is archived in the `legacy/v1` branch (`v1-legacy-archive` tag) and receives no updates or security fixes. See [SUPPORT.md](SUPPORT.md).
