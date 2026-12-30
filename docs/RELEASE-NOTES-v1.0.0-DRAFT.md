# CriptyKey `1.0.0` — Draft Release Notes

> **Status: DRAFT — NOT PUBLISHED.**  
> Finalize once GitHub Actions builds (Linux/Windows/macOS + `rustsec/audit-check@v2`) are green and the Windows release artifact has been tested.

- **Planned Application Version:** `1.0.0` (expect iterative `1.0.x` / `1.1.x` fixes as real-world issues are reported)
- **Commit / Tag:** `<TBD>`
- **Cryptographic Protocol Identifiers:** `ck-cred-v1`, `ck-manifest-v1`, manifest schema v1 (maintainer-approved for `1.0.0`; no independent third-party audit)

---

## Highlights

CriptyKey `1.0.0` is the first public release of the Rust rebuild focused on **deterministic, offline-first credential generation** without storing passwords or requiring any backend.

- **Stateless Mode (Default):** Generate reproducible, independent credentials from a single master passphrase, service identifier, account identifier, template, and revision — with zero filesystem writes and zero network access.
- **Independent Rust Cryptographic Core (`criptykey-core`):**
  - Argon2id v1.3 (`m = 65,536 KiB`, `t = 3`, `p = 1`, 32-byte output) with protocol-defined fixed 16-byte salt `CriptyKey-v1-KDF`.
  - HKDF-SHA-256 context-key derivation and HMAC-SHA-256 candidate stream with unbiased rejection sampling.
  - UTS #46 Non-Transitional service canonicalization and strict canonical TLV encoding.
  - Immutable templates: `ck-template-standard-v1`, `ck-template-alphanumeric-v1`, and `ck-template-numeric-v1`.
- **Headless Application Layer (`criptykey-app`):** Monotonic inactivity/absolute session timeouts (`D-032`), explicit `Locked` vs. `Expired` state distinction (`D-034`), and write-only clipboard contract with 30-second best-effort auto-clear (`D-033`).
- **Optional Managed Rotation (`criptykey-manifest`):**
  - Encrypted metadata-only manifest using `ck-manifest-v1` (fresh 16-byte CSPRNG Argon2id salt and 24-byte CSPRNG XChaCha20-Poly1305 nonce per encryption).
  - Canonical binary TLV plaintext schema v1 with no timestamps (`D-037`, `D-038`).
  - Two-phase rotation lifecycle (pending → confirm/cancel), atomic file replacement with `0600` Unix permissions (`D-042`), and optimistic `SHA-256` conflict detection with explicit per-entry resolution (`D-041`).
- **Desktop Interface (`criptykey-desktop`):**
  - Custom dark Slint UI with zero `std-widgets.slint`.
  - 3-step focused flow (Unlock → Service & Account → Generated Password), optional *Minhas contas* rotation view, conflict resolution screen, and technical details sheet.
  - Clean `Versão 1.0.0` UI branding (no "v2" or "preliminar" labels).
  - Immediate UI passphrase buffer zeroization, synchronized 30-second clipboard countdown (`D-035`), and persistent clear-failure banner with **"Limpar agora"** (`D-048`).
- **Distribution & Quality Foundations:**
  - Optimized `[profile.release]` configuration preserving default `panic = "unwind"` for `ZeroizeOnDrop`.
  - CI verification (`.github/workflows/ci.yml`) and draft release packaging workflow (`.github/workflows/release.yml`) producing archives, `BUILD-INFO.txt`, `SHA256SUMS.txt`, and GitHub build provenance attestations (`actions/attest-build-provenance@v2`).
  - Offline deterministic adversarial/fuzz-style test suites (`criptykey-core/tests/adversarial_fuzz.rs`, `criptykey-manifest/tests/adversarial_fuzz.rs`).

## Protocol Versioning Note

Application versions (`1.0.0`, `1.1.0`, etc.) are independent of cryptographic protocol versions (`ck-cred-v1`, `ck-manifest-v1`). Updating the CriptyKey application version does **not** alter existing protocol rules or derived credentials.

## Supported Platforms

- **Linux (x86_64):** `x86_64-unknown-linux-gnu` (`.tar.gz`) — requires `wl-copy` (Wayland) or `xsel` (X11).
- **Windows (x86_64):** `x86_64-pc-windows-msvc` (`.msi` per-user installer and `.zip` portable archive, with embedded icon and GUI subsystem).
- **macOS (Apple Silicon):** `aarch64-apple-darwin` (`.tar.gz`, native runtime validation pending).

## Installation & Verification

See [INSTALL.md](INSTALL.md) for SHA-256 checksum checks, GitHub build provenance attestation (`gh attestation verify`), optional detached signature verification, and source-build instructions.

## Security Status & Known Limitations

An **internal** engineering and security review is recorded in [SECURITY-REVIEW-P7.md](SECURITY-REVIEW-P7.md). Cryptographic specs are **maintainer-approved for `1.0.0`**, **NOT** independently audited by a third party.

Key documented limitations:

1. No independent third-party security/cryptographic audit has been performed (non-commercial open-source release).
2. Argon2id Windows benchmark (`D-018`, `D-026`) and cross-implementation UTS #46 vectors (`D-028`) are deferred.
3. Unix clipboard helpers (`wl-copy`/`xsel`) are resolved via `PATH` and run without a wait timeout.
4. Local manifest writes have a narrow TOCTOU window without OS lockfiles; offline rollback cannot be detected without an external monotonic anchor.
5. Memory zeroization is best effort across Rust allocators, OS swap/hibernation, IME caches, and Slint text buffers.
6. Fixed protocol salt (`D-019`) is required for deterministic Stateless derivation and exposes weak master passphrases to shared precomputation.

## Legacy v1

The original archived implementation is preserved in the `legacy/v1` branch (`v1-legacy-archive` tag) and receives no updates or security fixes. See [SUPPORT.md](SUPPORT.md).
