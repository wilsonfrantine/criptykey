# CriptyKey v2 — Software Architecture

**Status:** Draft  
**Version:** 2.0  
**Project:** CriptyKey  
**Last updated:** 2026-12-30

---

## 1. Architectural Goals

CriptyKey v2 must provide a small, independent and maintainable architecture focused on deterministic credential generation.

The architecture must prioritize:

1. Minimal attack surface.
2. Separation of cryptographic operations from user interface.
3. No persistent storage of credentials or master secrets.
4. Offline operation.
5. Cross-platform deterministic compatibility.
6. Optional metadata management.
7. Long-term protocol compatibility.
8. Reproducible and auditable builds.

The architecture must avoid unnecessary infrastructure and dependencies.

## 2. Technology Stack

### 2.1 Primary Language

Rust is the primary implementation language.

Reasons:

- Memory safety guarantees.
- Strong type system.
- Explicit ownership and borrowing.
- Mature cryptographic ecosystem.
- Native compilation across major operating systems.
- WebAssembly compilation support.
- Suitable for building a shared cryptographic core.

Rust does not eliminate all security risks. Unsafe code, dependency vulnerabilities, implementation mistakes and operating-system compromises remain relevant.

### 2.2 User Interface

Slint is the preferred graphical interface framework.

The UI must remain separate from cryptographic implementation details.

The interface should communicate with application services through explicit, narrow interfaces.

### 2.3 Distribution Targets

Desktop platforms under evaluation:

- Windows.
- Linux.
- macOS.

Mobile platforms under evaluation:

- Android.
- iOS.

The initial release target set has not yet been finalized. Platform support depends on validating Slint integration, secure input handling, packaging, signing, and distribution. CLI and WebAssembly remain future possibilities, not initial release commitments.

Platform-specific implementations must not change cryptographic behavior.

## 3. High-Level Architecture

The application is divided into four primary logical components:

1. Cryptographic Core.
2. Application Layer.
3. Metadata Management.
4. User Interface.

Conceptual structure:

```text
                  User
                   |
                   v
             Slint Interface
                   |
                   v
            Application Layer
                   |
          +--------+--------+
          |                 |
          v                 v
    Crypto Core <----> Manifest Crypto API
          |                    ^
          |                    |
          v              Manifest Manager
    Generated Credential       |
          |                    v
          v               Local Metadata
      Clipboard
```

The Cryptographic Core must remain independent from the UI and filesystem.

The Manifest Manager may request manifest encryption and decryption through a narrow Manifest Crypto API implemented by the Cryptographic Core. The API must not expose derived keys to the Manifest Manager. The Manifest Manager must never receive generated credentials or credential-derivation keys.

## 4. Cryptographic Core

The Cryptographic Core is the most security-sensitive component.

It is responsible for all operations required to reproduce credentials.

Responsibilities:

- Master passphrase processing.
- Key derivation.
- Contextual key derivation.
- Deterministic output generation.
- Character selection and output formatting.
- Protocol version handling.
- Input normalization as specified by the protocol.

The core must not:

- Access the filesystem.
- Access the network.
- Access the clipboard.
- Persist secrets.
- Manage application sessions.
- Depend on UI frameworks.
- Maintain credential history.

### 4.1 Interface Design

The core should expose a small and explicit API.

Conceptual interface:

```rust
pub struct CredentialContext {
    pub service: String,
    pub account: String,
    pub revision: u64,
    pub template: String,
    pub protocol_version: u32,
}

pub struct CredentialSession {
    // Private session PRK; never exposed to callers.
}

pub fn unlock_session(
    master_passphrase: &[u8],
) -> Result<CredentialSession, CryptoError>;

impl CredentialSession {
    pub fn generate_credential(
        &self,
        context: &CredentialContext,
    ) -> Result<GeneratedCredential, CryptoError>;
}
```

This is an architectural illustration, not an approved Rust API. Final types, ownership rules, session lock semantics, and sensitive-memory handling must be determined before implementation.

### 4.2 Deterministic Compatibility

The same protocol version and identical inputs must always produce identical output.

The core must include automated test vectors.

Implementations must not depend on:

- Operating-system randomness after deterministic derivation begins.
- System locale.
- Local timezone.
- Platform-specific string behavior.
- Undefined ordering.
- Floating-point calculations.

Randomness may be used during initial generation of secrets or other explicitly specified operations, but must not introduce nondeterminism into credential reproduction.

## 5. Application Layer

The Application Layer coordinates user operations.

Responsibilities:

- Validate user input.
- Manage temporary application sessions.
- Coordinate credential generation.
- Manage locking and session expiration.
- Coordinate clipboard operations.
- Coordinate optional metadata operations.
- Present errors and operation results.

It must not implement cryptographic algorithms itself.

### 5.1 Session Management

The Application Layer is implemented as `crates/criptykey-app`, a synchronous, headless Rust library restricted to Stateless Mode (D-031). It depends only on `criptykey-core` and `zeroize`, with no filesystem, network, UI, or OS-native clipboard dependencies.

The initial implementation derives the Argon2id credential root once when an unlocked session is established, immediately clears the Argon2id output after HKDF-Extract, and retains only the resulting session PRK in memory for that session. Context-specific credential keys MUST be derived per request and MUST NOT be cached. Manifest keys MUST be derived per manifest-protection operation and MUST NOT be cached. All retained and intermediate secret material must be cleared on explicit lock, session termination, expiration, and application exit using best-effort zeroization.

Approved session policy (D-032, D-034):

- **Inactivity timeout:** default **5 minutes (300 seconds)** (`Option<Duration>`), refreshed on `unlock`, `generate_credential`, `copy_current_credential`, and explicit `record_activity()`.
- **Absolute timeout:** optional, default **`None`** (`Option<Duration>`).
- **Clock source:** injectable monotonic `Clock` trait (backed by `std::time::Instant` in production and a controllable fake clock in tests).
- **State distinction:** explicit separation between `Locked` (`SessionLocked`: never opened or explicitly locked) and `Expired` (`SessionExpired`: terminated by inactivity or absolute timeout).
- **Fail-closed re-unlock:** invoking `unlock` while already unlocked first clears the prior session and active credential (and attempts best-effort clipboard clearing) before calling `criptykey_core::unlock_session`. On failure, the session remains `Locked` and the passphrase buffer is dropped/zeroized.
- **Active credential retention:** at most the single most recent `GeneratedCredential` is retained in memory; it is cleared before generating a new credential, on explicit clear, on lock, and on expiration.
- **Stateless defaults:** `ck-cred-v1`, `ck-template-standard-v1`, and `revision = 0`, delegating all canonicalization and validation to `criptykey-core`.

Because `criptykey-app` is synchronous and headless, timeout checks run on API calls and on explicit `tick()` invocations driven by the host/UI layer.

Session behavior must include:

- Explicit cancellation and lock behavior where a session exists.
- Best-effort cleanup when an operation completes, fails, or is cancelled.
- No persistent session restoration.
- No secret values in logs, crash reports, or UI state persistence.

The implementation must minimize unnecessary copies. Zeroization is best-effort and cannot guarantee removal from all copies, registers, swap, crash dumps, or operating-system-managed memory.

### 5.2 Clipboard Management

Generated credentials may be copied to the system clipboard only through an explicit, user-initiated operation; generating a credential never copies automatically (D-033).

`criptykey-app` defines a narrow `ClipboardPort` trait with write (`copy`) and clear (`clear`) operations only—no read operation is included, so the application never inspects clipboard contents placed by other applications.

Approved clipboard policy (D-033):

- **Auto-clear interval:** default **30 seconds** (`Option<Duration>`), evaluated via `tick()` using the monotonic `Clock`.
- **Unconditional best-effort clearing:** clearing does not read the clipboard to verify ownership and cannot prevent OS components or clipboard managers from retaining historical values.
- **Lock and expiration cleanup:** `lock()` and session expiration attempt best-effort clearing of any pending clipboard copy, without letting a clipboard error block or prevent session/credential zeroization.

The application must not claim that copied credentials are inaccessible to other processes. Platform-specific native clipboard adapters and OS clipboard-history handling are deferred to the UI/platform integration phase (Phase 6, D-035).

**Current `clear_clipboard()` behavior and residual risk (D-035):** In `criptykey-app`, `clear_clipboard()` clears `clipboard_dirty = false` *before* calling `clipboard.clear()` to avoid triggering repeated failing calls in a loop on subsequent `tick()` invocations. This behavior is kept intentionally for now; the residual risk that a transient clipboard-clear failure occurs without automatic retry must be re-evaluated alongside the native clipboard adapter in Phase 6.

## 6. Metadata Manager

Metadata management is optional.

The application must remain fully operational in Stateless Mode without initializing the metadata subsystem.

The Metadata Manager is responsible for:

- Creating manifests.
- Reading manifests.
- Updating credential revisions.
- Managing pending rotations.
- Importing and exporting metadata.
- Requesting manifest encryption and authentication through the Manifest Crypto API.
- Detecting conflicting updates.

The Metadata Manager is responsible for file I/O and manifest lifecycle, not cryptographic key derivation. The Cryptographic Core owns manifest key derivation and authenticated encryption/decryption behind a narrow API. The API accepts the master passphrase and manifest context as needed, returns ciphertext or validated plaintext, and never returns derived keys. Plaintext manifest metadata may exist transiently in memory during an operation.

The Metadata Manager must not store:

- Master passphrases.
- Generated credentials.
- Derived credential keys.
- Other reusable credential secrets.

### 6.1 Storage Model

The manifest is a user-controlled file.

CriptyKey must not require a particular storage provider.

Users may store or synchronize the file through their preferred filesystem or cloud synchronization service.

The application must not implement mandatory network-based synchronization.

### 6.2 Manifest Protection

The manifest must be encrypted and authenticated using the selected Argon2id v1.3 + HKDF-SHA-256 + XChaCha20-Poly1305 profile documented in `CRYPTO-SPEC.md`. The initial Argon2id profile is 64 MiB, 3 iterations, parallelism 1, and 32-byte output, with a fresh 16-byte random salt per manifest encryption. XChaCha20-Poly1305 uses a fresh 24-byte random nonce per encryption.

The canonical envelope header, excluding the nonce field (which is authenticated as the AEAD nonce input), is authenticated as AEAD AAD. The Cryptographic Core owns KDF, key derivation, and AEAD operations. The Metadata Manager never receives derived keys. Manifest encryption remains vulnerable to offline passphrase guessing; the KDF only raises the cost per guess.

The draft manifest-protection identifier is `ck-manifest-v1`; its envelope layout (`CKMF`, `envelope_version = 1`), HKDF `info` framing, and bounds (`max_identifier_len = 64`, `max_envelope_size = 4 MiB`) are documented in `MANIFEST-SPEC.md` and `CRYPTO-SPEC.md`. The Phase 5 implementation crate is `crates/criptykey-manifest` (`D-036`), using canonical binary TLV plaintext schema v1 without timestamps (`D-037`, `D-038`), per-operation `Zeroizing<Vec<u8>>` passphrase supply (`D-043`), and atomic file replacement without automatic `.bak` files (`D-042`).

### 6.3 Conflict Handling

The Metadata Manager detects concurrent changes optimistically using the `SHA-256` digest of the raw loaded manifest bytes together with `manifest_generation` (`u64`) (`D-041`). On mismatch, writes are aborted and both states are preserved for explicit per-entry manual resolution (no automatic last-write-wins).

Each entry allows at most one pending rotation (`D-039`), with no auto-expiration (`D-040`), and template changes go through a pending rotation (`D-044`). Pending rotation operations remain recoverable after application interruption.

## 7. User Interface

The desktop UI is implemented in a dedicated workspace crate `crates/criptykey-desktop` using Slint (`D-045`), coordinating `criptykey-app` (Stateless Mode) and `criptykey-manifest` (optional Managed Rotation) while keeping those two crates decoupled from each other and from the UI.

Its responsibilities are limited to:

- Collecting user input.
- Displaying service and account information.
- Selecting output templates.
- Displaying generated credentials.
- Requesting copy operations.
- Managing user-visible session state.
- Presenting optional metadata operations (including manual path selection and optional `rfd` native file dialogs, `D-047`, and explicit per-entry conflict resolution).

The UI must not contain cryptographic implementation logic.

Sensitive values must not be written to diagnostic logs or included in crash reports.

Input widgets should avoid:

- Autocorrection.
- Automatic capitalization.
- Unexpected Unicode normalization.
- Persistent input restoration.

**Mandatory Phase 6 UI & native clipboard mitigation requirements (D-035, D-046, D-048):**

1. **Real periodic `tick()` timer:** Run a real periodic timer in the Slint UI (default **1 second**) invoking `tick()` even without user interaction, ensuring inactivity expiration (5 min) and clipboard auto-clear (30 s).
2. **Native *write-only* clipboard adapter and history/cloud suppression (`D-046`):** Implement `NativeClipboard` inside `crates/criptykey-desktop` satisfying `criptykey_app::ClipboardPort` with no read API. On Windows (`#[cfg(windows)]`), use `windows-sys` with minimal Win32 clipboard/memory features to set `ExcludeClipboardContentFromMonitorProcessing`, `CanIncludeInClipboardHistory = 0`, and `CanUploadToCloudClipboard = 0`. On Linux/Unix (`#[cfg(unix)]`), initially invoke `wl-copy` (Wayland) or `xsel --clipboard` (X11) with credentials written strictly to `stdin` (never argv); document Wayland multi-MIME `x-kde-passwordManagerHint` support as a pending enhancement where `wl-copy 2.2.1` cannot emit both MIME types in a single call.
3. **Explicit auto-clear UX notice:** Inform the user explicitly that the 30-second auto-clear is **best-effort and unconditional** (it may overwrite content copied subsequently within the 30-second window).
4. **Immediate master passphrase buffer cleanup:** Clear the master passphrase input buffer in the UI immediately after constructing `Zeroizing<Vec<u8>>` for `unlock()`, without retaining it in a plain `String` or writing it to logs.
5. **Transient `clear_clipboard()` failure alert (`D-048`):** Keep `criptykey-app`'s non-looping behavior (`clipboard_dirty = false` before `clipboard.clear()`, no infinite retry), and display an explicit warning alert whenever `clear_clipboard()` fails, with a **"Limpar agora"** button for manual retry.

**Validated Linux/WSL2 build & backend baseline (Block 1):**
- Toolchain: `rustc 1.101.0`, `cargo 1.101.0` on Ubuntu 24.04 WSL2 (`WAYLAND_DISPLAY=wayland-0`, `WSL2_GUI_APPS_ENABLED=1`, `DISPLAY` unset).
- Available `-dev` packages: `libfontconfig-dev`, `libfreetype-dev`, `libharfbuzz-dev`, `libglib2.0-dev` (no `libgtk-3-dev`, `libwayland-dev`, `libx11-dev`, or `libxkbcommon-dev`). Runtime shared libraries present include `libwayland-client.so.0`, `libwayland-egl.so.1`, `libX11.so.6`, `libxkbcommon.so.0`, `libEGL.so.1`, `libGL.so.1`, and `libdbus-1.so.3`.
- Resolved desktop dependency set in `crates/criptykey-desktop/Cargo.toml`:
  - `slint` with `default-features = false` and features `std`, `compat-1-2`, `backend-winit`, `renderer-software` (avoids Skia/C++ toolchains and GPU driver fragility on WSL2/VMs), and `accessibility`.
  - `zeroize = "1.8"` for immediate passphrase buffer clearing.
  - `windows-sys = "0.61"` (`#[cfg(windows)]`) restricted to `Win32_Foundation`, `Win32_System_DataExchange`, `Win32_System_Memory`, and `Win32_System_Ole`.
  - No `rfd` crate is linked in the current offline baseline: `SystemFileDialog` implements `FileDialogPort` and degrades gracefully to manual path entry (`D-047`) until optional native portal integration is validated.
  - No extra clipboard crates on `#[cfg(unix)]` initially (`wl-copy 2.2.1` and `xsel 1.2.1` are present locally).
  - Automated UX/accessibility guardrail tests in `crates/criptykey-desktop/src/ui.rs` enforce Layer 1 wording invariants, mandatory security notices, humanized error formatting, keyboard activation, and explicit accessible labels without `std-widgets.slint`.

## 8. Application Modes

### 8.1 Stateless Mode

Stateless Mode is the default.

It uses the Cryptographic Core directly.

No metadata file is required.

The application must not create persistent credential records.

### 8.2 Managed Rotation Mode

Managed Rotation Mode initializes the Metadata Manager.

It provides revision tracking and pending rotation management.

The metadata subsystem must remain optional and isolated from the core generation functionality.

## 9. Cross-Platform Compatibility

The Cryptographic Core is the single source of truth for credential derivation.

All platform implementations must follow the same protocol specification.

Platform-specific UI and integration layers may differ, but must not alter cryptographic inputs or outputs.

Test vectors must be executed against every supported implementation.

## 10. WebAssembly Considerations

WebAssembly may be supported as an alternative execution target.

The WebAssembly build must use the same Cryptographic Core and protocol implementation.

However, WebAssembly must not be considered equivalent to native execution in terms of secret isolation.

A JavaScript host may interact with exposed module memory and function interfaces.

Any future web interface must document these limitations.

WebAssembly support must not compromise the security or simplicity of the native application.

## 11. Dependency Management

Dependencies should be minimized.

Every dependency must have a documented purpose.

Cryptographic dependencies require particular scrutiny.

The project should:

- Prefer established and maintained libraries.
- Pin and audit dependency versions.
- Avoid unnecessary runtime dependencies.
- Review transitive dependencies.
- Avoid custom cryptographic implementations.
- Maintain reproducible builds where practical.

## 12. Error Handling and Observability

Errors must provide useful diagnostic information without exposing secrets.

Logs may contain:

- Application version.
- Non-sensitive operational errors.
- Protocol identifiers.
- Platform information.

Logs must never contain:

- Master passphrases.
- Generated credentials.
- Derived keys.
- Manifest plaintext.
- Sensitive memory contents.

## 13. Build and Release Architecture

Releases should be generated through automated CI workflows.

The release process should support:

- Platform-specific builds.
- Dependency auditing.
- Automated tests.
- Cryptographic test vectors.
- Artifact checksums.
- Release signatures.
- Build provenance.

Reproducible builds should be pursued to allow independent verification of distributed binaries.

## 14. Repository Organization

Proposed structure:

```text
criptykey/
├── AGENTS.md
├── README.md
├── LICENSE
├── Cargo.toml
│
├── crates/
│   ├── criptykey-core/
│   ├── criptykey-app/
│   ├── criptykey-manifest/
│   ├── criptykey-desktop/
│   └── criptykey-cli/
│
├── docs/
│   ├── PRODUCT.md
│   ├── ARCHITECTURE.md
│   ├── THREAT-MODEL.md
│   ├── CRYPTO-SPEC.md
│   ├── PROTOCOL-VERSIONING.md
│   ├── MANIFEST-SPEC.md
│   └── ROTATION-FLOW.md
│
├── specs/
│   └── test-vectors/
│
└── tests/
```

The final workspace organization may be adjusted during implementation, provided component boundaries remain intact.

## 15. Architectural Constraints

The following constraints are mandatory:

1. The Cryptographic Core must remain independent of UI.
2. Stateless Mode must not require a manifest.
3. Generated credentials must never be persisted by CriptyKey.
4. The master passphrase must never be persisted.
5. Metadata management must not receive credential secrets.
6. Network access must not be required for generation.
7. Protocol compatibility must be tested across platforms.
8. Cryptographic changes require explicit specification updates.
9. Security-sensitive dependencies must be reviewed.
10. No component may silently modify cryptographic parameters.

## 16. Open Architectural Decisions

The following decisions remain subject to review:

- Benchmark validation of the selected Argon2id profiles (Linux and Windows; Linux used as a provisional proxy for macOS and Android — explicit limitation, not native macOS/Android validation; see `D-018`, `D-026`).
- Additional cross-implementation Unicode UTS #46 interoperability vectors (data version pinning is decided; see `D-028` and `CRYPTO-SPEC.md` §4).
- Manifest plaintext schema, serialization, rotation state machine, and conflict-resolution model are decided (`D-036`–`D-044`) and implemented as draft in `crates/criptykey-manifest` (Phase 5 complete in `docs/ROADMAP.md`; native Windows validation and independent review remain open).
- Windows validation of atomic file replacement, directory sync, and file permissions.
- Mobile platform integration details.
- Native OS clipboard adapter validation on Windows and Wayland/X11 desktop environments (strategy decided in `D-046` and `clear_clipboard()` UX decided in `D-048`; Wayland multi-MIME `x-kde-passwordManagerHint` support remains a future enhancement beyond `wl-copy 2.2.1`).
- Runtime validation of `rfd` (`xdg-portal`) native file dialogs on Windows, macOS, and full Linux desktop sessions (manual path fallback is always available per `D-047`).
- Cargo resolution/compilation verification of the minimal `slint` (`backend-winit` + `renderer-software`), `rfd`, and `windows-sys` feature sets (performed when adding `criptykey-desktop` in Phase 6 Block 2).
- WebAssembly support and security limitations.
- Final Rust crate boundaries beyond `criptykey-core`, `criptykey-app`, `criptykey-manifest`, and `criptykey-desktop` (CLI remains future consideration).

These decisions must be resolved in their respective specifications before production implementation.

---

**Architecture principle: A small cryptographic core, minimal application state, optional metadata, and no credential vault.**
