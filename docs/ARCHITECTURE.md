# CriptyKey v2 — Software Architecture

**Status:** Draft  
**Version:** 2.0  
**Project:** CriptyKey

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

The initial implementation derives the Argon2id credential root once when an unlocked session is established, immediately clears the Argon2id output after HKDF-Extract, and retains only the resulting session PRK in memory for that session. Context-specific credential keys MUST be derived per request and MUST NOT be cached. Manifest keys MUST be derived per manifest-protection operation and MUST NOT be cached. All retained and intermediate secret material must be cleared on explicit lock, session termination, and application exit using best-effort zeroization.

Session expiration and inactivity-lock policy remain open application-security decisions and must be resolved before production release.

Session behavior must include:

- Explicit cancellation and lock behavior where a session exists.
- Best-effort cleanup when an operation completes, fails, or is cancelled.
- No persistent session restoration.
- No secret values in logs, crash reports, or UI state persistence.

The implementation must minimize unnecessary copies. Zeroization is best-effort and cannot guarantee removal from all copies, registers, swap, crash dumps, or operating-system-managed memory.

### 5.2 Clipboard Management

Generated credentials may be copied to the system clipboard.

The application should provide automatic clipboard clearing after a configurable interval where platform support permits.

Clipboard cleanup is best-effort because operating systems and clipboard managers may retain previous values.

The application must not claim that copied credentials are inaccessible to other processes.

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

The draft manifest-protection identifier is `ck-manifest-v1`; its envelope layout (`CKMF`, `envelope_version = 1`), HKDF `info` framing, and bounds (`max_identifier_len = 64`, `max_envelope_size = 4 MiB`) are documented in `MANIFEST-SPEC.md` and `CRYPTO-SPEC.md`. The plaintext schema and rotation state machine remain open.

### 6.3 Conflict Handling

The Metadata Manager must detect concurrent changes.

It must not silently overwrite conflicting metadata.

Pending rotation operations must remain recoverable after application interruption.

## 7. User Interface

The UI is implemented using Slint.

Its responsibilities are limited to:

- Collecting user input.
- Displaying service and account information.
- Selecting output templates.
- Displaying generated credentials.
- Requesting copy operations.
- Managing user-visible session state.
- Presenting optional metadata operations.

The UI must not contain cryptographic implementation logic.

Sensitive values must not be written to diagnostic logs or included in crash reports.

Input widgets should avoid:

- Autocorrection.
- Automatic capitalization.
- Unexpected Unicode normalization.
- Persistent input restoration.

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

- Benchmark validation of the selected Argon2id profiles.
- Exact Unicode UTS #46 data version pinning and interoperability vectors.
- Manifest plaintext schema, serialization, and rotation state machine.
- Session expiration and inactivity-lock policy.
- Manifest synchronization and conflict-resolution model.
- Mobile platform integration details.
- Clipboard handling across operating systems.
- WebAssembly support and security limitations.
- Final Rust crate boundaries beyond `criptykey-core`.

These decisions must be resolved in their respective specifications before production implementation.

---

**Architecture principle: A small cryptographic core, minimal application state, optional metadata, and no credential vault.**
