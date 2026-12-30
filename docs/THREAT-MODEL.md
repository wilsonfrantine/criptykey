# CriptyKey v2 — Threat Model

**Status:** Draft  
**Scope:** CriptyKey v2  
**Last updated:** 2026-12-30

## 1. Purpose

This document defines the security objectives, assumptions, threats, mitigations, and residual risks of CriptyKey v2.

The threat model guides architectural and cryptographic decisions. It does not replace a formal cryptographic specification or independent security audit.

## 2. Security Objectives

CriptyKey aims to:

- Generate deterministic credentials from a single master passphrase.
- Prevent storage of master passphrases and generated credentials.
- Keep credential generation local and offline.
- Ensure different services and accounts derive independent credentials.
- Make credential generation reproducible across supported platforms.
- Minimize sensitive data exposure in memory and application components.
- Protect optional rotation metadata against unauthorized disclosure and modification.

## 3. Assets

| Asset | Security requirement |
|---|---|
| Master passphrase | Confidentiality |
| Derived credentials | Confidentiality |
| Cryptographic parameters | Integrity and consistency |
| Protocol version | Integrity and consistency |
| Rotation manifest | Confidentiality and integrity |
| Application binaries | Authenticity and integrity |
| Source code and dependencies | Integrity and auditability |

Service names, account identifiers, templates, and revision numbers are not necessarily secret. Their integrity and correct interpretation are important.

## 4. Trust Assumptions

CriptyKey assumes:

- The operating system and execution environment are not fully compromised.
- The user obtains application binaries from trusted distribution channels.
- The master passphrase has sufficient entropy to resist offline guessing.
- The cryptographic implementation follows a reviewed specification.
- The user verifies the destination service before submitting a generated credential.

The application cannot compensate for a weak master passphrase or a compromised device.

## 5. Threat Actors

The threat model considers:

- An attacker who obtains a generated credential.
- An attacker who obtains the rotation manifest.
- An attacker with temporary access to the device.
- A malicious or compromised application update.
- A malicious cloud storage provider.
- An attacker attempting to exploit implementation or dependency vulnerabilities.

## 6. Threats and Mitigations

### 6.1 Offline Master Passphrase Guessing

**Threat:** An attacker obtains a generated credential and knows its associated service and account. They may test candidate master passphrases by reproducing the derivation process.

**Mitigations:**
- Use the selected Argon2id v1.3 profile (64 MiB, 3 iterations, parallelism 1) for credential root derivation.
- Encourage high-entropy master passphrases.
- Never claim that a KDF creates entropy.

**Residual risk:** Credential derivation uses a fixed public protocol salt to preserve Stateless reproducibility. This does not provide per-user salt uniqueness and permits attackers to reuse precomputation across users. A weak master passphrase remains vulnerable to offline attacks.

### 6.2 Cross-Service Credential Compromise

**Threat:** A credential leaked by one service could expose credentials belonging to other services.

**Mitigations:**
- Use cryptographic domain separation.
- Include canonical service and account identifiers in derivation.
- Ensure the derivation behaves as a secure pseudorandom function.

**Residual risk:** Incorrect canonicalization or implementation could cause unintended credential collisions.

### 6.3 Memory Exposure

**Threat:** Sensitive values may remain in process memory after use or become available through memory dumps, swap, hibernation, or debugging tools.

**Mitigations:**
- Minimize the lifetime and number of secret copies.
- Use appropriate zeroization mechanisms where possible.
- Avoid logging sensitive values.
- Keep cryptographic operations isolated from UI code.

**Residual risk:** Memory cleanup is best-effort. The application cannot guarantee protection against a compromised operating system or privileged memory inspection.

### 6.4 Clipboard Exposure

**Threat:** Other applications or system services may access copied credentials.

**Mitigations:**
- Make clipboard access explicit and user-initiated.
- Avoid automatic copying.
- Use a write/clear-only `ClipboardPort` interface with no external clipboard read operation (D-033).
- Attempt unconditional best-effort auto-clear after a default interval of 30 seconds and on explicit lock or session expiration, without allowing clipboard failures to block memory zeroization.
- Provide guidance about clipboard exposure.

**Residual risk:** Clipboard contents may remain available to other applications, clipboard history services, or system components even after clearing. Clipboard clearing is strictly best-effort and unconditional: because the application does not read the clipboard to verify ownership, clearing cannot confirm removal and may overwrite unrelated data placed on the clipboard by the user within the clear window. Per `D-048`, `criptykey-app`'s `clear_clipboard()` continues to set `clipboard_dirty = false` before calling `clipboard.clear()` to avoid error loops on `tick()`; the UI mitigates silent failure by displaying an explicit alert and a **"Limpar agora"** button when clearing fails, though a transiently failed clear leaves the credential on the clipboard until user intervention. On Linux/Unix, invoking `wl-copy 2.2.1` or `xsel` runs an external subprocess (with secrets strictly on `stdin`, never argv), and `wl-copy 2.2.1` cannot offer `x-kde-passwordManagerHint` alongside `text/plain;charset=utf-8` in a single invocation. UI toolkit internals (including Slint `SharedString` and `TextInput` buffers), IME caches, and OS text buffers may also retain transient copies of master passphrases despite immediate buffer clearing.

**Passphrase input and reveal option (desktop):** In the default **Por palavras** mode, completed words are held in a single pre-allocated `Zeroizing<Vec<u8>>` accumulator (`MAX_PASSPHRASE_BYTES = 1024`) with only word lengths tracked separately; `Backspace` on an empty input explicitly zeroizes the removed slice before truncating, and the accumulator and UI input are cleared on `unlock()`, lock, mode toggle, and session expiration. The user-initiated eye toggle temporarily exports the complete passphrase into Slint's `TextInput` / `SharedString` so users can review or edit it directly, and re-collapses completed words when hidden again. While revealed, the passphrase is exposed visually (shoulder surfing and screen recording remain out of scope per §7). Cleanup of Slint `SharedString`, UI widget internals, IME caches, and OS text buffers remains strictly **best-effort**.

**Phase 6 mitigation requirements (D-035, D-046, D-048):** Real periodic UI timer (default **1 second**) invoking `tick()` without user interaction; OS-native *write-only* clipboard adapter (`NativeClipboard`, no read API) applying Windows history/cloud suppression flags (`ExcludeClipboardContentFromMonitorProcessing`, `CanIncludeInClipboardHistory = 0`, `CanUploadToCloudClipboard = 0`) and Unix `wl-copy`/`xsel` stdin-based write/clear; explicit UX notice stating that 30-second auto-clear is best-effort and unconditional; immediate clearing of the master passphrase input buffer in the UI right after constructing `Zeroizing<Vec<u8>>` for `unlock()`; and an explicit warning alert with a **"Limpar agora"** button on any `clear_clipboard()` failure.

### 6.5 Manifest Disclosure

**Threat:** An attacker obtains the optional rotation manifest and attempts to extract sensitive information or test master passphrase guesses.

**Mitigations:**
- Use Argon2id v1.3 with a fresh random 16-byte salt for every manifest encryption and the selected 64 MiB / 3 iterations / parallelism 1 profile.
- Derive the manifest key with HKDF-SHA-256 under a dedicated domain.
- Encrypt and authenticate using XChaCha20-Poly1305 with a fresh 24-byte random nonce.
- Authenticate the canonical envelope header excluding the nonce as AAD; the nonce is authenticated as the AEAD nonce input.
- Never store master passphrases, generated credentials, or reusable derived secrets.

**Residual risk:** An encrypted manifest provides an offline verifier for passphrase guesses. Random per-manifest salts prevent reuse of a single precomputed salt table across all manifests, but do not prevent offline guessing. Encryption does not eliminate this risk.

### 6.6 Manifest Tampering and Rollback

**Threat:** An attacker modifies, replaces, deletes, or restores an older manifest.

**Mitigations:**
- Authenticate manifest contents (`ck-manifest-v1` AEAD) before parsing plaintext TLV (`D-037`).
- Reject unknown schema versions, unknown/duplicate/out-of-order TLV tags, and trailing bytes.
- Store temporary writes with `0600` permissions on Unix and replace atomically with `sync_all()` (`D-042`), without leaving automatic `.bak` copies on disk.
- Avoid retaining master passphrases or manifest keys between operations (`D-043`).
- Track `manifest_generation` (`u64`) and raw file `SHA-256` digest to detect unexpected on-disk changes between load and save (`D-041`).

**Residual risk:** Without an independent trusted monotonic state source, detecting offline restoration of an older valid manifest before load is impossible. Check-then-rename also leaves a narrow TOCTOU window if separate local processes modify the same file concurrently without external locking. Manifest deletion can cause loss of rotation history, and disabling automatic `.bak` leaves backups to explicit user export.

### 6.7 Synchronization Conflicts

**Threat:** Multiple devices modify rotation metadata independently, producing inconsistent revision states.

**Mitigations:**
- Detect concurrent modifications via raw file `SHA-256` digest and logical `manifest_generation` (`u64`) (`D-041`).
- Omit wall-clock timestamps from schema v1 (`D-038`) so conflict handling cannot rely on device clocks.
- Preserve conflicting states and abort writes instead of applying last-write-wins.
- Require explicit per-entry manual conflict resolution; never discard pending rotations silently (`D-039`, `D-040`).

**Residual risk:** The user may need to resolve conflicts manually. In addition, cancelling a pending rotation allows reusing `confirmed_revision + 1` (`D-040`), so users must verify the external service did not accept a previously displayed pending credential before cancelling.

### 6.8 Malicious Application or Supply Chain

**Threat:** A compromised binary, dependency, build environment, or update captures the master passphrase or generated credentials.

**Mitigations:**
- Keep dependencies minimal.
- Prefer established and reviewed cryptographic libraries.
- Publish source code and release provenance.
- Support signed releases and reproducible builds where feasible.
- Review dependency changes.

**Residual risk:** Open source does not guarantee that distributed binaries correspond to reviewed source code.

### 6.9 Phishing and Credential Misuse

**Threat:** A user submits a valid generated credential to a fraudulent website or an unintended service.

**Mitigations:**
- Display the service identifier clearly.
- Make the destination context explicit.
- Avoid implying that deterministic generation verifies website identity.

**Residual risk:** CriptyKey does not authenticate websites or prevent phishing.

### 6.10 Quantum Computing

**Threat:** Future quantum computers may reduce the effective security of some cryptographic constructions.

**Mitigations:**
- Prefer well-established symmetric cryptographic primitives.
- Consider the implications of Grover's algorithm when evaluating security levels.
- Keep protocol versions explicit and allow future migration.

**Residual risk:** Security depends on the selected primitives, parameters, and credential output length. CriptyKey must not claim post-quantum security without a justified analysis.

## 7. Out of Scope

CriptyKey does not attempt to protect against:

- Fully compromised operating systems or devices.
- Hardware keyloggers or malicious input devices.
- Screen recording or shoulder surfing.
- Phishing after a credential is generated.
- Compromise of the destination service.
- Weak account recovery mechanisms.
- Loss or forgetting of the master passphrase.
- User-selected weak or reused master passphrases.

These limitations must be communicated clearly.

## 8. Security Boundaries

The architecture separates responsibilities:

- **Cryptographic Core:** Handles derivation and credential generation.
- **Application Layer:** Manages application state and user interactions.
- **Metadata Manager:** Handles optional rotation metadata.
- **UI:** Displays information and collects user input.

The Cryptographic Core must not perform network access, filesystem operations, telemetry, or clipboard operations.

## 9. Unresolved Security Decisions

The following decisions remain subject to formal specification and review:

- Additional cross-implementation Unicode UTS #46 interoperability vectors (data version pinning is decided; see `D-028` and `CRYPTO-SPEC.md` §4).
- Benchmark validation of the selected Argon2id parameters (Linux and Windows; Linux used as a provisional proxy for macOS and Android — explicit limitation, not native macOS/Android validation; see `D-018`, `D-026`).
- Independent cryptographic review and test-vector approval.
- Windows validation of `criptykey-manifest` atomic replacement, directory sync, and permission behavior (`D-042`).
- Native OS clipboard adapter validation on Windows and Unix/Wayland desktops, including future Wayland multi-MIME `x-kde-passwordManagerHint` support beyond `wl-copy 2.2.1` (`D-035`, `D-046`, `D-048`).

No custom cryptographic algorithm should be introduced to resolve these questions.

## 10. Security Principle

CriptyKey follows a conservative security philosophy:

**Minimize stored secrets, minimize trust, use established cryptography, make limitations explicit, and never claim protection beyond what the implementation can demonstrate.**
