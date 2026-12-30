# CriptyKey v2 — Decision Log

**Status:** Active  
**Last updated:** 2026-12-30

This document records important product, architectural, and security decisions.

Decisions should be updated when new evidence justifies a change. Historical decisions must not be silently rewritten.

## D-001 — Single Master Passphrase

**Status:** Accepted

CriptyKey uses one master passphrase as its only required user-provided secret.

**Rationale:**
- Reduces user complexity.
- Avoids mandatory seed management.
- Enables deterministic credential generation across devices.

**Rejected alternatives:**
- Mandatory secondary seed.
- Separate secret for each service.
- Locally stored master key.

## D-002 — Deterministic Credential Generation

**Status:** Accepted

Identical inputs and protocol versions must produce identical credentials.

**Rationale:**
- No credential database is required.
- Credentials can be reproduced on different devices.
- No synchronization of generated passwords is necessary.

## D-003 — No Conventional Password Vault

**Status:** Accepted

CriptyKey is not intended to replace conventional password managers.

Generated credentials can be stored in existing password managers when users want convenient access.

**Rationale:**

CriptyKey solves credential derivation, not credential storage.

## D-004 — Stateless Mode as Default

**Status:** Accepted

The default mode generates credentials without requiring a manifest or persistent metadata.

**Rationale:**
- Preserves the minimal architecture.
- Avoids mandatory file management.
- Keeps the core use case independent of synchronization.

## D-005 — Optional Managed Rotation

**Status:** Accepted

An optional manifest can track credential revisions and rotation state.

The manifest must never store generated credentials or master passphrases.

**Rationale:**

Users who need revision management can opt into it without adding complexity to the default workflow.

## D-006 — No Mandatory Backend

**Status:** Accepted

Credential generation must work locally and offline.

CriptyKey will not require a central server or account.

**Rationale:**
- Reduces infrastructure and operational dependencies.
- Minimizes external trust.
- Avoids centralized storage of sensitive information.

## D-007 — Optional External Metadata Synchronization

**Status:** Accepted

Users may synchronize encrypted manifests through storage services of their choice.

CriptyKey does not require a specific cloud provider.

**Rationale:**

Synchronization should remain independent from credential generation.

## D-008 — Rust Cryptographic Core

**Status:** Accepted

The cryptographic core will be implemented in Rust.

**Rationale:**
- Memory safety.
- Strong type system.
- Cross-platform support.
- Suitable ecosystem for cryptographic libraries.

Rust does not eliminate all memory exposure risks.

## D-009 — Slint User Interface

**Status:** Accepted

Slint is the selected UI framework for the initial native application.

**Rationale:**
- Native application approach.
- Rust integration.
- Cross-platform potential.

Platform-specific distribution and usability remain subjects for validation.

## D-010 — No Custom Cryptography

**Status:** Accepted

CriptyKey must use established cryptographic primitives and reviewed libraries.

**Rationale:**

Cryptographic constructions must not be invented or modified without rigorous analysis and review.

## D-011 — Protocol Version Is Independent of Credential Revision

**Status:** Accepted

Protocol version identifies derivation rules. Credential revision identifies a particular credential generation within those rules.

These concepts must never be conflated.

## D-012 — No Mandatory WASM Implementation

**Status:** Accepted

WASM is not part of the initial implementation.

**Rationale:**

The initial priority is a native application with a minimal and clearly defined security boundary.

A future WASM implementation may be considered separately.

## D-013 — No Telemetry by Default

**Status:** Accepted

The application must not collect telemetry or transmit sensitive information.

Credential generation must not require network access.

## D-014 — Cryptographic Parameters Must Be Explicit

**Status:** Accepted

Algorithms, parameters, encodings, and derivation rules must be formally specified before implementation.

**Rationale:**

Avoid undocumented assumptions and incompatible implementations.

## D-015 — Rotation Requires User Confirmation

**Status:** Accepted

CriptyKey cannot independently verify that an external service accepted a new credential.

The user must confirm successful rotation before the manifest commits the new revision.

## D-016 — Manifest Cryptography Is Owned by the Cryptographic Core

**Status:** Accepted

The Metadata Manager must not receive derived manifest keys. It requests manifest encryption and decryption through a narrow API implemented by the Cryptographic Core.

**Rationale:**
- Keeps key derivation and authenticated encryption inside the cryptographic boundary.
- Allows the Metadata Manager to handle files and lifecycle without handling reusable keys.

The cryptographic profile is recorded in D-022. The exact API shape and manifest envelope encoding remain subject to `CRYPTO-SPEC.md` and `MANIFEST-SPEC.md` approval.

## D-017 — No Context-Key or Manifest-Key Cache

**Status:** Superseded in part by D-023

Context-specific credential keys are not cached between credential requests, and manifest keys are not cached between manifest operations. D-023 explicitly permits retaining the credential session PRK during an unlocked session.

**Rationale:** Limits the lifetime of context-specific and manifest key material while avoiding repeated credential KDF execution during an unlocked session.

## D-018 — Initial Platform Set Is Not Yet Final

**Status:** Accepted

Windows, Linux, and macOS are desktop platforms under evaluation. Android and iOS are mobile platforms under evaluation. None is a supported release target until validated and explicitly documented.

For pre-freeze Argon2id benchmark evaluation, real measurements will be collected on **Linux and Windows**. **Linux is used as a provisional proxy for macOS and Android.** This is an explicit evaluation limitation and does not constitute native validation on macOS or Android.

**Rationale:** Framework support alone does not establish secure input handling, packaging, signing, or distribution readiness.

## D-019 — Credential Root KDF Profile

**Status:** Accepted as initial profile — benchmark validation required

Credential root derivation uses Argon2id v1.3 with 65,536 KiB memory, 3 iterations, parallelism 1, and a 32-byte output. Its salt is the fixed 16-byte ASCII protocol constant `CriptyKey-v1-KDF`. The KDF runs once per unlocked session.

**Rationale:** Preserves deterministic Stateless derivation without storing a per-user salt, while applying a memory-hard cost to offline guesses.

**Trade-off:** The fixed salt is not unique per user and allows shared precomputation across users.

## D-020 — Contextual Credential Derivation

**Status:** Accepted — field tags and IDNA profile defined in D-028

HKDF-SHA-256 derives a 32-byte context key from the session PRK. Its Extract salt is the exact ASCII string `CriptyKey-Credential-v1`; Expand uses the domain label `CriptyKey/v2/credential-context-key` and TLV-encoded context. HMAC-SHA-256 generates the deterministic output stream using a `u64` candidate counter and `u32` block counter, both big-endian. Context includes credential protocol identifier, service, account, revision, and template identifier.

**Rationale:** Provides established, domain-separated derivation and deterministic output expansion.

## D-021 — Template Output Mapping

**Status:** Accepted — initial catalogue and limits selected; test-vector verification pending

Credential characters are selected using deterministic byte-level rejection sampling to avoid modulo bias. Candidate strings that fail required character-class constraints are discarded in full and regenerated using the next candidate counter. Initial templates are `ck-template-standard-v1` (20 chars, 94 printable non-space ASCII characters, uppercase/lowercase/digit/symbol required), `ck-template-alphanumeric-v1` (20 chars, 62 ASCII alphanumeric characters, uppercase/lowercase/digit required), and `ck-template-numeric-v1` (16 digits, no additional class constraint). Maximum length is 128; maximum required classes is 16; maximum candidate attempts is 65,536. Custom templates are deferred.

**Rationale:** Avoids modulo bias and gives a computationally uniform distribution over valid template outputs under the HMAC-SHA-256 PRF assumption.

## D-022 — Manifest Protection Profile

**Status:** Accepted — draft envelope field sequence selected; byte-level encoding and benchmarks pending

Manifest protection uses Argon2id v1.3 (64 MiB, 3 iterations, parallelism 1, 32-byte output) with a fresh 16-byte random salt, HKDF-SHA-256 with a dedicated domain, and XChaCha20-Poly1305 with a fresh 24-byte random nonce. The canonical envelope header excluding the nonce is authenticated as AAD; the nonce is supplied separately as the AEAD nonce input.

**Rationale:** Separates manifest protection from deterministic credential derivation and uses an established AEAD construction with a large nonce.

## D-023 — Credential Key Session Lifetime

**Status:** Accepted (timeout policy defined in D-032)

The 32-byte session PRK produced by HKDF-SHA-256 Extract from the Argon2id output using the exact ASCII salt `CriptyKey-Credential-v1` is retained only during an unlocked application session. Context-specific credential keys are derived per request and are not cached. Manifest keys are derived per operation and are not cached. Secret material is cleared on explicit lock, session termination, and application exit using best-effort zeroization.

**Rationale:** Avoids repeating the expensive credential KDF for every credential while limiting the lifetime of derived key material.

## D-024 — Input Canonicalization and Binary Context Encoding

**Status:** Accepted — IDNA profile, TLV field assignments, and input bounds defined in D-028

- Master passphrase: Unicode NFC, then UTF-8; preserve whitespace exactly; do not trim or case-fold.
- Service identifier: IDNA-to-ASCII, lowercase ASCII; not a URL. The exact IDNA profile and edge-case behavior are defined in D-028.
- Account identifier: Unicode NFC, then UTF-8; case-sensitive; preserve whitespace exactly.
- Revision: unsigned 64-bit integer, big-endian.
- Template and protocol identifiers: immutable, case-sensitive ASCII identifiers.
- Binary context: TLV, with `u16` big-endian field type, `u32` big-endian value length, and exact value bytes. Revision value is exactly 8 bytes.

**Rationale:** Prevents platform-dependent interpretation and ambiguous concatenation.

## D-025 — Protocol and Template Identifiers

**Status:** Accepted as draft identifiers — production freeze pending

- Credential derivation: `ck-cred-v1`.
- Manifest protection: `ck-manifest-v1`.
- Templates: `ck-template-standard-v1`, `ck-template-alphanumeric-v1`, and `ck-template-numeric-v1`.

Identifiers are ASCII, case-sensitive, immutable, and never reused for different behavior. Unknown identifiers fail explicitly; no silent fallback is permitted.

## D-026 — Argon2id Evaluation Target

**Status:** Accepted — benchmark validation required (Linux and Windows; Linux as provisional proxy for macOS and Android)

The candidate target is 250–750 ms per derivation, with a desirable upper bound of one second on the slowest supported reference device. Parameters remain fixed across devices for a protocol identifier. If the selected profile is not viable, it must be revised before protocol freeze; output-affecting changes require a new credential protocol identifier.

**Interpretation of local desktop baseline:** The initial Linux WSL2 x86_64 measurement on a modern desktop CPU (`12th Gen Intel Core i5-12450HX`, median ~108 ms for `m=65536 KiB`, `t=3`, `p=1`) is considered acceptable while keeping the `64 MiB / t=3 / p=1` profile unchanged. Slower reference hardware is expected to trend into the 250–750 ms target range, and the desirable 1-second upper bound on the slowest supported reference device remains the limiting constraint.

**Evaluation scope limitation:** Real benchmarks will be collected on **Linux and Windows**. **Linux is used as a provisional proxy for macOS and Android**; this must not be reported as native macOS or Android benchmark validation (see D-018).

## D-027 — Manifest Envelope Field Sequence

**Status:** Accepted — byte-level encoding, HKDF framing, and size limits defined in D-029

The draft envelope begins with `CKMF`, followed by a `u16` envelope version, length-prefixed ASCII manifest-protection and KDF identifiers, Argon2 version and parameters, a 16-byte salt, a length-prefixed AEAD identifier, a 24-byte nonce, a `u32` ciphertext-plus-tag length, and ciphertext plus tag. The canonical header excluding the nonce is AAD; the nonce is supplied separately to XChaCha20-Poly1305. The plaintext schema remains a separate open decision.

## D-028 — IDNA Profile, TLV Tags, and Credential Input Bounds

**Status:** Accepted (draft protocol — Unicode data version pinned; additional cross-implementation interoperability vectors required)

- `service_id` canonicalization uses **Unicode UTS #46 Non-Transitional** with `UseSTD3ASCIIRules = true`, `CheckHyphens = true`, `CheckBidi = true`, `CheckJoiners = true`, and `VerifyDnsLength = true`, lowercase ASCII output. Valid single-label hostnames (e.g., `localhost`) are permitted. Trailing root dots (`.`, including Unicode-mapped equivalents `\u{3002}`, `\u{FF0E}`, `\u{FF61}`), leading dots, empty labels, URLs, schemes, ports, paths, queries, fragments, spaces, and underscores are rejected.
- `ck-cred-v1` TLV field tags (`u16` BE, ascending order): `0x0001` (`credential_protocol_id`), `0x0002` (`service_id`), `0x0003` (`account_id`), `0x0004` (`revision`, `u64` BE, 8 bytes), `0x0005` (`template_id`).
- Input-size bounds: `master_passphrase` `1..=1024` bytes (raw and post-NFC UTF-8); `service_id` `1..=1024` raw UTF-8 bytes and `1..=253` canonical ASCII bytes (`1..=63` per label); `account_id` `1..=512` bytes (raw and post-NFC UTF-8); `protocol_id` and `template_id` `1..=64` ASCII bytes.

**Pinned Unicode UTS #46 data version (decided):** Matching `CRYPTO-SPEC.md` §4, the reference workspace pins `idna 1.1.0`, `idna_adapter 1.2.2`, `icu_normalizer` / `icu_normalizer_data` `2.4.0` and `icu_properties` / `icu_properties_data` `2.4.0` (Unicode `18.0.0`, CLDR `49.0.0`), and `unicode-normalization 0.1.26` (Unicode `18.0.0`). Additional cross-implementation interoperability vectors remain required before protocol freeze.

**Rationale:** Removes platform ambiguity, pins interoperable IDNA processing, and bounds resource usage before KDF/derivation work.

**Consequences:** Implementations must record and test the exact IDNA crate and embedded Unicode UTS #46 data version.

## D-029 — Manifest Envelope Encoding, HKDF Framing, and Bounds

**Status:** Accepted (draft protocol — implementation sequenced after credential derivation validation)

- `CKMF` envelope version is `1` (`0x0001`, `u16` BE). All integers are unsigned big-endian; ASCII identifiers are prefixed by `u16` BE byte length.
- Manifest HKDF-SHA-256 Expand `info` is `ASCII("CriptyKey/v2/manifest-encryption-key") || u16_be(len(manifest_protocol_id)) || ASCII(manifest_protocol_id)`.
- Bounds enforced pre-KDF: `max_identifier_len = 64` bytes, `max_envelope_size = 4,194,304` bytes (4 MiB), `min_ciphertext_plus_tag_len = 16` bytes, exact match with remaining bytes (no truncation or trailing bytes).
- Manifest internal plaintext schema, rotation state machine, and conflict resolution remain open.

**Rationale:** Eliminates structural ambiguity in manifest key derivation and blocks attacker-controlled allocations or expensive KDF work on invalid envelopes.

## D-030 — Workspace Crate Naming

**Status:** Accepted

The Rust core crate lives at `crates/criptykey-core` (package name `criptykey-core`), aligning workspace naming with the project name CriptyKey.

## D-031 — `criptykey-app` Crate Boundary (Headless Synchronous Stateless Layer)

**Status:** Accepted

**Problem:** The application layer needs a clear workspace boundary separate from the cryptographic core, optional manifest management, and platform/UI frameworks.

**Selected approach:** Implement `crates/criptykey-app` (package name `criptykey-app`) as a synchronous, headless Rust library restricted to Stateless Mode. It depends only on `criptykey-core` and `zeroize`, enforces `#![forbid(unsafe_code)]` and `#![deny(missing_debug_implementations)]`, and performs no filesystem, network, UI, or OS-native clipboard calls. Platform adapters (such as native clipboard integration and Slint UI) and Managed Rotation / manifest handling remain outside this crate.

**Rationale:**
- Keeps the application state machine testable and deterministic without UI, async runtimes, or OS dependencies.
- Preserves strict separation between cryptographic derivation (`criptykey-core`), session/clipboard orchestration (`criptykey-app`), optional manifests (Phase 5), and UI (Phase 6).
- Minimizes the trusted dependency surface.

**Rejected alternatives:**
- Embedding session and clipboard coordination directly inside `criptykey-core`.
- Coupling `criptykey-app` directly to Slint, async executors, or OS clipboard crates.
- Including manifest/rotation state in `criptykey-app` before manifest plaintext serialization and rotation rules are approved.

**Consequences and unresolved risks:** Native UI and OS clipboard adapters must be integrated in a later phase while respecting `criptykey-app`'s narrow ports. Final crate boundaries beyond `criptykey-core` and `criptykey-app` remain open.

## D-032 — Session Timeout, Clock, and Fail-Closed Re-Unlock Policy

**Status:** Accepted (completes D-023 timeout policy)

**Problem:** D-023 permits retaining the credential session PRK during an unlocked session, but leaves expiration, inactivity locking, clock source, and re-unlock failure semantics unspecified.

**Selected approach:**
- Default inactivity timeout: **5 minutes (300 seconds)** (`inactivity_timeout: Option<Duration>`, default `Some(300s)`).
- Optional absolute session timeout: default **`None`** (`absolute_timeout: Option<Duration>`, configurable by callers when a hard upper bound is required).
- Time source: an injectable monotonic `Clock` trait (backed by `std::time::Instant` in production and a controllable fake clock in tests) so session expiration is unaffected by wall-clock jumps and remains deterministic in tests.
- Inactivity timer renewal: refreshed on successful `unlock`, `generate_credential`, `copy_current_credential`, and explicit `record_activity()`.
- Explicit lock (`lock()`): immediately clears the `CredentialSession` PRK and any retained active credential, attempts best-effort clearing of any pending clipboard copy without blocking zeroization, and transitions the session to `Locked`.
- Fail-closed re-unlock: calling `unlock()` while a session is already unlocked first clears the prior session and active credential (and attempts best-effort clipboard clearing) before attempting `criptykey_core::unlock_session`. If the new unlock fails, the session remains `Locked` with no prior secret retained, and the passphrase buffer is zeroized/dropped on both success and failure.

**Rationale:** Bounds PRK exposure during idle periods while avoiding repeated Argon2id derivations during active use. Using a monotonic clock avoids expiration bypass via NTP or manual clock adjustments. Fail-closed re-unlock prevents stale credentials or sessions from surviving a failed authentication attempt.

**Rejected alternatives:**
- Wall-clock (`SystemTime`) timeout tracking, which is vulnerable to clock jumps and hard to test deterministically.
- Retaining the previous unlocked session when a re-unlock attempt fails.
- Enforcing an unconditional short absolute timeout by default, which could unexpectedly interrupt legitimate active sessions.

**Consequences and unresolved risks:** Because `criptykey-app` is synchronous and headless, timeout checks run lazily on API operations and on explicit `tick()` calls; the UI/host layer must invoke `tick()` periodically to enforce idle locking and auto-clear promptly without user interaction. Zeroization remains best-effort.

## D-033 — Explicit Clipboard Policy and Best-Effort Auto-Clear

**Status:** Accepted

**Problem:** Copying generated credentials exposes secrets to other processes and OS clipboard managers. The application layer needs a strict clipboard boundary without pulling in OS-specific dependencies or reading unrelated clipboard contents.

**Selected approach:**
- Define a narrow `ClipboardPort` trait with write/clear operations only (`copy` and `clear`) and **no read method**, preventing the application from inspecting data placed on the clipboard by other applications.
- Credential generation never copies automatically; copying is always an explicit, user-initiated operation.
- Default auto-clear interval: **30 seconds** (`clipboard_clear_after: Option<Duration>`, default `Some(30s)`).
- Auto-clear is **unconditional and best-effort**: because the application cannot read the clipboard to verify ownership, clearing overwrites/clears the clipboard without checking whether another application replaced its contents.
- On `lock()` or session expiration, the application also attempts best-effort clipboard clearing if a copy is pending, without allowing a clipboard error to prevent or delay session/credential zeroization.

**Rationale:** Eliminates unnecessary clipboard read privileges, avoids accidental secret exposure via automatic copying, and limits exposure duration while keeping failure modes safe for in-memory secret cleanup.

**Rejected alternatives:**
- Reading the clipboard before clearing to compare contents, which introduces unnecessary read access to unrelated user secrets from other apps.
- Automatic copying on credential generation.
- Failing `lock()` or skipping zeroization if the clipboard backend returns an error.

**Consequences and unresolved risks:** Operating systems, clipboard history services, and third-party clipboard managers may retain copied credentials despite clearing. Unconditional clearing may clear unrelated data placed on the clipboard by the user within the 30-second window. Native platform adapter behavior and OS-specific clipboard history suppression remain Phase 6 concerns.

## D-034 — Stateless Mode Defaults and Locked vs. Expired Distinction

**Status:** Accepted

**Problem:** Callers need predictable defaults for Stateless Mode requests and a clear distinction between a session that is not unlocked and one that timed out.

**Selected approach:**
- Stateless Mode request defaults: protocol identifier `ck-cred-v1`, template identifier `ck-template-standard-v1`, and `revision = 0`. All canonicalization and identifier validation remain delegated to `criptykey-core` without silent fallback.
- Distinguish `SessionLocked` (never unlocked or explicitly locked via `lock()`) from `SessionExpired` (terminated due to inactivity timeout or absolute session timeout) in both session status (`Locked`, `Unlocked`, `Expired`) and error reporting (`AppError::SessionLocked`, `AppError::SessionExpired`).
- Retain at most the single most recent `GeneratedCredential` in memory; clear it before generating a new credential, on `clear_credential()`, on `lock()`, and on expiration.

**Rationale:** Aligns defaults with the approved draft identifiers in D-025 while preserving explicit user feedback when a session ends due to timeout rather than manual lock. Limiting retention to one active credential minimizes in-memory exposure.

**Rejected alternatives:**
- Collapsing locked and expired states into a single opaque error.
- Keeping a history/list of generated credentials in memory during a session.
- Duplicating canonicalization or validation rules inside `criptykey-app`.

**Consequences and unresolved risks:** `ck-cred-v1` remains a draft protocol identifier pending immutable test vectors and independent cryptographic review.

## D-035 — Phase 6 UI & Native Clipboard Mitigation Requirements

**Status:** Accepted (implementation deferred to Phase 6)

**Problem:** `criptykey-app` is synchronous and headless, so timeout checks and clipboard auto-clear do not run automatically without a host timer. In addition, OS clipboard managers, UI text buffers, and transient clipboard-clear errors create residual exposure risks that cannot be resolved solely inside `criptykey-app`.

**Selected approach:** Phase 6 (Slint UI and native platform adapters) MUST implement the following mitigations:

1. **Real periodic timer calling `tick()`:** The Slint UI runs a real periodic timer (default **1 second**) that invokes `tick()` even without user interaction, ensuring timely inactivity expiration (5 min, D-032) and clipboard auto-clear (30 s, D-033).
2. **Native *write-only* clipboard history/cloud suppression flags:** Platform clipboard adapters apply OS-native *write-only* hints/flags to suppress clipboard history and cloud synchronization without adding external clipboard read privileges, validated individually on each supported platform.
3. **Explicit auto-clear UX notice:** The UI clearly informs the user that the 30-second auto-clear is **best-effort and unconditional** (it may overwrite unrelated content copied subsequently within the 30-second window).
4. **Immediate UI master passphrase buffer cleanup:** Immediately after constructing `Zeroizing<Vec<u8>>` for `unlock()`, the UI clears the master passphrase input widget buffer, avoiding retention in plain `String` instances or diagnostic logs.
5. **Documented `clear_clipboard()` behavior in `criptykey-app`:** `clear_clipboard()` currently sets `clipboard_dirty = false` before invoking `clipboard.clear()` to prevent repeated error loops on subsequent `tick()` calls. This behavior is retained for now, recording the residual risk of a transient clear failure occurring without automatic retry; retry/recovery semantics must be re-evaluated alongside the native clipboard adapter in Phase 6.

**Rationale:**
- Enforces D-032 and D-033 timing guarantees when the application sits idle.
- Reduces accidental persistence in OS clipboard history and UI memory without expanding clipboard read privileges.
- Sets accurate user expectations about unconditional best-effort clearing.
- Prevents `tick()` from spinning in a permanent error loop when a platform clipboard backend returns an error.

**Rejected alternatives:**
- Relying solely on lazy timeout checks triggered by user button clicks.
- Reading the clipboard to verify ownership before clearing (rejected in D-033).
- Leaving `clipboard_dirty = true` on clear failure without bounded retry/backoff, which would cause repeated failing `clear()` calls every second in `tick()`.
- Retaining the master passphrase in a UI-owned `String` after calling `unlock()`.

**Consequences and unresolved risks:**
- A transient failure in `clipboard.clear()` leaves the credential on the clipboard until the user clears or overwrites it, because `clipboard_dirty` is already cleared with no automatic retry.
- Native suppression flags vary across OSes and cannot block privileged or third-party clipboard monitors that ignore those hints.
- UI toolkit internals and IME/OS text buffers may retain transient copies beyond application control; buffer clearing remains best-effort.
- Per-platform validation of these mitigations remains pending until Phase 6.

## D-036 — `criptykey-manifest` Crate Boundary (P5-1)

**Status:** Accepted

**Problem:** Managed Rotation needs persistent manifest storage, canonical plaintext serialization, rotation state tracking, and conflict detection without adding filesystem I/O, parsing logic, or extra dependencies to `criptykey-core` or Stateless Mode (`criptykey-app`).

**Selected approach:** Create a dedicated workspace crate `crates/criptykey-manifest` (package name `criptykey-manifest`). It depends only on `criptykey-core`, `zeroize`, `sha2`, and `getrandom` (no `serde`/`serde_json` in production), enforces `#![forbid(unsafe_code)]` and `#![deny(missing_debug_implementations)]`, and keeps `criptykey-app` strictly dependent only on `criptykey-core` and `zeroize`.

**Rationale:**
- Isolates filesystem I/O and manifest parsing from Stateless Mode and the cryptographic core.
- Preserves D-016 (narrow crypto boundary): `criptykey-manifest` never handles derived keys.
- Reuses crates already present in `Cargo.lock` (`sha2`, `getrandom`, `zeroize`).

**Rejected alternatives:**
- Placing manifest I/O and rotation logic inside `criptykey-core` (violates core purity).
- Placing manifest I/O inside `criptykey-app` (couples Stateless Mode to optional persistence).

**Consequences and unresolved risks:** A future UI or desktop crate (Phase 6) will coordinate both `criptykey-app` and `criptykey-manifest` when Managed Rotation is enabled.

## D-037 — Canonical Binary TLV Manifest Plaintext Serialization (P5-2)

**Status:** Accepted

**Problem:** The decrypted manifest payload requires a deterministic, unambiguous, strictly validated serialization format independent of JSON parsers, platform locale, or field ordering.

**Selected approach:** Encode manifest plaintext schema v1 (`schema_version = 1`) as versioned canonical binary TLV reusing the `u16` BE tag + `u32` BE length convention from `criptykey_core::tlv`. Tags must appear in strictly ascending order with no duplicates, unknown tags, truncation, or trailing bytes. Entries are canonically sorted by `(service_id, account_id, credential_protocol_id)` byte order. Production code uses no `serde`/`serde_json`.

**Rationale:**
- Matches existing `criptykey-core` binary conventions and avoids JSON parsing ambiguity or large serialization dependencies.
- Guarantees byte-for-byte deterministic encoding for identical logical manifests.
- Enables strict pre-processing validation against malformed or forward-version payloads.

**Rejected alternatives:**
- JSON (`serde_json`), which adds production dependencies and canonicalization complexity (whitespace, escaping, key ordering, duplicate keys).
- Unversioned ad-hoc binary structs without explicit field tags.

**Consequences and unresolved risks:** Binary manifests are not human-readable without tooling; future schema versions must bump `schema_version` and provide explicit migration or reject unknown versions.

## D-038 — No Timestamps in Manifest Schema v1 (P5-3)

**Status:** Accepted

**Problem:** Wall-clock timestamps in metadata leak usage patterns, vary across unsynchronized device clocks, and tempt implementations into unsafe timestamp-based conflict resolution.

**Selected approach:** Manifest schema v1 contains **no timestamps**. All ordering and state progression use logical `u64` counters (`manifest_generation`, `confirmed_revision`, `pending_revision`).

**Rationale:**
- Eliminates reliance on device clocks and NTP accuracy.
- Minimizes metadata leaked if a manifest plaintext is ever exposed.
- Enforces that conflict resolution cannot fall back to timestamp comparison.

**Rejected alternatives:**
- Storing `created_at`/`updated_at` Unix timestamps in manifest entries or headers.

**Consequences and unresolved risks:** Users who want wall-clock audit history of when a rotation occurred must track it outside the manifest.

## D-039 — Single Pending Rotation and Unique Entry Key (P5-4)

**Status:** Accepted

**Problem:** Multiple overlapping pending rotations on the same credential entry create ambiguous recovery and confirmation semantics. Entry identity must also prevent silent duplicates across devices.

**Selected approach:** Permit at most **one** pending rotation per entry. Each entry carries a non-secret 16-byte `entry_id` and is uniquely keyed by `(service_id, account_id, credential_protocol_id)` (using canonical `service_id` and `account_id`).

**Rationale:**
- Keeps the rotation state machine minimal, unambiguous, and recoverable after interruption.
- Prevents creating conflicting revision tracks for the same logical credential under the same derivation protocol.
- Allows separate entries for the same service/account when migrating across distinct credential derivation protocol IDs (D-011).

**Rejected alternatives:**
- A queue or list of multiple concurrent pending rotations per entry.
- Keying entries only by `(service_id, account_id)`, which would block explicit protocol migration tracking.

**Consequences and unresolved risks:** Users must confirm or cancel an active pending rotation before starting another rotation on the same entry.

## D-040 — No Auto-Expiration and Reusable Revision on Cancel (P5-5)

**Status:** Accepted

**Problem:** Automatically expiring or promoting a pending rotation could lose track of a password change that an external service actually accepted.

**Selected approach:** Pending rotations **never auto-expire** and are never auto-promoted. Cancellation is an explicit, persisted action that preserves `confirmed_revision` (and `confirmed_template_id`), clears `pending_rotation`, and allows the next rotation to reuse `confirmed_revision + 1`.

**Rationale:**
- Matches D-015 (external service acceptance requires explicit user confirmation).
- Preserves compact, monotonic revision numbering without gaps after aborted attempts.
- Works consistently without timestamps (D-038).

**Rejected alternatives:**
- Time-based automatic expiration of pending rotations.
- Permanently skipping cancelled revision numbers (would require tracking tombstones or high-water marks in schema v1).

**Consequences and unresolved risks:** If a user previously displayed/submitted `confirmed_revision + 1`, cancelled the pending rotation, and later starts a new rotation, the same deterministic credential for `confirmed_revision + 1` may be generated again if the template and protocol are unchanged. Users should only cancel after verifying the external service did not accept the pending change (or after choosing a different action).

## D-041 — Optimistic Conflict Detection via SHA-256 and `manifest_generation` (P5-6)

**Status:** Accepted

**Problem:** External synchronization tools or multiple processes can modify the manifest file concurrently, risking silent overwrites of confirmed or pending rotations.

**Selected approach:** On load, record both the `SHA-256` digest of the raw encrypted manifest file bytes and the authenticated `manifest_generation` (`u64`). Before committing a write to an existing path, re-read the on-disk file and compare its raw `SHA-256` digest against the loaded digest. If the file changed (or disappeared unexpectedly when updating an existing manifest), abort the write, preserve both states, and return a structured conflict error requiring explicit per-entry manual resolution. Automatic last-write-wins is prohibited.

**Rationale:**
- Detects any on-disk modification (including re-encryptions with identical logical content or concurrent updates from sync clients) without depending on filesystem timestamps.
- `manifest_generation` provides logical divergence context during explicit inspection/merge.
- Fails closed without silently discarding updates or pending rotations.

**Rejected alternatives:**
- Timestamp-based conflict detection.
- Automatic last-write-wins or silent merging of entries.

**Consequences and unresolved risks:** Because no external monotonic anchor exists, restoring an older valid manifest file before a session starts (offline rollback) cannot be universally detected without comparing against an external copy or user knowledge. Standard filesystem check-then-rename also has a narrow TOCTOU window between re-reading the file and executing atomic `rename` when competing local processes write simultaneously without OS file locks.

## D-042 — Atomic File Replacement Without Automatic `.bak` (P5-7)

**Status:** Accepted

**Problem:** Direct in-place writes can corrupt or truncate the manifest on crash, power loss, or disk-full errors. Automatic `.bak` files silently retain stale metadata copies on disk.

**Selected approach:** Write the complete new encrypted envelope to a uniquely named temporary file in the same directory as the target path (with `0600` permissions on Unix), call `sync_all()` on the temporary file, atomically `rename()` it over the target path, and call `sync_all()` on the parent directory when supported by the OS. Clean up the temporary file on error. Do **not** create automatic `.bak` files; backups/exports are explicit user actions.

**Rationale:**
- Ensures the target path references either the complete previous envelope or the complete new envelope.
- Same-directory placement keeps `rename()` atomic on standard filesystems.
- Avoids silently leaving unrequested older manifest snapshots (which could weaken privacy or confuse recovery).

**Rejected alternatives:**
- Truncating and writing directly to the target manifest path.
- Automatically maintaining `.bak` shadow copies on every save.

**Consequences and unresolved risks:** Parent-directory `sync_all()` semantics and permission enforcement vary on non-Unix platforms (notably Windows, pending native validation). Without automatic backups, users remain responsible for exporting backups of important rotation history.

## D-043 — Per-Operation Passphrase Supply for Manifest Operations (P5-8)

**Status:** Accepted

**Problem:** Retaining the master passphrase or derived manifest key across manifest operations expands secret lifetime in memory and conflicts with D-017/D-023.

**Selected approach:** Neither `criptykey-manifest` nor the Metadata Manager retains the master passphrase or any derived manifest key. Every `load` and `save` operation accepts a `Zeroizing<Vec<u8>>` passphrase for that single call, delegates directly to `criptykey_core::decrypt_manifest` / `criptykey_core::encrypt_manifest`, and drops/zeroizes the passphrase buffer upon completion.

**Rationale:**
- Preserves D-016, D-017, and D-023 verbatim.
- Limits the lifetime of manifest keys strictly to the single crypto core invocation.

**Rejected alternatives:**
- Caching derived manifest keys in a manifest session object.
- Storing the master passphrase inside the manifest manager.

**Consequences and unresolved risks:** Each manifest `load` or `save` runs Argon2id v1.3 once. Zeroization remains best-effort.

## D-044 — Template Change via Pending Rotation Only (P5-9)

**Status:** Accepted

**Problem:** Users may need to change an entry's credential template (e.g., from `ck-template-standard-v1` to `ck-template-alphanumeric-v1` to satisfy a service policy) without silently altering the recorded confirmed credential.

**Selected approach:** Changing `template_id` on an existing entry is permitted **only** by initiating a new pending rotation (`pending_revision = confirmed_revision + 1`, `pending_template_id = new_template_id`). The confirmed `confirmed_revision` and `confirmed_template_id` remain untouched until the user explicitly confirms the pending rotation (or cancels it).

**Rationale:**
- Ensures the manifest always faithfully describes how to reproduce the currently active credential on the external service.
- Uses the same safe two-phase confirm/cancel lifecycle as any other credential rotation.

**Rejected alternatives:**
- Mutating `confirmed_template_id` in place (breaks reproducibility of the active confirmed credential).
- Forbidding template changes and forcing users to delete and re-create entries.

**Consequences and unresolved risks:** If a service rejects the new template, the user must explicitly cancel the pending rotation before starting another with a different template.

## D-045 — `criptykey-desktop` Crate Boundary (P6-1)

**Status:** Accepted

**Problem:** Phase 6 needs a Slint desktop interface that coordinates both Stateless Mode (`criptykey-app`) and optional Managed Rotation (`criptykey-manifest`) without coupling `criptykey-app` to manifest/filesystem concerns or pulling UI dependencies into `criptykey-core`.

**Selected approach:** Create a single new workspace crate `crates/criptykey-desktop` (package name `criptykey-desktop`). It depends on `criptykey-core`, `criptykey-app`, `criptykey-manifest`, `zeroize`, `slint`, `rfd` (optional native file dialogs), and strictly platform-scoped clipboard dependencies. It enforces `#![deny(missing_debug_implementations)]` and restricts any `unsafe` code strictly to OS FFI inside the native clipboard adapter module with documented safety invariants. `criptykey-app` and `criptykey-manifest` remain completely decoupled from each other and from the UI.

**Rationale:**
- Preserves the single-responsibility boundaries established in D-031 and D-036.
- Keeps cryptographic derivation, session state, and manifest storage independently testable without opening a window.
- Centralizes Slint UI, the 1-second periodic `tick()` timer (`D-035`), and platform adapters in one desktop binary/library crate.

**Rejected alternatives:**
- Merging UI or manifest orchestration into `criptykey-app` (violates D-031 and couples Stateless Mode to filesystem/UI).
- Splitting the desktop UI into multiple micro-crates prematurely (unnecessary workspace complexity before shipping the first UI).

**Consequences and unresolved risks:** Adding `slint` and `rfd` significantly expands the desktop crate's transitive dependency tree compared to the headless core crates; feature minimization and periodic dependency auditing remain mandatory.

## D-046 — Native Write-Only Clipboard Adapter Strategy (P6-2)

**Status:** Accepted

**Problem:** `criptykey-app` defines a write/clear-only `ClipboardPort` (`D-033`), and `D-035` requires OS-native *write-only* clipboard history/cloud suppression hints where supported, without adding clipboard read privileges.

**Selected approach:** Implement a dedicated platform-specific *write-only* `NativeClipboard` adapter inside `crates/criptykey-desktop` that satisfies `criptykey_app::ClipboardPort` (`copy` and `clear` only; no read method):
- **Windows (`#[cfg(windows)]`):** Use `windows-sys` with minimal Win32 clipboard/memory features (`Win32_Foundation`, `Win32_System_DataExchange`, `Win32_System_Memory`) to set `CF_UNICODETEXT` and apply `ExcludeClipboardContentFromMonitorProcessing`, `CanIncludeInClipboardHistory = 0`, and `CanUploadToCloudClipboard = 0` without calling `GetClipboardData`.
- **Linux/Unix (`#[cfg(unix)]`):** Initially use a dependency-free `std::process::Command` adapter invoking `wl-copy` (when `WAYLAND_DISPLAY` is set) or `xsel --clipboard` (when `DISPLAY` is set) with secret bytes written strictly to `stdin` (never passed in command-line arguments). Return an explicit error if no graphical clipboard backend/session is available (e.g., headless environments).
- **Other platforms:** Return an explicit unsupported-backend error until validated natively.

**Rationale:**
- Guarantees the application exposes no clipboard read API in its own adapter code.
- Minimizes third-party dependencies on Unix while allowing direct Win32 history/cloud suppression format registration on Windows.
- Keeps platform clipboard behavior explicit and fail-loud rather than silently pretending copies succeeded.

**Rejected alternatives:**
- Generic cross-platform clipboard crates that expose read APIs or omit Windows history/cloud suppression formats.
- Passing generated credentials via command-line arguments on Unix (would expose secrets in `/proc/<pid>/cmdline` and process listings).

**Consequences and unresolved risks:**
- On Linux/WSL2, the installed `wl-copy 2.2.1` supports `--clear`, `--paste-once`, `--foreground`, and `--type`, but does not support offering `x-kde-passwordManagerHint` alongside `text/plain;charset=utf-8` in a single invocation (nor a `--sensitive` flag). Full Wayland multi-MIME hint support requires a future native Wayland `wl_data_source` client and remains a residual risk on Wayland desktops that honor that hint.
- Windows `windows-sys` compilation and runtime suppression flags remain pending native Windows validation.
- External clipboard tools (`wl-copy`/`xsel`) operate in separate processes; OS/third-party clipboard monitors that ignore suppression hints remain out of application control.

## D-047 — Manifest Path Selection with Optional `rfd` Native Dialog (P6-3)

**Status:** Accepted

**Problem:** Managed Rotation needs a way for users to open, create, and explicitly export/backup manifest files (`D-042`) without forcing a native file dialog dependency to succeed in headless or portal-less environments (such as minimal Linux/WSL2 setups).

**Selected approach:** Provide a manual file path input field as the always-available primary control in the Managed Rotation UI, paired with optional native open/save file dialog buttons powered by `rfd`. On Linux, prefer `rfd` with `xdg-portal` (pure Rust D-Bus protocol, avoiding a compile-time `libgtk-3-dev` requirement). If a native portal/dialog backend is unavailable at runtime, report a clear non-fatal notice and allow the user to continue using the manual path field.

**Rationale:**
- Works consistently across Windows, macOS, Wayland/X11 desktops with portals, and minimal/WSL2 environments without blocking compilation on `libgtk-3-dev`.
- Supports explicit user-initiated export/backup paths (`D-042`) while keeping Stateless Mode completely independent of filesystem access (`D-004`).

**Rejected alternatives:**
- Native file dialog as the only way to select a manifest (breaks usability when no portal/dialog daemon is running).
- Requiring `gtk3` system headers at build time on Linux when `xdg-portal` avoids them.

**Consequences and unresolved risks:** In the current WSL2 development environment, `xdg-desktop-portal`, `zenity`, `kdialog`, and `DBUS_SESSION_BUS_ADDRESS` are not present, so native dialogs must degrade gracefully to manual path entry when unavailable. Native `rfd` dialogs remain pending validation on Windows, macOS, and full Linux desktop sessions.

## D-048 — Transient `clear_clipboard()` Failure UX Without Infinite Retry (P6-4)

**Status:** Accepted (resolves `D-035` item 5 re-evaluation)

**Problem:** `criptykey-app` sets `clipboard_dirty = false` before calling `clipboard.clear()` to avoid permanent error loops on subsequent 1-second `tick()` calls (`D-035` item 5). A transient clipboard backend failure can therefore leave a credential on the clipboard until the user intervenes.

**Selected approach:** Retain `criptykey-app`'s non-looping behavior (`clipboard_dirty = false` before `clipboard.clear()`, no automatic infinite retry), and require the desktop UI to surface an explicit, persistent warning banner/alert whenever `clear_clipboard()` (manual, lock-triggered, expiration-triggered, or auto-clear) returns an error, accompanied by an explicit **"Limpar agora"** button that re-invokes clipboard clearing on user request.

**Rationale:**
- Prevents runaway 1-second failing subprocess spawns or OS calls in `tick()`.
- Eliminates silent failure: the user is immediately informed that the credential may still be on the clipboard and has a one-click remediation control.
- Keeps `criptykey-app` minimal without complex retry/backoff state machines.

**Rejected alternatives:**
- Leaving `clipboard_dirty = true` indefinitely (causes repeated failing calls every second in `tick()`).
- Silently swallowing `clear_clipboard()` errors during auto-clear, `lock()`, or expiration.

**Consequences and unresolved risks:** Until the user clicks **"Limpar agora"** or manually overwrites the clipboard, a credential whose clear attempt failed transiently may remain in the OS clipboard.

## Open Decisions

| Topic | Status |
|---|---|
| Unicode UTS #46 data version pinning | Decided (see D-028 and `CRYPTO-SPEC.md` §4) |
| Additional cross-implementation UTS #46 interoperability vectors | Required |
| Manifest plaintext schema and serialization | Decided (see D-037, D-038, `MANIFEST-SPEC.md`) |
| Manifest synchronization conflict resolution and rotation state machine | Decided (see D-039–D-044, `MANIFEST-SPEC.md`, `ROTATION-FLOW.md`) |
| Argon2id benchmark validation | Required (Linux and Windows; Linux as provisional proxy for macOS and Android — see D-018, D-026) |
| Independent cryptographic review and immutable test vectors | Required |
| Mobile distribution strategy | Open |
| Final crate boundaries beyond `criptykey-core`, `criptykey-app`, `criptykey-manifest`, and `criptykey-desktop` | Decided for desktop (`D-045`); CLI remains future consideration |
| CLI support | Future consideration |

**Approved sequencing:** Implement Phase 5 (`criptykey-manifest`) according to D-036–D-044 and Phase 6 (`criptykey-desktop`) according to D-035 and D-045–D-048 in parallel with the remaining `ck-cred-v1` / `ck-manifest-v1` production-freeze gates (Windows benchmark, additional cross-implementation interoperability vectors, and independent cryptographic review). Both protocol identifiers remain **draft** until those freeze gates are satisfied.

## Decision Governance

New decisions should:

1. Have a unique identifier.
2. Describe the problem.
3. Record the selected approach.
4. Explain the rationale.
5. Document rejected alternatives.
6. Identify consequences and unresolved risks.

Security-sensitive decisions must be reflected in `CRYPTO-SPEC.md` or `THREAT-MODEL.md` when applicable.
