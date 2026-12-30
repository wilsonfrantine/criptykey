# CriptyKey v2 — Decision Log

**Status:** Active  
**Last updated:** 2026-12-29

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

**Rationale:** Framework support alone does not establish secure input handling, packaging, signing, or distribution readiness.

## D-019 — Credential Root KDF Profile

**Status:** Accepted as initial profile — benchmark validation required

Credential root derivation uses Argon2id v1.3 with 65,536 KiB memory, 3 iterations, parallelism 1, and a 32-byte output. Its salt is the fixed 16-byte ASCII protocol constant `CriptyKey-v1-KDF`. The KDF runs once per unlocked session.

**Rationale:** Preserves deterministic Stateless derivation without storing a per-user salt, while applying a memory-hard cost to offline guesses.

**Trade-off:** The fixed salt is not unique per user and allows shared precomputation across users.

## D-020 — Contextual Credential Derivation

**Status:** Accepted — exact field tags and IDNA profile pending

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

**Status:** Accepted — timeout policy pending

The 32-byte session PRK produced by HKDF-SHA-256 Extract from the Argon2id output using the exact ASCII salt `CriptyKey-Credential-v1` is retained only during an unlocked application session. Context-specific credential keys are derived per request and are not cached. Manifest keys are derived per operation and are not cached. Secret material is cleared on explicit lock, session termination, and application exit using best-effort zeroization.

**Rationale:** Avoids repeating the expensive credential KDF for every credential while limiting the lifetime of derived key material.

## D-024 — Input Canonicalization and Binary Context Encoding

**Status:** Accepted — exact IDNA profile and TLV field assignments pending

- Master passphrase: Unicode NFC, then UTF-8; preserve whitespace exactly; do not trim or case-fold.
- Service identifier: IDNA-to-ASCII, lowercase ASCII; not a URL. Exact IDNA profile and edge-case behavior remain to be specified.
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

**Status:** Accepted — benchmark validation required

The candidate target is 250–750 ms per derivation, with a desirable upper bound of one second on the slowest supported reference device. Parameters remain fixed across devices for a protocol identifier. If the selected profile is not viable, it must be revised before protocol freeze; output-affecting changes require a new credential protocol identifier.

## D-027 — Manifest Envelope Field Sequence

**Status:** Accepted — exact byte-level encoding and size limits pending

The draft envelope begins with `CKMF`, followed by a `u16` envelope version, length-prefixed ASCII manifest-protection and KDF identifiers, Argon2 version and parameters, a 16-byte salt, a length-prefixed AEAD identifier, a 24-byte nonce, a `u32` ciphertext-plus-tag length, and ciphertext plus tag. The canonical header excluding the nonce is AAD; the nonce is supplied separately to XChaCha20-Poly1305. The plaintext schema remains a separate open decision.

## Open Decisions

| Topic | Status |
|---|---|
| Exact IDNA profile and service edge-case policy | Open |
| TLV field-type assignments and input-size limits | Open |
| Exact envelope byte encoding, numeric version, and size limits | Open |
| Manifest plaintext schema and serialization | Open |
| Manifest synchronization conflict resolution | Open |
| Session timeout and inactivity-lock policy | Open |
| Argon2id benchmark validation | Required |
| Independent cryptographic review and immutable test vectors | Required |
| Mobile distribution strategy | Open |
| CLI support | Future consideration |

## Decision Governance

New decisions should:

1. Have a unique identifier.
2. Describe the problem.
3. Record the selected approach.
4. Explain the rationale.
5. Document rejected alternatives.
6. Identify consequences and unresolved risks.

Security-sensitive decisions must be reflected in `CRYPTO-SPEC.md` or `THREAT-MODEL.md` when applicable.
