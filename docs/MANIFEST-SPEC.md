# CriptyKey v2 — Manifest Specification

**Status:** Draft — Cryptographic profile selected; envelope/schema details remain pending

## 1. Purpose and Scope

The manifest is optional metadata used by Managed Rotation Mode. Stateless Mode MUST work without creating, reading, or initializing a manifest.

This document specifies the manifest's logical contents, protection requirements, and lifecycle constraints. The selected cryptographic profile is recorded in `CRYPTO-SPEC.md`: Argon2id v1.3, HKDF-SHA-256, and XChaCha20-Poly1305, with initial parameters documented there. Exact envelope encoding, schema, protocol identifier values, and size limits remain pending.

## 2. Data That May Be Stored

A manifest may contain only metadata needed to identify and manage credential entries, such as:

- Manifest schema version.
- Non-secret entry identifier.
- Service identifier and account identifier.
- Credential revision confirmed by the user.
- Pending revision, if a rotation is in progress.
- Credential derivation protocol identifier.
- Template identifier and non-secret template parameters.
- State needed to detect concurrent edits or resolve conflicts.

The final schema and canonical serialization format remain open.

## 3. Prohibited Data

A manifest MUST NOT contain:

- Master passphrases.
- Generated credentials.
- Credential-derivation keys.
- Reusable secret material derived for credential generation.
- Passwords copied from external services.

## 4. Confidentiality and Integrity

The complete manifest payload MUST be encrypted and authenticated before it is written to storage. The implementation MUST authenticate ciphertext before accepting or parsing the plaintext payload, subject to the selected AEAD API.

Manifest key derivation MUST use a dedicated cryptographic domain, separate from credential derivation. Derived manifest keys MUST remain inside the Cryptographic Core and MUST NOT be returned to the Metadata Manager.

All envelope metadata that influences interpretation, algorithm selection, or key derivation MUST be cryptographically bound to the encrypted payload. The selected construction uses AEAD associated data (AAD) for this purpose. The canonical AAD definition MUST bind the manifest format version, manifest-protection protocol identifier, KDF identifier and parameters, KDF salt, AEAD identifier, and nonce. The nonce is also supplied as the AEAD nonce input. Exact AAD encoding and field definitions remain open and MUST be specified in `CRYPTO-SPEC.md` before implementation.

The selected KDF and AEAD are Argon2id v1.3 and XChaCha20-Poly1305. Argon2id uses 64 MiB, 3 iterations, parallelism 1, and a 32-byte output. Each manifest encryption operation uses a fresh 16-byte random KDF salt. HKDF-SHA-256 Extract uses the exact ASCII salt `CriptyKey/v2/manifest-extract`, followed by HKDF-SHA-256 Expand with info consisting of the exact ASCII label `CriptyKey/v2/manifest-encryption-key` and the manifest-protection protocol identifier; the output is a 32-byte AEAD key. Each encryption uses a fresh 24-byte random XChaCha20-Poly1305 nonce. Random values MUST be generated using an operating-system-backed CSPRNG through a reviewed library.

The complete canonical serialized envelope header MUST be used as AEAD AAD, binding the format marker/version, manifest-protection protocol identifier, KDF identifier/version/parameters/salt, AEAD identifier, and nonce. The nonce is also supplied as the AEAD nonce input.

Before running the KDF, implementations MUST enforce strict supported identifiers and parameter profiles, validate field lengths, and reject oversized envelopes. Exact binary encoding, protocol identifier values, maximum file/field sizes, and final schema MUST be fixed in `CRYPTO-SPEC.md` before implementation.

## 5. Randomness

Each manifest encryption operation MUST use a fresh 16-byte KDF salt and a fresh 24-byte AEAD nonce. Both values MUST be generated with an operating-system-backed CSPRNG through a reviewed library.

Randomness used for manifest protection MUST NOT affect deterministic credential generation. Nonce uniqueness requirements are construction-specific and must be documented. Salts and nonces are not secret and may be stored in the manifest envelope.

## 6. Offline Guessing

An encrypted manifest may provide an offline verifier for candidate master passphrases through successful authenticated decryption. The KDF raises the cost of each guess but does not add entropy to the passphrase.

The threat model and user-facing documentation MUST disclose this risk. The manifest format MUST NOT be described as preventing offline guessing.

## 7. File Envelope and Schema

The encrypted file envelope must carry enough non-secret information to select the correct decryption procedure, including:

- Manifest format/schema version.
- Manifest-protection protocol identifier.
- KDF identifier and parameters, if applicable.
- KDF salt, if required.
- AEAD nonce, if required.
- Ciphertext and authentication tag, as defined by the selected AEAD.

Exact field names, binary/text encoding, size limits, and canonical serialization are open decisions. Implementations MUST enforce conservative size limits and validate field lengths, supported identifiers, and KDF parameter bounds before expensive processing or allocation. KDF parameters from an untrusted envelope MUST be checked against implementation-defined safe limits and supported parameter profiles; an attacker-controlled file MUST NOT be able to request unbounded memory or processing.

The AAD MUST be reconstructed from the canonical, authenticated envelope metadata. Any change to a bound field must cause authentication to fail. The exact canonical encoding remains an open cryptographic-specification decision.

## 8. Cryptographic API Boundary

The Metadata Manager owns file I/O, serialization lifecycle, import/export, and conflict handling. The Cryptographic Core owns manifest key derivation and authenticated encryption/decryption.

The Metadata Manager calls a narrow API and never receives derived keys. The API must bind the manifest format/protocol context and the required envelope metadata to cryptographic operations so that data cannot be misinterpreted across domains or versions.

## 9. Integrity, Rollback, and Availability

Authentication detects unauthorized modification of a ciphertext but does not by itself detect restoration of an older, valid manifest. Without an independent trusted monotonic state source, complete rollback detection cannot be guaranteed.

Deletion, corruption, or loss of the manifest may make rotation history unavailable. Users must be able to back up and restore encrypted manifests. CriptyKey must not silently overwrite a conflicting or invalid file.

## 10. Atomicity and Conflicts

Writes should use an atomic replacement strategy where supported. Concurrent modifications must be detected using authenticated state/version metadata or another specified mechanism. File timestamps alone are not a reliable conflict-resolution mechanism.

Conflicts must be preserved for explicit resolution; automatic last-write-wins behavior is prohibited.

## 11. Open Decisions

- Canonical manifest serialization and schema.
- Manifest schema versioning policy.
- Manifest-protection protocol identifier value and versioning.
- Exact binary AAD/header encoding.
- Maximum file and field sizes.
- Conflict detection and merge model.
- Backup and recovery UX.

No manifest cryptographic implementation may begin until the relevant decisions are approved in `CRYPTO-SPEC.md`.
