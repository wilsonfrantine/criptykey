# CriptyKey v2 — Manifest Specification

**Status:** Draft — Requirements only; not implementation-ready

## 1. Purpose and Scope

The manifest is optional metadata used by Managed Rotation Mode. Stateless Mode MUST work without creating, reading, or initializing a manifest.

This document specifies the manifest's logical contents, protection requirements, and lifecycle constraints. It does not approve an encryption algorithm, KDF, or parameter set; those decisions remain in `CRYPTO-SPEC.md`.

## 2. Data That May Be Stored

A manifest may contain only metadata needed to identify and manage credential entries, such as:

- Manifest schema version.
- Non-secret entry identifier.
- Service identifier and account identifier.
- Credential revision confirmed by the user.
- Pending revision, if a rotation is in progress.
- Protocol version.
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

The selected KDF and AEAD, parameters, nonce construction, salt handling, associated data, and serialization MUST be specified in `CRYPTO-SPEC.md` before implementation.

## 5. Randomness

Manifest encryption may require random values, including an AEAD nonce and possibly a KDF salt. Such values MUST be generated with an operating-system-backed CSPRNG through a reviewed library, according to the selected construction.

Randomness used for manifest protection MUST NOT affect deterministic credential generation. Nonce uniqueness requirements are construction-specific and must be documented. Salts and nonces are not secret and may be stored in the manifest envelope.

## 6. Offline Guessing

An encrypted manifest may provide an offline verifier for candidate master passphrases through successful authenticated decryption. The KDF raises the cost of each guess but does not add entropy to the passphrase.

The threat model and user-facing documentation MUST disclose this risk. The manifest format MUST NOT be described as preventing offline guessing.

## 7. File Envelope and Schema

The encrypted file envelope must carry enough non-secret information to select the correct decryption procedure, including:

- Manifest format version.
- Cryptographic protocol identifier for manifest protection.
- KDF parameters and salt, if required.
- AEAD nonce, if required.
- Ciphertext and authentication tag, as defined by the selected AEAD.

Exact field names, binary/text encoding, size limits, and canonical serialization are open decisions. Parsers MUST validate lengths and bounds before allocating or processing attacker-controlled data.

## 8. Cryptographic API Boundary

The Metadata Manager owns file I/O, serialization lifecycle, import/export, and conflict handling. The Cryptographic Core owns manifest key derivation and authenticated encryption/decryption.

The Metadata Manager calls a narrow API and never receives derived keys. The API must bind the manifest format/protocol context to cryptographic operations so that data cannot be misinterpreted across domains or versions.

## 9. Integrity, Rollback, and Availability

Authentication detects unauthorized modification of a ciphertext but does not by itself detect restoration of an older, valid manifest. Without an independent trusted monotonic state source, complete rollback detection cannot be guaranteed.

Deletion, corruption, or loss of the manifest may make rotation history unavailable. Users must be able to back up and restore encrypted manifests. CriptyKey must not silently overwrite a conflicting or invalid file.

## 10. Atomicity and Conflicts

Writes should use an atomic replacement strategy where supported. Concurrent modifications must be detected using authenticated state/version metadata or another specified mechanism. File timestamps alone are not a reliable conflict-resolution mechanism.

Conflicts must be preserved for explicit resolution; automatic last-write-wins behavior is prohibited.

## 11. Open Decisions

- Canonical manifest serialization and schema.
- Manifest protection protocol identifier and versioning.
- KDF and parameters for manifest key derivation.
- AEAD algorithm and nonce requirements.
- Associated data definition.
- Maximum file and field sizes.
- Conflict detection and merge model.
- Backup and recovery UX.

No manifest cryptographic implementation may begin until the relevant decisions are approved in `CRYPTO-SPEC.md`.
