# CriptyKey v2 — Manifest Specification

**Status:** Draft — Protection profile and binary envelope encoding approved; plaintext schema and rotation state machine pending

## 1. Purpose and Scope

The manifest is optional metadata used by Managed Rotation Mode. Stateless Mode MUST work without creating, reading, or initializing a manifest.

This document specifies the manifest's logical contents, protection requirements, and lifecycle constraints. The selected draft manifest-protection protocol identifier is `ck-manifest-v1`. The cryptographic profile is recorded in `CRYPTO-SPEC.md`. The plaintext schema and exact field-size limits remain pending.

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

The final schema and canonical plaintext serialization format remain open. The manifest schema version is independent of the manifest-protection protocol identifier and the application version.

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

All envelope metadata that influences interpretation, algorithm selection, or key derivation MUST be cryptographically bound to the encrypted payload. The selected construction uses AEAD associated data (AAD) for this purpose. The canonical AAD definition MUST bind the complete serialized envelope header except the nonce: magic/format marker, envelope version, manifest-protection protocol identifier, KDF identifier and version, KDF parameters, KDF salt, AEAD identifier, and ciphertext-plus-tag length. The 24-byte nonce is supplied as the AEAD nonce input and is authenticated by the AEAD construction itself; it is not duplicated in AAD. Exact byte-level encoding and field-length limits remain subject to final specification approval.

The selected KDF and AEAD are Argon2id v1.3 and XChaCha20-Poly1305. Argon2id uses 64 MiB, 3 iterations, parallelism 1, and a 32-byte output. Each manifest encryption operation uses a fresh 16-byte random KDF salt. HKDF-SHA-256 Extract uses the exact ASCII salt `CriptyKey/v2/manifest-extract`, followed by HKDF-SHA-256 Expand with `info` encoded as `ASCII("CriptyKey/v2/manifest-encryption-key") || u16_be(len(manifest_protocol_id)) || ASCII(manifest_protocol_id)`; the output is a 32-byte AEAD key. Each encryption uses a fresh 24-byte random XChaCha20-Poly1305 nonce. Random values MUST be generated using an operating-system-backed CSPRNG through a reviewed library.

The canonical serialized header, excluding the nonce field, MUST be used as AEAD AAD. The nonce is supplied separately as the AEAD nonce input and is authenticated by the AEAD construction.

Before running the KDF, implementations MUST enforce strict supported identifiers and parameter profiles, validate field lengths, and reject oversized envelopes as specified in Section 4.1.


## 4.1 Draft Binary Envelope Layout

The initial envelope field sequence is selected as follows:

| Order | Field | Encoding |
|---:|---|---|
| 1 | Magic | Four ASCII bytes `CKMF` |
| 2 | Envelope version | `u16`, big-endian |
| 3 | Manifest-protection protocol ID | ASCII string prefixed by `u16` byte length |
| 4 | KDF ID | ASCII string prefixed by `u16` byte length |
| 5 | Argon2 version | `u32`, big-endian (`0x13` for Argon2id v1.3) |
| 6 | Memory cost | `u32`, big-endian, KiB |
| 7 | Iterations | `u32`, big-endian |
| 8 | Parallelism | `u32`, big-endian |
| 9 | KDF salt | Exactly 16 bytes |
| 10 | AEAD ID | ASCII string prefixed by `u16` byte length |
| 11 | Nonce | Exactly 24 bytes |
| 12 | Ciphertext-plus-tag length | `u32`, big-endian |
| 13 | Ciphertext plus authentication tag | Exactly the declared number of bytes |

Fields appear exactly once and in this order. All integer encodings are unsigned and big-endian. The AAD is the canonical concatenation of fields 1–9, 10, and 12 (the complete header except field 11, the nonce). The nonce is passed as the XChaCha20-Poly1305 nonce input. The envelope version is distinct from the logical manifest schema version contained in the encrypted plaintext.

The selected identifiers are `ck-manifest-v1`, `argon2id`, and `xchacha20-poly1305`. The approved envelope parameters and bounds are:

- `envelope_version`: `1` (`0x0001`, `u16` big-endian).
- `max_identifier_len`: `64` bytes (ASCII, non-empty).
- `max_envelope_size`: `4,194,304` bytes (4 MiB).
- `min_ciphertext_plus_tag_len`: `16` bytes (Poly1305 tag minimum), and MUST equal the exact remaining byte count after field 12.

Parsers MUST reject trailing bytes, truncated fields, duplicate or reordered fields, unsupported identifiers, out-of-profile KDF parameters, oversized envelopes, and length inconsistencies before running Argon2id or allocating plaintext buffers.

## 5. Randomness

Each manifest encryption operation MUST use a fresh 16-byte KDF salt and a fresh 24-byte AEAD nonce. Both values MUST be generated with an operating-system-backed CSPRNG through a reviewed library.

Randomness used for manifest protection MUST NOT affect deterministic credential generation. Nonce uniqueness requirements are construction-specific and must be documented. Salts and nonces are not secret and may be stored in the manifest envelope.

## 6. Offline Guessing

An encrypted manifest may provide an offline verifier for candidate master passphrases through successful authenticated decryption. The KDF raises the cost of each guess but does not add entropy to the passphrase.

The threat model and user-facing documentation MUST disclose this risk. The manifest format MUST NOT be described as preventing offline guessing.

## 7. File Envelope and Schema

The binary envelope field sequence is specified in Section 4.1. It carries the envelope version, manifest-protection protocol identifier, KDF and AEAD identifiers, Argon2id parameters, salt, nonce, and ciphertext-plus-tag length. The logical manifest schema version is part of the encrypted plaintext and is independent of the envelope version.

Implementations MUST validate all fixed and length-prefixed fields, supported identifiers, envelope length, and KDF parameters before expensive processing or allocation. KDF parameters from an untrusted envelope MUST be checked against the exact supported profile and strict local bounds; an attacker-controlled file MUST NOT be able to request unbounded memory or processing. Parsers MUST reject truncated fields, invalid lengths, unsupported identifiers, reordered or duplicate fields, trailing bytes, and inconsistent ciphertext lengths.

The AAD MUST be reconstructed byte-for-byte from the canonical header fields defined in Section 4.1, excluding the nonce. The nonce is supplied separately to the AEAD operation. Any change to an AAD field or nonce must cause authentication to fail.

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

- Canonical serialization and logical schema of the decrypted manifest payload.
- Manifest schema versioning policy.
- Rotation state machine and conflict detection/merge model.
- Backup and recovery UX.

The draft protocol identifier `ck-manifest-v1`, HKDF `info` framing, binary envelope encoding (`envelope_version = 1`), and envelope bounds are approved for implementing the Manifest Crypto API after the credential derivation stages pass validation. Production freeze remains contingent on benchmarks, test vectors, and independent review.

The manifest plaintext schema and rotation workflow remain open and MUST NOT be implemented until separately specified and approved.
