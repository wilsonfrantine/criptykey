# CriptyKey v2 — Manifest Specification

**Status:** Maintainer-approved for `1.0.0` — Protection profile, binary envelope encoding, plaintext schema v1, and rotation/conflict rules approved (`D-036`–`D-044`); no independent third-party security audit; Windows benchmark and cross-implementation interoperability vectors deferred

## 1. Purpose and Scope

The manifest is optional metadata used by Managed Rotation Mode. Stateless Mode MUST work without creating, reading, or initializing a manifest.

The recommended file extension for encrypted manifest files is **`.ckmf`** (e.g., `contas.ckmf`). Format validation inspects the binary envelope magic (`CKMF`) and header fields rather than the file extension, so opening extensionless or renamed files remains supported. Desktop clients append `.ckmf` automatically only when creating or exporting to a manual path with no extension.

This document specifies the manifest's logical contents, canonical plaintext schema v1, protection requirements, conflict detection, and lifecycle constraints. The selected draft manifest-protection protocol identifier is `ck-manifest-v1`. The cryptographic profile is recorded in `CRYPTO-SPEC.md`. The implementation boundary is `crates/criptykey-manifest` (`D-036`).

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

The canonical plaintext schema v1 and its serialization format are defined in Section 2.1 (`D-037`, `D-038`). Schema v1 contains **no timestamps**; all ordering and progression use logical `u64` counters. The manifest schema version is independent of the manifest-protection protocol identifier and the application version.

## 2.1 Canonical Plaintext Schema v1 (Binary TLV)

Schema v1 reuses the canonical TLV framing defined in `criptykey_core::tlv`:
`tag: u16 (BE) || length: u32 (BE) || value: [u8; length]`.

All TLV maps MUST satisfy:
- Fields appear in strictly ascending `u16` tag order.
- No duplicate tags, unknown tags, truncated fields, or trailing bytes.
- All integers are unsigned big-endian.
- No `serde`/`serde_json` is used in production (`D-037`).

### Top-Level Manifest TLV

| Tag | Field | Encoding | Required | Constraints |
|---:|---|---|---:|---|
| `0x0001` | `schema_version` | `u16` BE (2 bytes) | Yes | MUST equal `1` (`0x0001`) |
| `0x0002` | `manifest_id` | 16 raw bytes | Yes | Non-secret random manifest lineage identifier; exact 16 bytes |
| `0x0003` | `manifest_generation` | `u64` BE (8 bytes) | Yes | Logical monotonic counter (`0` on creation; checked `+1` per committed change) |
| `0x0004` | `entries` | `u32` BE `count` followed by `count` items of `u32` BE `entry_len \|\| entry_tlv` | Yes | `0..=4,096` entries; strictly sorted by unique key `(service_id, account_id, credential_protocol_id)` byte order |

### Entry TLV (`entry_tlv`)

| Tag | Field | Encoding | Required | Constraints |
|---:|---|---|---:|---|
| `0x0001` | `entry_id` | 16 raw bytes | Yes | Non-secret identifier; exact 16 bytes; unique within the manifest |
| `0x0002` | `service_id` | Lowercase IDNA ASCII bytes | Yes | `1..=253` bytes; MUST already be in canonical UTS #46 form (`canonicalize_service(raw) == raw`) |
| `0x0003` | `account_id` | NFC UTF-8 bytes | Yes | `1..=512` bytes; MUST already be in canonical NFC form (`canonicalize_account(raw) == raw`) |
| `0x0004` | `credential_protocol_id` | ASCII bytes | Yes | `1..=64` bytes; MUST parse as a supported `CredentialProtocol` (`ck-cred-v1`) |
| `0x0005` | `confirmed_revision` | `u64` BE (8 bytes) | Yes | Current user-confirmed credential revision |
| `0x0006` | `confirmed_template_id` | ASCII bytes | Yes | `1..=64` bytes; MUST parse as a supported `TemplateId` |
| `0x0007` | `pending_rotation` | Nested TLV | No | Present iff a rotation is pending (max 1 per entry, `D-039`) |

### Pending Rotation TLV (inside tag `0x0007`)

| Tag | Field | Encoding | Required | Constraints |
|---:|---|---|---:|---|
| `0x0001` | `pending_revision` | `u64` BE (8 bytes) | Yes | MUST equal `confirmed_revision.checked_add(1)` (`D-040`, `D-044`) |
| `0x0002` | `pending_template_id` | ASCII bytes | Yes | `1..=64` bytes; MUST parse as a supported `TemplateId` |

### Limits and Schema Versioning Policy

- `MANIFEST_SCHEMA_VERSION`: `1` (`u16` BE).
- `MANIFEST_ID_LEN`: `16` bytes.
- `ENTRY_ID_LEN`: `16` bytes.
- `MAX_MANIFEST_ENTRIES`: `4,096`.
- `MAX_MANIFEST_PLAINTEXT_SIZE`: `4,194,176` bytes (`MAX_MANIFEST_ENVELOPE_SIZE` of 4 MiB minus 128 bytes for the `ck-manifest-v1` header and Poly1305 tag).
- Unknown `schema_version` values MUST be rejected explicitly; silent fallback or reinterpretation is prohibited.
- Duplicate `entry_id` values or duplicate/unsorted `(service_id, account_id, credential_protocol_id)` keys MUST be rejected on decode.
- Prohibited secrets (Section 3) have no field in schema v1; parsers reject any unknown tag that could smuggle extra data.
- A synthetic plaintext test vector (separate from the opaque envelope vector in `ck-manifest-v1.json`) is stored in `specs/test-vectors/ck-manifest-schema-v1.json`.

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

Writes MUST use atomic replacement (`D-042`): write the encrypted envelope to a uniquely named temporary file in the same directory as the target path (`0600` permissions on Unix), call `sync_all()` on the temporary file, atomically `rename()` it over the target path, and call `sync_all()` on the parent directory when supported. No automatic `.bak` files are created; backup/export is an explicit user action. Failed writes remove the temporary file when possible and leave the previous manifest intact.

Concurrent modifications are detected optimistically (`D-041`): on load, `criptykey-manifest` records the `SHA-256` digest of the raw encrypted file bytes together with the authenticated `manifest_generation` (`u64`). Before committing a write to an existing file, the on-disk file is re-read and its raw `SHA-256` digest is compared against the loaded digest. On mismatch (or unexpected removal), the write is aborted, both states are preserved, and a structured conflict error is returned for explicit per-entry manual resolution. File timestamps are never used, and automatic last-write-wins behavior is prohibited.

## 11. Status and Remaining Open Decisions

Approved for Phase 5 implementation (`D-036`–`D-044`):
- `crates/criptykey-manifest` crate boundary (`D-036`).
- Canonical binary TLV plaintext schema v1 and limits (`D-037`, `D-038`).
- Single pending rotation per entry, unique key `(service_id, account_id, credential_protocol_id)`, no auto-expiration, cancellation preserving `confirmed_revision`, and template change via pending rotation only (`D-039`, `D-040`, `D-044`).
- Optimistic conflict detection (`SHA-256` + `manifest_generation`), atomic replacement without automatic `.bak`, and per-operation `Zeroizing<Vec<u8>>` passphrase supply (`D-041`, `D-042`, `D-043`).

Remaining open / pending freeze:
- Backup and recovery UX (Phase 6 UI).
- Native Windows validation of atomic file replacement, directory sync, and file permissions.
- Production freeze of `ck-manifest-v1` (pending Windows benchmark, additional interoperability vectors, and independent cryptographic review).
