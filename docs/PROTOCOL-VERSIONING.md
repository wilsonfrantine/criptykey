# CriptyKey v2 — Protocol Versioning

**Status:** Draft — Initial identifiers selected; implementation approval pending  
**Last updated:** 2026-12-30

## 1. Purpose

This document defines how CriptyKey identifies, preserves, and evolves its application and cryptographic formats. It does not select cryptographic algorithms or parameters; those belong in `CRYPTO-SPEC.md`.

## 2. Distinct Version Concepts

CriptyKey distinguishes the following concepts:

- **Application version:** the version of the distributed CriptyKey software.
- **Credential derivation protocol identifier:** identifies the complete, immutable rules used to derive a credential.
- **Manifest-protection protocol identifier:** identifies the complete, immutable cryptographic rules used to protect a manifest.
- **Manifest schema version:** identifies the logical manifest data structure and serialization format. It is not a cryptographic protocol identifier.
- **Credential revision:** the user-controlled generation number for one service/account context under a particular credential derivation protocol.

These concepts are independent. Changing the application version or manifest-protection protocol must not silently change credential derivation outputs. Changing a credential revision does not change either cryptographic protocol identifier.

## 3. Credential Derivation Protocol Identity

A credential derivation protocol identifier MUST resolve unambiguously to exactly one complete specification, including:

- Input encoding and canonicalization.
- Argon2id v1.3 credential KDF profile, including its fixed 16-byte protocol salt and parameters.
- HKDF-SHA-256 context-key derivation.
- HMAC-SHA-256 deterministic output stream construction.
- Domain-separation labels and their binary encoding.
- Template identifiers, alphabet ordering, rejection-sampling rules, and required-class validation.
- Revision encoding.
- Output validation and resource limits.

The initial credential derivation protocol identifier is `ck-cred-v1`. The selected candidate KDF profile uses Argon2id v1.3, 64 MiB, 3 iterations, parallelism 1, and a 32-byte output. Its fixed salt is the 16 ASCII bytes `CriptyKey-v1-KDF`.

Defaults that can vary by platform or application version are not permitted.

## 4. Manifest-Protection Protocol Identity

A manifest-protection protocol identifier MUST resolve unambiguously to exactly one complete protection specification, including:

- Argon2id v1.3 KDF profile and random 16-byte salt handling.
- HKDF-SHA-256 manifest key derivation and domain separation.
- XChaCha20-Poly1305 algorithm and random 24-byte nonce requirements.
- Associated-data fields and canonical encoding.
- Envelope interpretation, parameter validation, and authentication rules.

The initial manifest-protection protocol identifier is `ck-manifest-v1`. The selected candidate manifest KDF profile uses Argon2id v1.3, 64 MiB, 3 iterations, parallelism 1, and a 32-byte output.

Manifest-protection protocol changes MUST NOT alter credential derivation behavior or the reproducibility of credentials under an existing credential derivation protocol.

## 5. Immutability and Compatibility

Once published and used to generate credentials, a credential derivation protocol MUST be immutable. Bug fixes that alter output are protocol changes and require a new credential derivation protocol identifier.

Once published and used to protect manifests, a manifest-protection protocol MUST be immutable. Changes to its cryptographic behavior require a new manifest-protection protocol identifier.

Implementations MUST retain the ability to reproduce supported historical credential derivation protocols for as long as the project claims compatibility with them. Manifest-protection compatibility and migration policy must be documented separately.

## 6. Migration

A new credential derivation protocol does not automatically migrate credentials stored at external services. Users must explicitly generate a credential under the new protocol and update the relevant service through its normal credential-change process.

The application MUST clearly display the credential derivation protocol identifier used for generation. Managed Rotation metadata MUST record the credential derivation protocol identifier associated with each managed credential entry.

A manifest-protection protocol migration changes only how manifest data is protected. It MUST preserve the logical manifest contents and MUST NOT change credential derivation inputs or outputs.

## 7. Unknown and Unsupported Identifiers

An implementation MUST reject an unknown or unsupported credential derivation protocol identifier or manifest-protection protocol identifier. It MUST NOT silently substitute the latest identifier or a default.

Unknown manifest schema versions MUST also be rejected or handled through an explicitly specified, safe migration path. Implementations MUST NOT reinterpret an unknown schema as a known one.

## 8. Test Vectors

Each credential derivation protocol MUST have immutable reference test vectors under `specs/test-vectors/`. A vector set must identify the exact protocol identifier and template definitions it tests.

Manifest-protection protocols must have separate test vectors covering envelope parsing, associated data, authentication, and failure cases. Test fixtures must use synthetic test secrets and must not be treated as production credentials.

## 9. Initial Identifier Catalogue

The initial identifiers selected for the draft protocol are:

| Purpose | Identifier |
|---|---|
| Credential derivation | `ck-cred-v1` |
| Manifest protection | `ck-manifest-v1` |
| Standard template | `ck-template-standard-v1` |
| Alphanumeric template | `ck-template-alphanumeric-v1` |
| Numeric template | `ck-template-numeric-v1` |

Identifiers are ASCII and case-sensitive. An identifier is immutable and MUST never be reused for different behavior. Unknown identifiers MUST produce an explicit unsupported-protocol/template error; implementations MUST NOT silently fall back.

## 10. Remaining Open Decisions

The IDNA profile (UTS #46 Non-Transitional with single-label allowed and trailing dot rejected), pinned Unicode UTS #46 data version (`Unicode 18.0.0` / `CLDR 49.0.0`, exact crates recorded in `CRYPTO-SPEC.md` §4), TLV field-type assignments (`0x0001..=0x0005`), input-size bounds, manifest envelope version (`1`), manifest HKDF `info` framing, manifest envelope limits (`max_identifier_len = 64`, `max_envelope_size = 4 MiB`), and manifest plaintext schema v1 (`schema_version = 1`, binary TLV without timestamps, `D-037`–`D-038`) plus rotation/conflict rules (`D-039`–`D-044`) are now defined in `CRYPTO-SPEC.md`, `MANIFEST-SPEC.md`, and `ROTATION-FLOW.md`.

Additional cross-implementation interoperability vectors, compatibility-support policy, Argon2id benchmark validation (Windows; with Linux used as a provisional proxy for macOS and Android per `D-018`/`D-026`), final immutable test vectors, and independent cryptographic review remain open before production freeze. The identifiers above remain **draft** identifiers, not a declaration that the protocols are production-frozen.
