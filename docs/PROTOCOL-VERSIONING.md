# CriptyKey v2 — Protocol Versioning

**Status:** Draft — Requirements only

## 1. Purpose

This document defines how CriptyKey identifies, preserves, and evolves credential-derivation protocols. It does not select cryptographic algorithms or parameters; those belong in `CRYPTO-SPEC.md`.

## 2. Two Independent Version Dimensions

CriptyKey distinguishes:

- **Application version:** the version of the distributed CriptyKey software.
- **Protocol version:** the complete, immutable set of rules used to derive a credential.
- **Credential revision:** the user-controlled generation number for one service/account context within a protocol.

Changing the application version does not automatically change the protocol version. Changing a credential revision does not change the protocol version.

## 3. Protocol Identity

A protocol version MUST identify, without ambiguity:

- Input encoding and canonicalization.
- Master-passphrase processing and KDF parameters.
- Domain-separation labels and encoding.
- Derivation and expansion construction.
- Template identifiers and character-mapping rules.
- Revision encoding.
- Output validation rules.

A protocol identifier MUST resolve to exactly one complete specification. Defaults that can vary by platform or application version are not permitted.

## 4. Immutability and Compatibility

Once published and used to generate credentials, a protocol version MUST be immutable. Bug fixes that alter output are protocol changes and require a new protocol version.

Implementations MUST retain the ability to reproduce supported historical protocol versions for as long as the project claims compatibility with them.

## 5. Migration

A new protocol version does not automatically migrate credentials stored at external services. Users must explicitly generate a credential under the new protocol and update the relevant service through its normal credential-change process.

The application MUST clearly display the protocol version used for generation. Managed Rotation metadata MUST record the protocol version associated with each managed credential entry.

## 6. Unknown and Unsupported Versions

An implementation MUST reject an unknown or unsupported protocol version. It MUST NOT silently substitute the latest version or a default version.

## 7. Test Vectors

Each protocol version MUST have immutable reference test vectors under `specs/test-vectors/`. A vector set must identify the exact protocol version and template definitions it tests.

## 8. Open Decisions

The exact identifier syntax, numeric allocation policy, and compatibility support policy remain open and must be settled before the first protocol version is approved.
