# CriptyKey v2 — Testing Strategy

**Status:** Draft  
**Last updated:** 2026-12-29

## 1. Purpose

This document defines the testing strategy for CriptyKey v2.

Testing must verify correctness, determinism, compatibility, reliability, and security properties.

Cryptographic behavior must always be tested against the approved `CRYPTO-SPEC.md`.

## 2. Testing Principles

- Tests must be deterministic and reproducible.
- Cryptographic behavior must have independent test vectors.
- Tests must cover valid, invalid, and boundary inputs.
- Platform differences must not change protocol outputs.
- Security-sensitive changes require additional review.
- Tests must never depend on production credentials or real master passphrases.

## 3. Unit Tests

Unit tests should cover individual components.

### Cryptographic Core

- Input validation.
- Text encoding.
- Unicode normalization.
- Canonicalization.
- Key derivation.
- Domain separation.
- Credential derivation.
- Revision handling.
- Template validation.
- Output mapping.

### Application Layer

- Session lifecycle.
- Input handling.
- Error propagation.
- Stateless generation.
- Managed Rotation workflows.

### Metadata Manager

- Manifest serialization.
- Encryption and authentication.
- Manifest validation.
- Revision tracking.
- Pending rotation.
- Conflict detection.
- Corrupted manifest handling.

## 4. Cryptographic Test Vectors

Test vectors are mandatory for the cryptographic protocol.

Each vector should contain:

- Protocol version.
- Test input values.
- KDF parameters.
- Template identifier.
- Expected intermediate values where safe and useful.
- Expected final credential.

Test vectors must be reproducible by independent implementations.

Real user secrets MUST NOT be used.

## 5. Tests for the Selected Cryptographic Profiles

Credential derivation tests MUST verify:

- Argon2id v1.3 with the exact fixed 16-byte ASCII salt `CriptyKey-v1-KDF`, 65,536 KiB memory, 3 iterations, parallelism 1, and 32-byte output.
- The KDF is performed once per unlocked session, not once per credential request.
- HKDF-SHA-256 derives a distinct context key for each TLV-encoded protocol/service/account/revision/template context, using the specified domain label and Extract salt.
- HMAC-SHA-256 output blocks are deterministic for the same context key and counters.
- Candidate counter uses unsigned 64-bit big-endian encoding; block counter uses unsigned 32-bit big-endian encoding. Both fail closed on overflow.
- Rejection sampling discards bytes at or above `floor(256 / alphabet_size) * alphabet_size`.
- Required-class rejection produces only valid outputs and does not mutate a rejected candidate.

Manifest protection tests MUST verify:

- Argon2id v1.3 uses a fresh 16-byte random salt per encryption.
- XChaCha20-Poly1305 uses a fresh 24-byte random nonce per encryption.
- HKDF-SHA-256 uses the manifest-specific domain.
- Tampering with any authenticated envelope-header field causes authentication failure.
- Unsupported identifiers and out-of-profile KDF parameters are rejected before expensive KDF processing.
- The Manifest Manager never receives derived manifest keys.

Additional protocol-vector coverage MUST include:

- NFC-equivalent master passphrases and account identifiers producing identical canonical bytes.
- Preservation of leading/trailing whitespace and case sensitivity for account identifiers.
- Service identifier canonicalization vectors under UTS #46 Non-Transitional (`UseSTD3ASCIIRules`, `CheckHyphens`, `CheckBidi`, `CheckJoiners`, `VerifyDnsLength`), pinned to the recorded Unicode data version: lowercase folding, single-label hostnames (e.g., `localhost`), NFC/NFD equivalence, internationalized labels, punycode idempotence, and rejection of trailing dots (ASCII and Unicode-mapped), leading dots, empty labels, URLs, ports, paths, spaces, underscores, invalid hyphens, and oversized inputs.
- Input-size bound tests (`master_passphrase` 1..=1024 bytes, `service_id` raw 1..=1024 / canonical 1..=253 bytes, `account_id` 1..=512 bytes, identifiers 1..=64 bytes, manifest envelope <= 4 MiB).
- TLV field ordering (`0x0001..=0x0005`), field lengths, missing/duplicate fields, and revision `u64` encoding.
- Each of the three initial template identifiers and all required character classes.
- Byte-level rejection sampling, candidate rejection, candidate-counter advancement, and the 65,536-attempt failure boundary.
- Manifest envelope parsing, AAD construction excluding the nonce, nonce tampering, ciphertext-length mismatch, and malformed/trailing data.

These tests do not replace independent review of the complete protocol and its canonical binary encodings.

## 6. Determinism Tests

The same protocol inputs must always produce the same output.

Tests must verify:

- Repeated derivation.
- Different execution sessions.
- Different supported platforms.
- Different processor architectures.
- Independent implementations.

## 7. Domain Separation Tests

Tests must verify that changes in derivation context produce independent outputs.

Relevant cases include:

- Different services.
- Different accounts.
- Different revisions.
- Different templates.
- Different protocol versions.

These tests should detect accidental context omission and encoding ambiguity.

## 8. Input and Boundary Tests

Test cases must include:

- Empty strings.
- Very long inputs.
- Unicode characters.
- Combining characters.
- Whitespace variations.
- Case variations.
- Invalid encodings.
- Invalid revisions.
- Unsupported templates.
- Malformed metadata.

Expected behavior must follow the approved protocol specification.

## 9. Property-Based Testing

Property-based testing should be used where appropriate.

Useful properties include:

- Deterministic output.
- Valid output format.
- Correct output length.
- Compliance with template constraints.
- No ambiguous input serialization.
- Correct error handling.

Property tests do not replace cryptographic test vectors.

## 10. Fuzz Testing

Fuzz testing should target:

- Input parsers.
- Template parsers.
- Manifest deserialization.
- Metadata validation.
- Error handling.

The objective is to identify crashes, unexpected behavior, and memory safety issues.

## 11. Integration Tests

Integration tests should verify interactions between components.

Required scenarios include:

- Stateless credential generation.
- Managed Rotation initialization.
- Pending rotation.
- Rotation confirmation.
- Failed rotation confirmation.
- Manifest corruption.
- Manifest authentication failure after tampering with authenticated envelope metadata.
- Rejection of unsupported manifest-protection identifiers and out-of-policy KDF parameters before expensive processing.
- Synchronization conflicts.
- Recovery from interruption after pending-state persistence, after credential display, and after external-service confirmation but before the final manifest commit.
- Verification that a pending revision is persisted before its credential is displayed.

## 12. Cross-Platform Tests

The same test vectors must produce identical results on all supported platforms.

Platform-specific tests should also verify:

- Build compatibility.
- Input handling.
- Clipboard behavior.
- Memory handling assumptions.
- File operations.
- Application lifecycle.

## 13. Security Testing

Security-focused testing should examine:

- Secret leakage through logs.
- Accidental persistence of sensitive data.
- Invalid manifest handling.
- Dependency vulnerabilities.
- Memory handling.
- Unexpected network activity.
- Error messages exposing sensitive information.

Testing cannot prove the absence of vulnerabilities.

Independent security review is recommended before a stable release.

## 14. Test Data and Repository

Test vectors should be stored in:

`specs/test-vectors/`

Test fixtures must be synthetic and must never contain real user credentials.

Every protocol version should have its own immutable reference vectors.

## 15. Continuous Integration

CI should eventually run:

- Formatting checks.
- Static analysis.
- Unit tests.
- Integration tests.
- Test vector verification.
- Dependency audits.
- Cross-platform builds where practical.

Cryptographic changes must not be merged when required tests fail.

## 16. Release Requirements

Before a stable release:

- All mandatory tests must pass.
- Test vectors must be verified.
- Supported platforms must be validated.
- Dependencies must be reviewed.
- Known security limitations must be documented.
- Critical and high-severity unresolved vulnerabilities must be addressed.

## 17. Final Principle

**A cryptographic implementation is not considered correct merely because it produces plausible credentials. It must produce exactly the outputs defined by the approved protocol specification.**
