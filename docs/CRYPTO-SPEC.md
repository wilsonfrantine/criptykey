# CriptyKey v2 — Cryptographic Specification

**Status:** Draft — Not Approved for Implementation  
**Scope:** CriptyKey v2  
**Last updated:** 2026-12-29

## 1. Purpose

This document defines the requirements and structure of the CriptyKey cryptographic protocol.

Its purpose is to ensure deterministic, reproducible, and secure credential derivation across supported platforms.

No cryptographic implementation should be considered final until this specification is reviewed and approved.

## 2. Design Requirements

The protocol MUST:

- Use one master passphrase as its only required user-provided secret.
- Produce deterministic credentials.
- Produce independent credentials for different service and account contexts.
- Support explicit credential revisions.
- Use established cryptographic primitives.
- Define all inputs, encodings, parameters, and output rules.
- Produce identical results across supported platforms.
- Avoid dependence on operating system randomness for deterministic credential derivation.
- Never store the master passphrase or generated credentials.

## 3. Derivation Model

The conceptual derivation function is:

`Credential = Generate(MasterSecret, Service, Account, Revision, Template, ProtocolVersion)`

Each input MUST have a precisely defined representation.

The same inputs and protocol version MUST produce the same output.

Changing any relevant input MUST produce an independently derived credential, subject to the security properties of the selected construction.

## 4. Input Encoding and Canonicalization

The protocol MUST define canonical representations for:

- Master passphrase.
- Service identifier.
- Account identifier.
- Revision number.
- Credential template.
- Protocol version.

Requirements:

- Text encoding MUST be explicitly specified.
- Unicode normalization MUST be explicitly specified.
- Case sensitivity MUST be defined for each identifier.
- Whitespace handling MUST be defined.
- Empty and invalid inputs MUST have defined behavior.
- Ambiguous concatenation MUST be prevented through unambiguous encoding or length-prefixing.

Implementations MUST NOT rely on platform-specific default string conversions.

## 5. Master Passphrase Processing

The master passphrase is the root user-provided secret.

Requirements:

- It MUST NOT be persisted by the application.
- It MUST NOT be logged or transmitted.
- It MUST be processed using a reviewed key derivation construction.
- KDF parameters MUST be explicit and versioned.
- Memory and processing costs MUST be evaluated against supported devices.

A memory-hard KDF such as Argon2id is a candidate for evaluation.

The KDF increases the cost of guessing. It does not increase the entropy of the master passphrase.

## 6. Domain Separation

Derivation contexts MUST be cryptographically separated.

At minimum, separate domains are required for:

- Credential derivation.
- Manifest encryption key derivation.
- Manifest authentication, if independently keyed.
- Future protocol extensions.

A change in one domain MUST NOT unintentionally affect another.

Domain labels and their exact encodings MUST be specified before implementation.

## 7. Credential Derivation

The protocol MUST define:

1. Master passphrase processing.
2. Context encoding.
3. Domain separation.
4. Cryptographic derivation.
5. Output expansion.
6. Template mapping.
7. Final output validation.

HMAC-SHA-256 and HKDF are candidates for evaluation.

The final construction MUST use established primitives and MUST NOT introduce custom cryptographic algorithms.

## 8. Credential Templates

Templates define the permitted output format.

A template MUST specify:

- Allowed character set.
- Required character classes, if any.
- Output length.
- Character selection rules.
- Behavior when constraints cannot be satisfied.

The mapping from cryptographic output to characters MUST avoid modulo bias.

Rejection sampling or another reviewed unbiased mapping method may be considered.

The exact algorithm MUST be specified and tested.

## 9. Credential Revisions

Credential revision is an explicit derivation input.

For example:

- Revision 0: initial credential.
- Revision 1: first replacement.
- Revision 2: second replacement.

Revision MUST be independent of protocol version.

Changing the revision MUST change the derivation context. The resulting credential is expected to differ with overwhelming probability under the approved construction, but distinct inputs cannot guarantee distinct finite-length outputs; collisions remain theoretically possible.

The Stateless mode MUST permit explicit revision selection without requiring a manifest.

Managed Rotation MAY track revisions through an optional manifest.

## 10. Protocol Versioning

Protocol versions identify the exact cryptographic derivation rules.

A protocol version MUST define:

- Input encoding.
- Canonicalization.
- KDF and parameters.
- Domain separation.
- Derivation construction.
- Output mapping.
- Template interpretation.

Protocol versions MUST be explicit.

Existing versions MUST remain reproducible. Any incompatible change MUST introduce a new protocol version.

## 11. Manifest Cryptography

The optional rotation manifest MUST be encrypted and authenticated using an established authenticated-encryption construction selected during protocol review.

Manifest encryption is not part of deterministic credential generation. It may require fresh random values, such as a unique nonce and possibly a salt, generated using an operating-system-backed CSPRNG through a reviewed library. The exact requirements MUST be defined in `MANIFEST-SPEC.md`.

Requirements:

- Manifest keys MUST be derived inside the Cryptographic Core and independently from credential derivation keys.
- The Manifest Manager MUST NOT receive derived manifest keys.
- Encryption MUST use an established authenticated encryption construction.
- Key derivation parameters and format MUST be stored as non-secret metadata where required.
- Authentication MUST be verified before accepting manifest contents.
- Nonce uniqueness requirements MUST follow the selected AEAD construction.
- Any salt and nonce MUST be stored with the encrypted manifest when required and MUST NOT be treated as secret.
- Generated credentials and master passphrases MUST never be stored.

The format MUST support future migration without requiring changes to existing credential derivation versions.

Manifest protection has its own protocol identifier, independent of the credential derivation protocol identifier and application version. The manifest envelope MUST identify the manifest-protection protocol used. Envelope metadata that affects interpretation, algorithm selection, or key derivation MUST be bound to the ciphertext using a canonical AAD construction. At minimum, the AAD definition must cover the manifest format version, manifest-protection protocol identifier, KDF identifier and parameters, and KDF salt when present. The AEAD nonce is supplied to the AEAD operation and MUST follow that construction's nonce requirements. Exact AAD encoding, field definitions, safe parameter profiles, and envelope size limits remain unresolved and MUST be specified before implementation.

## 12. Determinism and Compatibility

Implementations MUST produce identical outputs for identical protocol inputs.

Compatibility MUST be verified across:

- Supported operating systems.
- Supported processor architectures.
- Supported application versions.
- Independent implementations of the protocol.

Protocol test vectors MUST cover valid inputs, edge cases, and expected outputs.

## 13. Error Handling

The protocol MUST define errors for:

- Invalid input.
- Unsupported protocol version.
- Unsupported template.
- Invalid revision.
- KDF failure.
- Derivation failure.
- Invalid manifest.
- Authentication failure.

Errors MUST NOT expose secret material.

## 14. Security Requirements

The implementation MUST:

- Use reviewed cryptographic libraries.
- Avoid custom cryptographic primitives.
- Avoid insecure random number generators for cryptographic operations.
- Avoid secret-dependent logging.
- Minimize sensitive memory copies.
- Use best-effort secret zeroization.
- Validate all external metadata.
- Fail safely when protocol inputs are invalid.

## 15. Open Decisions

The following items remain unresolved:

| Decision | Status |
|---|---|
| Master passphrase KDF | To be evaluated |
| KDF parameters | To be benchmarked |
| Credential derivation construction | To be evaluated |
| Domain separation encoding | Open |
| Input canonicalization | Open |
| Output expansion | Open |
| Template mapping | Open |
| Manifest encryption | To be evaluated |
| Manifest key derivation | To be evaluated |
| Protocol version format | Open |

No implementation should silently choose values for these unresolved decisions.

## 16. Approval Criteria

This specification may be approved when:

- All cryptographic primitives are selected.
- Parameters are documented and justified.
- Input encoding is unambiguous.
- Output mapping is fully defined.
- Security assumptions are documented.
- Test vectors are available.
- Independent review has been completed.

**Until approval, this document is a requirements specification, not an implementation-ready cryptographic protocol.**
