# CriptyKey v2 — Cryptographic Specification

**Status:** Draft — Cryptographic primitive and parameter choices recorded; protocol details remain pending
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

The credential derivation protocol MUST use Argon2id version 1.3 with the following initial profile:

| Parameter | Value |
|---|---:|
| Memory | 65,536 KiB (64 MiB) |
| Iterations | 3 |
| Parallelism | 1 |
| Output length | 32 bytes |
| Salt length | 16 bytes |
| Salt bytes | ASCII `CriptyKey-v2-KDF` |

The salt is a public, fixed protocol constant and MUST be encoded as the exact 16 ASCII bytes shown. It is not user-specific and MUST NOT be randomized. A future incompatible credential derivation protocol MUST define its own salt constant.

Argon2id MUST be evaluated once when an unlocked application session is established. Its 32-byte output MUST be passed to HKDF-Extract and then cleared immediately using best-effort zeroization. Only the resulting 32-byte session PRK is retained in memory for the unlocked session. The session PRK MUST be cleared on explicit lock, session termination, and application exit. Context-specific keys MUST be derived for each credential operation and MUST NOT be cached.

The fixed salt preserves deterministic derivation without requiring persistent per-user salt metadata. Its accepted trade-off is that it does not provide per-user salt uniqueness and permits attackers to reuse precomputation across users and targets using this protocol. The KDF increases the cost of guessing; it does not increase the entropy of the master passphrase.

The selected parameters are the initial protocol profile. They MUST be benchmarked on the intended platform set before protocol approval. Any parameter change that affects output derivation requires a new credential derivation protocol identifier.

## 6. Domain Separation

Derivation contexts MUST be cryptographically separated.

At minimum, separate domains are required for:

- Credential context-key derivation.
- Credential output stream generation.
- Manifest encryption key derivation.
- Future protocol extensions.

The credential and manifest domains MUST use distinct, explicit labels. Domain separation MUST be applied through HKDF info and HMAC message prefixes as specified below.

The final binary encoding of all context fields and protocol identifiers remains an implementation-blocking decision and MUST be specified before implementation.

## 7. Credential Derivation

The protocol MUST define:

1. Master passphrase processing.
2. Context encoding.
3. Domain separation.
4. Cryptographic derivation.
5. Output expansion.
6. Template mapping.
7. Final output validation.

The credential derivation construction is:

1. Process the master passphrase according to the canonicalization rules in Section 4 (still to be finalized).
2. Run the Argon2id profile in Section 5 once per unlocked session, producing a 32-byte session root key.
3. Apply HKDF-SHA-256 Extract to the session root key using the fixed credential-domain HKDF salt, the exact ASCII bytes `CriptyKey/v2/credential-extract`. Retain the resulting 32-byte PRK only for the unlocked session.
4. For each credential request, apply HKDF-SHA-256 Expand with the session PRK. The `info` value MUST be the ASCII domain label `CriptyKey/v2/credential-context-key` followed by the unambiguously encoded credential context: credential protocol identifier, service identifier, account identifier, revision, template identifier, and canonical template parameters. The output length is 32 bytes and is the context key.
5. Use HMAC-SHA-256 as a deterministic pseudorandom stream generator. Each 32-byte stream block is `HMAC-SHA-256(context_key, ASCII("CriptyKey/v2/candidate-stream") || candidate_index_u64be || block_index_u64be)`. Candidate index starts at zero and increments after a rejected candidate. Block index starts at zero for each candidate and increments for each subsequent HMAC block. Both counters are unsigned 64-bit big-endian integers. Counter overflow MUST fail closed.
6. Consume the stream using the rejection-sampling rules in Section 8.

The domain-label byte strings above are fixed ASCII constants. The exact binary encoding of the context fields and template parameters remains to be finalized before implementation. The construction above fixes the primitive sequence and key sizes; it does not authorize ad hoc concatenation.

The final construction MUST use established primitives and MUST NOT introduce custom cryptographic algorithms.

## 8. Credential Templates

Templates define the permitted output format.

A template MUST specify:

- Allowed character set.
- Required character classes, if any.
- Output length.
- Character selection rules.
- Behavior when constraints cannot be satisfied.

The initial output mapping MUST use deterministic rejection sampling. A template alphabet MUST contain between 2 and 256 distinct Unicode scalar values. Its canonical order is ascending Unicode scalar value; duplicate values MUST be rejected. Each accepted index selects one alphabet entry, which is then encoded as UTF-8 in the final credential.

For an alphabet of size `n`, where `2 <= n <= 256`, compute `limit = floor(256 / n) * n`. For each stream byte `b`, reject it when `b >= limit`; otherwise select alphabet index `b mod n`. This avoids modulo bias. Rejected bytes are discarded and the next stream byte is consumed.

A candidate consists of exactly the template's requested number of selected alphabet entries. Required character classes are sets of Unicode scalar values and MUST be subsets of the alphabet. A candidate is accepted only if it contains at least one member of every required class. If it fails any class constraint, discard the entire candidate and increment `candidate_index`; do not repair or mutate the candidate.

Because each unconstrained candidate is computationally pseudorandom and uniform over the alphabet raised to the requested length, rejecting candidates that fail the constraints yields a computationally uniform distribution over valid strings, subject to the HMAC-SHA-256 PRF assumption.

Templates MUST be rejected before generation if their alphabet, length, or required classes are structurally invalid or impossible. Maximum length, maximum generation work, and minimum acceptable candidate probability remain open template-policy decisions and MUST be set before implementation.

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

The manifest MUST use the following initial protection profile, independent of deterministic credential generation:

- KDF: Argon2id version 1.3.
- KDF memory: 65,536 KiB (64 MiB).
- KDF iterations: 3.
- KDF parallelism: 1.
- KDF output: 32 bytes.
- KDF salt: 16 fresh random bytes generated by an operating-system-backed CSPRNG for each newly encrypted manifest. The salt is stored in the envelope and is not secret.
- Key separation: HKDF-SHA-256 Extract using the exact ASCII salt `CriptyKey/v2/manifest-extract`, followed by HKDF-SHA-256 Expand with info consisting of the exact ASCII label `CriptyKey/v2/manifest-encryption-key` and the manifest-protection protocol identifier; output length 32 bytes.
- AEAD: XChaCha20-Poly1305.
- Nonce: 24 fresh random bytes generated by an operating-system-backed CSPRNG for every encryption operation. A nonce MUST NOT be reused with the same derived key.
- Authentication: the AEAD tag MUST be verified before plaintext is accepted.

The Cryptographic Core MUST derive manifest keys and perform AEAD operations. The Manifest Manager MUST NOT receive derived manifest keys. The manifest key MUST be cryptographically separated from credential derivation key material.

The complete canonical serialized envelope header MUST be supplied as AEAD associated data (AAD). It MUST bind at least the magic/format marker, manifest format version, manifest-protection protocol identifier, KDF identifier and version, KDF parameters, KDF salt, AEAD identifier, and nonce. The nonce is also supplied as the AEAD nonce input. Any change to authenticated header bytes MUST cause authentication failure.

Before running Argon2id or allocating based on untrusted envelope values, implementations MUST validate the envelope length, field lengths, supported protocol and algorithm identifiers, and KDF parameters against a strict supported profile. Untrusted metadata MUST NOT be allowed to request arbitrary memory or processing. Exact binary header encoding, protocol identifier values, and maximum file/field sizes remain open and MUST be fixed before implementation.

The manifest-protection protocol identifier is independent of the credential derivation protocol identifier and application version. Changes to manifest protection MUST NOT alter credential outputs.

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
| Master passphrase KDF | Argon2id v1.3 selected; benchmark required |
| Credential KDF salt | Fixed 16-byte ASCII protocol constant selected |
| Credential KDF parameters | 64 MiB, 3 iterations, parallelism 1, 32-byte output; benchmark required |
| Context derivation | HKDF-SHA-256 selected |
| Output stream PRF | HMAC-SHA-256 selected |
| Domain labels | Fixed ASCII labels recorded in Section 7 |
| Binary context and template-parameter encoding | Open; implementation-blocking |
| Master passphrase, service, account, and template canonicalization | Open; implementation-blocking |
| Template mapping | Rejection sampling selected; limits and initial catalogue open |
| Manifest KDF | Argon2id v1.3 with random 16-byte salt selected; benchmark required |
| Manifest key derivation | HKDF-SHA-256 selected |
| Manifest AEAD | XChaCha20-Poly1305 selected |
| Manifest nonce | Random 24-byte nonce selected |
| Manifest AAD and envelope encoding | Open; implementation-blocking |
| Protocol identifier values | Open; implementation-blocking |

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
