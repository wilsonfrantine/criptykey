# CriptyKey v2 — Cryptographic Specification

**Status:** Maintainer-approved for `1.0.0` (no independent third-party security audit; Windows benchmark and cross-implementation UTS #46 vectors deferred)
**Scope:** CriptyKey v2 architecture (app release line `1.x`)  
**Last updated:** 2026-12-30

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

The following canonicalization rules are selected for the initial credential protocol:

| Input | Canonical representation |
|---|---|
| Master passphrase | Unicode NFC, then UTF-8; preserve leading, trailing, and internal whitespace exactly; no trimming or case conversion |
| Service identifier | IDNA-to-ASCII domain form, lowercase ASCII; no URL scheme, path, query, fragment, or port |
| Account identifier | Unicode NFC, then UTF-8; case-sensitive; preserve whitespace exactly |
| Credential revision | Unsigned 64-bit integer (`u64`), big-endian in binary encoding |
| Template identifier | Immutable ASCII protocol identifier; case-sensitive |
| Credential protocol identifier | Immutable ASCII protocol identifier; case-sensitive |

The approved IDNA profile for `service_id` is **Unicode UTS #46 Non-Transitional** with the following options:

| Option | Value |
|---|---|
| Processing mode | Non-Transitional |
| `UseSTD3ASCIIRules` | `true` |
| `CheckHyphens` | `true` |
| `CheckBidi` | `true` |
| `CheckJoiners` | `true` |
| `VerifyDnsLength` | `true` |
| Output case | Lowercase ASCII |
| Single-label valid hostnames (e.g., `localhost`) | Permitted |
| Trailing root dot (`.`, including Unicode-mapped `\u{3002}`, `\u{FF0E}`, `\u{FF61}`) | Rejected |
| Leading dot, empty labels, URLs, schemes, ports, paths, queries, fragments, spaces, underscores | Rejected |

Because UTS #46 tables evolve with Unicode releases, implementations MUST pin and record the exact IDNA library version and embedded Unicode UTS #46 data version used to generate and validate interoperability test vectors. The current reference workspace pins:

| Component | Pinned Version | Data Standard |
|---|---|---|
| `idna` | `1.1.0` | UTS #46 Non-Transitional |
| `idna_adapter` | `1.2.2` | ICU4X adapter |
| `icu_normalizer` / `icu_normalizer_data` | `2.4.0` | Unicode `18.0.0`, CLDR `49.0.0` |
| `icu_properties` / `icu_properties_data` | `2.4.0` | Unicode `18.0.0`, CLDR `49.0.0` |
| `unicode-normalization` | `0.1.26` | Unicode `18.0.0` |

A service identifier is a service namespace identifier, not a general URL. Empty service and account identifiers MUST be rejected. Empty master passphrases MUST be rejected.

The master passphrase MUST be normalized to NFC before UTF-8 encoding. No trimming, lowercasing, or other whitespace transformation is permitted. Account identifiers are case-sensitive after NFC normalization.

Binary context fields use a canonical TLV encoding: a 2-byte unsigned field type (`u16`, big-endian), followed by a 4-byte unsigned value length (`u32`, big-endian), followed by exactly that many value bytes. Fields appear in the specified ascending field-type order; duplicate, missing, unknown, or out-of-order fields are rejected. Revision is encoded as exactly 8 big-endian bytes inside its TLV value. Text values use their canonical UTF-8 or ASCII bytes as specified above.

The approved `ck-cred-v1` TLV field-type assignments are:

| Tag (`u16` BE) | Field | Encoding |
|---:|---|---|
| `0x0001` | `credential_protocol_id` | ASCII bytes (case-sensitive) |
| `0x0002` | `service_id` | Canonical lowercase IDNA ASCII bytes |
| `0x0003` | `account_id` | Canonical NFC UTF-8 bytes |
| `0x0004` | `revision` | `u64`, big-endian (exactly 8 bytes) |
| `0x0005` | `template_id` | ASCII bytes (case-sensitive) |

The approved input-size bounds are:

| Input | Bound |
|---|---|
| Master passphrase | `1..=1024` bytes (both raw UTF-8 and post-NFC UTF-8) |
| Service identifier | `1..=1024` raw UTF-8 bytes; canonical IDNA ASCII `1..=253` bytes (each label `1..=63` bytes) |
| Account identifier | `1..=512` bytes (both raw UTF-8 and post-NFC UTF-8) |
| Protocol identifier | `1..=64` ASCII bytes |
| Template identifier | `1..=64` ASCII bytes |

Implementations MUST NOT rely on platform-specific default string conversions or ambiguous concatenation.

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
| Salt bytes | ASCII `CriptyKey-v1-KDF` |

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

The binary context TLV tags (`0x0001..=0x0005`), input-size bounds, and domain-separation labels are specified in Sections 4, 7, and 11. Any future protocol extension MUST allocate distinct labels and identifiers.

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

1. Normalize the master passphrase to Unicode NFC and encode it as UTF-8, preserving all whitespace exactly, as specified in Section 4.
2. Run the Argon2id profile in Section 5 once per unlocked session, producing a 32-byte session root key.
3. Apply HKDF-SHA-256 Extract to the 32-byte Argon2id output using the exact ASCII salt `CriptyKey-Credential-v1`. The resulting 32-byte pseudorandom key (PRK) is retained only for the unlocked session; the Argon2id output is cleared immediately using best-effort zeroization.
4. For each credential request, apply HKDF-SHA-256 Expand with the session PRK. The `info` value is the exact ASCII domain label `CriptyKey/v2/credential-context-key` followed by the canonical TLV-encoded context, in this order: credential protocol identifier, service identifier, account identifier, revision, and template identifier. The output length is 32 bytes and is the context key. Template parameters are not separately supplied: each immutable template identifier resolves to exactly one definition.
5. Use HMAC-SHA-256 as a deterministic pseudorandom stream generator. Each 32-byte stream block is `HMAC-SHA-256(context_key, ASCII("CriptyKey/v2/candidate-stream") || candidate_index_u64be || block_index_u32be)`. Candidate index starts at zero and increments after a rejected complete candidate. Block index starts at zero for each candidate and increments for each subsequent HMAC block. Candidate and block counters are unsigned big-endian integers of the widths shown. Counter overflow MUST fail closed.
6. Consume the stream using the byte-to-alphabet rejection-sampling rules in Section 8. If a complete candidate fails a required character-class constraint, discard the entire candidate and increment the candidate index.

The domain-label byte strings above are fixed ASCII constants. The context is encoded with the TLV rules in Section 4; ad hoc concatenation or platform-dependent serialization is prohibited. The construction fixes the primitive sequence and key sizes but remains subject to complete protocol review.

The final construction MUST use established primitives and MUST NOT introduce custom cryptographic algorithms.

## 8. Credential Templates

Template identifiers are immutable and each identifier MUST resolve to exactly one definition. The initial catalogue is:

| Template ID | Length | Alphabet | Required classes |
|---|---:|---|---|
| `ck-template-standard-v1` | 20 | 94 printable ASCII characters from `!` (U+0021) through `~` (U+007E), excluding space | At least one uppercase ASCII letter, one lowercase ASCII letter, one digit, and one symbol (a printable non-space ASCII character outside `A`–`Z`, `a`–`z`, and `0`–`9`) |
| `ck-template-alphanumeric-v1` | 20 | 62 ASCII letters and digits | At least one uppercase ASCII letter, one lowercase ASCII letter, and one digit |
| `ck-template-numeric-v1` | 16 | ASCII digits `0`–`9` | None |

For the standard template, the alphabet is the 94 printable non-space ASCII characters in ascending byte order. For the alphanumeric template, the alphabet is ASCII `0`–`9`, `A`–`Z`, `a`–`z` in ascending byte order. The numeric alphabet is ASCII `0`–`9`. These orders are protocol data and MUST NOT vary by locale.

The maximum template output length is 128 alphabet entries. A template may define at most 16 required classes. A required class MUST be a non-empty set and MUST be a subset of the template alphabet. Impossible or structurally invalid templates MUST be rejected before generation. User-defined templates are deferred and are not part of the initial protocol catalogue.

For an alphabet of size `n`, where `2 <= n <= 256`, compute `limit = floor(256 / n) * n`. For each stream byte `b`, reject it when `b >= limit`; otherwise select alphabet index `b mod n`. This avoids modulo bias. Rejected bytes are discarded and the next stream byte is consumed. For `n = 256`, every byte is accepted.

A candidate consists of exactly the template's requested number of selected alphabet entries. A candidate is accepted only if it contains at least one member of every required class. If it fails any class constraint, discard the entire candidate; do not repair or mutate it. Candidate generation MUST stop after 65,536 complete candidate attempts per credential request (candidate indices 0 through 65,535). If no candidate is accepted within that limit, return an explicit generation error and never return a candidate that violates the template.

Because each unconstrained candidate is computationally pseudorandom and uniform over the alphabet raised to the requested length, rejecting candidates that fail the constraints yields a computationally uniform distribution over valid strings, subject to the HMAC-SHA-256 PRF assumption. The byte-to-index rejection step separately prevents modulo bias.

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

The initial credential derivation protocol identifier is `ck-cred-v1`. Protocol identifiers are ASCII and case-sensitive. An identifier MUST never be reused for different behavior. Protocol versions identify the exact cryptographic derivation rules.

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

The initial manifest-protection protocol identifier is `ck-manifest-v1`. It is independent of deterministic credential generation. The manifest MUST use the following initial protection profile:

- KDF: Argon2id version 1.3.
- KDF memory: 65,536 KiB (64 MiB).
- KDF iterations: 3.
- KDF parallelism: 1.
- KDF output: 32 bytes.
- KDF salt: 16 fresh random bytes generated by an operating-system-backed CSPRNG for each newly encrypted manifest. The salt is stored in the envelope and is not secret.
- Key separation: HKDF-SHA-256 Extract using the exact ASCII salt `CriptyKey/v2/manifest-extract`, followed by HKDF-SHA-256 Expand with `info` encoded as `ASCII("CriptyKey/v2/manifest-encryption-key") || u16_be(len(manifest_protocol_id)) || ASCII(manifest_protocol_id)`; output length 32 bytes.
- AEAD: XChaCha20-Poly1305.
- Nonce: 24 fresh random bytes generated by an operating-system-backed CSPRNG for every encryption operation. A nonce MUST NOT be reused with the same derived key.
- Authentication: the AEAD tag MUST be verified before plaintext is accepted.

The Cryptographic Core MUST derive manifest keys and perform AEAD operations. The Manifest Manager MUST NOT receive derived manifest keys. The manifest key MUST be cryptographically separated from credential derivation key material.

The canonical serialized envelope header, excluding the nonce field, MUST be supplied as AEAD associated data (AAD). It MUST bind the magic/format marker, envelope version, manifest-protection protocol identifier, KDF identifier and version, KDF parameters, KDF salt, AEAD identifier, and ciphertext-plus-tag length. The 24-byte nonce is supplied as the AEAD nonce input and is authenticated by the AEAD construction. Any change to AAD bytes or the nonce MUST cause authentication failure.

Before running Argon2id or allocating based on untrusted envelope values, implementations MUST validate the envelope length, field lengths, supported protocol and algorithm identifiers, and KDF parameters against a strict supported profile. Untrusted metadata MUST NOT be allowed to request arbitrary memory or processing. The approved `ck-manifest-v1` envelope layout is specified in `MANIFEST-SPEC.md` §4.1: `envelope_version = 1` (`0x0001`, `u16` BE), `max_identifier_len = 64` bytes, `max_envelope_size = 4,194,304` bytes (4 MiB), and `min_ciphertext_plus_tag_len = 16` bytes. The plaintext schema and rotation state machine remain open decisions.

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

## 15. Remaining Open Decisions and Validation Gates

| Decision or validation | Current state |
|---|---|
| Master passphrase canonicalization | Decided & implemented: NFC + UTF-8, `1..=1024` bytes (raw and post-NFC), whitespace preserved; UI handling implemented in `criptykey-desktop` (IME/OS buffers remain best-effort) |
| Service ID canonicalization | Decided & implemented: UTS #46 Non-Transitional (`UseSTD3ASCIIRules`, `CheckHyphens`, `CheckBidi`, `CheckJoiners`, `VerifyDnsLength`), lowercase ASCII, single-label allowed, trailing dot rejected, raw `1..=1024` bytes, canonical `1..=253` bytes; Unicode data version pinned in §4 (`idna 1.1.0`, `idna_adapter 1.2.2`, `icu_normalizer`/`icu_properties` `2.4.0` — Unicode `18.0.0`, CLDR `49.0.0` — `unicode-normalization 0.1.26`); cross-implementation interoperability vectors deferred until non-Rust implementations are planned |
| Account ID canonicalization | Decided & implemented: NFC + UTF-8, case-sensitive, whitespace preserved, `1..=512` bytes (raw and post-NFC) |
| TLV field-type assignments and input-size limits | Decided & implemented: `0x0001..=0x0005` and bounds recorded in Section 4 |
| Credential protocol identifier | `ck-cred-v1` (maintainer-approved for `1.0.0`; no independent audit) |
| Manifest-protection protocol identifier | `ck-manifest-v1` (maintainer-approved for `1.0.0`; no independent audit) |
| Template identifiers and initial definitions | Three initial templates selected, implemented, and tested against `specs/test-vectors/ck-cred-v1.json` |
| Template limits | Maximum length 128; maximum 16 required classes; 65,536 candidate attempts |
| Credential Argon2id profile | Selected & implemented (`64 MiB / t=3 / p=1`); Linux/WSL2 baseline measured (~108 ms); native Windows benchmark deferred to Windows release-candidate testing |
| Manifest Argon2id profile | Selected & implemented (`64 MiB / t=3 / p=1`); Linux/WSL2 baseline measured (~108 ms); native Windows benchmark deferred to Windows release-candidate testing |
| Manifest envelope encoding | Decided & implemented: `CKMF`, `envelope_version = 1`, length-prefixed ASCII IDs (`<= 64` bytes), big-endian unsigned ints, `max_envelope_size = 4 MiB`, `min_ciphertext_plus_tag_len = 16`, HKDF `info` framed with `u16` BE length prefix |
| Manifest plaintext schema and serialization | Decided & implemented: canonical binary TLV schema v1 (`D-037`, `D-038`), no timestamps, tested against `specs/test-vectors/ck-manifest-schema-v1.json` |
| Manifest rotation state machine and conflict resolution | Decided & implemented in `criptykey-manifest` (`D-039`–`D-044`); optimistic `SHA-256` + `manifest_generation` conflict detection |

Session timeout and inactivity-lock policy is an application-layer concern (not a cryptographic parameter) and is defined in `D-032` and implemented in `criptykey-app`.

The initial Argon2id target is approximately 250–750 ms per derivation, with a desirable upper bound of one second on the slowest supported reference device. These are evaluation targets, not guarantees. Parameters MUST remain fixed across devices for a given protocol identifier; per-device tuning is prohibited. If the profile is not viable on the validated platform set, it must be reconsidered before protocol freeze and any output-affecting change requires a new credential protocol identifier.

Initial local benchmark (not a cross-platform approval): on Linux 6.6.87.2-microsoft-standard-WSL2 x86_64 with a 12th Gen Intel Core i5-12450HX, `cargo run --release --example bench_argon2id` (`m=65536 KiB`, `t=3`, `p=1`, 5 iterations) measured `min=106.63 ms`, `median=108.34 ms`, `max=110.19 ms`. Approximately 108 ms on a modern desktop CPU is acceptable while retaining `64 MiB / t=3 / p=1`, as slower hardware is expected to trend into the 250–750 ms target range and the desirable one-second upper bound on the slowest supported reference device remains the limiting factor (see `D-026`). Real benchmarks will be collected on **Linux and Windows**, using **Linux as a provisional proxy for macOS and Android**; this is an explicit limitation and does not constitute native macOS or Android validation (see `D-018`, `D-026`).

**Approval status (2026-12-30):** Approved by the repository maintainer for the `1.0.0` open-source release line. No algorithm, parameter, or identifier was changed. **Explicit caveats:** no independent third-party cryptographic/security audit has been performed; native Windows Argon2id benchmarking (`D-018`, `D-026`) and additional cross-implementation UTS #46 interoperability vectors (`D-028`) remain deferred. See `SECURITY-REVIEW-P7.md` for the internal review and known limitations.

## 16. Approval Criteria

This specification may be approved when:

- All cryptographic primitives are selected.
- Parameters are documented and justified.
- Input encoding is unambiguous.
- Output mapping is fully defined.
- Security assumptions are documented.
- Test vectors are available.
- Independent review has been completed *(waived by maintainer for the non-commercial `1.0.0` open-source release; documented as a known limitation)*.

**Status note:** Maintainer approval authorizes `1.0.0` release preparation with explicit disclosure of the absence of independent review. It does not constitute formal certification or third-party audit.
