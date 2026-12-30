# Agent Instructions

## Project identity

CriptyKey is a deterministic credential generation tool.

It is NOT a conventional password manager.

Its primary purpose is to generate and reproduce independent
credentials without storing passwords or requiring a backend.

## Architectural principles

1. Security takes precedence over convenience.
2. Minimize persistent storage of sensitive information.
3. Never store generated credentials.
4. Never store the master passphrase.
5. All cryptographic operations must happen locally.
6. No backend or mandatory third-party infrastructure.
7. Rotation metadata is optional.
8. Cryptographic protocol versions and credential revisions
   are independent concepts.

## Cryptographic restrictions

- Never invent cryptographic algorithms.
- Never replace approved primitives without explicit review.
- Never modify cryptographic parameters silently.
- Follow the selected cryptographic profile recorded in `docs/CRYPTO-SPEC.md`: Argon2id v1.3, HKDF-SHA-256, HMAC-SHA-256, and XChaCha20-Poly1305.
- Credential derivation MUST use the protocol-defined fixed 16-byte Argon2id salt; it MUST NOT use a random salt.
- Manifest protection MUST use a fresh 16-byte CSPRNG-generated Argon2id salt and a fresh 24-byte CSPRNG-generated XChaCha20-Poly1305 nonce for each encryption.
- Follow the selected canonicalization, template definitions, TLV field tags, input bounds, manifest envelope byte encoding, HKDF manifest info framing, and draft protocol identifiers in `docs/CRYPTO-SPEC.md`, `docs/MANIFEST-SPEC.md`, and `docs/PROTOCOL-VERSIONING.md`. Do not guess unresolved manifest plaintext serialization, rotation state-machine rules, conflict-resolution rules, or session-timeout policy.
- Never use conventional PRNGs for cryptographic purposes.
- Use an operating-system-backed CSPRNG through a reviewed library when a protocol operation explicitly requires randomness (for example, an AEAD nonce or manifest salt).
- Do not add randomness to deterministic credential derivation unless the approved protocol explicitly specifies it.
- Never claim post-quantum security without justification.
- All cryptographic decisions must be documented.
- Implementations must follow approved specifications.

## Development rules

- Rust is the primary language.
- Keep the cryptographic core independent from UI.
- Prefer minimal dependencies.
- Maintain reproducible builds where practical.
- Write automated tests.
- Ensure deterministic compatibility across platforms.

## Workflow

Before implementing cryptographic functionality:

1. Read the project specifications.
2. Identify unresolved decisions.
3. Document proposed alternatives.
4. Request approval for cryptographic decisions.

Do not invent missing requirements.

## Security review

Every implementation stage must report:

- Files created or modified.
- Tests executed.
- Test results.
- Dependencies introduced.
- Security implications.
- Unresolved issues.

Do not declare security properties that have not been verified.
