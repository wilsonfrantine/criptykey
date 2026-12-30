# CriptyKey v2 — Product Definition

**Status:** Draft  
**Version:** 2.0  
**Project:** CriptyKey  
**Purpose:** Product definition and scope

---

## 1. Product Overview

CriptyKey is an offline-first, deterministic credential generation application.

Its purpose is to allow users to generate, reproduce and rotate independent passwords for different online services using a single master passphrase.

Instead of storing credentials in a conventional password vault, CriptyKey derives them deterministically from a master secret and contextual parameters.

Given the same inputs and protocol version, the application must always produce exactly the same credential.

CriptyKey is designed to minimize the amount of sensitive information that needs to be stored, synchronized or entrusted to external services.

**Core principle:**

> By avoiding persistent credential storage, CriptyKey reduces the amount of credential data exposed through local-storage compromise. Temporary exposure in memory, the clipboard, and the operating system remains possible.

CriptyKey is not intended to replace every feature of a conventional password manager. It addresses a narrower problem: independently reproducing strong credentials without maintaining a database of passwords.

## 2. Product Principles

The product is guided by the following principles.

### 2.1 User Ownership

The user controls the master passphrase and the credentials derived from it.

No external account, subscription, authentication service or proprietary backend is required.

The cryptographic specification must be public and independently implementable.

Security must never depend on keeping the algorithm or its implementation secret.

### 2.2 No Credential Storage

CriptyKey must never persist:

- Master passphrases.
- Generated passwords.
- Derived cryptographic keys.
- Other reusable credential secrets.

Sensitive information should exist in application memory only for the time necessary to perform its operation.

Memory cleanup must be implemented on a best-effort basis, acknowledging platform and operating-system limitations.

### 2.3 Offline-First Operation

Credential generation must work without an internet connection.

No network communication is required for cryptographic operations.

The application must not depend on external APIs, authentication servers or cloud infrastructure.

### 2.4 Deterministic Generation

Credential generation must be reproducible across supported platforms.

Identical inputs and identical protocol versions must produce identical outputs.

The initial draft canonicalization rules are specified in `CRYPTO-SPEC.md`: master passphrase and account identifiers use Unicode NFC and UTF-8; service identifiers use lowercase IDNA ASCII; revision is a `u64`; protocol and template identifiers are immutable ASCII values. The exact IDNA profile remains pending.

### 2.5 Independent Credentials

Different services and accounts must produce independently derived credentials.

Compromise of a credential from one service must not directly expose credentials belonging to other services.

This property must be supported by the cryptographic construction, not by obscurity of service identifiers.

### 2.6 Minimal Complexity

Security mechanisms must have a demonstrable purpose.

Avoid unnecessary secrets, persistence layers, network services and cryptographic constructions.

Prefer established cryptographic primitives and independently reviewed implementations.

## 3. Credential Generation Model

A generated credential is a deterministic function of the following inputs:

- Master passphrase.
- Service identifier.
- Account identifier.
- Credential revision.
- Output template.
- Cryptographic protocol version.

Conceptually:

`Credential = Generate(MasterSecret, Service, Account, Revision, Template, ProtocolVersion)`

The actual cryptographic construction is defined separately in `CRYPTO-SPEC.md`.

### 3.1 Master Passphrase

The master passphrase is the primary user-controlled secret.

It is the only secret that the user must remember and provide to CriptyKey.

Its entropy, normalization, derivation and resistance to offline guessing are critical security requirements.

The application must never persist or transmit it.

### 3.2 Service Identifier

The service identifier distinguishes credential namespaces.

It should use a canonical representation to prevent accidental differences between platforms.

For example, the same service must not produce different credentials because of irrelevant differences in input formatting.

### 3.3 Account Identifier

The account identifier distinguishes multiple accounts belonging to the same service.

It may represent an email address, username or another stable identifier.

The user must be able to generate different credentials for multiple accounts on the same platform.

### 3.4 Credential Revision

A revision identifies a particular generation of a credential.

Revision changes must produce a different deterministic output, subject to the cryptographic construction and output constraints.

The revision number is independent of the cryptographic protocol version.

### 3.5 Output Template

An output template defines the formatting and constraints of the generated credential.

Templates may specify:

- Maximum or exact length.
- Allowed character sets.
- Required character categories.
- Excluded characters.
- Other service-specific restrictions.

The initial template identifiers are `ck-template-standard-v1`, `ck-template-alphanumeric-v1`, and `ck-template-numeric-v1`. Their exact definitions are recorded in `CRYPTO-SPEC.md`; identifiers and definitions must remain immutable across compatible implementations.

## 4. Operating Modes

CriptyKey provides two operating modes.

### 4.1 Stateless Mode

Stateless Mode is the default operating mode.

It requires no local database, metadata file or external service.

The user provides:

1. Master passphrase.
2. Service identifier.
3. Account identifier.
4. Output template, when applicable.

The application generates the initial credential deterministically.

No credential history or revision state is maintained.

The same inputs always reproduce the same credential.

Stateless Mode must remain fully functional even when all optional metadata features are disabled.

### 4.2 Managed Rotation Mode

Managed Rotation Mode is an optional extension for users who want to manage credential revisions without memorizing them.

It uses a local metadata manifest to maintain information associated with generated credentials.

The manifest may contain:

- Stable credential identifier.
- Service identifier.
- Account identifier.
- Current revision.
- Pending revision, when applicable.
- Output template identifier.
- Protocol version reference.
- Other non-secret information required for compatibility and recovery.

The manifest must never contain generated passwords, master passphrases or derived credential keys.

The manifest must be encrypted and authenticated using a construction derived from the master secret, with explicit cryptographic domain separation. The selected draft protection profile is Argon2id v1.3 with a fresh random salt, HKDF-SHA-256, and XChaCha20-Poly1305 with a fresh random nonce.

The draft manifest-protection protocol identifier is `ck-manifest-v1`. The envelope field sequence is documented in `MANIFEST-SPEC.md`; the plaintext schema and exact byte-level serialization remain open. All cryptographic protocols remain subject to final specification approval.

Users must be able to export, import, back up and synchronize the manifest through storage mechanisms they control.

CriptyKey must not operate its own synchronization infrastructure.

### 4.3 Optional Synchronization

Manifest synchronization is an optional user-controlled operation.

Possible storage providers include:

- Google Drive.
- iCloud Drive.
- Dropbox.
- Syncthing.
- Local removable storage.
- Other file synchronization services.

The application must not require integration with any particular provider.

Synchronization should operate on encrypted manifest files rather than individual credentials.

The synchronization model must account for:

- Concurrent modifications.
- Conflict detection.
- Interrupted updates.
- Atomic file replacement.
- Recovery of pending rotations.
- Version compatibility.

Conflicts must never be silently resolved by overwriting potentially newer information.

## 5. Credential Rotation

Credential rotation is a central product capability, but maintaining rotation state is optional.

Users who do not enable Managed Rotation Mode must still be able to generate credentials deterministically using explicit revision parameters.

Managed Rotation Mode removes the need to memorize revisions.

### 5.1 Rotation Workflow

The intended workflow is:

1. Select an existing credential.
2. Request a new revision.
3. Generate the new credential.
4. Copy the generated credential.
5. Update the credential on the external service.
6. Confirm successful external update.
7. Commit the new revision to the manifest.

CriptyKey cannot verify that an external service has successfully accepted a password change unless a separate integration is explicitly developed.

Therefore, the user must confirm the operation.

### 5.2 Pending Rotations

The application must support a pending rotation state.

This ensures that an interrupted operation does not cause the application to lose the ability to reproduce a newly generated credential.

The manifest must distinguish between:

- Current confirmed revision.
- Pending revision.

The user must be able to retrieve either revision when necessary.

### 5.3 Revision and Protocol Version Independence

Credential revision and cryptographic protocol version are separate concepts.

A revision changes an individual credential.

A protocol version changes the underlying generation specification.

Protocol upgrades must never silently alter previously generated credentials.

Compatibility and migration behavior are defined in `PROTOCOL-VERSIONING.md`.

## 6. Security Philosophy

CriptyKey aims to reduce exposure by minimizing persistent sensitive information.

It does not claim to eliminate all possible attacks.

The security model must explicitly consider:

- Offline guessing of the master passphrase.
- Compromised operating systems.
- Malicious or compromised application binaries.
- Memory inspection.
- Clipboard exposure.
- Keylogging and screen capture.
- Supply-chain compromise.
- Compromised synchronization providers.
- Malicious modifications to metadata manifests.
- Cryptographic attacks, including future quantum capabilities.

CriptyKey must use established cryptographic primitives and maintain a public, versioned cryptographic specification.

### 6.1 Post-Quantum Considerations

The cryptographic architecture should consider the long-term implications of quantum computing.

The design should prioritize established symmetric cryptographic constructions and conservative security margins.

The project must distinguish between:

- Security of the master secret.
- Security of the key derivation process.
- Security of derived credentials.
- Security of metadata encryption.
- Security under quantum search assumptions.

The application must not advertise universal post-quantum security when output length or other constraints do not justify such claims.

See `THREAT-MODEL.md` and `CRYPTO-SPEC.md`.

## 7. User Experience

The primary workflow must remain simple.

### 7.1 Initial Usage

The expected basic workflow is:

1. Open CriptyKey.
2. Enter the master passphrase.
3. Enter or select the service.
4. Enter or select the account identifier.
5. Generate the credential.
6. Copy the result.

No registration or initial cloud configuration is required.

### 7.2 Session Handling

CriptyKey may support temporary sessions to reduce repeated entry of the master passphrase.

A session may retain derived key material in memory for a configurable period.

Session handling must include:

- Explicit locking.
- Automatic locking after inactivity.
- Best-effort memory cleanup.
- No persistent session restoration.

### 7.3 Cross-Platform Experience

The application should provide a consistent experience across desktop and mobile platforms.

Identical cryptographic inputs must produce identical outputs regardless of operating system, processor architecture or user interface.

The interface must not introduce platform-specific normalization differences.

## 8. Application Architecture

The preferred implementation architecture is:

- Rust as the primary implementation language.
- Independent cryptographic core.
- Native graphical interface using Slint.
- Optional command-line interface.
- Potential WebAssembly compilation for alternative access.

The cryptographic core must not depend on the graphical interface.

The manifest implementation must be independent from credential generation.

The application must remain functional in Stateless Mode without initializing or accessing the manifest subsystem.

## 9. Explicitly Out of Scope

CriptyKey is not intended to provide:

- Conventional password vault functionality.
- Storage of generated credentials.
- Password autofill browser extensions.
- Password sharing between users.
- Team credential management.
- Identity management.
- Account recovery services.
- Mandatory cloud synchronization.
- Backend authentication.
- Password breach monitoring.
- Website integrations.
- Proprietary cryptographic algorithms.

These exclusions are intentional and preserve the project's focus.

## 10. Success Criteria

CriptyKey v2 will be considered successful when:

1. The same inputs reproduce identical credentials across supported platforms.
2. Different services and accounts produce independently derived credentials.
3. The application does not persist sensitive credential material.
4. Stateless Mode works without metadata files or network access.
5. Managed Rotation Mode supports reproducible credential revisions.
6. Encrypted manifests can be exported and imported safely.
7. Concurrent metadata changes are detected rather than silently overwritten.
8. Cryptographic behavior is defined by a public specification.
9. Automated test vectors verify cross-platform compatibility.
10. Security claims are documented and supported by technical evidence.

## 11. Related Documentation

- `ARCHITECTURE.md` — Software architecture and component responsibilities.
- `THREAT-MODEL.md` — Security threats, assumptions and mitigations.
- `CRYPTO-SPEC.md` — Cryptographic specification.
- `PROTOCOL-VERSIONING.md` — Protocol compatibility and evolution.
- `MANIFEST-SPEC.md` — Metadata manifest format and protection.
- `ROTATION-FLOW.md` — Credential rotation lifecycle.
- `DECISIONS.md` — Record of product and architectural decisions.

---

**CriptyKey: Your credentials, derived deterministically. No vault required.**
