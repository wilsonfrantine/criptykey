# CriptyKey v2 — Decision Log

**Status:** Active  
**Last updated:** 2026-12-29

This document records important product, architectural, and security decisions.

Decisions should be updated when new evidence justifies a change. Historical decisions must not be silently rewritten.

## D-001 — Single Master Passphrase

**Status:** Accepted

CriptyKey uses one master passphrase as its only required user-provided secret.

**Rationale:**
- Reduces user complexity.
- Avoids mandatory seed management.
- Enables deterministic credential generation across devices.

**Rejected alternatives:**
- Mandatory secondary seed.
- Separate secret for each service.
- Locally stored master key.

## D-002 — Deterministic Credential Generation

**Status:** Accepted

Identical inputs and protocol versions must produce identical credentials.

**Rationale:**
- No credential database is required.
- Credentials can be reproduced on different devices.
- No synchronization of generated passwords is necessary.

## D-003 — No Conventional Password Vault

**Status:** Accepted

CriptyKey is not intended to replace conventional password managers.

Generated credentials can be stored in existing password managers when users want convenient access.

**Rationale:**

CriptyKey solves credential derivation, not credential storage.

## D-004 — Stateless Mode as Default

**Status:** Accepted

The default mode generates credentials without requiring a manifest or persistent metadata.

**Rationale:**
- Preserves the minimal architecture.
- Avoids mandatory file management.
- Keeps the core use case independent of synchronization.

## D-005 — Optional Managed Rotation

**Status:** Accepted

An optional manifest can track credential revisions and rotation state.

The manifest must never store generated credentials or master passphrases.

**Rationale:**

Users who need revision management can opt into it without adding complexity to the default workflow.

## D-006 — No Mandatory Backend

**Status:** Accepted

Credential generation must work locally and offline.

CriptyKey will not require a central server or account.

**Rationale:**
- Reduces infrastructure and operational dependencies.
- Minimizes external trust.
- Avoids centralized storage of sensitive information.

## D-007 — Optional External Metadata Synchronization

**Status:** Accepted

Users may synchronize encrypted manifests through storage services of their choice.

CriptyKey does not require a specific cloud provider.

**Rationale:**

Synchronization should remain independent from credential generation.

## D-008 — Rust Cryptographic Core

**Status:** Accepted

The cryptographic core will be implemented in Rust.

**Rationale:**
- Memory safety.
- Strong type system.
- Cross-platform support.
- Suitable ecosystem for cryptographic libraries.

Rust does not eliminate all memory exposure risks.

## D-009 — Slint User Interface

**Status:** Accepted

Slint is the selected UI framework for the initial native application.

**Rationale:**
- Native application approach.
- Rust integration.
- Cross-platform potential.

Platform-specific distribution and usability remain subjects for validation.

## D-010 — No Custom Cryptography

**Status:** Accepted

CriptyKey must use established cryptographic primitives and reviewed libraries.

**Rationale:**

Cryptographic constructions must not be invented or modified without rigorous analysis and review.

## D-011 — Protocol Version Is Independent of Credential Revision

**Status:** Accepted

Protocol version identifies derivation rules. Credential revision identifies a particular credential generation within those rules.

These concepts must never be conflated.

## D-012 — No Mandatory WASM Implementation

**Status:** Accepted

WASM is not part of the initial implementation.

**Rationale:**

The initial priority is a native application with a minimal and clearly defined security boundary.

A future WASM implementation may be considered separately.

## D-013 — No Telemetry by Default

**Status:** Accepted

The application must not collect telemetry or transmit sensitive information.

Credential generation must not require network access.

## D-014 — Cryptographic Parameters Must Be Explicit

**Status:** Accepted

Algorithms, parameters, encodings, and derivation rules must be formally specified before implementation.

**Rationale:**

Avoid undocumented assumptions and incompatible implementations.

## D-015 — Rotation Requires User Confirmation

**Status:** Accepted

CriptyKey cannot independently verify that an external service accepted a new credential.

The user must confirm successful rotation before the manifest commits the new revision.

## Open Decisions

The following decisions remain unresolved:

| Topic | Status |
|---|---|
| Master passphrase KDF | Open |
| KDF parameters | Open |
| Credential derivation construction | Open |
| Domain separation | Open |
| Input canonicalization | Open |
| Credential templates | Open |
| Manifest encryption | Open |
| Manifest synchronization conflict resolution | Open |
| Mobile distribution strategy | Open |
| CLI support | Future consideration |

## Decision Governance

New decisions should:

1. Have a unique identifier.
2. Describe the problem.
3. Record the selected approach.
4. Explain the rationale.
5. Document rejected alternatives.
6. Identify consequences and unresolved risks.

Security-sensitive decisions must be reflected in `CRYPTO-SPEC.md` or `THREAT-MODEL.md` when applicable.
