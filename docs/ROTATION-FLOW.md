# CriptyKey v2 — Managed Rotation Flow

**Status:** Draft — Workflow requirements

## 1. Scope

This document describes the optional Managed Rotation workflow. Stateless Mode does not use this workflow and must remain fully functional without a manifest.

CriptyKey does not change credentials on external services. The user performs that operation and confirms its result.

## 2. Entry States

Each managed entry tracks at least:

- Current confirmed credential revision.
- Optional pending credential revision.
- Credential derivation protocol identifier.
- Template identifier and parameters.
- Service and account context.

The persistent schema requirements are documented in `MANIFEST-SPEC.md`. The exact schema and serialization format remain open decisions.

##  3. Rotation Lifecycle

1. Load and authenticate the manifest.
2. Select the service/account entry.
3. Read its current confirmed revision and verify that no unresolved pending rotation blocks a new rotation.
4. Calculate the next revision.
5. Record the next revision as pending in the manifest.
6. Persist the pending state successfully before displaying or relying on the new credential.
7. Derive and display the credential for the pending revision.
8. The user submits the credential to the external service.
9. The user explicitly confirms whether the external service accepted the change.
10. If confirmed, promote the pending revision to the current confirmed revision, clear the pending field, and persist the updated manifest.
11. If not confirmed, retain the previous confirmed revision and the pending revision until the user explicitly retries or cancels the operation.

CriptyKey MUST NOT claim that an external password change succeeded without user confirmation or a future, explicitly reviewed integration.

If derivation or persistence fails, the application must report the failure and must not present the operation as completed. If the final confirmation commit fails, the pending state must remain recoverable; the application must explain that the external service may already have changed while the manifest still records a pending operation.

## 4. Pending Rotation and Recovery

A pending revision must remain identifiable after application interruption. On restart, the application must explain that the external service state is unknown and allow the user to retrieve the pending credential again.

The application must not silently promote a pending revision to confirmed. The user must be able to access the previous confirmed revision and pending revision while resolving the operation.

Cancellation must not change the confirmed revision. Cancellation must be an explicit user action and must be persisted before the pending state is considered cleared. The exact retention and cancellation policy for pending metadata remains to be finalized.

## 5. Persistence Ordering

The pending revision MUST be durably persisted, to the extent supported by the platform and storage API, before the corresponding new credential is displayed. Writes should use an atomic replacement strategy where supported. A failed write must be reported, and the application must not display a commit as successful when persistence failed.

The workflow must distinguish:

- Pending revision calculated.
- Pending state successfully persisted.
- Credential derived and displayed.
- External service update attempted by the user.
- User-confirmed external update.
- Confirmed revision successfully persisted.

These are separate events. If the application cannot establish that a write succeeded, it must preserve the previous file where possible and report an uncertain persistence state rather than silently continuing.

## 6. Synchronization Conflicts

If the manifest changes on another device during a rotation, the application must detect the conflict and preserve both states. It must not automatically select a revision based only on timestamps or last-write-wins rules.

Conflict resolution must be explicit and must not discard a pending rotation without warning.

## 7. Stateless Mode

Stateless Mode accepts an explicit revision and credential derivation protocol version and derives the credential without reading or writing a manifest. No hidden state or network access may be required.

## 8. Open Decisions

- Exact state machine and allowed transitions.
- Whether multiple pending rotations per entry are permitted.
- Pending-operation expiration and cancellation behavior.
- Conflict resolution and merge rules.
- Atomic file-write and durability strategy per platform.
