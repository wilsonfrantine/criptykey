# CriptyKey v2 — Managed Rotation Flow

**Status:** Draft — Workflow requirements

## 1. Scope

This document describes the optional Managed Rotation workflow. Stateless Mode does not use this workflow and must remain fully functional without a manifest.

CriptyKey does not change credentials on external services. The user performs that operation and confirms its result.

## 2. Entry States

Each managed entry tracks at least:

- Current confirmed revision.
- Optional pending revision.
- Protocol version.
- Template identifier.
- Service and account context.

The exact persistent schema is defined by `MANIFEST-SPEC.md`.

## 3. Rotation Lifecycle

1. Load and authenticate the manifest.
2. Select the service/account entry.
3. Read its current confirmed revision.
4. Propose the next revision without committing it.
5. Derive and display the credential for the pending revision.
6. The user submits the credential to the external service.
7. The user explicitly confirms whether the external service accepted the change.
8. If confirmed, commit the pending revision as the current confirmed revision.
9. If not confirmed, retain the prior confirmed revision and keep the pending state available for recovery or cancellation.

CriptyKey MUST NOT claim that an external password change succeeded without user confirmation or a future, explicitly reviewed integration.

## 4. Pending Rotation and Recovery

A pending revision must remain identifiable after application interruption. On restart, the application must explain that the external service state is unknown and allow the user to retrieve the pending credential again.

The application must not silently promote a pending revision to confirmed. The user must be able to access the previous confirmed revision and pending revision while resolving the operation.

Cancellation must not change the confirmed revision. The exact retention and cancellation policy for pending metadata remains to be finalized.

## 5. Persistence Ordering

The manifest must be safely written before the application relies on a newly persisted state. Writes should be atomic where supported. A failed write must be reported, and the application must not display a commit as successful when persistence failed.

The workflow must distinguish:

- Credential generated.
- External service update attempted by the user.
- User-confirmed external update.
- Manifest commit successfully persisted.

These are separate events.

## 6. Synchronization Conflicts

If the manifest changes on another device during a rotation, the application must detect the conflict and preserve both states. It must not automatically select a revision based only on timestamps or last-write-wins rules.

Conflict resolution must be explicit and must not discard a pending rotation without warning.

## 7. Stateless Mode

Stateless Mode accepts an explicit revision and protocol version and derives the credential without reading or writing a manifest. No hidden state or network access may be required.

## 8. Open Decisions

- Exact state machine and allowed transitions.
- Whether multiple pending rotations per entry are permitted.
- Pending-operation expiration and cancellation behavior.
- Conflict resolution and merge rules.
- Atomic file-write strategy per platform.
