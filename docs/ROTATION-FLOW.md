# CriptyKey v2 — Managed Rotation Flow

**Status:** Draft — State machine, persistence ordering, cancellation, conflict, and atomic write rules approved (`D-036`–`D-044`); UI/UX pending Phase 6

## 1. Scope

This document describes the optional Managed Rotation workflow implemented in `crates/criptykey-manifest`. Stateless Mode does not use this workflow and must remain fully functional without a manifest.

CriptyKey does not change credentials on external services. The user performs that operation and confirms its result.

## 2. Entry States and Invariants

Each managed entry is uniquely keyed by `(service_id, account_id, credential_protocol_id)` (`D-039`) and tracks:

- `entry_id` (16-byte non-secret identifier).
- `confirmed_revision` (`u64`) and `confirmed_template_id`.
- Optional `pending_rotation` (`pending_revision: u64`, `pending_template_id`).
- `service_id`, `account_id`, and `credential_protocol_id`.

Schema v1 contains no timestamps (`D-038`). State invariants:

- **Maximum 1 pending rotation per entry (`D-039`):** a new rotation MUST NOT start while `pending_rotation` is `Some(_)`.
- **Strict revision step:** whenever `pending_rotation` is `Some(p)`, `p.pending_revision == confirmed_revision.checked_add(1)`. Overflow at `u64::MAX` MUST be rejected explicitly.
- **Template change (`D-044`):** `confirmed_template_id` is never mutated in place. Changing `template_id` on an existing entry starts a pending rotation with `pending_revision = confirmed_revision + 1` and `pending_template_id = new_template_id`.
- **No auto-expiration or auto-promotion (`D-040`):** a pending rotation remains active until explicitly confirmed or cancelled.

### Formal State Machine

```text
  [Non-Existent] --add_entry--> [Idle(confirmed_rev, confirmed_tpl)]
                                   |                     ^
                                   | start_rotation      |
                                   | (same or new tpl;   | confirm_rotation
                                   |  checked +1 rev)    | (promotes pending,
                                   v                     |  clears pending)
                                [Pending(confirmed_rev, confirmed_tpl,
                                         pending_rev = confirmed_rev + 1,
                                         pending_tpl)] --+
                                   |
                                   | cancel_rotation
                                   | (retains confirmed_rev & confirmed_tpl,
                                   |  clears pending; confirmed_rev + 1 reusable)
                                   v
                                [Idle(confirmed_rev, confirmed_tpl)]
```

Forbidden transitions:
- `start_rotation` while already in `Pending`.
- `confirm_rotation` or `cancel_rotation` while in `Idle`.
- Mutating `confirmed_revision` or `confirmed_template_id` directly without passing through `Pending` + `confirm_rotation`.
- `start_rotation` when `confirmed_revision == u64::MAX`.

The persistent schema and serialization format are documented in `MANIFEST-SPEC.md` §2.1.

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

Cancellation must not change the confirmed revision or confirmed template. Cancellation must be an explicit user action and must be persisted before the pending state is considered cleared. Pending rotations do not auto-expire, and after cancellation `confirmed_revision + 1` may be reused by a subsequent `start_rotation` (`D-040`).

## 5. Persistence Ordering and Atomic Writes

The pending revision MUST be durably persisted, to the extent supported by the platform and storage API, before the corresponding new credential is displayed.

Each write follows `D-042`:
1. Encode the manifest as canonical binary TLV (`MANIFEST-SPEC.md` §2.1) into a zeroized buffer.
2. Encrypt with `criptykey_core::encrypt_manifest` using a fresh per-operation `Zeroizing<Vec<u8>>` passphrase (`D-043`).
3. Verify optimistic conflict check (`D-041`) against the on-disk file's raw `SHA-256` digest when updating an existing manifest.
4. Write the encrypted envelope to a uniquely named temporary file in the same directory (`0600` permissions on Unix).
5. Call `sync_all()` on the temporary file.
6. Atomically `rename()` the temporary file over the target path.
7. Call `sync_all()` on the parent directory when supported.
8. On any failure before `rename()`, remove the temporary file (best-effort) and preserve the previous manifest intact.

No automatic `.bak` files are created; backup/export is explicit. A failed write must be reported, and the application must not display a commit as successful when persistence failed.

The workflow must distinguish:

- Pending revision calculated.
- Pending state successfully persisted.
- Credential derived and displayed.
- External service update attempted by the user.
- User-confirmed external update.
- Confirmed revision successfully persisted.

These are separate events. If the application cannot establish that a write succeeded, it must preserve the previous file where possible and report an uncertain persistence state rather than silently continuing.

## 6. Synchronization Conflicts

On load, `criptykey-manifest` records the `SHA-256` digest of the raw encrypted file bytes and the authenticated `manifest_generation` (`u64`) (`D-041`). If the manifest changes on disk before a save commits, the write is aborted, both states are preserved, and a structured conflict error is returned.

Explicit inspection compares two authenticated manifests entry by entry (confirmed state, pending state, template, added/removed entries). Resolution requires explicit user selection per entry; automatic last-write-wins or timestamp-based selection is prohibited, and pending rotations are never discarded silently.

## 7. Stateless Mode

Stateless Mode accepts an explicit revision and credential derivation protocol version and derives the credential without reading or writing a manifest. No hidden state or network access may be required.

## 8. Remaining Open Decisions

- Platform-specific validation of atomic rename, directory sync, and file permissions on Windows.
- Phase 6 UI/UX flows for pending recovery, conflict resolution dialogs, and explicit backup/export.
