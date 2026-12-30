# CriptyKey v2 — Roadmap

**Status:** Draft  
**Last updated:** 2026-12-30

## Phase 1 — Foundation

- [x] Create `v2-foundation` branch.
- [x] Preserve v1 in `legacy/v1`.
- [x] Archive v1 with a Git tag.
- [x] Establish repository structure.
- [x] Define product direction.
- [x] Document architecture.
- [x] Document threat model.
- [x] Establish cryptographic specification requirements.

## Phase 2 — Cryptographic Specification

- [x] Select master passphrase KDF (candidate profile recorded; benchmark pending).
- [ ] Define KDF parameters and benchmarks (candidate profile recorded; Windows benchmark and final validation pending).
- [x] Select credential derivation construction.
- [x] Define domain separation.
- [x] Select input canonicalization rules, UTS #46 profile, TLV tags (`0x0001..=0x0005`), and input-size bounds (pin Unicode data version and verify vectors).
- [x] Define credential output mapping.
- [x] Select initial immutable template catalogue and generation limits; verify with vectors before freeze.
- [x] Define draft protocol version format.
- [x] Specify manifest encryption, HKDF framing, envelope version (`1`), and envelope bounds (plaintext schema pending).
- [ ] Review the complete specification.
- [ ] Approve `CRYPTO-SPEC.md`.

**Milestone:** An implementation-ready cryptographic protocol.

## Phase 3 — Cryptographic Core

- [x] Initialize Rust workspace.
- [x] Implement input validation and canonicalization.
- [x] Implement master passphrase processing.
- [x] Implement domain-separated derivation.
- [x] Implement credential generation.
- [x] Implement template handling.
- [x] Implement revision handling.
- [x] Add deterministic test vectors (draft vectors in `specs/test-vectors/`; freeze still pending additional interoperability vectors and independent review).
- [ ] Add cross-platform compatibility tests.
- [ ] Review secret memory handling.

**Milestone:** A tested, deterministic Rust library.

## Phase 4 — Application Layer

- [x] Implement application state management.
- [x] Implement Stateless mode.
- [x] Implement credential generation workflow.
- [x] Implement session lifecycle.
- [x] Implement explicit clipboard interaction.
- [x] Implement error handling.
- [x] Ensure generation works offline.

**Milestone:** A functional application without managed rotation.

## Phase 5 — Managed Rotation

- [x] Define manifest format (plaintext TLV schema v1 in `MANIFEST-SPEC.md` and `specs/test-vectors/ck-manifest-schema-v1.json`; `ck-manifest-v1` remains draft pending benchmark/interop/independent review).
- [x] Implement manifest encryption and authentication (delegating to `criptykey-core`; per-operation `Zeroizing<Vec<u8>>` passphrase supply).
- [x] Implement manifest loading and validation (authentication before decode, bounds checks, atomic writes; native Windows replace/sync/permission validation pending).
- [x] Implement revision tracking.
- [x] Implement pending rotation state.
- [x] Implement rotation confirmation.
- [x] Detect synchronization conflicts (optimistic `SHA-256` + `manifest_generation`, structured diff, and explicit per-entry resolution).
- [x] Test recovery and rollback scenarios (documented offline rollback limitation without an external monotonic anchor).

**Milestone:** Optional rotation management without storing credentials.

## Phase 6 — User Interface

- [ ] Implement Slint interface.
- [ ] Design master passphrase input.
- [ ] Design service and account input.
- [ ] Design template selection.
- [ ] Design credential display.
- [ ] Implement Stateless workflow.
- [ ] Implement Managed Rotation workflow.
- [ ] Improve accessibility and usability.

**Milestone:** Complete desktop user experience.

## Phase 7 — Security and Quality

- [ ] Review cryptographic implementation.
- [ ] Run dependency audits.
- [ ] Add fuzz testing for parsers and input handling.
- [ ] Test malformed and adversarial inputs.
- [ ] Review memory handling.
- [ ] Review release integrity.
- [ ] Conduct independent security review.
- [ ] Document known limitations.

**Milestone:** Release candidate ready for external review.

## Phase 8 — Distribution

- [ ] Configure release builds.
- [ ] Publish signed desktop binaries.
- [ ] Document installation and verification.
- [ ] Publish release notes.
- [ ] Define support policy.
- [ ] Prepare v2 public release.

**Milestone:** CriptyKey v2 stable release.

## Future Possibilities

These items are intentionally outside the initial release scope:

- [ ] CLI interface.
- [ ] WASM implementation.
- [ ] Additional platform support.
- [ ] Additional credential templates.
- [ ] Independent protocol implementations.
- [ ] Reproducible build pipeline improvements.

## Development Principles

1. Security decisions precede implementation.
2. No custom cryptographic primitives.
3. No silent changes to established protocol versions.
4. Stateless generation remains the default.
5. Managed Rotation remains optional.
6. No backend dependency for credential generation.
7. Every milestone must include appropriate tests and documentation.

**Priority:** Complete and approve the cryptographic specification before implementing credential derivation.
