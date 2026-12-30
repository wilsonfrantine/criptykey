# CriptyKey v2 — Roadmap

**Status:** Draft  
**Last updated:** 2026-12-29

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

- [ ] Select master passphrase KDF.
- [ ] Define KDF parameters and benchmarks.
- [ ] Select credential derivation construction.
- [ ] Define domain separation.
- [x] Select initial input canonicalization rules and TLV encoding model; freeze IDNA profile, TLV tags, and bounds before implementation.
- [ ] Define credential output mapping.
- [x] Select initial immutable template catalogue and generation limits; verify with vectors before implementation.
- [ ] Define protocol version format.
- [ ] Specify manifest encryption and authentication.
- [ ] Review the complete specification.
- [ ] Approve `CRYPTO-SPEC.md`.

**Milestone:** An implementation-ready cryptographic protocol.

## Phase 3 — Cryptographic Core

- [ ] Initialize Rust workspace.
- [ ] Implement input validation and canonicalization.
- [ ] Implement master passphrase processing.
- [ ] Implement domain-separated derivation.
- [ ] Implement credential generation.
- [ ] Implement template handling.
- [ ] Implement revision handling.
- [ ] Add deterministic test vectors.
- [ ] Add cross-platform compatibility tests.
- [ ] Review secret memory handling.

**Milestone:** A tested, deterministic Rust library.

## Phase 4 — Application Layer

- [ ] Implement application state management.
- [ ] Implement Stateless mode.
- [ ] Implement credential generation workflow.
- [ ] Implement session lifecycle.
- [ ] Implement explicit clipboard interaction.
- [ ] Implement error handling.
- [ ] Ensure generation works offline.

**Milestone:** A functional application without managed rotation.

## Phase 5 — Managed Rotation

- [ ] Define manifest format.
- [ ] Implement manifest encryption and authentication.
- [ ] Implement manifest loading and validation.
- [ ] Implement revision tracking.
- [ ] Implement pending rotation state.
- [ ] Implement rotation confirmation.
- [ ] Detect synchronization conflicts.
- [ ] Test recovery and rollback scenarios.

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
