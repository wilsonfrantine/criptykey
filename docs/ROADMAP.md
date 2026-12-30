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
- [x] Review the complete specification (maintainer review; no independent third-party audit).
- [x] Approve `CRYPTO-SPEC.md` (maintainer-approved for `1.0.0` with explicit no-independent-audit caveat; Windows benchmark and cross-implementation UTS #46 vectors deferred).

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

- [x] Implement Slint interface (`crates/criptykey-desktop`, custom dark editorial design system with zero `std-widgets.slint`).
- [x] Design master passphrase input (pure unlock screen, immediate buffer zeroization, reveal toggle, passphrase tips sheet).
- [x] Design service and account input (stepped flow with subtle settings chip for format and revision).
- [x] Design template selection (overlay sheet with `Padrão`, `Letras e números`, and `Só números (PIN)` + revision stepper).
- [x] Design credential display (spotlight stage, masked by default, explicit copy, synchronized 30 s countdown and mandatory notice).
- [x] Implement Stateless workflow (default mode, zero filesystem/manifest access).
- [x] Implement Managed Rotation workflow (optional *Minhas contas* view, two-phase rotation, manual path entry with graceful `SystemFileDialog` fallback, explicit per-entry conflict resolution).
- [x] Improve accessibility and usability (explicit `accessible-name`/`accessible-role`, keyboard Escape/Return/Space, humanized Portuguese copy/errors, and automated UX/accessibility guardrail tests; native screen-reader, Windows `windows-sys`, Wayland multi-MIME hint, and `rfd` portal validation remain pending).

**Milestone:** Complete desktop user experience (draft — pending cross-platform runtime validation and Phase 7 review).

## Phase 7 — Security and Quality

- [x] Review cryptographic implementation (internal review recorded in `docs/SECURITY-REVIEW-P7.md`; independent review still required).
- [x] Run dependency audits (offline lockfile/tree snapshot completed in `docs/SECURITY-REVIEW-P7.md` + `rustsec/audit-check` job added to CI; live advisory DB scan pending online execution).
- [x] Add fuzz testing for parsers and input handling (deterministic offline seeded fuzz-style suites in `criptykey-core/tests/adversarial_fuzz.rs` and `criptykey-manifest/tests/adversarial_fuzz.rs`; continuous `cargo-fuzz`/`libfuzzer-sys` remains recommended online).
- [x] Test malformed and adversarial inputs.
- [x] Review memory handling (fixed `canonicalize_passphrase` NFC-expansion reallocation risk and Windows `GlobalFree` zeroization; `unsafe` confined to `clipboard.rs` `mod win32`).
- [x] Review release integrity (added `.github/workflows/ci.yml`; signed binaries, checksums, SBOM, and reproducible builds remain Phase 8).
- [ ] Conduct independent security review.
- [x] Document known limitations (`docs/SECURITY-REVIEW-P7.md`, `docs/THREAT-MODEL.md`).

**Milestone:** Release candidate ready for external review (pending online advisory scan, Windows benchmark/validation, cross-implementation vectors, and independent security review).

## Phase 8 — Distribution

- [x] Configure release builds (`[profile.release]` in `Cargo.toml` and `.github/workflows/release.yml` packaging Linux x86_64, Windows x86_64, and macOS ARM64 with `BUILD-INFO.txt` and `SHA256SUMS.txt`).
- [ ] Publish signed desktop binaries (workflow generates `SHA256SUMS.txt`, keyless GitHub build provenance attestations, and a draft release; pending green GH Actions builds and publication; persistent offline `minisign` key optional later).
- [x] Document installation and verification (`docs/INSTALL.md`, linked from `README.md` and `docs/README.md`).
- [ ] Publish release notes (draft prepared in `docs/RELEASE-NOTES-v1.0.0-DRAFT.md` and `CHANGELOG.md` updated; publication pending release tag and green CI).
- [x] Define support policy (`docs/SUPPORT.md`, aligned with `SECURITY.md`).
- [ ] Prepare `1.0.0` public release (workspace bumped to `1.0.0`, `CRYPTO-SPEC.md` maintainer-approved with explicit caveats, UI updated to `Versão 1.0.0`; pending green GH Actions builds and Windows runtime verification).

**Milestone:** CriptyKey `1.0.0` public release (expect iterative `1.0.x` / `1.1.x` updates after real-world testing).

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
