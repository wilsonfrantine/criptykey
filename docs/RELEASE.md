# CriptyKey v2 — Release Process

**Status:** Draft (Phase 8 release pipeline configured; public stable release gated)  
**Last updated:** 2026-12-30

## 1. Purpose

This document defines the process for building, validating, signing, and publishing CriptyKey releases.

The release process must preserve application integrity and provide users with a reliable way to verify downloaded binaries.

## 2. Release Channels

### Development

- Frequent changes.
- May contain incomplete functionality.
- Not recommended for production credentials.

### Pre-Release / Release Candidate (`v1.0.0-rc.N`)

- Tagged builds created from `main` for cross-platform testing and review.
- Marked as `prerelease: true` and created as a **draft** GitHub Release first.

### Stable (`1.x`)

- Maintainer-approved cryptographic specification (`CRYPTO-SPEC.md`).
- Required tests and online dependency audits passing on GitHub Actions.
- Documented limitations (including absence of independent third-party audit until performed).
- Artifact integrity via `SHA256SUMS.txt` and GitHub Build Provenance Attestations (`actions/attest-build-provenance@v2`); optional offline detached signatures if/when a maintainer key is established.

## 3. Versioning

CriptyKey follows Semantic Versioning:

`MAJOR.MINOR.PATCH`

Protocol versions are independent of application versions.

An application update MUST NOT silently change the behavior of an existing cryptographic protocol version.

The workspace version is `1.0.0` in `Cargo.toml` for the first public release line (`1.x`, with patch/minor updates like `1.0.1` / `1.1.0` expected after real-world testing). Cryptographic protocol identifiers (`ck-cred-v1`, `ck-manifest-v1`) are independent of the application version. `.github/workflows/release.yml` fails closed if a pushed tag's base version does not match `Cargo.toml`.

## 4. Pre-Release Go / No-Go Gates (`1.0.0` Public Release)

Status as of 2026-12-30:

| Gate | Status | Notes |
|---|---|---|
| `[profile.release]` configured | Ready | `opt-level = 3`, `lto = "thin"`, `codegen-units = 1`, `strip = "symbols"`, default `panic = "unwind"` |
| Workspace version bumped to `1.0.0` | Ready | `Cargo.toml` & `Cargo.lock` aligned; UI displays `Versão 1.0.0` |
| `CRYPTO-SPEC.md` maintainer approval | Ready | Approved 2026-12-30 with explicit no-independent-audit caveat |
| CI test/fmt/clippy/audit workflow | Ready | `.github/workflows/ci.yml` (resolve any online GH Actions failures before tagging) |
| Release build & packaging workflow | Ready | `.github/workflows/release.yml` (draft release, `SHA256SUMS.txt`, provenance attestation) |
| Installation & verification guide | Ready | [INSTALL.md](INSTALL.md) |
| Support policy | Ready | [SUPPORT.md](SUPPORT.md) |
| Draft release notes | Ready | [RELEASE-NOTES-v1.0.0-DRAFT.md](RELEASE-NOTES-v1.0.0-DRAFT.md) |
| Workspace tests & offline adversarial suites | Ready (Linux) | Cross-platform CI runs to be green before tagging |
| Artifact verification (checksums + provenance) | Ready (automated) | `SHA256SUMS.txt` + `actions/attest-build-provenance@v2` (keyless Sigstore/OIDC); persistent offline `minisign` key optional for future releases |
| Online GH Actions CI & `rustsec/audit-check@v2` | **Pending** | Fix any reported GH Actions build issues (including new `rfd`/`winresource`/WiX steps) before cutting `v1.0.0` |
| Windows runtime check via GH Actions artifact | **In progress** | Initial standalone tested (console & dialog issues identified); re-verify `.msi`, `.zip` (no console), icon, and native `rfd` dialog via RC/dry-run |
| macOS runtime check (`aarch64-apple-darwin`) | Deferred | Documented as pending native validation for `1.0.0` |
| Independent third-party security audit | Deferred | Not required as a blocker for non-commercial open-source `1.0.0`; disclosed openly |
| Windows Argon2id benchmark (`D-018`, `D-026`) & UTS #46 cross-impl vectors (`D-028`) | Deferred | Optional validation once Windows builds run / before non-Rust implementations |

## 5. Pre-Release Checklist

Before publishing a release:

- [ ] Confirm the intended Git branch and commit.
- [ ] Review pending changes.
- [ ] Verify the approved cryptographic specification.
- [ ] Run formatting checks (`cargo fmt --all -- --check`).
- [ ] Run static analysis (`cargo clippy`).
- [ ] Run unit, vector, integration, and adversarial tests (`cargo test --workspace --locked`).
- [ ] Verify cryptographic test vectors.
- [ ] Run online dependency audits (`rustsec/audit-check@v2` / `cargo audit`).
- [ ] Validate supported platform builds (Linux x86_64, Windows x86_64, macOS ARM64).
- [ ] Review security-sensitive changes.
- [ ] Bump `Cargo.toml` version and regenerate `Cargo.lock` if changed.
- [ ] Update `CHANGELOG.md` and finalize release notes from `RELEASE-NOTES-v1.0.0-DRAFT.md`.
- [ ] Sign `SHA256SUMS.txt` offline with the maintainer release key.
- [ ] Verify published artifacts, checksums, attestations, and detached signatures before un-drafting the GitHub Release.

## 6. Build Requirements and Release Profile

Release builds are configured in the workspace `Cargo.toml`:

```toml
[profile.release]
opt-level = 3
lto = "thin"
codegen-units = 1
strip = "symbols"
```

Rationale:

- `opt-level = 3`: Ensures Argon2id and UI performance match expected release timings.
- `lto = "thin"` and `codegen-units = 1`: Improves binary optimization and codegen ordering determinism while keeping CI memory/time practical.
- `strip = "symbols"`: Reduces archive size and avoids leaking unnecessary debug symbols/paths.
- `panic = "unwind"` (Cargo default, preserved intentionally): Allows `ZeroizeOnDrop` destructors to execute during unexpected panics rather than aborting immediately without cleanup.

Reference toolchain recorded during Phase 8 preparation: `rustc 1.101.0` / `cargo 1.101.0`. Every release archive includes `BUILD-INFO.txt` recording the exact `rustc --version`, `cargo --version`, commit SHA, target triple, and build command.

## 7. Automated Packaging Pipeline (`.github/workflows/release.yml`)

Triggered on pushing a `v*` tag (or manually via `workflow_dispatch` with `dry_run: true`):

1. **`verify` job (Linux):** runs `cargo fmt --check`, `cargo clippy --locked`, checks that tag base version matches `Cargo.toml`, and runs `rustsec/audit-check@v2`.
2. **`build` matrix:** runs `cargo test --workspace --locked` and `cargo build --release --locked -p criptykey-desktop --target <target>` for:
   - `x86_64-unknown-linux-gnu` (`.tar.gz`)
   - `x86_64-pc-windows-msvc` (`.zip` portable and per-user `.msi` via pinned WiX Toolset v5 `5.0.2` and `wix/criptykey.wxs`)
   - `aarch64-apple-darwin` (`.tar.gz`)
   Each package bundles the binary (with embedded icon and version metadata on Windows), `LICENSE`, `README.md`, `SECURITY.md`, `CHANGELOG.md`, `INSTALL.md`, `SUPPORT.md`, and `BUILD-INFO.txt`.
3. **`checksums-and-publish` job:**
   - Computes sorted `SHA256SUMS.txt`.
   - Fails closed if `MINISIGN_SECRET_KEY` is set without a reviewed, pinned signing installer step.
   - Generates GitHub Build Provenance Attestations (`actions/attest-build-provenance@v2`) for archives and `SHA256SUMS.txt`.
   - Creates a **draft** GitHub Release on `v*` tags (`prerelease: true` when the tag contains `-`), allowing maintainers to attach offline detached signatures and final release notes before publication.

## 8. Release Integrity and Signing Hygiene

The project should provide:

- Checksums (`SHA256SUMS.txt`) for release artifacts.
- Build provenance attestations (`gh attestation verify`).
- Detached cryptographic signatures (`SHA256SUMS.txt.minisig` or equivalent) created offline by maintainers.
- Source code corresponding to the release tag.
- Release notes identifying the version, commit, and known limitations.

Signing keys must be protected offline and must **never** be stored in the repository.

## 9. Publishing

Stable releases should be published through GitHub Releases by reviewing and un-drafting the workflow-created draft release.

Each release should include:

- Version number and Git commit.
- Supported platforms.
- Installation and verification instructions (link to [INSTALL.md](INSTALL.md)).
- Release notes.
- Artifact checksums, provenance attestations, and detached signatures.
- Known limitations and security review status.

## 10. Rollback and Withdrawal

If a release contains a critical issue:

1. Stop recommending the affected release.
2. Publish a warning.
3. Investigate the issue.
4. Prepare a corrected release.
5. Document the affected versions and remediation.

Do not silently replace published release artifacts.

## 11. Protocol Compatibility

Release management must preserve cryptographic reproducibility.

- Existing protocol versions must remain available.
- Protocol changes require explicit versioning.
- Application version changes must not imply protocol changes.
- Migration requirements must be documented.

## 12. Post-Release

After publication:

- Verify that artifacts are accessible.
- Verify checksums, attestations, and signatures.
- Confirm release notes are accurate.
- Monitor reported issues.
- Document relevant fixes in the changelog.

## 13. Future Improvements

The release pipeline may later include:

- Automated cross-platform code signing (Windows Authenticode / macOS notarization) once maintainer identities/certificates are established.
- Reproducible build verification across independent builders.
- Software Bill of Materials (SBOM, e.g., CycloneDX/SPDX).
- Automated dependency monitoring (Dependabot / Renovate).
- Hardware-backed release signing.
- Independent binary verification.

## 14. Release Principle

**Users must be able to identify what they downloaded, where it came from, and whether it has been modified.**
