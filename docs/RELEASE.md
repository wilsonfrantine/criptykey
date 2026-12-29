# CriptyKey v2 — Release Process

**Status:** Draft  
**Last updated:** 2026-12-29

## 1. Purpose

This document defines the process for building, validating, signing, and publishing CriptyKey releases.

The release process must preserve application integrity and provide users with a reliable way to verify downloaded binaries.

## 2. Release Channels

### Development

- Frequent changes.
- May contain incomplete functionality.
- Not recommended for production credentials.

### Stable

- Approved functionality.
- Required tests passing.
- Documented limitations.
- Security review completed to the extent appropriate for the release.

## 3. Versioning

CriptyKey follows Semantic Versioning:

`MAJOR.MINOR.PATCH`

Protocol versions are independent of application versions.

An application update MUST NOT silently change the behavior of an existing cryptographic protocol version.

## 4. Pre-Release Checklist

Before publishing a release:

- [ ] Confirm the intended Git branch and commit.
- [ ] Review pending changes.
- [ ] Verify the approved cryptographic specification.
- [ ] Run formatting checks.
- [ ] Run static analysis.
- [ ] Run unit tests.
- [ ] Run integration tests.
- [ ] Verify cryptographic test vectors.
- [ ] Run dependency audits.
- [ ] Validate supported platform builds.
- [ ] Review security-sensitive changes.
- [ ] Update `CHANGELOG.md`.
- [ ] Update documentation.
- [ ] Confirm release notes.

## 5. Build Requirements

Release builds should:

- Use documented toolchain versions.
- Use locked dependency versions.
- Be generated from a known Git commit.
- Avoid embedding secrets or development credentials.
- Avoid unnecessary permissions.
- Be built in a controlled environment.

Build instructions must be documented and reproducible where practical.

## 6. Release Integrity

The project should provide:

- Checksums for release artifacts.
- Cryptographic signatures for release artifacts.
- Source code corresponding to the release.
- Release notes identifying the version and commit.

Signing keys must be protected and must never be stored in the public repository.

## 7. Publishing

Stable releases should be published through GitHub Releases.

Each release should include:

- Version number.
- Supported platforms.
- Installation instructions.
- Release notes.
- Artifact checksums.
- Signature verification instructions.
- Known limitations.

## 8. Rollback and Withdrawal

If a release contains a critical issue:

1. Stop recommending the affected release.
2. Publish a warning.
3. Investigate the issue.
4. Prepare a corrected release.
5. Document the affected versions and remediation.

Do not silently replace published release artifacts.

## 9. Protocol Compatibility

Release management must preserve cryptographic reproducibility.

- Existing protocol versions must remain available.
- Protocol changes require explicit versioning.
- Application version changes must not imply protocol changes.
- Migration requirements must be documented.

## 10. Post-Release

After publication:

- Verify that artifacts are accessible.
- Verify checksums and signatures.
- Confirm release notes are accurate.
- Monitor reported issues.
- Document relevant fixes in the changelog.

## 11. Future Improvements

The release pipeline may later include:

- Automated cross-platform builds.
- Reproducible build verification.
- Software Bill of Materials (SBOM).
- Automated dependency monitoring.
- Hardware-backed release signing.
- Independent binary verification.

## 12. Release Principle

**Users must be able to identify what they downloaded, where it came from, and whether it has been modified.**
