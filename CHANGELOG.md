# Changelog

All notable changes to CriptyKey are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project follows [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added
- CriptyKey v2 foundation.
- Product definition and design principles.
- Architecture documentation.
- Threat model.
- Cryptographic specification requirements.
- Development roadmap.
- Architectural decision log.
- Security policy.
- Contribution guidelines.
- Testing strategy.
- Release process.

### Changed
- Established a new development direction focused on deterministic credential generation.

### Security
- Defined initial security objectives and threat boundaries.
- Recorded the draft credential and manifest protocol identifiers, canonicalization rules, Argon2id profiles, HKDF/HMAC derivation, initial template catalogue, and manifest envelope field sequence.
- Documented the fixed-salt trade-off for deterministic credential derivation and offline-guessing risks for encrypted manifests.
- Recorded remaining IDNA, field-tag, serialization, benchmark, test-vector, and independent-review gates before implementation.

## [Legacy] — Archived

The original CriptyKey implementation is preserved in the `legacy/v1` branch.

See the `v1-legacy-archive` Git tag for the archived version. The original release version is not asserted here.

No further maintenance is currently planned for v1.

---

Future releases will document changes under their respective version numbers and release dates.
