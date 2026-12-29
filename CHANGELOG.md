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
- Recorded the selected credential KDF, contextual derivation, deterministic output, and manifest-protection profiles.
- Documented the fixed-salt trade-off for deterministic credential derivation and offline-guessing risks for encrypted manifests.
- Established remaining protocol-encoding, template-limit, benchmark, and review gates before implementation.

## [Legacy] — Archived

The original CriptyKey implementation is preserved in the `legacy/v1` branch.

See the `v1-legacy-archive` Git tag for the archived version. The original release version is not asserted here.

No further maintenance is currently planned for v1.

---

Future releases will document changes under their respective version numbers and release dates.
