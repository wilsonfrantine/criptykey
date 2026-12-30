# CriptyKey v2 Documentation

This directory contains the product, architecture, security, protocol, and development documentation.

## Core design

- [PRODUCT.md](PRODUCT.md) — Product definition, principles, and scope.
- [ARCHITECTURE.md](ARCHITECTURE.md) — Components and security boundaries.
- [DECISIONS.md](DECISIONS.md) — Accepted decisions and open questions.
- [THREAT-MODEL.md](THREAT-MODEL.md) — Assets, threats, mitigations, and residual risks.

## Cryptographic protocol

- [CRYPTO-SPEC.md](CRYPTO-SPEC.md) — Cryptographic requirements and approval criteria.
- [PROTOCOL-VERSIONING.md](PROTOCOL-VERSIONING.md) — Protocol identity, compatibility, and migration.
- [MANIFEST-SPEC.md](MANIFEST-SPEC.md) — Encrypted metadata envelope field sequence, canonical plaintext schema v1, protection requirements, and conflict rules.
- [ROTATION-FLOW.md](ROTATION-FLOW.md) — Managed Rotation lifecycle and recovery behavior.

## Engineering and delivery

- [ROADMAP.md](ROADMAP.md) — Development phases and milestones.
- [TESTING.md](TESTING.md) — Testing strategy.
- [SECURITY-REVIEW-P7.md](SECURITY-REVIEW-P7.md) — Phase 7 internal security and quality review.
- [RELEASE.md](RELEASE.md) — Build, signing, release process, and Go/No-Go gates.
- [INSTALL.md](INSTALL.md) — Installation, source build, and artifact verification guide.
- [SUPPORT.md](SUPPORT.md) — Supported versions, platforms, and protocol compatibility policy.
- [RELEASE-NOTES-v1.0.0-DRAFT.md](RELEASE-NOTES-v1.0.0-DRAFT.md) — Draft release notes for CriptyKey `1.0.0`.

Repository-level policies are documented in `../AGENTS.md`, `../CONTRIBUTING.md`, and `../SECURITY.md`.
