# CriptyKey

Deterministic credential generation with user-controlled secrets.

CriptyKey generates reproducible, independent credentials
from a master passphrase and contextual parameters.

## Principles

- No credential storage.
- No backend or user accounts.
- Offline-first operation.
- Deterministic cross-platform generation.
- Independent credential derivation per service and account.
- Optional encrypted metadata for credential rotation.
- Open-source cryptographic specification.
- Explicit cryptographic protocol versioning and documented security limitations.

## Architecture

The project is being rebuilt around a Rust cryptographic core
with native cross-platform interfaces.

## Project status

CriptyKey `1.0.0` is preparing for public open-source release on `main` (crates `criptykey-core`, `criptykey-app`, `criptykey-manifest`, and `criptykey-desktop`; static download site in `site/`).

The cryptographic specification (`CRYPTO-SPEC.md`) is **maintainer-approved for `1.0.0`** with **no independent third-party security audit**. See [SECURITY-REVIEW-P7.md](docs/SECURITY-REVIEW-P7.md) for documented limitations.

See the `docs/` directory for architectural documentation:

- [Installation and Verification](docs/INSTALL.md)
- [Support Policy](docs/SUPPORT.md)
- [Release Process & Go/No-Go Gates](docs/RELEASE.md)
- [Draft `1.0.0` Release Notes](docs/RELEASE-NOTES-v1.0.0-DRAFT.md)
- [Phase 7 Internal Security Review](docs/SECURITY-REVIEW-P7.md)

## Legacy

The original implementation is preserved in the
`legacy/v1` Git branch.
