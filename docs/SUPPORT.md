# CriptyKey v2 — Support Policy

**Status:** Draft (applies once CriptyKey v2 reaches stable release)  
**Last updated:** 2026-12-30

## 1. Supported Versions

| Version / Branch | Status | Bug Fixes | Security Fixes | Notes |
|---|---|---|---|---|
| `v2` (development / pre-release) | Active development | Best effort | Best effort | Not recommended for production credentials until stable release |
| Latest stable `v2.x` | Planned | Yes | Yes (priority) | Supported once published as a non-draft stable release |
| Previous stable `v2.x` | Planned | Critical only (transition window) | Migration guidance | Users are expected to upgrade to the latest patch release |
| `v1` (`legacy/v1`, tag `v1-legacy-archive`) | Archived / EOL | No | No | Preserved for historical reference only |

Once a stable `v2.x` release exists, maintainers aim to issue security fixes for the latest stable minor release only, unless a critical migration issue requires a backport.

## 2. Supported Platforms

| Platform | Target Triple | Support Tier | Status |
|---|---|---|---|
| Linux (x86_64) | `x86_64-unknown-linux-gnu` | Tier 1 (Primary) | Built and tested locally and in CI |
| Windows (x86_64) | `x86_64-pc-windows-msvc` | Tier 2 (Target) | Built and tested in CI; native runtime validation pending |
| macOS (Apple Silicon) | `aarch64-apple-darwin` | Tier 2 (Target) | Built and tested in CI; native runtime validation pending |

Other platforms (Linux ARM64, Intel macOS, BSD, mobile, WASM) are outside the initial v2 release scope. Source builds may work, but are community-supported / best effort.

## 3. Protocol Compatibility Guarantee

CriptyKey strictly separates **application versions** from **cryptographic protocol versions**:

- `ck-cred-v1` and `ck-manifest-v1` are **maintainer-approved for the `1.0.0` release line** (without independent third-party audit; see [SECURITY-REVIEW-P7.md](SECURITY-REVIEW-P7.md)).
- Once a cryptographic protocol identifier is released, **application upgrades (`1.0.x`, `1.1.x`, etc.) will not silently change its derivation rules or output**.
- Incompatible cryptographic changes require a **new protocol identifier** (for example, `ck-cred-v2`), documented in `docs/PROTOCOL-VERSIONING.md` and `docs/CRYPTO-SPEC.md`.

## 4. Toolchain and Dependency Policy

- Releases are built using `--locked` against the committed `Cargo.lock`.
- Security updates to cryptographic or UI dependencies trigger a patch release when practical.
- Rust toolchain support follows recent stable Rust releases (`rustc 1.101.0` baseline recorded during Phase 8 preparation).

## 5. Security Reporting and Triage

Please follow [SECURITY.md](../SECURITY.md) for private vulnerability reporting and responsible disclosure.

Do **not** post exploitable vulnerabilities, real master passphrases, or generated credentials in public issues.

Response times are best effort, depending on severity and maintainer availability. CriptyKey is an open-source project without commercial SLA commitments unless explicitly stated otherwise.

## 6. What Is Outside Support Scope

- Recovering a forgotten master passphrase (mathematically impossible by design).
- Recovering generated credentials without the original master passphrase and context parameters.
- Recovering a deleted or overwritten manifest file (CriptyKey does not create automatic `.bak` copies — `D-042`).
- Protecting secrets on a compromised OS, rooted/malware-infected device, malicious hardware, or keylogger.
- Compromises of third-party services where generated credentials are used.
- Feature additions or security backports to legacy v1.
- Hosted backend services, synchronization servers, or user accounts (none exist by design).
