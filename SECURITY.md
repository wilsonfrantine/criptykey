# Security Policy

## Supported Versions

CriptyKey v2 is currently under development.

Once a stable release exists, security fixes will be prioritized for the latest supported stable release. The current v2 development branch has no production-release support commitment.

| Version | Supported |
|---|---|
| v2 (development; no stable release) | Best-effort triage; no release support commitment |
| v1 (legacy) | No |

See [docs/SUPPORT.md](docs/SUPPORT.md) for platform tiers, toolchain policy, and protocol compatibility guarantees.

## Reporting a Vulnerability

If you discover a security vulnerability, please report it privately.

**Do not disclose exploitable vulnerabilities through public issues before a fix or coordinated disclosure.**

Use GitHub's private vulnerability reporting feature when available:

https://github.com/wilsonfrantine/criptykey/security/advisories/new

If private reporting is unavailable, contact the maintainers through a verified private channel.

## What to Include

Please provide:

- A clear description of the vulnerability.
- Affected versions or commits.
- Steps to reproduce the issue.
- Potential security impact.
- Suggested mitigation, if available.

Do not include real master passphrases, generated credentials, or other sensitive personal information.

## Response Process

The maintainers will:

1. Acknowledge the report.
2. Assess its severity and impact.
3. Investigate and validate the issue.
4. Develop and test a fix.
5. Coordinate disclosure with the reporter.
6. Publish a security advisory when appropriate.

Response times may vary depending on severity and available resources.

## Scope

Security reports are particularly relevant to:

- Cryptographic derivation.
- Master passphrase handling.
- Secret exposure in memory.
- Manifest encryption and authentication.
- Credential generation and output mapping.
- Dependency and supply-chain vulnerabilities.
- Application update integrity.
- Data leakage through logs, files, or external communication.

## Security Limitations

CriptyKey cannot guarantee protection against a fully compromised operating system, malicious hardware, keyloggers, phishing, or compromise of the destination service.

The project does not claim formal certification or independent security audit unless explicitly documented.

## Responsible Disclosure

We ask security researchers to:

- Avoid accessing or modifying other users' data.
- Avoid service disruption.
- Allow reasonable time for investigation and remediation.
- Coordinate public disclosure with maintainers.

We appreciate responsible security research and contributions.
