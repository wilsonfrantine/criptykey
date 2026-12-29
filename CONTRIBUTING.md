# Contributing to CriptyKey

Thank you for your interest in contributing to CriptyKey.

CriptyKey is an open-source project focused on deterministic credential generation, security, privacy, and simplicity.

## Before Contributing

Please read:

- `README.md`
- `AGENTS.md`
- `docs/PRODUCT.md`
- `docs/ARCHITECTURE.md`
- `docs/THREAT-MODEL.md`
- `docs/CRYPTO-SPEC.md`

Understand the project's principles before proposing changes.

## Contribution Guidelines

Contributions are welcome in areas such as:

- Documentation.
- Testing.
- Bug fixes.
- User interface.
- Accessibility.
- Build and development tooling.
- Performance improvements.
- Security reviews.

Keep changes focused and avoid unnecessary complexity.

## Cryptographic Contributions

Cryptographic changes require additional care.

Contributors MUST:

- Never introduce custom cryptographic primitives.
- Never change cryptographic behavior without updating `docs/CRYPTO-SPEC.md`.
- Never silently change established protocol behavior.
- Use established and reviewed cryptographic libraries.
- Include relevant test vectors.
- Document security implications.
- Request review before implementing unresolved cryptographic decisions.

Do not independently select cryptographic algorithms or parameters that are still marked as unresolved.

## Development Workflow

1. Fork the repository.
2. Create a focused branch.
3. Make your changes.
4. Add or update tests when applicable.
5. Run the relevant checks.
6. Update documentation when necessary.
7. Submit a pull request.

Use descriptive branch names, for example:

- `feature/credential-templates`
- `fix/input-validation`
- `docs/update-architecture`
- `test/derivation-vectors`

## Code Quality

Contributions should:

- Follow established project conventions.
- Prefer simple and maintainable solutions.
- Avoid unnecessary dependencies.
- Handle errors explicitly.
- Avoid logging sensitive information.
- Keep responsibilities separated between the cryptographic core, application layer, metadata manager, and UI.

## Testing

Every functional change should include appropriate tests.

Cryptographic changes require:

- Deterministic test vectors.
- Edge-case coverage.
- Cross-platform compatibility checks where applicable.
- Verification against the approved cryptographic specification.

See `docs/TESTING.md` for the testing strategy.

## Pull Requests

Pull requests should include:

- A concise description.
- The motivation for the change.
- Relevant tests and their results.
- Documentation updates, if applicable.
- Security implications, if any.

Keep pull requests focused and avoid combining unrelated changes.

## Reporting Security Vulnerabilities

Do not report exploitable security vulnerabilities through public issues.

Follow the private reporting process described in `SECURITY.md`.

## License

By contributing, you agree that your contributions will be distributed under the project's existing license.
