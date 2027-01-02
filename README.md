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

## Como funciona na prática

1. **Uma frase mestre para tudo, senhas diferentes em cada site:** você digita sua frase mestre uma vez ao abrir o app (ela nunca é salva). Para sua conta principal de e-mail ou banco, combine a senha gerada com autenticação em dois fatores (2FA); para sites secundários, basta informar o site e o usuário.
2. **Exemplo do dia a dia:** digite `exemplo.com` e `voce@email.com` → o CriptyKey recria a **1ª senha** (`Padrão`). Você copia, cola no site e a área de transferência é limpa automaticamente em 30 segundos.
3. **Vazou em um site? Troque só nele:** as outras contas não são afetadas. Use a lista opcional de contas (ou avance a versão em **Ajustes**) para gerar a **2ª senha** apenas para `exemplo.com`, atualize no site e clique em **Confirmar troca**.

### Perguntas frequentes

- **Guarda senhas?** Não. O CriptyKey não guarda sua frase mestre nem nenhuma senha gerada. A lista opcional anota apenas site, usuário, formato e qual senha está ativa (1ª, 2ª…).
- **Posso salvar a lista na nuvem ou em um pendrive?** Sim. O arquivo da lista (extensão recomendada `.ckmf`, ex.: `contas.ckmf`) fica totalmente criptografado no seu aparelho antes de ser gravado, então pode ser guardado no computador, pendrive ou serviço de nuvem.
- **E se eu perder o arquivo da lista?** Você não perde suas senhas. Como a geração é determinística, basta informar o site, o usuário, o formato e lembrar qual senha estava usando (1ª, 2ª…).
- **Preciso de outra frase mestre para a lista?** Recomendamos usar a mesma frase mestre da geração para não precisar memorizar duas. Tecnicamente a lista aceita uma frase diferente — isso separa os riscos, mas exige lembrar ambas.

## Architecture

The project is being rebuilt around a Rust cryptographic core
with native cross-platform interfaces.

## Project status

CriptyKey `1.1.0` is available on `main` (crates `criptykey-core`, `criptykey-app`, `criptykey-manifest`, and `criptykey-desktop`; static download site in `site/`).

The cryptographic specification (`CRYPTO-SPEC.md`) is **maintainer-approved for `1.0.0`** with **no independent third-party security audit**. See [SECURITY-REVIEW-P7.md](docs/SECURITY-REVIEW-P7.md) for documented limitations.

See the `docs/` directory for architectural documentation:

- [Installation and Verification](docs/INSTALL.md)
- [Support Policy](docs/SUPPORT.md)
- [Release Process & Go/No-Go Gates](docs/RELEASE.md)
- [`1.0.0` Release Notes](docs/RELEASE-NOTES-v1.0.0.md)
- [Phase 7 Internal Security Review](docs/SECURITY-REVIEW-P7.md)

## Legacy

The original implementation is preserved in the
`legacy/v1` Git branch.
