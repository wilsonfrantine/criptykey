//! Error types for the CriptyKey desktop controller layer.
//!
//! Variants carry only static diagnostics, cryptographic/application/manifest
//! error values, or non-secret conflict fingerprints so formatting errors can
//! never leak passphrases, derived keys, generated credentials, paths, or
//! entry identifiers.

use core::fmt;

use criptykey_app::AppError;
use criptykey_core::CryptoError;
use criptykey_manifest::{ManifestError, SaveConflictReport, SaveFailure};

/// Error returned by [`crate::DesktopController`] operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DesktopError {
    /// Delegated `criptykey-app` session or clipboard error.
    App(AppError),
    /// Delegated `criptykey-manifest` storage, codec, or rotation error.
    Manifest(ManifestError),
    /// Optimistic manifest save detected an on-disk conflict (`D-041`).
    SaveConflict(SaveConflictReport),
    /// Delegated `criptykey-core` error.
    Crypto(CryptoError),
    /// A Managed Rotation operation required an authenticated loaded manifest.
    NoManifestLoaded,
    /// A Managed Rotation persistence operation required a configured manifest path.
    NoManifestPath,
    /// Invalid user-supplied desktop input (static message only).
    InvalidInput(&'static str),
}

impl From<AppError> for DesktopError {
    fn from(err: AppError) -> Self {
        Self::App(err)
    }
}

impl From<ManifestError> for DesktopError {
    fn from(err: ManifestError) -> Self {
        Self::Manifest(err)
    }
}

impl From<CryptoError> for DesktopError {
    fn from(err: CryptoError) -> Self {
        Self::Crypto(err)
    }
}

impl From<SaveFailure> for DesktopError {
    fn from(failure: SaveFailure) -> Self {
        match failure {
            SaveFailure::Conflict(report) => Self::SaveConflict(report),
            SaveFailure::Error(err) => Self::Manifest(err),
        }
    }
}

impl fmt::Display for DesktopError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::App(err) => write!(f, "{err}"),
            Self::Manifest(err) => write!(f, "{err}"),
            Self::SaveConflict(report) => write!(f, "{report}"),
            Self::Crypto(err) => write!(f, "{err}"),
            Self::NoManifestLoaded => f.write_str("no manifest is currently loaded"),
            Self::NoManifestPath => f.write_str("no manifest file path is selected"),
            Self::InvalidInput(msg) => write!(f, "invalid input: {msg}"),
        }
    }
}

impl std::error::Error for DesktopError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::App(err) => Some(err),
            Self::Manifest(err) => Some(err),
            Self::Crypto(err) => Some(err),
            Self::SaveConflict(_)
            | Self::NoManifestLoaded
            | Self::NoManifestPath
            | Self::InvalidInput(_) => None,
        }
    }
}

/// Formats a [`DesktopError`] as a clear, actionable Portuguese UI message
/// guaranteed never to contain passphrases, credentials, derived keys, secret
/// identifiers, or raw internal/technical jargon.
pub fn format_user_error(err: &DesktopError) -> String {
    match err {
        DesktopError::App(app_err) => match app_err {
            AppError::SessionLocked => "Sessão bloqueada. Desbloqueie com sua frase mestre.".to_owned(),
            AppError::SessionExpired => {
                "Sessão expirada por inatividade. Desbloqueie novamente para continuar.".to_owned()
            }
            AppError::NoActiveCredential => {
                "Nenhuma senha gerada para esta ação. Gere uma senha primeiro.".to_owned()
            }
            AppError::ClipboardFailure(_) => {
                "Não conseguimos acessar a área de transferência agora. Se você copiou uma senha, use \"Limpar agora\" para tentar limpar."
                    .to_owned()
            }
            AppError::Crypto(crypto_err) => format_crypto_error(crypto_err),
        },
        DesktopError::Crypto(crypto_err) => format_crypto_error(crypto_err),
        DesktopError::Manifest(manifest_err) => match manifest_err {
            ManifestError::Crypto(crypto_err) => format_crypto_error(crypto_err),
            ManifestError::UnsupportedSchemaVersion(_) => {
                "Este arquivo foi criado por uma versão mais nova ou incompatível do CriptyKey. Nenhuma alteração foi feita."
                    .to_owned()
            }
            ManifestError::InvalidFormat(_) => {
                "O arquivo da lista está danificado ou em um formato inválido. Nenhuma alteração foi feita."
                    .to_owned()
            }
            ManifestError::LimitExceeded(_) => {
                "O arquivo da lista excede o limite permitido pelo CriptyKey. Nenhuma alteração foi feita."
                    .to_owned()
            }
            ManifestError::DuplicateEntry => {
                "Já existe uma conta cadastrada com este site e usuário.".to_owned()
            }
            ManifestError::DuplicateEntryId => {
                "O arquivo da lista contém registros duplicados e não pode ser usado como está."
                    .to_owned()
            }
            ManifestError::InvalidState(_) => {
                "Esta ação não está disponível para esta conta agora. Atualize a lista e tente novamente."
                    .to_owned()
            }
            ManifestError::InvalidInput(msg) => format_invalid_input(msg),
            ManifestError::Conflict(msg) => {
                if msg.contains("already exists") {
                    "Já existe um arquivo com esse nome. Escolha outro caminho para não sobrescrever seus dados."
                        .to_owned()
                } else {
                    "As duas cópias da lista têm diferenças que precisam da sua escolha. Nada foi sobrescrito."
                        .to_owned()
                }
            }
            ManifestError::UncertainPersistence(_) => {
                "Não conseguimos confirmar se a alteração foi gravada com segurança. Reabra a lista antes de tentar novamente."
                    .to_owned()
            }
            ManifestError::Io { kind, .. } => format_io_error(*kind),
        },
        DesktopError::SaveConflict(_) => {
            "Esta lista foi alterada em outro lugar antes de salvarmos. Nada foi sobrescrito — compare as duas cópias abaixo para escolher o que manter."
                .to_owned()
        }
        DesktopError::NoManifestLoaded => {
            "Nenhuma lista de contas está aberta. Abra ou crie uma lista primeiro.".to_owned()
        }
        DesktopError::NoManifestPath => "Escolha o arquivo da lista antes de continuar.".to_owned(),
        DesktopError::InvalidInput(msg) => format_invalid_input(msg),
    }
}

fn format_io_error(kind: std::io::ErrorKind) -> String {
    use std::io::ErrorKind;
    match kind {
        ErrorKind::NotFound => {
            "Arquivo não encontrado. Verifique o caminho escolhido e tente novamente.".to_owned()
        }
        ErrorKind::PermissionDenied => {
            "Sem permissão para acessar este arquivo. Verifique as permissões da pasta e tente novamente."
                .to_owned()
        }
        ErrorKind::AlreadyExists => {
            "Já existe um arquivo com esse nome. Escolha outro nome para não sobrescrever seus dados."
                .to_owned()
        }
        ErrorKind::InvalidInput | ErrorKind::InvalidData => {
            "O caminho ou arquivo informado não é válido. Confira e tente novamente.".to_owned()
        }
        _ => "Não foi possível ler ou gravar o arquivo agora. Verifique o caminho e o espaço disponível em disco."
            .to_owned(),
    }
}

fn format_invalid_input(msg: &str) -> String {
    match msg {
        "empty master passphrase" | "empty passphrase" => {
            "Digite sua frase mestre para continuar.".to_owned()
        }
        "master passphrase too long" => {
            "A frase mestre digitada é longa demais. Use uma frase menor e tente novamente."
                .to_owned()
        }
        "master passphrase is not valid utf-8" => {
            "A frase mestre contém caracteres inválidos. Digite novamente.".to_owned()
        }
        "empty account identifier" => {
            "Informe o usuário ou e-mail da conta para continuar.".to_owned()
        }
        "account identifier too long" => {
            "O usuário ou e-mail informado é longo demais.".to_owned()
        }
        "account identifier is not valid utf-8" => {
            "O usuário ou e-mail contém caracteres inválidos.".to_owned()
        }
        "empty service identifier" => "Informe o site ou serviço para continuar.".to_owned(),
        "service identifier too long" => {
            "O nome do site ou serviço é longo demais.".to_owned()
        }
        "service identifier is not valid utf-8" => {
            "O nome do site ou serviço contém caracteres inválidos.".to_owned()
        }
        "invalid service identifier"
        | "invalid service label structure"
        | "invalid service label length" => {
            "Informe apenas o endereço do site ou serviço (ex.: exemplo.com), sem http://, porta ou barras."
                .to_owned()
        }
        "service identifier must not contain spaces or url syntax" => {
            "Informe apenas o domínio do site (ex.: exemplo.com), sem espaços, http://, porta ou caminhos."
                .to_owned()
        }
        "service identifier must not have leading or trailing dot" => {
            "Remova o ponto no início ou no fim do nome do site e tente novamente.".to_owned()
        }
        "manifest entry not found" => {
            "Esta conta não está mais na lista aberta. Reabra a lista e tente novamente.".to_owned()
        }
        "invalid manifest file path" | "manifest path is not a regular file" => {
            "Escolha um arquivo válido para a lista de contas.".to_owned()
        }
        "no active conflict session" => {
            "Nenhuma comparação de cópias está aberta no momento.".to_owned()
        }
        "lineage selection required when manifest_id differs" => {
            "As duas listas foram criadas separadamente. Escolha qual identidade deseja manter antes de salvar."
                .to_owned()
        }
        "entry is not part of the active conflict diff" => {
            "Esta conta não faz parte das diferenças atuais.".to_owned()
        }
        "cannot keep remote for entry present only in local manifest" => {
            "Esta conta só existe nesta lista. Escolha \"Manter esta\" ou \"Remover\"."
                .to_owned()
        }
        "cannot keep local for entry present only in remote manifest" => {
            "Esta conta só existe na outra cópia. Escolha \"Usar outra\" ou \"Remover\"."
                .to_owned()
        }
        "cannot remove a modified entry during conflict resolution" => {
            "Para uma conta presente nas duas cópias, escolha \"Manter esta\" ou \"Usar outra\"."
                .to_owned()
        }
        _ => "Alguma informação não parece válida. Revise os campos e tente novamente.".to_owned(),
    }
}

fn format_crypto_error(err: &CryptoError) -> String {
    match err {
        CryptoError::AuthenticationFailure => {
            "Frase mestre incorreta ou arquivo danificado. Nenhuma alteração foi feita.".to_owned()
        }
        CryptoError::UnsupportedProtocolVersion => {
            "Esta versão do formato de senhas não é compatível com este aplicativo.".to_owned()
        }
        CryptoError::UnsupportedTemplate => {
            "Este formato de senha não está disponível nesta versão do aplicativo.".to_owned()
        }
        CryptoError::InvalidRevision => {
            "A versão da senha informada não é válida. Use zero ou um número inteiro positivo."
                .to_owned()
        }
        CryptoError::InvalidInput(msg) => format_invalid_input(msg),
        CryptoError::KdfFailure => {
            "Não foi possível validar sua frase mestre agora. Tente novamente.".to_owned()
        }
        CryptoError::DerivationFailure(_) => {
            "Não foi possível gerar a senha agora. Confira os dados e tente novamente.".to_owned()
        }
        CryptoError::InvalidManifest(_) => {
            "O arquivo da lista está danificado ou em um formato inválido. Nenhuma alteração foi feita."
                .to_owned()
        }
    }
}
