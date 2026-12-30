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
/// guaranteed never to contain passphrases, credentials, derived keys, or
/// secret identifiers.
pub fn format_user_error(err: &DesktopError) -> String {
    match err {
        DesktopError::App(app_err) => match app_err {
            AppError::SessionLocked => "Sessão bloqueada. Desbloqueie com a senha mestre.".to_owned(),
            AppError::SessionExpired => {
                "Sessão expirada por inatividade. Desbloqueie novamente.".to_owned()
            }
            AppError::NoActiveCredential => "Nenhuma credencial gerada para esta ação.".to_owned(),
            AppError::ClipboardFailure(msg) => {
                format!("Falha no clipboard: {msg}. Use 'Limpar agora' se necessário.")
            }
            AppError::Crypto(crypto_err) => format_crypto_error(crypto_err),
        },
        DesktopError::Crypto(crypto_err) => format_crypto_error(crypto_err),
        DesktopError::Manifest(manifest_err) => match manifest_err {
            ManifestError::Crypto(crypto_err) => format_crypto_error(crypto_err),
            ManifestError::UnsupportedSchemaVersion(ver) => {
                format!("Versão de schema do manifest desconhecida ou não suportada: {ver}.")
            }
            ManifestError::InvalidFormat(msg) => {
                format!("Arquivo de manifest corrompido ou formato inválido: {msg}.")
            }
            ManifestError::LimitExceeded(msg) => {
                format!("Arquivo de manifest excede o limite permitido: {msg}.")
            }
            ManifestError::DuplicateEntry => {
                "Já existe uma entrada com este serviço, conta e protocolo.".to_owned()
            }
            ManifestError::DuplicateEntryId => {
                "Identificador interno duplicado no manifest.".to_owned()
            }
            ManifestError::InvalidState(msg) => format!("Estado inválido da operação: {msg}."),
            ManifestError::InvalidInput(msg) => format!("Entrada inválida: {msg}."),
            ManifestError::Conflict(msg) => format!("Conflito de manifest: {msg}."),
            ManifestError::UncertainPersistence(msg) => format!(
                "Persistência incerta: {msg}. Recarregue o manifest antes de tentar novamente."
            ),
            ManifestError::Io { operation, kind } => {
                format!("Erro de E/S em '{operation}' ({kind:?}).")
            }
        },
        DesktopError::SaveConflict(report) => format!(
            "Conflito detectado ao salvar ({}, geração esperada {}, local {}). Use o painel de conflitos para comparar e resolver explicitamente.",
            report.reason(),
            report.expected_generation(),
            report.local_generation(),
        ),
        DesktopError::NoManifestLoaded => "Nenhum manifest carregado.".to_owned(),
        DesktopError::NoManifestPath => "Informe o caminho do arquivo de manifest.".to_owned(),
        DesktopError::InvalidInput(msg) => format!("Entrada inválida: {msg}."),
    }
}

fn format_crypto_error(err: &CryptoError) -> String {
    match err {
        CryptoError::AuthenticationFailure => {
            "Falha de autenticação: senha mestre incorreta ou arquivo de manifest adulterado."
                .to_owned()
        }
        CryptoError::UnsupportedProtocolVersion => {
            "Protocolo criptográfico não suportado.".to_owned()
        }
        CryptoError::UnsupportedTemplate => "Template de credencial não suportado.".to_owned(),
        CryptoError::InvalidRevision => "Revisão de credencial inválida.".to_owned(),
        CryptoError::InvalidInput(msg) => format!("Entrada inválida: {msg}."),
        CryptoError::KdfFailure => "Falha na derivação de chave (Argon2id).".to_owned(),
        CryptoError::DerivationFailure(msg) => {
            format!("Falha na derivação determinística da credencial: {msg}.")
        }
        CryptoError::InvalidManifest(msg) => {
            format!("Envelope de manifest corrompido ou inválido: {msg}.")
        }
    }
}
