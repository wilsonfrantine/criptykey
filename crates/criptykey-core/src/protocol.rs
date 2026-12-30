//! Immutable, case-sensitive ASCII protocol and template identifiers.

use crate::error::CryptoError;

/// Draft credential derivation protocol identifier.
pub const CREDENTIAL_PROTOCOL_V1: &str = "ck-cred-v1";
/// Draft manifest-protection protocol identifier.
pub const MANIFEST_PROTOCOL_V1: &str = "ck-manifest-v1";

/// Standard printable ASCII template identifier.
pub const TEMPLATE_STANDARD_V1: &str = "ck-template-standard-v1";
/// Alphanumeric ASCII template identifier.
pub const TEMPLATE_ALPHANUMERIC_V1: &str = "ck-template-alphanumeric-v1";
/// Numeric ASCII template identifier.
pub const TEMPLATE_NUMERIC_V1: &str = "ck-template-numeric-v1";

/// Maximum allowed length in bytes for any protocol or template identifier.
pub const MAX_IDENTIFIER_BYTES: usize = 64;

/// Supported credential derivation protocol identifiers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CredentialProtocol {
    V1,
}

impl CredentialProtocol {
    /// Parses a case-sensitive ASCII protocol identifier without fallback.
    pub fn parse(raw: &str) -> Result<Self, CryptoError> {
        if raw.is_empty() || raw.len() > MAX_IDENTIFIER_BYTES || !raw.is_ascii() {
            return Err(CryptoError::UnsupportedProtocolVersion);
        }
        match raw {
            CREDENTIAL_PROTOCOL_V1 => Ok(Self::V1),
            _ => Err(CryptoError::UnsupportedProtocolVersion),
        }
    }

    /// Returns the canonical ASCII protocol identifier.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::V1 => CREDENTIAL_PROTOCOL_V1,
        }
    }
}

/// Supported manifest-protection protocol identifiers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ManifestProtocol {
    V1,
}

impl ManifestProtocol {
    /// Parses a case-sensitive ASCII manifest protocol identifier without fallback.
    pub fn parse(raw: &str) -> Result<Self, CryptoError> {
        if raw.is_empty() || raw.len() > MAX_IDENTIFIER_BYTES || !raw.is_ascii() {
            return Err(CryptoError::UnsupportedProtocolVersion);
        }
        match raw {
            MANIFEST_PROTOCOL_V1 => Ok(Self::V1),
            _ => Err(CryptoError::UnsupportedProtocolVersion),
        }
    }

    /// Returns the canonical ASCII manifest protocol identifier.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::V1 => MANIFEST_PROTOCOL_V1,
        }
    }
}

/// Supported immutable credential template identifiers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TemplateId {
    StandardV1,
    AlphanumericV1,
    NumericV1,
}

impl TemplateId {
    /// Parses a case-sensitive ASCII template identifier without fallback.
    pub fn parse(raw: &str) -> Result<Self, CryptoError> {
        if raw.is_empty() || raw.len() > MAX_IDENTIFIER_BYTES || !raw.is_ascii() {
            return Err(CryptoError::UnsupportedTemplate);
        }
        match raw {
            TEMPLATE_STANDARD_V1 => Ok(Self::StandardV1),
            TEMPLATE_ALPHANUMERIC_V1 => Ok(Self::AlphanumericV1),
            TEMPLATE_NUMERIC_V1 => Ok(Self::NumericV1),
            _ => Err(CryptoError::UnsupportedTemplate),
        }
    }

    /// Returns the canonical ASCII template identifier.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::StandardV1 => TEMPLATE_STANDARD_V1,
            Self::AlphanumericV1 => TEMPLATE_ALPHANUMERIC_V1,
            Self::NumericV1 => TEMPLATE_NUMERIC_V1,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_known_identifiers_exactly() {
        assert_eq!(
            CredentialProtocol::parse("ck-cred-v1"),
            Ok(CredentialProtocol::V1)
        );
        assert_eq!(
            ManifestProtocol::parse("ck-manifest-v1"),
            Ok(ManifestProtocol::V1)
        );
        assert_eq!(
            TemplateId::parse("ck-template-standard-v1"),
            Ok(TemplateId::StandardV1)
        );
        assert_eq!(
            TemplateId::parse("ck-template-alphanumeric-v1"),
            Ok(TemplateId::AlphanumericV1)
        );
        assert_eq!(
            TemplateId::parse("ck-template-numeric-v1"),
            Ok(TemplateId::NumericV1)
        );
    }

    #[test]
    fn rejects_wrong_case_whitespace_empty_and_unknown() {
        for bad in [
            "",
            "CK-CRED-V1",
            "ck-cred-v1 ",
            " ck-cred-v1",
            "ck-cred-v2",
            "ck-cred-v1\n",
        ] {
            assert_eq!(
                CredentialProtocol::parse(bad),
                Err(CryptoError::UnsupportedProtocolVersion)
            );
        }

        for bad in ["", "CK-MANIFEST-V1", "ck-manifest-v2", "ck-manifest-v1 "] {
            assert_eq!(
                ManifestProtocol::parse(bad),
                Err(CryptoError::UnsupportedProtocolVersion)
            );
        }

        for bad in [
            "",
            "CK-TEMPLATE-STANDARD-V1",
            "ck-template-standard-v2",
            "ck-template-standard-v1 ",
            "custom",
        ] {
            assert_eq!(
                TemplateId::parse(bad),
                Err(CryptoError::UnsupportedTemplate)
            );
        }

        let too_long = "a".repeat(MAX_IDENTIFIER_BYTES + 1);
        assert_eq!(
            CredentialProtocol::parse(&too_long),
            Err(CryptoError::UnsupportedProtocolVersion)
        );
        assert_eq!(
            ManifestProtocol::parse(&too_long),
            Err(CryptoError::UnsupportedProtocolVersion)
        );
        assert_eq!(
            TemplateId::parse(&too_long),
            Err(CryptoError::UnsupportedTemplate)
        );
    }
}
