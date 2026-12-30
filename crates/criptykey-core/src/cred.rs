//! End-to-end `ck-cred-v1` contextual credential derivation (`CRYPTO-SPEC.md` §4, §7, §8).

use crate::canonical::{canonicalize_account, canonicalize_service};
use crate::error::CryptoError;
use crate::kdf::hkdf_expand_sha256_32;
use crate::protocol::{CredentialProtocol, TemplateId};
use crate::secret::GeneratedCredential;
use crate::session::CredentialSession;
use crate::stream::CandidateStream;
use crate::template::{generate_from_streams, TemplateSpec};
use crate::tlv::TlvEncoder;

/// Exact ASCII domain label for credential context-key derivation.
pub const CREDENTIAL_CONTEXT_KEY_LABEL: &[u8] = b"CriptyKey/v2/credential-context-key";

/// Approved `ck-cred-v1` TLV field-type tags (`u16` big-endian, ascending).
pub const TLV_TAG_PROTOCOL_ID: u16 = 0x0001;
pub const TLV_TAG_SERVICE_ID: u16 = 0x0002;
pub const TLV_TAG_ACCOUNT_ID: u16 = 0x0003;
pub const TLV_TAG_REVISION: u16 = 0x0004;
pub const TLV_TAG_TEMPLATE_ID: u16 = 0x0005;

/// Input context for deterministic credential generation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CredentialContext {
    pub service: String,
    pub account: String,
    pub revision: u64,
    pub template: String,
    pub protocol_version: String,
}

/// Encodes a validated credential derivation context into canonical TLV bytes.
pub fn encode_credential_context_tlv(
    context: &CredentialContext,
) -> Result<(TemplateId, Vec<u8>), CryptoError> {
    let protocol = CredentialProtocol::parse(&context.protocol_version)?;
    let template = TemplateId::parse(&context.template)?;
    let service = canonicalize_service(context.service.as_bytes())?;
    let account = canonicalize_account(context.account.as_bytes())?;

    let mut enc = TlvEncoder::new();
    enc.push(TLV_TAG_PROTOCOL_ID, protocol.as_str().as_bytes())?;
    enc.push(TLV_TAG_SERVICE_ID, service.as_bytes())?;
    enc.push(TLV_TAG_ACCOUNT_ID, &account)?;
    enc.push(TLV_TAG_REVISION, &context.revision.to_be_bytes())?;
    enc.push(TLV_TAG_TEMPLATE_ID, template.as_str().as_bytes())?;
    Ok((template, enc.finish()))
}

impl CredentialSession {
    /// Derives a credential for `context`.
    ///
    /// A fresh 32-byte context key is derived per request via HKDF-SHA-256
    /// Expand and zeroized immediately when this method returns. Context keys
    /// are never cached.
    pub fn generate_credential(
        &self,
        context: &CredentialContext,
    ) -> Result<GeneratedCredential, CryptoError> {
        let (template_id, tlv) = encode_credential_context_tlv(context)?;
        let context_key =
            hkdf_expand_sha256_32(self.prk_ref(), &[CREDENTIAL_CONTEXT_KEY_LABEL, &tlv])?;
        let spec = TemplateSpec::for_id(template_id);

        let mut active_stream: Option<(u64, CandidateStream)> = None;
        generate_from_streams(&spec, |candidate_index| {
            let needs_new = !matches!(
                active_stream.as_ref(),
                Some((idx, _)) if *idx == candidate_index
            );
            if needs_new {
                active_stream = Some((
                    candidate_index,
                    CandidateStream::new(&context_key, candidate_index),
                ));
            }
            let (_, stream) = active_stream
                .as_mut()
                .ok_or(CryptoError::DerivationFailure("missing candidate stream"))?;
            stream.next_byte()
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::{
        CREDENTIAL_PROTOCOL_V1, TEMPLATE_ALPHANUMERIC_V1, TEMPLATE_NUMERIC_V1, TEMPLATE_STANDARD_V1,
    };
    use crate::session::unlock_session;

    fn ctx(service: &str, account: &str, revision: u64, template: &str) -> CredentialContext {
        CredentialContext {
            service: service.to_owned(),
            account: account.to_owned(),
            revision,
            template: template.to_owned(),
            protocol_version: CREDENTIAL_PROTOCOL_V1.to_owned(),
        }
    }

    #[test]
    fn encodes_tlv_in_approved_tag_order() {
        let c = ctx("GitHub.COM", "Alice", 1, TEMPLATE_STANDARD_V1);
        let (tpl, bytes) = encode_credential_context_tlv(&c).unwrap();
        assert_eq!(tpl, TemplateId::StandardV1);
        let fields = crate::tlv::decode_tlv(&bytes).unwrap();
        assert_eq!(fields.len(), 5);
        assert_eq!(fields[0].tag, 0x0001);
        assert_eq!(fields[0].value, b"ck-cred-v1");
        assert_eq!(fields[1].tag, 0x0002);
        assert_eq!(fields[1].value, b"github.com");
        assert_eq!(fields[2].tag, 0x0003);
        assert_eq!(fields[2].value, b"Alice");
        assert_eq!(fields[3].tag, 0x0004);
        assert_eq!(fields[3].value, &1u64.to_be_bytes());
        assert_eq!(fields[4].tag, 0x0005);
        assert_eq!(fields[4].value, b"ck-template-standard-v1");
    }

    #[test]
    fn end_to_end_determinism_canonicalization_and_domain_separation() {
        // Use a synthetic fixed PRK to avoid repeating Argon2id across many context checks.
        let session = CredentialSession::from_prk_for_test([0xA5u8; 32]);

        let c_base = ctx(
            "GitHub.COM",
            "caf\u{00E9}@example.com",
            0,
            TEMPLATE_STANDARD_V1,
        );
        let c_equiv = ctx(
            "github.com",
            "cafe\u{0301}@example.com",
            0,
            TEMPLATE_STANDARD_V1,
        );

        let g1 = session.generate_credential(&c_base).unwrap();
        let g2 = session.generate_credential(&c_equiv).unwrap();
        assert_eq!(g1.as_str(), g2.as_str());
        assert_eq!(g1.len(), 20);
        assert!(
            TemplateSpec::for_id(TemplateId::StandardV1).satisfies_classes(g1.as_str().as_bytes())
        );

        // Case sensitivity and whitespace preservation for account
        let g_acc_case = session
            .generate_credential(&ctx(
                "github.com",
                "Caf\u{00E9}@example.com",
                0,
                TEMPLATE_STANDARD_V1,
            ))
            .unwrap();
        let g_acc_space = session
            .generate_credential(&ctx(
                "github.com",
                " caf\u{00E9}@example.com",
                0,
                TEMPLATE_STANDARD_V1,
            ))
            .unwrap();
        assert_ne!(g1.as_str(), g_acc_case.as_str());
        assert_ne!(g1.as_str(), g_acc_space.as_str());

        // Different service, revision, and template produce independent outputs
        let g_svc = session
            .generate_credential(&ctx(
                "localhost",
                "caf\u{00E9}@example.com",
                0,
                TEMPLATE_STANDARD_V1,
            ))
            .unwrap();
        let g_rev1 = session
            .generate_credential(&ctx(
                "github.com",
                "caf\u{00E9}@example.com",
                1,
                TEMPLATE_STANDARD_V1,
            ))
            .unwrap();
        let g_rev_max = session
            .generate_credential(&ctx(
                "github.com",
                "caf\u{00E9}@example.com",
                u64::MAX,
                TEMPLATE_STANDARD_V1,
            ))
            .unwrap();
        let g_alnum = session
            .generate_credential(&ctx(
                "github.com",
                "caf\u{00E9}@example.com",
                0,
                TEMPLATE_ALPHANUMERIC_V1,
            ))
            .unwrap();
        let g_num = session
            .generate_credential(&ctx(
                "github.com",
                "caf\u{00E9}@example.com",
                0,
                TEMPLATE_NUMERIC_V1,
            ))
            .unwrap();

        assert_ne!(g1.as_str(), g_svc.as_str());
        assert_ne!(g1.as_str(), g_rev1.as_str());
        assert_ne!(g_rev1.as_str(), g_rev_max.as_str());
        assert_ne!(g1.as_str(), g_alnum.as_str());
        assert_eq!(g_alnum.len(), 20);
        assert!(TemplateSpec::for_id(TemplateId::AlphanumericV1)
            .satisfies_classes(g_alnum.as_str().as_bytes()));
        assert_eq!(g_num.len(), 16);
        assert!(g_num.as_str().bytes().all(|b| b.is_ascii_digit()));

        // Reject unsupported protocol and template
        let bad_proto = CredentialContext {
            protocol_version: "ck-cred-v2".to_owned(),
            ..c_base.clone()
        };
        assert_eq!(
            session.generate_credential(&bad_proto).unwrap_err(),
            CryptoError::UnsupportedProtocolVersion
        );
        let bad_tpl = CredentialContext {
            template: "custom".to_owned(),
            ..c_base
        };
        assert_eq!(
            session.generate_credential(&bad_tpl).unwrap_err(),
            CryptoError::UnsupportedTemplate
        );
    }

    #[test]
    fn full_unlock_and_derive_roundtrip_is_deterministic() {
        let s1 = unlock_session(b"synthetic-test-passphrase").unwrap();
        let s2 = unlock_session(b"synthetic-test-passphrase").unwrap();
        let c = ctx("example.com", "user@example.com", 0, TEMPLATE_STANDARD_V1);
        assert_eq!(
            s1.generate_credential(&c).unwrap().as_str(),
            s2.generate_credential(&c).unwrap().as_str()
        );
    }
}
