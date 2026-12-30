use std::fs;
use std::path::PathBuf;

use criptykey_core::canonical::canonicalize_service;
use criptykey_core::{encode_credential_context_tlv, unlock_session, CredentialContext};
use serde::Deserialize;

#[derive(Deserialize)]
struct VectorFile {
    protocol: String,
    status: String,
    idna_version: String,
    unicode_version: String,
    idna_valid: Vec<IdnaValidVector>,
    idna_invalid: Vec<String>,
    credentials: Vec<CredentialVector>,
}

#[derive(Deserialize)]
struct IdnaValidVector {
    input: String,
    expected_ascii: String,
}

#[derive(Deserialize)]
struct CredentialVector {
    id: String,
    passphrase: String,
    service: String,
    account: String,
    revision: u64,
    template: String,
    protocol_version: String,
    expected_tlv_hex: String,
    expected_credential: String,
}

fn vectors_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../specs/test-vectors/ck-cred-v1.json")
}

#[test]
fn verifies_ck_cred_v1_draft_vectors() {
    let raw = fs::read_to_string(vectors_path()).expect("read ck-cred-v1.json");
    let data: VectorFile = serde_json::from_str(&raw).expect("parse ck-cred-v1.json");

    assert_eq!(data.protocol, "ck-cred-v1");
    assert!(data.status.contains("draft"));
    assert_eq!(data.idna_version, "1.1.0");
    assert_eq!(data.unicode_version, "18.0.0");

    for case in &data.idna_valid {
        let actual = canonicalize_service(case.input.as_bytes())
            .unwrap_or_else(|e| panic!("expected valid IDNA for {:?}, got {e}", case.input));
        assert_eq!(
            actual, case.expected_ascii,
            "IDNA mismatch for {:?}",
            case.input
        );
    }

    for bad in &data.idna_invalid {
        assert!(
            canonicalize_service(bad.as_bytes()).is_err(),
            "expected IDNA rejection for {bad:?}"
        );
    }

    for vec in &data.credentials {
        let ctx = CredentialContext {
            service: vec.service.clone(),
            account: vec.account.clone(),
            revision: vec.revision,
            template: vec.template.clone(),
            protocol_version: vec.protocol_version.clone(),
        };
        let (_, tlv) = encode_credential_context_tlv(&ctx)
            .unwrap_or_else(|e| panic!("TLV failed for {}: {e}", vec.id));
        assert_eq!(
            hex::encode(&tlv),
            vec.expected_tlv_hex,
            "TLV mismatch for {}",
            vec.id
        );

        let session = unlock_session(vec.passphrase.as_bytes())
            .unwrap_or_else(|e| panic!("unlock failed for {}: {e}", vec.id));
        let cred = session
            .generate_credential(&ctx)
            .unwrap_or_else(|e| panic!("generate failed for {}: {e}", vec.id));
        assert_eq!(
            cred.as_str(),
            vec.expected_credential,
            "credential mismatch for {}",
            vec.id
        );
    }
}
