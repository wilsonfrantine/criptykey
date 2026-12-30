use std::fs;
use std::path::PathBuf;

use criptykey_core::{decrypt_manifest, CryptoError};
use serde::Deserialize;

#[derive(Deserialize)]
struct ManifestVectorFile {
    protocol: String,
    status: String,
    vectors: Vec<ManifestVector>,
}

#[derive(Deserialize)]
struct ManifestVector {
    id: String,
    passphrase: String,
    envelope_hex: String,
    expected_plaintext_utf8: String,
}

fn vectors_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../specs/test-vectors/ck-manifest-v1.json")
}

#[test]
fn verifies_ck_manifest_v1_draft_vectors() {
    let raw = fs::read_to_string(vectors_path()).expect("read ck-manifest-v1.json");
    let data: ManifestVectorFile = serde_json::from_str(&raw).expect("parse ck-manifest-v1.json");

    assert_eq!(data.protocol, "ck-manifest-v1");
    assert!(data.status.contains("draft"));

    for vec in &data.vectors {
        let envelope = hex::decode(&vec.envelope_hex).expect("valid envelope hex");
        let plaintext = decrypt_manifest(vec.passphrase.as_bytes(), &envelope)
            .unwrap_or_else(|e| panic!("decrypt failed for {}: {e}", vec.id));
        assert_eq!(
            &plaintext[..],
            vec.expected_plaintext_utf8.as_bytes(),
            "plaintext mismatch for {}",
            vec.id
        );

        // Wrong passphrase must fail authentication
        assert_eq!(
            decrypt_manifest(b"wrong-passphrase", &envelope).unwrap_err(),
            CryptoError::AuthenticationFailure
        );

        // Flipping every single byte of the envelope must fail validation or authentication
        // (spot-check all structural boundaries plus tag/nonce/ciphertext)
        let positions = [
            0,
            5,
            20,
            30,
            35,
            39,
            43,
            47,
            50,
            70,
            88,
            108,
            112,
            envelope.len() - 1,
        ];
        for pos in positions {
            let mut tampered = envelope.clone();
            tampered[pos] ^= 0x80;
            assert!(
                decrypt_manifest(vec.passphrase.as_bytes(), &tampered).is_err(),
                "tampering byte {pos} unexpectedly succeeded for {}",
                vec.id
            );
        }
    }
}
