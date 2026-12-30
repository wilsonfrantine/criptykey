use std::fs;
use std::path::PathBuf;

use criptykey_core::TemplateId;
use criptykey_manifest::{
    decode_manifest, encode_manifest, EntryKey, Manifest, ManifestEntry, PendingRotation,
    RotationState,
};
use serde::Deserialize;

#[derive(Deserialize)]
struct SchemaVectorFile {
    schema: String,
    schema_version: u16,
    vectors: Vec<SchemaVector>,
}

#[derive(Deserialize)]
struct SchemaVector {
    id: String,
    manifest_id_hex: String,
    manifest_generation: u64,
    entries: Vec<EntryVector>,
    expected_tlv_hex: String,
}

#[derive(Deserialize)]
struct EntryVector {
    entry_id_hex: String,
    service_id: String,
    account_id: String,
    credential_protocol_id: String,
    confirmed_revision: u64,
    confirmed_template_id: String,
    pending_rotation: Option<PendingVector>,
}

#[derive(Deserialize)]
struct PendingVector {
    pending_revision: u64,
    pending_template_id: String,
}

fn vector_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../specs/test-vectors/ck-manifest-schema-v1.json")
}

#[test]
fn verifies_ck_manifest_schema_v1_vectors() {
    let raw = fs::read_to_string(vector_path()).expect("read ck-manifest-schema-v1.json");
    let file: SchemaVectorFile = serde_json::from_str(&raw).expect("parse vector json");
    assert_eq!(file.schema, "ck-manifest-schema-v1");
    assert_eq!(file.schema_version, 1);

    for vec in &file.vectors {
        let manifest_id: [u8; 16] = hex::decode(&vec.manifest_id_hex)
            .expect("valid manifest_id hex")
            .try_into()
            .expect("16-byte manifest_id");

        let mut entries = Vec::with_capacity(vec.entries.len());
        for ev in &vec.entries {
            let entry_id: [u8; 16] = hex::decode(&ev.entry_id_hex)
                .expect("valid entry_id hex")
                .try_into()
                .expect("16-byte entry_id");
            let key = EntryKey::new(&ev.service_id, &ev.account_id, &ev.credential_protocol_id)
                .expect("valid entry key");
            let confirmed_template =
                TemplateId::parse(&ev.confirmed_template_id).expect("valid confirmed template");
            let rotation_state = match &ev.pending_rotation {
                Some(pv) => {
                    let pending_tpl =
                        TemplateId::parse(&pv.pending_template_id).expect("valid pending template");
                    RotationState::Pending(
                        PendingRotation::new(
                            ev.confirmed_revision,
                            pv.pending_revision,
                            pending_tpl,
                        )
                        .expect("valid pending rotation"),
                    )
                }
                None => RotationState::Idle,
            };
            entries.push(
                ManifestEntry::new(
                    entry_id,
                    key,
                    ev.confirmed_revision,
                    confirmed_template,
                    rotation_state,
                )
                .expect("valid entry"),
            );
        }

        let manifest =
            Manifest::from_parts(manifest_id, vec.manifest_generation, entries).expect("manifest");
        let encoded = encode_manifest(&manifest).expect("encode");
        let expected_bytes = hex::decode(&vec.expected_tlv_hex).expect("valid expected hex");
        assert_eq!(
            &encoded[..],
            &expected_bytes[..],
            "encoded bytes mismatch for {}",
            vec.id
        );

        let decoded = decode_manifest(&expected_bytes).expect("decode");
        assert_eq!(
            decoded, manifest,
            "decoded manifest mismatch for {}",
            vec.id
        );
    }
}
