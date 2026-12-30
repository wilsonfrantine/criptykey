use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use criptykey_core::{
    unlock_session, CredentialContext, CredentialProtocol, CryptoError, TemplateId,
};
use criptykey_manifest::{
    confirm_and_persist_rotation, derive_confirmed_credential, derive_pending_credential,
    inspect_on_disk_conflict, load_manifest, save_manifest_checked, save_new_manifest,
    start_and_persist_rotation, ConflictReason, EntryDiffKind, EntryFieldDiff, EntryKey,
    GenerationRelation, Manifest, ManifestError, PendingDerivationReady, SaveFailure,
};
use zeroize::Zeroizing;

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(label: &str) -> Self {
        let id = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "criptykey-phase5-int-{label}-{}-{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("create temp dir");
        Self { path }
    }

    fn file(&self, name: &str) -> PathBuf {
        self.path.join(name)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn pass(bytes: &[u8]) -> Zeroizing<Vec<u8>> {
    Zeroizing::new(bytes.to_vec())
}

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && haystack.windows(needle.len()).any(|w| w == needle)
}

#[test]
fn end_to_end_strict_persistence_ordering_and_interruption_recovery() {
    let dir = TempDir::new("recovery");
    let path = dir.file("vault.ckmf");
    let master_pass = b"synthetic-phase5-master-passphrase";
    let key = EntryKey::new("Example.ORG", "alice@example.org", "ck-cred-v1").unwrap();

    // Initialize manifest with one entry at confirmed revision 0.
    let mut manifest = Manifest::new().unwrap();
    manifest
        .add_entry(key.clone(), 0, TemplateId::StandardV1)
        .unwrap();
    let loaded0 = save_new_manifest(&path, &manifest, pass(master_pass)).unwrap();

    // Direct core derivation baseline for cross-checking determinism.
    let session0 = unlock_session(master_pass).unwrap();
    let direct_rev0 = session0
        .generate_credential(&CredentialContext {
            service: key.service_id().to_owned(),
            account: key.account_id().to_owned(),
            revision: 0,
            template: TemplateId::StandardV1.as_str().to_owned(),
            protocol_version: CredentialProtocol::V1.as_str().to_owned(),
        })
        .unwrap();
    let direct_rev1 = session0
        .generate_credential(&CredentialContext {
            service: key.service_id().to_owned(),
            account: key.account_id().to_owned(),
            revision: 1,
            template: TemplateId::AlphanumericV1.as_str().to_owned(),
            protocol_version: CredentialProtocol::V1.as_str().to_owned(),
        })
        .unwrap();
    let cred_rev0_str = direct_rev0.as_str().to_owned();
    let cred_rev1_str = direct_rev1.as_str().to_owned();
    assert_ne!(cred_rev0_str, cred_rev1_str);
    session0.lock();

    // Failure to persist pending revision must NOT yield PendingDerivationReady or alter disk.
    let raw_before_fail = fs::read(&path).unwrap();
    let bad_path = dir.path.join("missing-parent").join("vault.ckmf");
    let fail_res = start_and_persist_rotation(
        &bad_path,
        &loaded0,
        &key,
        Some(TemplateId::AlphanumericV1),
        pass(master_pass),
    );
    assert!(fail_res.is_err());
    assert_eq!(fs::read(&path).unwrap(), raw_before_fail);

    // Step 1: Persist pending revision (with template change) BEFORE deriving/displaying it.
    let (loaded_pending, ready) = start_and_persist_rotation(
        &path,
        &loaded0,
        &key,
        Some(TemplateId::AlphanumericV1),
        pass(master_pass),
    )
    .unwrap();

    // Verify disk already holds pending_revision = 1 right now (before derivation call).
    let on_disk_check = load_manifest(&path, pass(master_pass)).unwrap();
    assert_eq!(
        on_disk_check
            .manifest()
            .pending_target(&key)
            .unwrap()
            .unwrap()
            .revision(),
        1
    );
    assert_eq!(
        on_disk_check
            .manifest()
            .confirmed_target(&key)
            .unwrap()
            .revision(),
        0
    );

    // --- Interruption (a): Restart right after pending-state persistence ---
    drop(loaded_pending);
    drop(ready);

    let restart_a = load_manifest(&path, pass(master_pass)).unwrap();
    assert_eq!(restart_a.manifest().pending_entries().len(), 1);
    let recovered_a = PendingDerivationReady::from_loaded(&restart_a, &key).unwrap();
    let session_a = unlock_session(master_pass).unwrap();
    let confirmed_a = derive_confirmed_credential(&session_a, restart_a.manifest(), &key).unwrap();
    let pending_a = derive_pending_credential(&session_a, &recovered_a).unwrap();
    assert_eq!(confirmed_a.as_str(), cred_rev0_str);
    assert_eq!(pending_a.as_str(), cred_rev1_str);
    session_a.lock();

    // --- Interruption (b): Restart after displaying pending credential ---
    // Pending must NOT auto-promote to confirmed; both credentials stay reproducible.
    let restart_b = load_manifest(&path, pass(master_pass)).unwrap();
    let view_b = restart_b.manifest().recovery_view(&key).unwrap();
    assert_eq!(view_b.confirmed().revision(), 0);
    assert_eq!(view_b.confirmed().template(), TemplateId::StandardV1);
    assert_eq!(view_b.pending().unwrap().revision(), 1);
    assert_eq!(
        view_b.pending().unwrap().template(),
        TemplateId::AlphanumericV1
    );

    let recovered_b = PendingDerivationReady::from_loaded(&restart_b, &key).unwrap();
    let session_b = unlock_session(master_pass).unwrap();
    let pending_b = derive_pending_credential(&session_b, &recovered_b).unwrap();
    assert_eq!(pending_b.as_str(), cred_rev1_str);
    session_b.lock();

    // --- Interruption (c): External service updated, but final confirmation commit fails ---
    let mut stale_loaded = restart_b.clone();
    // Simulate a missing/moved file during the final confirm commit.
    let saved_copy = fs::read(&path).unwrap();
    fs::remove_file(&path).unwrap();
    let commit_err =
        confirm_and_persist_rotation(&path, &stale_loaded, &key, pass(master_pass)).unwrap_err();
    assert!(matches!(commit_err, ManifestError::Conflict(_)));

    // Restore the persisted pending file; user reloads, verifies pending credential, and commits.
    fs::write(&path, &saved_copy).unwrap();
    stale_loaded = load_manifest(&path, pass(master_pass)).unwrap();
    assert!(stale_loaded
        .manifest()
        .pending_target(&key)
        .unwrap()
        .is_some());

    let (committed, promoted_rev) =
        confirm_and_persist_rotation(&path, &stale_loaded, &key, pass(master_pass)).unwrap();
    assert_eq!(promoted_rev, 1);
    assert_eq!(committed.manifest().pending_target(&key).unwrap(), None);

    // Final reload confirms promoted revision and template match the derived pending credential.
    let final_reload = load_manifest(&path, pass(master_pass)).unwrap();
    let session_final = unlock_session(master_pass).unwrap();
    let final_cred =
        derive_confirmed_credential(&session_final, final_reload.manifest(), &key).unwrap();
    assert_eq!(final_cred.as_str(), cred_rev1_str);
    session_final.lock();

    // Verify no secret or plaintext identifier leaked anywhere in raw disk bytes or Debug/Display.
    let final_raw = fs::read(&path).unwrap();
    for needle in [
        master_pass.as_slice(),
        cred_rev0_str.as_bytes(),
        cred_rev1_str.as_bytes(),
        key.service_id().as_bytes(),
        key.account_id().as_bytes(),
    ] {
        assert!(!contains_subslice(&final_raw, needle));
    }

    let debug_surfaces = [
        format!("{:?}", final_reload),
        format!("{:?}", final_reload.manifest()),
        format!("{:?}", final_reload.manifest().find_entry(&key).unwrap()),
        format!("{:?}", key),
        format!("{:?}", recovered_b),
        format!("{:?}", view_b),
        format!("{:?}", view_b.confirmed()),
        format!("{commit_err} {commit_err:?}"),
    ];
    for rendered in debug_surfaces {
        assert!(!rendered.contains("synthetic-phase5-master-passphrase"));
        assert!(!rendered.contains(&cred_rev0_str));
        assert!(!rendered.contains(&cred_rev1_str));
        assert!(!rendered.contains("example.org"));
        assert!(!rendered.contains("alice@example.org"));
    }
}

#[test]
fn rollback_restoration_behavior_and_documented_limitation() {
    let dir = TempDir::new("rollback");
    let path = dir.file("manifest.ckmf");
    let master_pass = b"synthetic-rollback-pass";
    let key = EntryKey::new("bank.example", "alice", "ck-cred-v1").unwrap();

    // State 0: confirmed revision 0.
    let mut m0 = Manifest::new().unwrap();
    m0.add_entry(key.clone(), 0, TemplateId::StandardV1)
        .unwrap();
    let loaded0 = save_new_manifest(&path, &m0, pass(master_pass)).unwrap();
    let old_valid_snapshot = fs::read(&path).unwrap();

    // Advance to State 2: confirmed revision 1.
    let (loaded1, _ready) =
        start_and_persist_rotation(&path, &loaded0, &key, None, pass(master_pass)).unwrap();
    let (loaded2, _rev) =
        confirm_and_persist_rotation(&path, &loaded1, &key, pass(master_pass)).unwrap();
    assert_eq!(
        loaded2
            .manifest()
            .confirmed_target(&key)
            .unwrap()
            .revision(),
        1
    );
    assert_eq!(loaded2.loaded_generation(), 3);

    // Simulate attacker or sync tool restoring the older valid encrypted manifest.
    fs::write(&path, &old_valid_snapshot).unwrap();

    // (1) An active session holding loaded2 detects the mismatch on save and aborts safely.
    let mut next = loaded2.manifest().clone();
    next.start_rotation(&key, None).unwrap();
    let err = save_manifest_checked(&path, &next, &loaded2, pass(master_pass)).unwrap_err();
    match err {
        SaveFailure::Conflict(report) => {
            assert_eq!(report.reason(), ConflictReason::ChangedOnDisk);
            assert_eq!(report.expected_sha256(), loaded2.file_sha256());
            assert_eq!(report.observed_sha256(), Some(loaded0.file_sha256()));
            assert_eq!(report.expected_generation(), 3);
        }
        other => panic!("expected conflict on rolled-back file, got {other:?}"),
    }

    // Inspecting the rolled-back disk file against loaded2 clearly surfaces the regression.
    let (disk_loaded, diff) =
        inspect_on_disk_conflict(&path, loaded2.manifest(), pass(master_pass)).unwrap();
    assert_eq!(disk_loaded.loaded_generation(), 1);
    assert_eq!(diff.generation_relation(), GenerationRelation::LocalAhead);
    assert_eq!(diff.conflicts().len(), 1);
    assert_eq!(
        diff.conflicts()[0].kind(),
        EntryDiffKind::Modified(EntryFieldDiff {
            confirmed_revision_differs: true,
            confirmed_template_differs: false,
            pending_state_differs: false,
            entry_id_differs: false,
        })
    );

    // (2) Documented limitation (MANIFEST-SPEC.md §9): without an external monotonic anchor,
    // a brand-new session with no prior state authenticates the older valid snapshot cleanly.
    let fresh_session_load = load_manifest(&path, pass(master_pass)).unwrap();
    assert_eq!(fresh_session_load.loaded_generation(), 1);
    assert_eq!(
        fresh_session_load
            .manifest()
            .confirmed_target(&key)
            .unwrap()
            .revision(),
        0
    );
}

#[test]
fn rejects_unsupported_protocol_and_out_of_policy_kdf_parameters() {
    let dir = TempDir::new("header-policy");

    // Unsupported manifest-protection protocol ID.
    let mut bad_proto = Vec::new();
    bad_proto.extend_from_slice(b"CKMF");
    bad_proto.extend_from_slice(&1u16.to_be_bytes());
    let proto = b"ck-manifest-v99";
    bad_proto.extend_from_slice(&(proto.len() as u16).to_be_bytes());
    bad_proto.extend_from_slice(proto);
    bad_proto.extend_from_slice(&8u16.to_be_bytes());
    bad_proto.extend_from_slice(b"argon2id");
    bad_proto.extend_from_slice(&0x13u32.to_be_bytes());
    bad_proto.extend_from_slice(&65_536u32.to_be_bytes());
    bad_proto.extend_from_slice(&3u32.to_be_bytes());
    bad_proto.extend_from_slice(&1u32.to_be_bytes());
    bad_proto.extend_from_slice(&[0u8; 16]);
    bad_proto.extend_from_slice(&18u16.to_be_bytes());
    bad_proto.extend_from_slice(b"xchacha20-poly1305");
    bad_proto.extend_from_slice(&[0u8; 24]);
    bad_proto.extend_from_slice(&16u32.to_be_bytes());
    bad_proto.extend_from_slice(&[0u8; 16]);

    let proto_path = dir.file("bad-proto.ckmf");
    fs::write(&proto_path, &bad_proto).unwrap();
    assert_eq!(
        load_manifest(&proto_path, pass(b"unused")).unwrap_err(),
        ManifestError::Crypto(CryptoError::UnsupportedProtocolVersion)
    );

    // Out-of-policy Argon2id memory parameter (must fail before running Argon2id).
    let mut bad_kdf = Vec::new();
    bad_kdf.extend_from_slice(b"CKMF");
    bad_kdf.extend_from_slice(&1u16.to_be_bytes());
    let proto_ok = b"ck-manifest-v1";
    bad_kdf.extend_from_slice(&(proto_ok.len() as u16).to_be_bytes());
    bad_kdf.extend_from_slice(proto_ok);
    bad_kdf.extend_from_slice(&8u16.to_be_bytes());
    bad_kdf.extend_from_slice(b"argon2id");
    bad_kdf.extend_from_slice(&0x13u32.to_be_bytes());
    bad_kdf.extend_from_slice(&1_048_576u32.to_be_bytes()); // 1 GiB out of profile
    bad_kdf.extend_from_slice(&3u32.to_be_bytes());
    bad_kdf.extend_from_slice(&1u32.to_be_bytes());
    bad_kdf.extend_from_slice(&[0u8; 16]);
    bad_kdf.extend_from_slice(&18u16.to_be_bytes());
    bad_kdf.extend_from_slice(b"xchacha20-poly1305");
    bad_kdf.extend_from_slice(&[0u8; 24]);
    bad_kdf.extend_from_slice(&16u32.to_be_bytes());
    bad_kdf.extend_from_slice(&[0u8; 16]);

    let kdf_path = dir.file("bad-kdf.ckmf");
    fs::write(&kdf_path, &bad_kdf).unwrap();
    assert_eq!(
        load_manifest(&kdf_path, pass(b"unused")).unwrap_err(),
        ManifestError::Crypto(CryptoError::InvalidManifest("unsupported kdf memory cost"))
    );
}

#[test]
fn stateless_app_crate_has_no_manifest_dependency() {
    let app_cargo_path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("criptykey-app")
        .join("Cargo.toml");
    let contents = fs::read_to_string(&app_cargo_path).expect("read criptykey-app Cargo.toml");
    assert!(
        !contents.contains("criptykey-manifest"),
        "Stateless Mode crate must not depend on criptykey-manifest"
    );
}
