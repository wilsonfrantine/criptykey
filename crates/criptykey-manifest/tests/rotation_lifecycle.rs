use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use criptykey_core::{unlock_session, CredentialProtocol, TemplateId};
use criptykey_manifest::{
    cancel_and_persist_rotation, confirm_and_persist_rotation, derive_confirmed_credential,
    derive_pending_credential, load_manifest, save_manifest, save_new_manifest,
    start_and_persist_rotation, EntryKey, Manifest, ManifestError, PendingDerivationReady,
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
            "criptykey-rotation-test-{label}-{}-{id}",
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

#[test]
fn persisted_rotation_lifecycle_cancel_reuse_and_template_change() {
    let dir = TempDir::new("lifecycle");
    let path = dir.file("manifest.ckmf");
    let key = EntryKey::new("Example.COM", "alice@example.com", "ck-cred-v1").unwrap();

    let mut manifest = Manifest::new().unwrap();
    manifest
        .add_entry(key.clone(), 0, TemplateId::StandardV1)
        .unwrap();
    let loaded0 = save_new_manifest(&path, &manifest, pass(b"synthetic-pass")).unwrap();

    // Recovery token must fail when entry is Idle or missing.
    assert!(matches!(
        PendingDerivationReady::from_loaded(&loaded0, &key),
        Err(ManifestError::InvalidState(_))
    ));
    let missing = EntryKey::new("missing.example", "nobody", "ck-cred-v1").unwrap();
    assert!(matches!(
        PendingDerivationReady::from_loaded(&loaded0, &missing),
        Err(ManifestError::InvalidInput(_))
    ));

    // Pending revision MUST be persisted before PendingDerivationReady is issued.
    let (loaded1, ready1) =
        start_and_persist_rotation(&path, &loaded0, &key, None, pass(b"synthetic-pass")).unwrap();
    assert_eq!(ready1.protocol(), CredentialProtocol::V1);
    assert_eq!(ready1.revision(), 1);
    assert_eq!(ready1.template(), TemplateId::StandardV1);
    assert_eq!(ready1.manifest_generation(), loaded1.loaded_generation());
    assert_eq!(loaded1.loaded_generation(), 2);

    // Simulate interruption/restart: reload from disk and verify both confirmed and pending targets.
    let reloaded = load_manifest(&path, pass(b"synthetic-pass")).unwrap();
    let recovered = PendingDerivationReady::from_loaded(&reloaded, &key).unwrap();
    assert_eq!(recovered, ready1);
    let view = reloaded.manifest().recovery_view(&key).unwrap();
    assert_eq!(view.confirmed().revision(), 0);
    assert_eq!(view.confirmed().template(), TemplateId::StandardV1);
    assert_eq!(view.pending().unwrap().revision(), 1);
    assert_eq!(reloaded.manifest().pending_entries().len(), 1);

    // Starting another rotation while pending must fail without modifying the file.
    let raw_before_reject = fs::read(&path).unwrap();
    assert!(matches!(
        start_and_persist_rotation(
            &path,
            &reloaded,
            &key,
            Some(TemplateId::NumericV1),
            pass(b"synthetic-pass"),
        ),
        Err(ManifestError::InvalidState(_))
    ));
    assert_eq!(fs::read(&path).unwrap(), raw_before_reject);

    // Cancel pending rotation via persisted helper; confirmed stays at 0 / StandardV1.
    let (loaded_after_cancel, retained_rev) =
        cancel_and_persist_rotation(&path, &reloaded, &key, pass(b"synthetic-pass")).unwrap();
    assert_eq!(retained_rev, 0);

    // Confirm/cancel while Idle must fail without touching the file on disk.
    let raw_idle = fs::read(&path).unwrap();
    assert!(matches!(
        confirm_and_persist_rotation(&path, &loaded_after_cancel, &key, pass(b"synthetic-pass")),
        Err(ManifestError::InvalidState(_))
    ));
    assert!(matches!(
        cancel_and_persist_rotation(&path, &loaded_after_cancel, &key, pass(b"synthetic-pass")),
        Err(ManifestError::InvalidState(_))
    ));
    assert_eq!(fs::read(&path).unwrap(), raw_idle);

    // Reuse revision 1 with a new template (D-040, D-044).
    let (loaded2, ready2) = start_and_persist_rotation(
        &path,
        &loaded_after_cancel,
        &key,
        Some(TemplateId::AlphanumericV1),
        pass(b"synthetic-pass"),
    )
    .unwrap();
    assert_eq!(ready2.revision(), 1);
    assert_eq!(ready2.template(), TemplateId::AlphanumericV1);
    // Confirmed template is still StandardV1 until explicit confirmation.
    let confirmed_mid = loaded2.manifest().confirmed_target(&key).unwrap();
    assert_eq!(confirmed_mid.revision(), 0);
    assert_eq!(confirmed_mid.template(), TemplateId::StandardV1);

    // Derive both confirmed and pending credentials using an opaque CredentialSession.
    let session = unlock_session(b"synthetic-pass").unwrap();
    let cred_confirmed_before =
        derive_confirmed_credential(&session, loaded2.manifest(), &key).unwrap();
    let cred_pending = derive_pending_credential(&session, &ready2).unwrap();
    assert_ne!(cred_confirmed_before.as_str(), cred_pending.as_str());

    // Confirm and persist final state.
    let (loaded_final, promoted_rev) =
        confirm_and_persist_rotation(&path, &loaded2, &key, pass(b"synthetic-pass")).unwrap();
    assert_eq!(promoted_rev, 1);

    let reloaded_final = load_manifest(&path, pass(b"synthetic-pass")).unwrap();
    assert_eq!(reloaded_final, loaded_final);
    let final_view = reloaded_final.manifest().recovery_view(&key).unwrap();
    assert_eq!(final_view.confirmed().revision(), 1);
    assert_eq!(
        final_view.confirmed().template(),
        TemplateId::AlphanumericV1
    );
    assert_eq!(final_view.pending(), None);
    assert!(reloaded_final.manifest().pending_entries().is_empty());

    // Confirmed credential after reload matches the previously derived pending credential.
    let cred_confirmed_after =
        derive_confirmed_credential(&session, reloaded_final.manifest(), &key).unwrap();
    assert_eq!(cred_confirmed_after.as_str(), cred_pending.as_str());
    session.lock();
}

#[test]
fn start_and_persist_rotation_aborts_on_disk_conflict() {
    let dir = TempDir::new("conflict");
    let path = dir.file("manifest.ckmf");
    let key = EntryKey::new("example.com", "alice", "ck-cred-v1").unwrap();

    let mut manifest = Manifest::new().unwrap();
    manifest
        .add_entry(key.clone(), 0, TemplateId::StandardV1)
        .unwrap();
    let stale_loaded = save_new_manifest(&path, &manifest, pass(b"synthetic-pass")).unwrap();

    // Simulate external update modifying the file on disk.
    let mut other = manifest.clone();
    other
        .add_entry(
            EntryKey::new("other.example", "bob", "ck-cred-v1").unwrap(),
            0,
            TemplateId::NumericV1,
        )
        .unwrap();
    let _external = save_manifest(
        &path,
        &other,
        stale_loaded.file_sha256(),
        pass(b"synthetic-pass"),
    )
    .unwrap();
    let external_raw = fs::read(&path).unwrap();

    // Attempt using stale digest must abort without issuing PendingDerivationReady.
    let err = start_and_persist_rotation(&path, &stale_loaded, &key, None, pass(b"synthetic-pass"))
        .unwrap_err();
    assert_eq!(
        err,
        ManifestError::Conflict("manifest file changed on disk")
    );
    assert_eq!(fs::read(&path).unwrap(), external_raw);
}
