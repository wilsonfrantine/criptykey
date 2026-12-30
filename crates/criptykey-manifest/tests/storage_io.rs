use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use criptykey_core::tlv::TlvEncoder;
use criptykey_core::{encrypt_manifest, CryptoError, TemplateId, MAX_MANIFEST_ENVELOPE_SIZE};
use criptykey_manifest::{
    load_manifest, save_manifest, save_new_manifest, EntryKey, Manifest, ManifestEntry,
    ManifestError, PendingRotation, RotationState, MANIFEST_TAG_ENTRIES, MANIFEST_TAG_GENERATION,
    MANIFEST_TAG_MANIFEST_ID, MANIFEST_TAG_SCHEMA_VERSION,
};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(label: &str) -> Self {
        let id = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "criptykey-manifest-test-{label}-{}-{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("create temp dir");
        Self { path }
    }

    fn file(&self, name: &str) -> PathBuf {
        self.path.join(name)
    }

    fn list_names(&self) -> Vec<String> {
        let mut names: Vec<String> = fs::read_dir(&self.path)
            .expect("read temp dir")
            .map(|e| {
                e.expect("dir entry")
                    .file_name()
                    .to_string_lossy()
                    .into_owned()
            })
            .collect();
        names.sort();
        names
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

fn sample_manifest(generation: u64) -> Manifest {
    let key = EntryKey::new("Example.COM", "alice@example.com", "ck-cred-v1").unwrap();
    let entry = ManifestEntry::new(
        [0x42u8; 16],
        key,
        1,
        TemplateId::StandardV1,
        RotationState::Pending(PendingRotation::new(1, 2, TemplateId::AlphanumericV1).unwrap()),
    )
    .unwrap();
    Manifest::from_parts([0x11u8; 16], generation, vec![entry]).unwrap()
}

fn sha256(bytes: &[u8]) -> [u8; 32] {
    let d = Sha256::digest(bytes);
    let mut out = [0u8; 32];
    out.copy_from_slice(&d);
    out
}

#[test]
fn encrypted_roundtrip_fresh_envelope_and_no_bak_files() {
    let dir = TempDir::new("roundtrip");
    let path = dir.file("manifest.ckmf");
    let m0 = sample_manifest(0);

    let saved0 = save_new_manifest(&path, &m0, pass(b"synthetic-master-pass")).unwrap();
    let raw0 = fs::read(&path).unwrap();
    assert_eq!(saved0.file_sha256(), &sha256(&raw0));
    assert_eq!(saved0.loaded_generation(), 0);
    assert_eq!(saved0.manifest(), &m0);

    // No leftover temp files and no automatic .bak files.
    assert_eq!(dir.list_names(), vec!["manifest.ckmf"]);

    // Redacted Debug must not expose path or manifest identifiers.
    let dbg = format!("{saved0:?}");
    assert!(!dbg.contains("example.com"));
    assert!(!dbg.contains("alice@example.com"));
    assert!(!dbg.contains("manifest.ckmf"));

    let loaded0 = load_manifest(&path, pass(b"synthetic-master-pass")).unwrap();
    assert_eq!(loaded0, saved0);

    // Re-saving identical logical manifest produces a fresh envelope (new salt & nonce).
    let saved1 = save_manifest(
        &path,
        &m0,
        loaded0.file_sha256(),
        pass(b"synthetic-master-pass"),
    )
    .unwrap();
    let raw1 = fs::read(&path).unwrap();
    assert_ne!(raw0, raw1);
    assert_ne!(saved0.file_sha256(), saved1.file_sha256());
    assert_eq!(saved1.file_sha256(), &sha256(&raw1));
    assert_eq!(dir.list_names(), vec!["manifest.ckmf"]);

    let loaded1 = load_manifest(&path, pass(b"synthetic-master-pass")).unwrap();
    assert_eq!(loaded1.manifest(), &m0);

    // Raw file must never contain plaintext identifiers or passphrase.
    assert!(!raw1.windows(11).any(|w| w == b"example.com"));
    assert!(!raw1.windows(17).any(|w| w == b"alice@example.com"));
    assert!(!raw1.windows(21).any(|w| w == b"synthetic-master-pass"));
}

#[cfg(unix)]
#[test]
fn unix_permissions_are_0600() {
    use std::os::unix::fs::PermissionsExt;

    let dir = TempDir::new("perms");
    let path = dir.file("manifest.ckmf");
    let m = sample_manifest(0);

    let saved = save_new_manifest(&path, &m, pass(b"pass-perms")).unwrap();
    let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);

    // Permissions remain 0600 after atomic replacement.
    save_manifest(&path, &m, saved.file_sha256(), pass(b"pass-perms")).unwrap();
    let mode_after = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode_after, 0o600);
}

#[test]
fn rejects_wrong_passphrase_and_tampered_envelopes_without_modifying_file() {
    let dir = TempDir::new("tamper");
    let path = dir.file("manifest.ckmf");
    let m = sample_manifest(1);

    save_new_manifest(&path, &m, pass(b"correct-pass")).unwrap();
    let original = fs::read(&path).unwrap();

    // Wrong passphrase
    assert_eq!(
        load_manifest(&path, pass(b"wrong-pass")).unwrap_err(),
        ManifestError::Crypto(CryptoError::AuthenticationFailure)
    );
    assert_eq!(fs::read(&path).unwrap(), original);

    // Tamper header (magic), nonce, ciphertext, and tag
    let tamper_positions = [0usize, 5, 70, 90, 112, original.len() - 1];
    for pos in tamper_positions {
        let mut tampered = original.clone();
        tampered[pos] ^= 0x01;
        let bad_path = dir.file(&format!("tampered-{pos}.ckmf"));
        fs::write(&bad_path, &tampered).unwrap();
        assert!(
            load_manifest(&bad_path, pass(b"correct-pass")).is_err(),
            "tampered byte {pos} unexpectedly succeeded"
        );
        assert_eq!(fs::read(&bad_path).unwrap(), tampered);
    }
}

#[test]
fn rejects_truncated_and_oversized_files() {
    let dir = TempDir::new("bounds");

    // Truncated file
    let trunc_path = dir.file("trunc.ckmf");
    fs::write(&trunc_path, b"CKMF\x00\x01").unwrap();
    assert!(load_manifest(&trunc_path, pass(b"pass")).is_err());

    // Oversized file rejected pre-KDF and pre-decode
    let big_path = dir.file("oversized.ckmf");
    let big_bytes = vec![0u8; MAX_MANIFEST_ENVELOPE_SIZE + 1];
    fs::write(&big_path, &big_bytes).unwrap();
    assert_eq!(
        load_manifest(&big_path, pass(b"")).unwrap_err(),
        ManifestError::LimitExceeded("manifest envelope exceeds max size")
    );
}

#[test]
fn rejects_authenticated_envelope_with_unknown_schema_version() {
    let dir = TempDir::new("schema-ver");
    let path = dir.file("future.ckmf");

    let mut enc = TlvEncoder::new();
    enc.push(MANIFEST_TAG_SCHEMA_VERSION, &99u16.to_be_bytes())
        .unwrap();
    enc.push(MANIFEST_TAG_MANIFEST_ID, &[0xAAu8; 16]).unwrap();
    enc.push(MANIFEST_TAG_GENERATION, &0u64.to_be_bytes())
        .unwrap();
    enc.push(MANIFEST_TAG_ENTRIES, &0u32.to_be_bytes()).unwrap();
    let payload = enc.finish();

    let envelope = encrypt_manifest(b"future-pass", &payload).unwrap();
    fs::write(&path, &envelope).unwrap();

    assert_eq!(
        load_manifest(&path, pass(b"future-pass")).unwrap_err(),
        ManifestError::UnsupportedSchemaVersion(99)
    );
    // File remains untouched on disk.
    assert_eq!(fs::read(&path).unwrap(), envelope);
}

#[test]
fn prevents_overwrite_and_detects_on_disk_changes_and_write_failures() {
    let dir = TempDir::new("conflict");
    let path = dir.file("manifest.ckmf");
    let m0 = sample_manifest(0);
    let m1 = sample_manifest(1);

    let saved0 = save_new_manifest(&path, &m0, pass(b"pass")).unwrap();
    let raw0 = fs::read(&path).unwrap();

    // save_new_manifest must refuse to overwrite an existing file.
    assert!(matches!(
        save_new_manifest(&path, &m1, pass(b"pass")),
        Err(ManifestError::Conflict(_))
    ));
    assert_eq!(fs::read(&path).unwrap(), raw0);

    // Wrong expected_sha256 aborts save and preserves on-disk bytes.
    let stale_hash = [0xFFu8; 32];
    assert!(matches!(
        save_manifest(&path, &m1, &stale_hash, pass(b"pass")),
        Err(ManifestError::Conflict(_))
    ));
    assert_eq!(fs::read(&path).unwrap(), raw0);

    // Missing target file aborts save_manifest with Conflict.
    let missing_path = dir.file("missing.ckmf");
    assert!(matches!(
        save_manifest(&missing_path, &m1, saved0.file_sha256(), pass(b"pass")),
        Err(ManifestError::Conflict(_))
    ));

    // Write failure (non-existent parent directory) leaves nothing behind.
    let bad_dir_path = dir.path.join("does-not-exist").join("manifest.ckmf");
    assert!(matches!(
        save_new_manifest(&bad_dir_path, &m1, pass(b"pass")),
        Err(ManifestError::Io { .. })
    ));

    // Target directory still has only manifest.ckmf (no temp files or .bak).
    assert_eq!(dir.list_names(), vec!["manifest.ckmf"]);
}
