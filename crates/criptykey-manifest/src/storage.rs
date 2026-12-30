//! Encrypted manifest persistence and atomic file replacement (`D-041`, `D-042`, `D-043`).
//!
//! All encryption, key derivation, and authentication are delegated exclusively
//! to `criptykey_core::encrypt_manifest` and `criptykey_core::decrypt_manifest`.
//! Master passphrases are supplied per operation as `Zeroizing<Vec<u8>>` and are
//! never retained.

use core::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

use criptykey_core::{decrypt_manifest, encrypt_manifest, MAX_MANIFEST_ENVELOPE_SIZE};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::codec::{decode_manifest, encode_manifest};
use crate::conflict::{ConflictReason, SaveConflictReport, SaveFailure};
use crate::error::ManifestError;
use crate::model::{random_id_16, Manifest};

/// Authenticated manifest paired with the raw on-disk fingerprint recorded at load/save time.
///
/// The `file_sha256` digest and `loaded_generation` counter support optimistic
/// conflict detection (`D-041`) without relying on filesystem timestamps (`D-038`).
#[derive(Clone, PartialEq, Eq)]
pub struct LoadedManifest {
    manifest: Manifest,
    file_sha256: [u8; 32],
    loaded_generation: u64,
}

impl LoadedManifest {
    /// Returns a reference to the authenticated logical manifest.
    pub const fn manifest(&self) -> &Manifest {
        &self.manifest
    }

    /// Returns the `SHA-256` digest of the raw encrypted manifest file bytes.
    pub const fn file_sha256(&self) -> &[u8; 32] {
        &self.file_sha256
    }

    /// Returns the authenticated `manifest_generation` recorded when loaded or saved.
    pub const fn loaded_generation(&self) -> u64 {
        self.loaded_generation
    }

    /// Consumes this wrapper and returns the inner [`Manifest`].
    pub fn into_manifest(self) -> Manifest {
        self.manifest
    }
}

impl fmt::Debug for LoadedManifest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LoadedManifest")
            .field("manifest", &self.manifest)
            .field("loaded_generation", &self.loaded_generation)
            .field("has_file_sha256", &true)
            .finish()
    }
}

/// Computes the `SHA-256` digest of raw manifest envelope bytes.
pub(crate) fn sha256_bytes(bytes: &[u8]) -> [u8; 32] {
    let digest = Sha256::digest(bytes);
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

fn validate_target_path(path: &Path) -> Result<&Path, ManifestError> {
    if path.as_os_str().is_empty() || path.file_name().is_none() {
        return Err(ManifestError::InvalidInput("invalid manifest file path"));
    }
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    Ok(parent)
}

fn read_bounded_envelope(path: &Path) -> Result<Vec<u8>, ManifestError> {
    let _ = validate_target_path(path)?;
    let meta = fs::metadata(path).map_err(|e| ManifestError::io("stat", e))?;
    if !meta.is_file() {
        return Err(ManifestError::InvalidInput(
            "manifest path is not a regular file",
        ));
    }
    let file = File::open(path).map_err(|e| ManifestError::io("open", e))?;
    let max_read = (MAX_MANIFEST_ENVELOPE_SIZE as u64)
        .checked_add(1)
        .ok_or(ManifestError::LimitExceeded("envelope size limit overflow"))?;
    let mut buf = Vec::new();
    file.take(max_read)
        .read_to_end(&mut buf)
        .map_err(|e| ManifestError::io("read", e))?;
    if buf.len() > MAX_MANIFEST_ENVELOPE_SIZE {
        return Err(ManifestError::LimitExceeded(
            "manifest envelope exceeds max size",
        ));
    }
    Ok(buf)
}

fn bytes_to_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn temp_path_in_dir(dir: &Path) -> Result<PathBuf, ManifestError> {
    let suffix = random_id_16()?;
    Ok(dir.join(format!(".criptykey-manifest.tmp-{}", bytes_to_hex(&suffix))))
}

fn open_private_temp(path: &Path) -> io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(path)
}

fn write_and_sync_temp(parent: &Path, envelope: &[u8]) -> Result<PathBuf, ManifestError> {
    // Retry only on the vanishingly rare random temp filename collision.
    let (tmp_path, mut file) = {
        let mut last_err = None;
        let mut created = None;
        for _ in 0..8 {
            let candidate = temp_path_in_dir(parent)?;
            match open_private_temp(&candidate) {
                Ok(f) => {
                    created = Some((candidate, f));
                    break;
                }
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                    last_err = Some(e);
                }
                Err(e) => return Err(ManifestError::io("create temp file", e)),
            }
        }
        created.ok_or_else(|| {
            ManifestError::io(
                "create temp file",
                last_err
                    .unwrap_or_else(|| io::Error::new(io::ErrorKind::AlreadyExists, "collision")),
            )
        })?
    };

    if let Err(e) = file.write_all(envelope).and_then(|()| file.sync_all()) {
        drop(file);
        let _ = fs::remove_file(&tmp_path);
        return Err(ManifestError::io("write temp file", e));
    }
    drop(file);
    Ok(tmp_path)
}

fn sync_parent_dir(parent: &Path) -> Result<(), ManifestError> {
    #[cfg(unix)]
    {
        let dir = File::open(parent).map_err(|e| ManifestError::io("open parent dir", e))?;
        dir.sync_all()
            .map_err(|e| ManifestError::io("sync parent dir", e))?;
    }
    #[cfg(not(unix))]
    {
        let _ = parent;
    }
    Ok(())
}

/// Writes an envelope atomically without creating `.bak` files (`D-042`).
///
/// When `no_clobber` is `true`, refuses to overwrite an existing destination file.
fn write_atomic(path: &Path, envelope: &[u8], no_clobber: bool) -> Result<(), ManifestError> {
    write_atomic_with_dir_sync(path, envelope, no_clobber, sync_parent_dir)
}

fn write_atomic_with_dir_sync<F>(
    path: &Path,
    envelope: &[u8],
    no_clobber: bool,
    sync_dir: F,
) -> Result<(), ManifestError>
where
    F: FnOnce(&Path) -> Result<(), ManifestError>,
{
    let parent = validate_target_path(path)?;
    if envelope.len() > MAX_MANIFEST_ENVELOPE_SIZE {
        return Err(ManifestError::LimitExceeded(
            "manifest envelope exceeds max size",
        ));
    }

    let tmp_path = write_and_sync_temp(parent, envelope)?;

    if no_clobber {
        match fs::hard_link(&tmp_path, path) {
            Ok(()) => {
                let _ = fs::remove_file(&tmp_path);
                return sync_dir(parent).map_err(|_| {
                    ManifestError::UncertainPersistence(
                        "new manifest linked but parent directory sync failed; reload before retrying",
                    )
                });
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                let _ = fs::remove_file(&tmp_path);
                return Err(ManifestError::Conflict("manifest file already exists"));
            }
            Err(e) => {
                let _ = fs::remove_file(&tmp_path);
                return Err(ManifestError::io("link new manifest", e));
            }
        }
    }

    if let Err(e) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(ManifestError::io("rename manifest", e));
    }

    sync_dir(parent).map_err(|_| {
        ManifestError::UncertainPersistence(
            "manifest replaced but parent directory sync failed; reload before retrying",
        )
    })
}

/// Loads, authenticates, validates, and decodes a `ck-manifest-v1` file (`D-041`, `D-043`).
///
/// Authentication and envelope validation via `criptykey_core::decrypt_manifest`
/// strictly precede plaintext TLV decoding. The supplied passphrase buffer is
/// consumed and zeroized upon return.
pub fn load_manifest(
    path: &Path,
    master_passphrase: Zeroizing<Vec<u8>>,
) -> Result<LoadedManifest, ManifestError> {
    let raw = read_bounded_envelope(path)?;
    let file_sha256 = sha256_bytes(&raw);
    let plaintext = decrypt_manifest(master_passphrase.as_slice(), &raw)?;
    drop(master_passphrase);

    let manifest = decode_manifest(&plaintext)?;
    let loaded_generation = manifest.generation();

    Ok(LoadedManifest {
        manifest,
        file_sha256,
        loaded_generation,
    })
}

/// Encodes, encrypts, and atomically creates a brand-new manifest file (`D-042`, `D-043`).
///
/// Refuses to overwrite an existing file at `path` (returning [`ManifestError::Conflict`]).
/// Never creates automatic `.bak` files. If linking succeeds but parent-directory sync
/// fails, returns [`ManifestError::UncertainPersistence`].
pub fn save_new_manifest(
    path: &Path,
    manifest: &Manifest,
    master_passphrase: Zeroizing<Vec<u8>>,
) -> Result<LoadedManifest, ManifestError> {
    let _ = validate_target_path(path)?;
    match fs::symlink_metadata(path) {
        Ok(_) => return Err(ManifestError::Conflict("manifest file already exists")),
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(ManifestError::io("stat", e)),
    }

    let plaintext = encode_manifest(manifest)?;
    let envelope = encrypt_manifest(master_passphrase.as_slice(), &plaintext)?;
    drop(master_passphrase);
    drop(plaintext);

    let file_sha256 = sha256_bytes(&envelope);
    write_atomic(path, &envelope, true)?;

    Ok(LoadedManifest {
        manifest: manifest.clone(),
        file_sha256,
        loaded_generation: manifest.generation(),
    })
}

/// Encodes, encrypts, and atomically replaces an existing manifest file after
/// verifying its on-disk `SHA-256` digest matches `loaded.file_sha256()` (`D-041`, `D-042`, `D-043`).
///
/// On conflict (file modified or removed on disk), the write is aborted, both
/// the on-disk file and caller state are preserved intact, and a structured
/// [`SaveConflictReport`] is returned inside [`SaveFailure::Conflict`].
pub fn save_manifest_checked(
    path: &Path,
    manifest: &Manifest,
    loaded: &LoadedManifest,
    master_passphrase: Zeroizing<Vec<u8>>,
) -> Result<LoadedManifest, SaveFailure> {
    save_manifest_checked_digest(
        path,
        manifest,
        loaded.file_sha256(),
        loaded.loaded_generation(),
        master_passphrase,
    )
}

fn save_manifest_checked_digest(
    path: &Path,
    manifest: &Manifest,
    expected_sha256: &[u8; 32],
    expected_generation: u64,
    master_passphrase: Zeroizing<Vec<u8>>,
) -> Result<LoadedManifest, SaveFailure> {
    let _ = validate_target_path(path)?;

    // Check current on-disk state before spending Argon2id time.
    let current_raw = match read_bounded_envelope(path) {
        Ok(bytes) => bytes,
        Err(ManifestError::Io {
            kind: io::ErrorKind::NotFound,
            ..
        }) => {
            return Err(SaveFailure::Conflict(SaveConflictReport::new(
                *expected_sha256,
                None,
                expected_generation,
                manifest.generation(),
                ConflictReason::Disappeared,
            )));
        }
        Err(e) => return Err(SaveFailure::Error(e)),
    };
    let current_sha = sha256_bytes(&current_raw);
    if current_sha != *expected_sha256 {
        return Err(SaveFailure::Conflict(SaveConflictReport::new(
            *expected_sha256,
            Some(current_sha),
            expected_generation,
            manifest.generation(),
            ConflictReason::ChangedOnDisk,
        )));
    }

    let plaintext = encode_manifest(manifest)?;
    let envelope =
        encrypt_manifest(master_passphrase.as_slice(), &plaintext).map_err(ManifestError::from)?;
    drop(master_passphrase);
    drop(plaintext);

    // Re-check immediately before atomic rename to narrow the concurrent-modification window.
    let recheck_raw = match read_bounded_envelope(path) {
        Ok(bytes) => bytes,
        Err(ManifestError::Io {
            kind: io::ErrorKind::NotFound,
            ..
        }) => {
            return Err(SaveFailure::Conflict(SaveConflictReport::new(
                *expected_sha256,
                None,
                expected_generation,
                manifest.generation(),
                ConflictReason::Disappeared,
            )));
        }
        Err(e) => return Err(SaveFailure::Error(e)),
    };
    let recheck_sha = sha256_bytes(&recheck_raw);
    if recheck_sha != *expected_sha256 {
        return Err(SaveFailure::Conflict(SaveConflictReport::new(
            *expected_sha256,
            Some(recheck_sha),
            expected_generation,
            manifest.generation(),
            ConflictReason::ChangedOnDisk,
        )));
    }

    let file_sha256 = sha256_bytes(&envelope);
    write_atomic(path, &envelope, false)?;

    Ok(LoadedManifest {
        manifest: manifest.clone(),
        file_sha256,
        loaded_generation: manifest.generation(),
    })
}

/// Encodes, encrypts, and atomically replaces an existing manifest file after
/// verifying its on-disk `SHA-256` digest matches `expected_sha256` (`D-041`, `D-042`, `D-043`).
///
/// If the target file disappeared or changed on disk, the write is aborted,
/// the on-disk file is preserved untouched, and [`ManifestError::Conflict`] is returned.
/// Callers needing a structured conflict report should use [`save_manifest_checked`].
///
/// Because this crate deliberately avoids OS lockfiles (`D-041`), there remains a narrow
/// TOCTOU window between the final `SHA-256` re-check and atomic `rename()` when multiple
/// local processes write simultaneously. If `rename()` succeeds but parent-directory sync
/// fails, returns [`ManifestError::UncertainPersistence`] so callers reload and reconcile
/// before retrying.
pub fn save_manifest(
    path: &Path,
    manifest: &Manifest,
    expected_sha256: &[u8; 32],
    master_passphrase: Zeroizing<Vec<u8>>,
) -> Result<LoadedManifest, ManifestError> {
    save_manifest_checked_digest(
        path,
        manifest,
        expected_sha256,
        manifest.generation(),
        master_passphrase,
    )
    .map_err(|failure| match failure {
        SaveFailure::Conflict(report) => ManifestError::Conflict(report.reason_message()),
        SaveFailure::Error(err) => err,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static UNIT_TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

    #[test]
    fn write_atomic_cleans_up_temp_file_on_rename_failure() {
        let id = UNIT_TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "criptykey-manifest-atomic-unit-{}-{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        // Target is an existing directory with a sentinel file inside; rename must fail.
        let target = dir.join("existing-dir");
        fs::create_dir(&target).unwrap();
        let sentinel = target.join("keep.txt");
        fs::write(&sentinel, b"intact").unwrap();

        let err = write_atomic(&target, b"new-envelope", false).unwrap_err();
        assert!(matches!(
            err,
            ManifestError::Io {
                operation: "rename manifest",
                ..
            }
        ));

        // Temp file must have been removed and existing directory untouched.
        let entries: Vec<String> = fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(entries, vec!["existing-dir"]);
        assert_eq!(fs::read(&sentinel).unwrap(), b"intact");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn write_atomic_reports_uncertain_persistence_when_dir_sync_fails_after_rename() {
        let id = UNIT_TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "criptykey-manifest-uncertain-rename-{}-{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let target = dir.join("manifest.ckmf");
        fs::write(&target, b"old-envelope").unwrap();

        let err = write_atomic_with_dir_sync(&target, b"new-envelope", false, |_| {
            Err(ManifestError::io(
                "sync parent dir",
                io::Error::other("simulated dir sync failure"),
            ))
        })
        .unwrap_err();

        assert_eq!(
            err,
            ManifestError::UncertainPersistence(
                "manifest replaced but parent directory sync failed; reload before retrying"
            )
        );
        // Target already holds the new bytes and no temp file was left behind.
        let entries: Vec<String> = fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(entries, vec!["manifest.ckmf"]);
        assert_eq!(fs::read(&target).unwrap(), b"new-envelope");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn write_atomic_reports_uncertain_persistence_when_dir_sync_fails_after_new_link() {
        let id = UNIT_TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "criptykey-manifest-uncertain-link-{}-{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let target = dir.join("manifest.ckmf");

        let err = write_atomic_with_dir_sync(&target, b"initial-envelope", true, |_| {
            Err(ManifestError::io(
                "sync parent dir",
                io::Error::other("simulated dir sync failure"),
            ))
        })
        .unwrap_err();

        assert_eq!(
            err,
            ManifestError::UncertainPersistence(
                "new manifest linked but parent directory sync failed; reload before retrying"
            )
        );
        let entries: Vec<String> = fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(entries, vec!["manifest.ckmf"]);
        assert_eq!(fs::read(&target).unwrap(), b"initial-envelope");

        let _ = fs::remove_dir_all(&dir);
    }
}
