use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use criptykey_core::{CryptoError, TemplateId};
use criptykey_manifest::{
    compare_manifests, inspect_on_disk_conflict, load_manifest, resolve_manifest_conflicts,
    resolve_manifest_conflicts_with_lineage, save_manifest, save_manifest_checked,
    save_new_manifest, ConflictReason, EntryDiffKind, EntryFieldDiff, EntryKey, GenerationRelation,
    LineageChoice, Manifest, ManifestEntry, ManifestError, PendingRotation, ResolutionDecision,
    RotationState, SaveFailure,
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
            "criptykey-conflict-test-{label}-{}-{id}",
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

fn key(service: &str, account: &str) -> EntryKey {
    EntryKey::new(service, account, "ck-cred-v1").unwrap()
}

fn base_manifest() -> (Manifest, EntryKey, EntryKey) {
    let k1 = key("alpha.example", "alice");
    let k2 = key("beta.example", "bob");
    let mut m = Manifest::new().unwrap();
    m.add_entry(k1.clone(), 0, TemplateId::StandardV1).unwrap();
    m.add_entry(k2.clone(), 2, TemplateId::NumericV1).unwrap();
    (m, k1, k2)
}

#[test]
fn optimistic_save_checked_returns_structured_report_and_preserves_both_states() {
    let dir = TempDir::new("optimistic");
    let path = dir.file("manifest.ckmf");
    let (base, k1, _k2) = base_manifest();
    let pass_bytes = b"synthetic-conflict-pass";

    let device_a_loaded = save_new_manifest(&path, &base, pass(pass_bytes)).unwrap();
    let mut device_a_local = device_a_loaded.manifest().clone();
    device_a_local.start_rotation(&k1, None).unwrap();

    // Device B saves an updated manifest to disk first.
    let mut device_b = device_a_loaded.manifest().clone();
    let k3 = key("gamma.example", "carol");
    device_b
        .add_entry(k3.clone(), 0, TemplateId::AlphanumericV1)
        .unwrap();
    let device_b_saved = save_manifest(
        &path,
        &device_b,
        device_a_loaded.file_sha256(),
        pass(pass_bytes),
    )
    .unwrap();
    let disk_raw_before = fs::read(&path).unwrap();

    // Device A attempts to save against stale base; must abort with structured report.
    let snapshot_a = device_a_local.clone();
    let err = save_manifest_checked(&path, &device_a_local, &device_a_loaded, pass(pass_bytes))
        .unwrap_err();
    match err {
        SaveFailure::Conflict(report) => {
            assert_eq!(report.reason(), ConflictReason::ChangedOnDisk);
            assert_eq!(report.expected_sha256(), device_a_loaded.file_sha256());
            assert_eq!(report.observed_sha256(), Some(device_b_saved.file_sha256()));
            assert_eq!(report.expected_generation(), base.generation());
            assert_eq!(report.local_generation(), device_a_local.generation());

            let rendered = format!("{report} {report:?}");
            assert!(!rendered.contains("alpha.example"));
            assert!(!rendered.contains("alice"));
            assert!(!rendered.contains("manifest.ckmf"));
            assert!(!rendered.contains("synthetic-conflict-pass"));
        }
        other => panic!("expected conflict report, got {other:?}"),
    }

    // Both the on-disk file and device A's in-memory state remain intact.
    assert_eq!(fs::read(&path).unwrap(), disk_raw_before);
    assert_eq!(device_a_local, snapshot_a);

    // Inspecting the on-disk conflict authenticates the remote copy before diffing.
    let wrong_err =
        inspect_on_disk_conflict(&path, &device_a_local, pass(b"wrong-pass")).unwrap_err();
    assert_eq!(
        wrong_err,
        ManifestError::Crypto(CryptoError::AuthenticationFailure)
    );

    let (inspected_remote, diff) =
        inspect_on_disk_conflict(&path, &device_a_local, pass(pass_bytes)).unwrap();
    assert_eq!(inspected_remote.file_sha256(), device_b_saved.file_sha256());
    assert!(diff.same_manifest_id());
    assert!(diff.has_conflicts());
    assert_eq!(diff.unchanged_count(), 1);
    assert_eq!(diff.conflicts().len(), 2);

    // Also test disappeared file conflict report.
    fs::remove_file(&path).unwrap();
    let disappeared_err =
        save_manifest_checked(&path, &device_a_local, &device_a_loaded, pass(pass_bytes))
            .unwrap_err();
    match disappeared_err {
        SaveFailure::Conflict(report) => {
            assert_eq!(report.reason(), ConflictReason::Disappeared);
            assert_eq!(report.observed_sha256(), None);
        }
        other => panic!("expected disappeared conflict, got {other:?}"),
    }
}

#[test]
fn two_devices_concurrent_edits_on_distinct_entries_merge_explicitly() {
    let dir = TempDir::new("distinct-entries");
    let path = dir.file("manifest.ckmf");
    let (base, k1, k2) = base_manifest();
    let pass_bytes = b"synthetic-sync-pass";

    let base_loaded = save_new_manifest(&path, &base, pass(pass_bytes)).unwrap();

    // Device A rotates k1 and adds k_a.
    let mut device_a = base.clone();
    device_a.start_rotation(&k1, None).unwrap();
    let k_a = key("device-a.example", "alice");
    device_a
        .add_entry(k_a.clone(), 0, TemplateId::StandardV1)
        .unwrap();

    // Device B confirms a rotation on k2 and adds k_b (more commits -> higher generation).
    let mut device_b = base.clone();
    device_b
        .start_rotation(&k2, Some(TemplateId::AlphanumericV1))
        .unwrap();
    device_b.confirm_rotation(&k2).unwrap();
    let k_b = key("device-b.example", "bob");
    device_b
        .add_entry(k_b.clone(), 1, TemplateId::NumericV1)
        .unwrap();

    let remote_saved = save_manifest(
        &path,
        &device_b,
        base_loaded.file_sha256(),
        pass(pass_bytes),
    )
    .unwrap();

    let diff = compare_manifests(&device_a, remote_saved.manifest());
    assert!(diff.same_manifest_id());
    assert_eq!(diff.generation_relation(), GenerationRelation::RemoteAhead);
    assert_eq!(diff.unchanged_count(), 0);
    assert_eq!(diff.conflicts().len(), 4);

    // Every single divergence is reported in strict canonical key order.
    let keys: Vec<&EntryKey> = diff.conflicts().iter().map(|c| c.key()).collect();
    assert_eq!(keys, vec![&k1, &k2, &k_a, &k_b]);

    assert_eq!(
        diff.conflicts()[0].kind(),
        EntryDiffKind::Modified(EntryFieldDiff {
            confirmed_revision_differs: false,
            confirmed_template_differs: false,
            pending_state_differs: true,
            entry_id_differs: false,
        })
    );
    assert!(diff.conflicts()[0].local_has_pending());
    assert!(!diff.conflicts()[0].remote_has_pending());

    assert_eq!(
        diff.conflicts()[1].kind(),
        EntryDiffKind::Modified(EntryFieldDiff {
            confirmed_revision_differs: true,
            confirmed_template_differs: true,
            pending_state_differs: false,
            entry_id_differs: false,
        })
    );
    assert_eq!(diff.conflicts()[2].kind(), EntryDiffKind::OnlyInLocal);
    assert_eq!(diff.conflicts()[3].kind(), EntryDiffKind::OnlyInRemote);

    // Explicit resolution preserving both devices' edits (no last-write-wins).
    let mut decisions = BTreeMap::new();
    decisions.insert(k1.clone(), ResolutionDecision::keep_local());
    decisions.insert(k2.clone(), ResolutionDecision::keep_remote());
    decisions.insert(k_a.clone(), ResolutionDecision::keep_local());
    decisions.insert(k_b.clone(), ResolutionDecision::keep_remote());

    let resolved =
        resolve_manifest_conflicts(&device_a, remote_saved.manifest(), &decisions).unwrap();
    assert_eq!(resolved.manifest_id(), base.manifest_id());
    assert_eq!(
        resolved.generation(),
        device_a.generation().max(device_b.generation()) + 1
    );
    assert_eq!(resolved.entries().len(), 4);
    assert_eq!(resolved.pending_target(&k1).unwrap().unwrap().revision(), 1);
    assert_eq!(resolved.confirmed_target(&k2).unwrap().revision(), 3);
    assert_eq!(
        resolved.confirmed_target(&k2).unwrap().template(),
        TemplateId::AlphanumericV1
    );
    assert!(resolved.find_entry(&k_a).is_some());
    assert!(resolved.find_entry(&k_b).is_some());

    // Persisting the resolved manifest uses remote's SHA-256 so another concurrent write still aborts.
    let saved_resolved =
        save_manifest_checked(&path, &resolved, &remote_saved, pass(pass_bytes)).unwrap();
    let reloaded = load_manifest(&path, pass(pass_bytes)).unwrap();
    assert_eq!(reloaded, saved_resolved);
}

#[test]
fn concurrent_edits_on_same_entry_prevent_silent_pending_discard_and_invalid_choices() {
    let (base, k1, _k2) = base_manifest();

    // Device A starts pending rotation on k1 (with template change).
    let mut device_a = base.clone();
    device_a
        .start_rotation(&k1, Some(TemplateId::AlphanumericV1))
        .unwrap();

    // Device B confirms a rotation on k1 with a different template.
    let mut device_b = base.clone();
    device_b
        .start_rotation(&k1, Some(TemplateId::NumericV1))
        .unwrap();
    device_b.confirm_rotation(&k1).unwrap();

    let diff = compare_manifests(&device_a, &device_b);
    assert_eq!(diff.unchanged_count(), 1);
    assert_eq!(diff.conflicts().len(), 1);
    assert_eq!(
        diff.conflicts()[0].kind(),
        EntryDiffKind::Modified(EntryFieldDiff {
            confirmed_revision_differs: true,
            confirmed_template_differs: true,
            pending_state_differs: true,
            entry_id_differs: false,
        })
    );

    // Missing decision must fail (no automatic resolution).
    let empty = BTreeMap::new();
    assert!(matches!(
        resolve_manifest_conflicts(&device_a, &device_b, &empty),
        Err(ManifestError::InvalidState(_))
    ));

    // Choosing remote without acknowledging discard of local's pending rotation must fail.
    let mut discard_unacked = BTreeMap::new();
    discard_unacked.insert(k1.clone(), ResolutionDecision::keep_remote());
    assert!(matches!(
        resolve_manifest_conflicts(&device_a, &device_b, &discard_unacked),
        Err(ManifestError::InvalidState(_))
    ));

    // Remove is forbidden for Modified entries.
    let mut remove_modified = BTreeMap::new();
    remove_modified.insert(
        k1.clone(),
        ResolutionDecision::remove().acknowledging_pending_discard(),
    );
    assert!(matches!(
        resolve_manifest_conflicts(&device_a, &device_b, &remove_modified),
        Err(ManifestError::InvalidInput(_))
    ));

    // Extraneous decision for a non-conflicting key must fail.
    let mut extra = BTreeMap::new();
    extra.insert(k1.clone(), ResolutionDecision::keep_local());
    extra.insert(
        key("nonexistent.example", "nobody"),
        ResolutionDecision::keep_local(),
    );
    assert!(matches!(
        resolve_manifest_conflicts(&device_a, &device_b, &extra),
        Err(ManifestError::InvalidInput(_))
    ));

    // Explicitly acknowledging pending discard succeeds and adopts remote's confirmed state.
    let mut discard_acked = BTreeMap::new();
    discard_acked.insert(
        k1.clone(),
        ResolutionDecision::keep_remote().acknowledging_pending_discard(),
    );
    let resolved = resolve_manifest_conflicts(&device_a, &device_b, &discard_acked).unwrap();
    let target = resolved.confirmed_target(&k1).unwrap();
    assert_eq!(target.revision(), 1);
    assert_eq!(target.template(), TemplateId::NumericV1);
    assert_eq!(resolved.pending_target(&k1).unwrap(), None);

    // Keeping local keeps local's pending rotation untouched (remote has no pending).
    let mut keep_local = BTreeMap::new();
    keep_local.insert(k1.clone(), ResolutionDecision::keep_local());
    let resolved_local = resolve_manifest_conflicts(&device_a, &device_b, &keep_local).unwrap();
    assert_eq!(resolved_local.confirmed_target(&k1).unwrap().revision(), 0);
    assert_eq!(
        resolved_local
            .pending_target(&k1)
            .unwrap()
            .unwrap()
            .template(),
        TemplateId::AlphanumericV1
    );
}

#[test]
fn one_sided_pending_removal_and_invalid_side_selection_are_enforced() {
    let k_local = key("local-only.example", "alice");
    let k_remote = key("remote-only.example", "bob");
    let manifest_id = [0x55u8; 16];

    let e_local = ManifestEntry::new(
        [0x01; 16],
        k_local.clone(),
        0,
        TemplateId::StandardV1,
        RotationState::Pending(PendingRotation::new(0, 1, TemplateId::StandardV1).unwrap()),
    )
    .unwrap();
    let e_remote = ManifestEntry::new(
        [0x02; 16],
        k_remote.clone(),
        0,
        TemplateId::NumericV1,
        RotationState::Pending(PendingRotation::new(0, 1, TemplateId::NumericV1).unwrap()),
    )
    .unwrap();

    let local = Manifest::from_parts(manifest_id, 1, vec![e_local]).unwrap();
    let remote = Manifest::from_parts(manifest_id, 2, vec![e_remote]).unwrap();

    // Wrong side choice rejected.
    let mut wrong_side = BTreeMap::new();
    wrong_side.insert(k_local.clone(), ResolutionDecision::keep_remote());
    wrong_side.insert(k_remote.clone(), ResolutionDecision::keep_remote());
    assert!(matches!(
        resolve_manifest_conflicts(&local, &remote, &wrong_side),
        Err(ManifestError::InvalidInput(_))
    ));

    // Removing a one-sided entry with pending rotation requires explicit acknowledgement.
    let mut unacked_remove = BTreeMap::new();
    unacked_remove.insert(k_local.clone(), ResolutionDecision::remove());
    unacked_remove.insert(k_remote.clone(), ResolutionDecision::keep_remote());
    assert!(matches!(
        resolve_manifest_conflicts(&local, &remote, &unacked_remove),
        Err(ManifestError::InvalidState(_))
    ));

    let mut acked_remove = BTreeMap::new();
    acked_remove.insert(
        k_local,
        ResolutionDecision::remove().acknowledging_pending_discard(),
    );
    acked_remove.insert(k_remote.clone(), ResolutionDecision::keep_remote());
    let resolved = resolve_manifest_conflicts(&local, &remote, &acked_remove).unwrap();
    assert_eq!(resolved.entries().len(), 1);
    assert!(resolved.find_entry(&k_remote).is_some());
}

#[test]
fn lineage_mismatch_and_entry_id_collisions_are_handled_explicitly() {
    let k1 = key("alpha.example", "alice");
    let k2 = key("beta.example", "bob");
    let e1 = ManifestEntry::new(
        [0xAA; 16],
        k1.clone(),
        0,
        TemplateId::StandardV1,
        RotationState::Idle,
    )
    .unwrap();
    let e1_alt_id = ManifestEntry::new(
        [0xBB; 16],
        k1.clone(),
        0,
        TemplateId::StandardV1,
        RotationState::Idle,
    )
    .unwrap();
    let e2_same_id_as_e1 = ManifestEntry::new(
        [0xAA; 16],
        k2.clone(),
        0,
        TemplateId::NumericV1,
        RotationState::Idle,
    )
    .unwrap();

    let local = Manifest::from_parts([0x11; 16], 3, vec![e1]).unwrap();
    let remote_diff_lineage = Manifest::from_parts([0x22; 16], 5, vec![e1_alt_id]).unwrap();

    let diff = compare_manifests(&local, &remote_diff_lineage);
    assert!(!diff.same_manifest_id());
    assert!(diff.has_conflicts());
    assert_eq!(
        diff.conflicts()[0].kind(),
        EntryDiffKind::Modified(EntryFieldDiff {
            confirmed_revision_differs: false,
            confirmed_template_differs: false,
            pending_state_differs: false,
            entry_id_differs: true,
        })
    );

    // Debug output on diff redacts entry identifiers.
    let diff_dbg = format!("{diff:?}");
    assert!(!diff_dbg.contains("alpha.example"));
    assert!(!diff_dbg.contains("alice"));

    let mut decisions = BTreeMap::new();
    decisions.insert(k1.clone(), ResolutionDecision::keep_remote());

    // Default resolver rejects cross-lineage merge.
    assert_eq!(
        resolve_manifest_conflicts(&local, &remote_diff_lineage, &decisions).unwrap_err(),
        ManifestError::Conflict("manifests have different manifest_id lineages")
    );

    // Explicit lineage selection succeeds.
    let merged = resolve_manifest_conflicts_with_lineage(
        &local,
        &remote_diff_lineage,
        LineageChoice::KeepRemote,
        &decisions,
    )
    .unwrap();
    assert_eq!(merged.manifest_id(), &[0x22; 16]);
    assert_eq!(merged.generation(), 6);
    assert_eq!(merged.find_entry(&k1).unwrap().entry_id(), &[0xBB; 16]);

    // Keeping two distinct keys that share the same entry_id fails cleanly.
    let remote_dup_id = Manifest::from_parts([0x11; 16], 4, vec![e2_same_id_as_e1]).unwrap();
    let mut dup_decisions = BTreeMap::new();
    dup_decisions.insert(k1, ResolutionDecision::keep_local());
    dup_decisions.insert(k2, ResolutionDecision::keep_remote());
    assert_eq!(
        resolve_manifest_conflicts(&local, &remote_dup_id, &dup_decisions).unwrap_err(),
        ManifestError::DuplicateEntryId
    );
}
