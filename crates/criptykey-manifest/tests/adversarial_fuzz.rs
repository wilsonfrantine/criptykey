//! Deterministic adversarial and fuzz-style tests for `criptykey-manifest`
//! plaintext TLV decoding and bounded storage reads.
//!
//! Uses a seeded xorshift64* PRNG with zero extra dependencies so the suite runs
//! reproducibly offline inside `cargo test`.

use std::fs;
use std::sync::atomic::{AtomicU64, Ordering};

use criptykey_core::tlv::TlvEncoder;
use criptykey_core::{TemplateId, MAX_MANIFEST_ENVELOPE_SIZE};
use criptykey_manifest::{
    decode_manifest, encode_manifest, load_manifest, save_new_manifest, EntryKey, Manifest,
    ManifestEntry, ManifestError, PendingRotation, RotationState, ENTRY_TAG_ACCOUNT_ID,
    ENTRY_TAG_CONFIRMED_REVISION, ENTRY_TAG_CONFIRMED_TEMPLATE_ID, ENTRY_TAG_ENTRY_ID,
    ENTRY_TAG_PENDING_ROTATION, ENTRY_TAG_PROTOCOL_ID, ENTRY_TAG_SERVICE_ID, MANIFEST_TAG_ENTRIES,
    MANIFEST_TAG_GENERATION, MANIFEST_TAG_MANIFEST_ID, MANIFEST_TAG_SCHEMA_VERSION,
    MAX_MANIFEST_ENTRIES, MAX_MANIFEST_PLAINTEXT_SIZE, PENDING_TAG_REVISION,
    PENDING_TAG_TEMPLATE_ID,
};
use zeroize::Zeroizing;

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        Self(seed)
    }

    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    fn next_usize(&mut self, upper_exclusive: usize) -> usize {
        if upper_exclusive == 0 {
            return 0;
        }
        (self.next_u64() as usize) % upper_exclusive
    }

    fn next_byte(&mut self) -> u8 {
        (self.next_u64() >> 56) as u8
    }

    fn random_vec(&mut self, max_len: usize) -> Vec<u8> {
        let len = self.next_usize(max_len + 1);
        let mut buf = vec![0u8; len];
        for b in &mut buf {
            *b = self.next_byte();
        }
        buf
    }

    fn random_template(&mut self) -> TemplateId {
        match self.next_usize(3) {
            0 => TemplateId::StandardV1,
            1 => TemplateId::AlphanumericV1,
            _ => TemplateId::NumericV1,
        }
    }
}

fn temp_dir(label: &str) -> std::path::PathBuf {
    let id = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "criptykey-manifest-adv-{label}-{}-{id}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn fuzz_decode_manifest_random_and_mutated_bytes_never_panic() {
    let mut rng = Rng::new(0xFA55_7700_0001_2026);

    // Pure random bytes (5,000 cases).
    for _ in 0..5_000 {
        let bytes = rng.random_vec(300);
        if let Ok(manifest) = decode_manifest(&bytes) {
            // Any accepted payload must re-encode identically.
            assert_eq!(
                encode_manifest(&manifest).unwrap().as_slice(),
                bytes.as_slice()
            );
        }
    }

    // Build random valid manifests (0..=12 entries), verify canonical round-trip,
    // and fuzz single/multi-byte mutations + truncations + trailing bytes.
    for case in 0..200 {
        let mut manifest_id = [0u8; 16];
        for b in &mut manifest_id {
            *b = rng.next_byte();
        }
        let generation = rng.next_u64();
        let entry_count = rng.next_usize(13);
        let mut entries = Vec::with_capacity(entry_count);
        for i in 0..entry_count {
            let mut entry_id = [0u8; 16];
            entry_id[..8].copy_from_slice(&((case as u64) * 100 + i as u64).to_be_bytes());
            entry_id[8..].copy_from_slice(&rng.next_u64().to_be_bytes());
            let service = format!("svc-{i}.example");
            let account = format!("user-{i}@example.com");
            let key = EntryKey::new(&service, &account, "ck-cred-v1").unwrap();
            let confirmed_rev = if rng.next_usize(10) == 0 {
                u64::MAX
            } else {
                rng.next_u64() % 1000
            };
            let confirmed_tpl = rng.random_template();
            let state = if confirmed_rev < u64::MAX && rng.next_usize(2) == 0 {
                RotationState::Pending(
                    PendingRotation::new(confirmed_rev, confirmed_rev + 1, rng.random_template())
                        .unwrap(),
                )
            } else {
                RotationState::Idle
            };
            entries.push(
                ManifestEntry::new(entry_id, key, confirmed_rev, confirmed_tpl, state).unwrap(),
            );
        }

        let manifest = Manifest::from_parts(manifest_id, generation, entries).unwrap();
        let encoded = encode_manifest(&manifest).unwrap();
        let decoded = decode_manifest(&encoded).unwrap();
        assert_eq!(decoded, manifest);
        assert_eq!(
            encode_manifest(&decoded).unwrap().as_slice(),
            encoded.as_slice()
        );

        // 25 targeted mutations per manifest (5,000 total).
        for _ in 0..25 {
            let mut mutated = encoded.to_vec();
            let flips = 1 + rng.next_usize(3);
            for _ in 0..flips {
                let idx = rng.next_usize(mutated.len());
                mutated[idx] ^= 1u8 << rng.next_usize(8);
            }
            if let Ok(m2) = decode_manifest(&mutated) {
                // Invariant: anything decode accepts must satisfy strict canonical re-encoding.
                assert_eq!(encode_manifest(&m2).unwrap().as_slice(), mutated.as_slice());
            }
        }

        // Truncation and trailing byte must always fail.
        let trunc = rng.next_usize(encoded.len());
        assert!(decode_manifest(&encoded[..trunc]).is_err());
        let mut with_tail = encoded.to_vec();
        with_tail.push(rng.next_byte());
        assert!(decode_manifest(&with_tail).is_err());
    }
}

#[test]
fn adversarial_manifest_tlv_boundaries_and_smuggling() {
    // 1. Entry count == u32::MAX (must fail pre-allocation).
    let mut enc = TlvEncoder::new();
    enc.push(MANIFEST_TAG_SCHEMA_VERSION, &1u16.to_be_bytes())
        .unwrap();
    enc.push(MANIFEST_TAG_MANIFEST_ID, &[1u8; 16]).unwrap();
    enc.push(MANIFEST_TAG_GENERATION, &0u64.to_be_bytes())
        .unwrap();
    enc.push(MANIFEST_TAG_ENTRIES, &u32::MAX.to_be_bytes())
        .unwrap();
    assert_eq!(
        decode_manifest(&enc.finish()).unwrap_err(),
        ManifestError::LimitExceeded("too many manifest entries")
    );

    // 2. Entry length == u32::MAX inside entries payload.
    let mut entries_raw = Vec::new();
    entries_raw.extend_from_slice(&1u32.to_be_bytes());
    entries_raw.extend_from_slice(&u32::MAX.to_be_bytes());
    let mut enc2 = TlvEncoder::new();
    enc2.push(MANIFEST_TAG_SCHEMA_VERSION, &1u16.to_be_bytes())
        .unwrap();
    enc2.push(MANIFEST_TAG_MANIFEST_ID, &[1u8; 16]).unwrap();
    enc2.push(MANIFEST_TAG_GENERATION, &0u64.to_be_bytes())
        .unwrap();
    enc2.push(MANIFEST_TAG_ENTRIES, &entries_raw).unwrap();
    assert_eq!(
        decode_manifest(&enc2.finish()).unwrap_err(),
        ManifestError::InvalidFormat("truncated entry payload")
    );

    // 3. confirmed_revision == u64::MAX with pending_rotation (overflow attempt).
    let mut pending = TlvEncoder::new();
    pending
        .push(PENDING_TAG_REVISION, &0u64.to_be_bytes())
        .unwrap();
    pending
        .push(PENDING_TAG_TEMPLATE_ID, b"ck-template-standard-v1")
        .unwrap();
    let mut entry = TlvEncoder::new();
    entry.push(ENTRY_TAG_ENTRY_ID, &[0x11u8; 16]).unwrap();
    entry.push(ENTRY_TAG_SERVICE_ID, b"example.com").unwrap();
    entry.push(ENTRY_TAG_ACCOUNT_ID, b"alice").unwrap();
    entry.push(ENTRY_TAG_PROTOCOL_ID, b"ck-cred-v1").unwrap();
    entry
        .push(ENTRY_TAG_CONFIRMED_REVISION, &u64::MAX.to_be_bytes())
        .unwrap();
    entry
        .push(ENTRY_TAG_CONFIRMED_TEMPLATE_ID, b"ck-template-standard-v1")
        .unwrap();
    entry
        .push(ENTRY_TAG_PENDING_ROTATION, &pending.finish())
        .unwrap();
    let entry_bytes = entry.finish();
    let mut entries_ovf = Vec::new();
    entries_ovf.extend_from_slice(&1u32.to_be_bytes());
    entries_ovf.extend_from_slice(&(entry_bytes.len() as u32).to_be_bytes());
    entries_ovf.extend_from_slice(&entry_bytes);
    let mut enc_ovf = TlvEncoder::new();
    enc_ovf
        .push(MANIFEST_TAG_SCHEMA_VERSION, &1u16.to_be_bytes())
        .unwrap();
    enc_ovf.push(MANIFEST_TAG_MANIFEST_ID, &[1u8; 16]).unwrap();
    enc_ovf
        .push(MANIFEST_TAG_GENERATION, &0u64.to_be_bytes())
        .unwrap();
    enc_ovf.push(MANIFEST_TAG_ENTRIES, &entries_ovf).unwrap();
    assert_eq!(
        decode_manifest(&enc_ovf.finish()).unwrap_err(),
        ManifestError::InvalidState("revision overflow")
    );

    // 4. Non-UTF-8 account_id and trailing root dot in service_id inside raw TLV.
    let mut bad_utf8 = TlvEncoder::new();
    bad_utf8.push(ENTRY_TAG_ENTRY_ID, &[0x22u8; 16]).unwrap();
    bad_utf8
        .push(ENTRY_TAG_SERVICE_ID, b"example.com.")
        .unwrap();
    bad_utf8.push(ENTRY_TAG_ACCOUNT_ID, &[0xFF, 0xFE]).unwrap();
    bad_utf8.push(ENTRY_TAG_PROTOCOL_ID, b"ck-cred-v1").unwrap();
    bad_utf8
        .push(ENTRY_TAG_CONFIRMED_REVISION, &0u64.to_be_bytes())
        .unwrap();
    bad_utf8
        .push(ENTRY_TAG_CONFIRMED_TEMPLATE_ID, b"ck-template-standard-v1")
        .unwrap();
    let bad_bytes = bad_utf8.finish();
    let mut raw = Vec::new();
    raw.extend_from_slice(&1u32.to_be_bytes());
    raw.extend_from_slice(&(bad_bytes.len() as u32).to_be_bytes());
    raw.extend_from_slice(&bad_bytes);
    let mut enc_bad = TlvEncoder::new();
    enc_bad
        .push(MANIFEST_TAG_SCHEMA_VERSION, &1u16.to_be_bytes())
        .unwrap();
    enc_bad.push(MANIFEST_TAG_MANIFEST_ID, &[1u8; 16]).unwrap();
    enc_bad
        .push(MANIFEST_TAG_GENERATION, &0u64.to_be_bytes())
        .unwrap();
    enc_bad.push(MANIFEST_TAG_ENTRIES, &raw).unwrap();
    assert!(decode_manifest(&enc_bad.finish()).is_err());

    // 5. MAX_MANIFEST_ENTRIES + 1 and MAX_MANIFEST_PLAINTEXT_SIZE + 1 rejected.
    let mut enc_lim = TlvEncoder::new();
    enc_lim
        .push(MANIFEST_TAG_SCHEMA_VERSION, &1u16.to_be_bytes())
        .unwrap();
    enc_lim.push(MANIFEST_TAG_MANIFEST_ID, &[1u8; 16]).unwrap();
    enc_lim
        .push(MANIFEST_TAG_GENERATION, &0u64.to_be_bytes())
        .unwrap();
    enc_lim
        .push(
            MANIFEST_TAG_ENTRIES,
            &((MAX_MANIFEST_ENTRIES as u32) + 1).to_be_bytes(),
        )
        .unwrap();
    assert_eq!(
        decode_manifest(&enc_lim.finish()).unwrap_err(),
        ManifestError::LimitExceeded("too many manifest entries")
    );
    assert_eq!(
        decode_manifest(&vec![0u8; MAX_MANIFEST_PLAINTEXT_SIZE + 1]).unwrap_err(),
        ManifestError::LimitExceeded("manifest plaintext exceeds max size")
    );
}

#[test]
fn adversarial_storage_rejects_directories_empty_paths_and_oversized_files() {
    let dir = temp_dir("storage-inputs");
    let pass = || Zeroizing::new(b"synthetic-adversarial-pass".to_vec());

    // Loading a directory path must fail cleanly without leaking the directory path.
    let err = load_manifest(&dir, pass()).unwrap_err();
    assert_eq!(
        err,
        ManifestError::InvalidInput("manifest path is not a regular file")
    );
    assert!(!err
        .to_string()
        .contains(&dir.to_string_lossy().into_owned()));

    // Empty path rejected.
    assert_eq!(
        load_manifest(std::path::Path::new(""), pass()).unwrap_err(),
        ManifestError::InvalidInput("invalid manifest file path")
    );

    // Oversized file rejected before Argon2id runs.
    let big = dir.join("oversized.ckmf");
    fs::write(&big, vec![0u8; MAX_MANIFEST_ENVELOPE_SIZE + 1]).unwrap();
    assert_eq!(
        load_manifest(&big, pass()).unwrap_err(),
        ManifestError::LimitExceeded("manifest envelope exceeds max size")
    );

    // Empty file rejected pre-KDF.
    let empty = dir.join("empty.ckmf");
    fs::write(&empty, b"").unwrap();
    assert!(load_manifest(&empty, pass()).is_err());

    // Refuses to create a manifest over an existing directory.
    let manifest = Manifest::new().unwrap();
    assert_eq!(
        save_new_manifest(&dir, &manifest, pass()).unwrap_err(),
        ManifestError::Conflict("manifest file already exists")
    );

    let _ = fs::remove_dir_all(&dir);
}
