//! Canonical binary TLV codec for Manifest Plaintext Schema v1 (`D-037`, `D-038`).
//!
//! Reuses `criptykey_core::tlv` framing (`u16` BE tag || `u32` BE length || value).
//! Rejects unknown schema versions, unknown/duplicate/out-of-order tags,
//! non-canonical entry fields, duplicate/unsorted entries, truncated payloads,
//! trailing bytes, and values exceeding approved bounds.

use std::collections::BTreeSet;

use criptykey_core::tlv::{decode_tlv, TlvEncoder};
use criptykey_core::{TemplateId, MAX_IDENTIFIER_BYTES};
use zeroize::Zeroizing;

use crate::error::ManifestError;
use crate::model::{
    EntryKey, Manifest, ManifestEntry, PendingRotation, RotationState, ENTRY_ID_LEN,
    MANIFEST_ID_LEN, MANIFEST_SCHEMA_VERSION, MAX_MANIFEST_ENTRIES, MAX_MANIFEST_PLAINTEXT_SIZE,
};

// Top-level manifest TLV tags (strictly ascending).
pub const MANIFEST_TAG_SCHEMA_VERSION: u16 = 0x0001;
pub const MANIFEST_TAG_MANIFEST_ID: u16 = 0x0002;
pub const MANIFEST_TAG_GENERATION: u16 = 0x0003;
pub const MANIFEST_TAG_ENTRIES: u16 = 0x0004;

// Entry TLV tags (strictly ascending).
pub const ENTRY_TAG_ENTRY_ID: u16 = 0x0001;
pub const ENTRY_TAG_SERVICE_ID: u16 = 0x0002;
pub const ENTRY_TAG_ACCOUNT_ID: u16 = 0x0003;
pub const ENTRY_TAG_PROTOCOL_ID: u16 = 0x0004;
pub const ENTRY_TAG_CONFIRMED_REVISION: u16 = 0x0005;
pub const ENTRY_TAG_CONFIRMED_TEMPLATE_ID: u16 = 0x0006;
pub const ENTRY_TAG_PENDING_ROTATION: u16 = 0x0007;

// Pending rotation TLV tags (strictly ascending).
pub const PENDING_TAG_REVISION: u16 = 0x0001;
pub const PENDING_TAG_TEMPLATE_ID: u16 = 0x0002;

fn parse_u16_exact(bytes: &[u8], msg: &'static str) -> Result<u16, ManifestError> {
    let arr: [u8; 2] = bytes
        .try_into()
        .map_err(|_| ManifestError::InvalidFormat(msg))?;
    Ok(u16::from_be_bytes(arr))
}

fn parse_u64_exact(bytes: &[u8], msg: &'static str) -> Result<u64, ManifestError> {
    let arr: [u8; 8] = bytes
        .try_into()
        .map_err(|_| ManifestError::InvalidFormat(msg))?;
    Ok(u64::from_be_bytes(arr))
}

fn parse_id16_exact(bytes: &[u8], msg: &'static str) -> Result<[u8; 16], ManifestError> {
    bytes
        .try_into()
        .map_err(|_| ManifestError::InvalidFormat(msg))
}

fn parse_template_id(bytes: &[u8]) -> Result<TemplateId, ManifestError> {
    if bytes.is_empty() || bytes.len() > MAX_IDENTIFIER_BYTES || !bytes.is_ascii() {
        return Err(ManifestError::InvalidFormat("invalid template_id encoding"));
    }
    let text = core::str::from_utf8(bytes)
        .map_err(|_| ManifestError::InvalidFormat("invalid template_id utf-8"))?;
    Ok(TemplateId::parse(text)?)
}

fn read_u32_be(buf: &[u8], cursor: &mut usize) -> Result<u32, ManifestError> {
    let end = cursor
        .checked_add(4)
        .filter(|&e| e <= buf.len())
        .ok_or(ManifestError::InvalidFormat("truncated u32 length"))?;
    let val = u32::from_be_bytes([
        buf[*cursor],
        buf[*cursor + 1],
        buf[*cursor + 2],
        buf[*cursor + 3],
    ]);
    *cursor = end;
    Ok(val)
}

fn encode_pending(pending: PendingRotation) -> Result<Vec<u8>, ManifestError> {
    let mut enc = TlvEncoder::new();
    enc.push(
        PENDING_TAG_REVISION,
        &pending.pending_revision().to_be_bytes(),
    )?;
    enc.push(
        PENDING_TAG_TEMPLATE_ID,
        pending.pending_template().as_str().as_bytes(),
    )?;
    Ok(enc.finish())
}

fn decode_pending(bytes: &[u8], confirmed_revision: u64) -> Result<PendingRotation, ManifestError> {
    let fields =
        decode_tlv(bytes).map_err(|_| ManifestError::InvalidFormat("invalid pending tlv"))?;
    if fields.len() != 2 {
        return Err(ManifestError::InvalidFormat(
            "unexpected pending rotation field count",
        ));
    }
    if fields[0].tag != PENDING_TAG_REVISION || fields[1].tag != PENDING_TAG_TEMPLATE_ID {
        return Err(ManifestError::InvalidFormat(
            "unexpected pending rotation tags",
        ));
    }
    let pending_revision = parse_u64_exact(fields[0].value, "invalid pending_revision length")?;
    let pending_template = parse_template_id(fields[1].value)?;
    PendingRotation::new(confirmed_revision, pending_revision, pending_template)
}

fn encode_entry(entry: &ManifestEntry) -> Result<Vec<u8>, ManifestError> {
    let mut enc = TlvEncoder::new();
    enc.push(ENTRY_TAG_ENTRY_ID, entry.entry_id())?;
    enc.push(ENTRY_TAG_SERVICE_ID, entry.key().service_id().as_bytes())?;
    enc.push(ENTRY_TAG_ACCOUNT_ID, entry.key().account_id().as_bytes())?;
    enc.push(
        ENTRY_TAG_PROTOCOL_ID,
        entry.key().protocol().as_str().as_bytes(),
    )?;
    enc.push(
        ENTRY_TAG_CONFIRMED_REVISION,
        &entry.confirmed_revision().to_be_bytes(),
    )?;
    enc.push(
        ENTRY_TAG_CONFIRMED_TEMPLATE_ID,
        entry.confirmed_template().as_str().as_bytes(),
    )?;
    if let RotationState::Pending(pending) = entry.rotation_state() {
        let pending_bytes = encode_pending(pending)?;
        enc.push(ENTRY_TAG_PENDING_ROTATION, &pending_bytes)?;
    }
    Ok(enc.finish())
}

fn decode_entry(bytes: &[u8]) -> Result<ManifestEntry, ManifestError> {
    let fields =
        decode_tlv(bytes).map_err(|_| ManifestError::InvalidFormat("invalid entry tlv"))?;
    if fields.len() != 6 && fields.len() != 7 {
        return Err(ManifestError::InvalidFormat("unexpected entry field count"));
    }

    let expected_required = [
        ENTRY_TAG_ENTRY_ID,
        ENTRY_TAG_SERVICE_ID,
        ENTRY_TAG_ACCOUNT_ID,
        ENTRY_TAG_PROTOCOL_ID,
        ENTRY_TAG_CONFIRMED_REVISION,
        ENTRY_TAG_CONFIRMED_TEMPLATE_ID,
    ];
    for (idx, &expected_tag) in expected_required.iter().enumerate() {
        if fields[idx].tag != expected_tag {
            return Err(ManifestError::InvalidFormat("unexpected entry tag"));
        }
    }

    let entry_id = parse_id16_exact(fields[0].value, "invalid entry_id length")?;
    debug_assert_eq!(entry_id.len(), ENTRY_ID_LEN);

    let key = EntryKey::from_canonical_bytes(fields[1].value, fields[2].value, fields[3].value)?;
    let confirmed_revision = parse_u64_exact(fields[4].value, "invalid confirmed_revision length")?;
    let confirmed_template = parse_template_id(fields[5].value)?;

    let rotation_state = if fields.len() == 7 {
        if fields[6].tag != ENTRY_TAG_PENDING_ROTATION {
            return Err(ManifestError::InvalidFormat("unknown entry tag"));
        }
        RotationState::Pending(decode_pending(fields[6].value, confirmed_revision)?)
    } else {
        RotationState::Idle
    };

    ManifestEntry::new(
        entry_id,
        key,
        confirmed_revision,
        confirmed_template,
        rotation_state,
    )
}

/// Encodes a schema v1 [`Manifest`] into canonical binary TLV bytes.
///
/// The returned buffer is wrapped in [`Zeroizing`] so transient plaintext bytes
/// are best-effort cleared when dropped.
pub fn encode_manifest(manifest: &Manifest) -> Result<Zeroizing<Vec<u8>>, ManifestError> {
    if manifest.schema_version() != MANIFEST_SCHEMA_VERSION {
        return Err(ManifestError::UnsupportedSchemaVersion(
            manifest.schema_version(),
        ));
    }
    let entries = manifest.entries();
    if entries.len() > MAX_MANIFEST_ENTRIES {
        return Err(ManifestError::LimitExceeded("too many manifest entries"));
    }

    // Verify canonical sorting, unique keys, and unique entry IDs before emitting bytes.
    let mut seen_ids = BTreeSet::new();
    for pair in entries.windows(2) {
        match pair[0].key().cmp(pair[1].key()) {
            core::cmp::Ordering::Less => {}
            core::cmp::Ordering::Equal => return Err(ManifestError::DuplicateEntry),
            core::cmp::Ordering::Greater => {
                return Err(ManifestError::InvalidFormat(
                    "entries not canonically sorted",
                ));
            }
        }
    }

    let entry_count = u32::try_from(entries.len())
        .map_err(|_| ManifestError::LimitExceeded("entry count overflow"))?;
    let mut entries_buf = Zeroizing::new(Vec::new());
    entries_buf.extend_from_slice(&entry_count.to_be_bytes());

    for entry in entries {
        if !seen_ids.insert(*entry.entry_id()) {
            return Err(ManifestError::DuplicateEntryId);
        }
        let encoded_entry = Zeroizing::new(encode_entry(entry)?);
        let entry_len = u32::try_from(encoded_entry.len())
            .map_err(|_| ManifestError::LimitExceeded("entry length overflow"))?;
        entries_buf.extend_from_slice(&entry_len.to_be_bytes());
        entries_buf.extend_from_slice(&encoded_entry);
        if entries_buf.len() > MAX_MANIFEST_PLAINTEXT_SIZE {
            return Err(ManifestError::LimitExceeded(
                "manifest plaintext exceeds max size",
            ));
        }
    }

    let mut enc = TlvEncoder::new();
    enc.push(
        MANIFEST_TAG_SCHEMA_VERSION,
        &MANIFEST_SCHEMA_VERSION.to_be_bytes(),
    )?;
    enc.push(MANIFEST_TAG_MANIFEST_ID, manifest.manifest_id())?;
    enc.push(
        MANIFEST_TAG_GENERATION,
        &manifest.generation().to_be_bytes(),
    )?;
    enc.push(MANIFEST_TAG_ENTRIES, &entries_buf)?;

    let out = Zeroizing::new(enc.finish());
    if out.len() > MAX_MANIFEST_PLAINTEXT_SIZE {
        return Err(ManifestError::LimitExceeded(
            "manifest plaintext exceeds max size",
        ));
    }
    Ok(out)
}

/// Strictly decodes canonical binary TLV bytes into a validated schema v1 [`Manifest`].
pub fn decode_manifest(bytes: &[u8]) -> Result<Manifest, ManifestError> {
    if bytes.is_empty() {
        return Err(ManifestError::InvalidFormat("empty manifest plaintext"));
    }
    if bytes.len() > MAX_MANIFEST_PLAINTEXT_SIZE {
        return Err(ManifestError::LimitExceeded(
            "manifest plaintext exceeds max size",
        ));
    }

    let fields =
        decode_tlv(bytes).map_err(|_| ManifestError::InvalidFormat("invalid manifest tlv"))?;
    if fields.is_empty() {
        return Err(ManifestError::InvalidFormat("missing manifest fields"));
    }

    // Check schema version first so unknown future versions always report UnsupportedSchemaVersion.
    if fields[0].tag != MANIFEST_TAG_SCHEMA_VERSION {
        return Err(ManifestError::InvalidFormat("missing schema_version tag"));
    }
    let schema_version = parse_u16_exact(fields[0].value, "invalid schema_version length")?;
    if schema_version != MANIFEST_SCHEMA_VERSION {
        return Err(ManifestError::UnsupportedSchemaVersion(schema_version));
    }

    if fields.len() != 4 {
        return Err(ManifestError::InvalidFormat(
            "unexpected manifest field count",
        ));
    }
    if fields[1].tag != MANIFEST_TAG_MANIFEST_ID
        || fields[2].tag != MANIFEST_TAG_GENERATION
        || fields[3].tag != MANIFEST_TAG_ENTRIES
    {
        return Err(ManifestError::InvalidFormat("unexpected manifest tags"));
    }

    let manifest_id = parse_id16_exact(fields[1].value, "invalid manifest_id length")?;
    debug_assert_eq!(manifest_id.len(), MANIFEST_ID_LEN);
    let manifest_generation =
        parse_u64_exact(fields[2].value, "invalid manifest_generation length")?;

    let entries_raw = fields[3].value;
    let mut cursor = 0usize;
    let count = read_u32_be(entries_raw, &mut cursor)? as usize;
    if count > MAX_MANIFEST_ENTRIES {
        return Err(ManifestError::LimitExceeded("too many manifest entries"));
    }

    let remaining = entries_raw.len() - cursor;
    let min_needed = count
        .checked_mul(4)
        .ok_or(ManifestError::InvalidFormat("entry count overflow"))?;
    if remaining < min_needed {
        return Err(ManifestError::InvalidFormat("truncated entries list"));
    }

    let mut entries: Vec<ManifestEntry> = Vec::with_capacity(count);
    let mut seen_ids = BTreeSet::new();
    for _ in 0..count {
        let entry_len = read_u32_be(entries_raw, &mut cursor)? as usize;
        let end = cursor
            .checked_add(entry_len)
            .filter(|&e| e <= entries_raw.len())
            .ok_or(ManifestError::InvalidFormat("truncated entry payload"))?;
        let entry = decode_entry(&entries_raw[cursor..end])?;
        cursor = end;

        if let Some(prev) = entries.last() {
            match prev.key().cmp(entry.key()) {
                core::cmp::Ordering::Less => {}
                core::cmp::Ordering::Equal => return Err(ManifestError::DuplicateEntry),
                core::cmp::Ordering::Greater => {
                    return Err(ManifestError::InvalidFormat(
                        "entries not canonically sorted",
                    ));
                }
            }
        }
        if !seen_ids.insert(*entry.entry_id()) {
            return Err(ManifestError::DuplicateEntryId);
        }
        entries.push(entry);
    }

    if cursor != entries_raw.len() {
        return Err(ManifestError::InvalidFormat(
            "trailing bytes in entries list",
        ));
    }

    Manifest::from_parts(manifest_id, manifest_generation, entries)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{EntryKey, Manifest, ManifestEntry, PendingRotation, RotationState};
    use criptykey_core::TemplateId;

    fn sample_manifest() -> Manifest {
        let k1 = EntryKey::new("example.com", "alice@example.com", "ck-cred-v1").unwrap();
        let e1 = ManifestEntry::new(
            [0x11u8; 16],
            k1,
            2,
            TemplateId::StandardV1,
            RotationState::Pending(PendingRotation::new(2, 3, TemplateId::AlphanumericV1).unwrap()),
        )
        .unwrap();

        let k2 = EntryKey::new("alpha.example", "bob", "ck-cred-v1").unwrap();
        let e2 = ManifestEntry::new(
            [0x22u8; 16],
            k2,
            0,
            TemplateId::NumericV1,
            RotationState::Idle,
        )
        .unwrap();

        // Pass unsorted to confirm Manifest::from_parts sorts canonically.
        Manifest::from_parts(
            [
                0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e,
                0x0f, 0x10,
            ],
            5,
            vec![e1, e2],
        )
        .unwrap()
    }

    #[test]
    fn roundtrip_and_determinism() {
        let m = sample_manifest();
        let b1 = encode_manifest(&m).unwrap();
        let b2 = encode_manifest(&m).unwrap();
        assert_eq!(&b1[..], &b2[..]);

        let decoded = decode_manifest(&b1).unwrap();
        assert_eq!(decoded, m);
        assert_eq!(decoded.entries()[0].key().service_id(), "alpha.example");
        assert_eq!(decoded.entries()[1].key().service_id(), "example.com");

        // Re-encoding decoded manifest yields byte-identical output.
        let b3 = encode_manifest(&decoded).unwrap();
        assert_eq!(&b1[..], &b3[..]);

        // Empty manifest roundtrip
        let empty = Manifest::from_parts([0xAAu8; 16], 0, Vec::new()).unwrap();
        let empty_bytes = encode_manifest(&empty).unwrap();
        assert_eq!(decode_manifest(&empty_bytes).unwrap(), empty);
    }

    #[test]
    fn rejects_unknown_schema_version() {
        let m = Manifest::from_parts([1u8; 16], 0, Vec::new()).unwrap();
        let mut bytes = encode_manifest(&m).unwrap().to_vec();
        // schema_version u16 BE sits at offset 6..8
        bytes[6..8].copy_from_slice(&2u16.to_be_bytes());
        assert_eq!(
            decode_manifest(&bytes).unwrap_err(),
            ManifestError::UnsupportedSchemaVersion(2)
        );
        bytes[6..8].copy_from_slice(&0u16.to_be_bytes());
        assert_eq!(
            decode_manifest(&bytes).unwrap_err(),
            ManifestError::UnsupportedSchemaVersion(0)
        );
    }

    #[test]
    fn rejects_unknown_duplicate_and_out_of_order_tags_and_trailing_bytes() {
        let m = Manifest::from_parts([1u8; 16], 0, Vec::new()).unwrap();
        let valid = encode_manifest(&m).unwrap();

        // Empty input
        assert!(decode_manifest(&[]).is_err());

        // Trailing byte
        let mut trailing = valid.to_vec();
        trailing.push(0x00);
        assert!(decode_manifest(&trailing).is_err());

        // Truncated input
        assert!(decode_manifest(&valid[..valid.len() - 1]).is_err());

        // Unknown top-level tag (0x0099)
        let mut enc = TlvEncoder::new();
        enc.push(MANIFEST_TAG_SCHEMA_VERSION, &1u16.to_be_bytes())
            .unwrap();
        enc.push(MANIFEST_TAG_MANIFEST_ID, &[1u8; 16]).unwrap();
        enc.push(MANIFEST_TAG_GENERATION, &0u64.to_be_bytes())
            .unwrap();
        enc.push(MANIFEST_TAG_ENTRIES, &0u32.to_be_bytes()).unwrap();
        enc.push(0x0099, b"smuggled-secret").unwrap();
        assert!(decode_manifest(&enc.finish()).is_err());

        // Duplicate top-level tag
        let mut dup = Vec::new();
        dup.extend_from_slice(&MANIFEST_TAG_SCHEMA_VERSION.to_be_bytes());
        dup.extend_from_slice(&2u32.to_be_bytes());
        dup.extend_from_slice(&1u16.to_be_bytes());
        dup.extend_from_slice(&MANIFEST_TAG_SCHEMA_VERSION.to_be_bytes());
        dup.extend_from_slice(&2u32.to_be_bytes());
        dup.extend_from_slice(&1u16.to_be_bytes());
        assert!(decode_manifest(&dup).is_err());

        // Out-of-order top-level tags
        let mut ooo = Vec::new();
        ooo.extend_from_slice(&MANIFEST_TAG_MANIFEST_ID.to_be_bytes());
        ooo.extend_from_slice(&16u32.to_be_bytes());
        ooo.extend_from_slice(&[1u8; 16]);
        ooo.extend_from_slice(&MANIFEST_TAG_SCHEMA_VERSION.to_be_bytes());
        ooo.extend_from_slice(&2u32.to_be_bytes());
        ooo.extend_from_slice(&1u16.to_be_bytes());
        assert!(decode_manifest(&ooo).is_err());

        // Trailing bytes inside entries payload
        let mut entries_trailing = Vec::from(0u32.to_be_bytes());
        entries_trailing.push(0xFF);
        let mut enc_t = TlvEncoder::new();
        enc_t
            .push(MANIFEST_TAG_SCHEMA_VERSION, &1u16.to_be_bytes())
            .unwrap();
        enc_t.push(MANIFEST_TAG_MANIFEST_ID, &[1u8; 16]).unwrap();
        enc_t
            .push(MANIFEST_TAG_GENERATION, &0u64.to_be_bytes())
            .unwrap();
        enc_t.push(MANIFEST_TAG_ENTRIES, &entries_trailing).unwrap();
        assert!(decode_manifest(&enc_t.finish()).is_err());
    }

    #[test]
    fn rejects_non_canonical_entry_fields_unsorted_and_limits() {
        // Non-canonical uppercase service_id inside raw TLV must be rejected.
        let mut bad_entry = TlvEncoder::new();
        bad_entry.push(ENTRY_TAG_ENTRY_ID, &[1u8; 16]).unwrap();
        bad_entry
            .push(ENTRY_TAG_SERVICE_ID, b"Example.COM")
            .unwrap();
        bad_entry.push(ENTRY_TAG_ACCOUNT_ID, b"alice").unwrap();
        bad_entry
            .push(ENTRY_TAG_PROTOCOL_ID, b"ck-cred-v1")
            .unwrap();
        bad_entry
            .push(ENTRY_TAG_CONFIRMED_REVISION, &0u64.to_be_bytes())
            .unwrap();
        bad_entry
            .push(ENTRY_TAG_CONFIRMED_TEMPLATE_ID, b"ck-template-standard-v1")
            .unwrap();
        let bad_entry_bytes = bad_entry.finish();

        let mut entries_raw = Vec::new();
        entries_raw.extend_from_slice(&1u32.to_be_bytes());
        entries_raw.extend_from_slice(&(bad_entry_bytes.len() as u32).to_be_bytes());
        entries_raw.extend_from_slice(&bad_entry_bytes);

        let mut enc = TlvEncoder::new();
        enc.push(MANIFEST_TAG_SCHEMA_VERSION, &1u16.to_be_bytes())
            .unwrap();
        enc.push(MANIFEST_TAG_MANIFEST_ID, &[1u8; 16]).unwrap();
        enc.push(MANIFEST_TAG_GENERATION, &0u64.to_be_bytes())
            .unwrap();
        enc.push(MANIFEST_TAG_ENTRIES, &entries_raw).unwrap();
        assert_eq!(
            decode_manifest(&enc.finish()).unwrap_err(),
            ManifestError::InvalidFormat("non-canonical service_id")
        );

        // Unsorted entries rejected on decode.
        let m = sample_manifest();
        let mut entries_unsorted = Vec::new();
        entries_unsorted.extend_from_slice(&2u32.to_be_bytes());
        for entry in m.entries().iter().rev() {
            let raw = encode_entry(entry).unwrap();
            entries_unsorted.extend_from_slice(&(raw.len() as u32).to_be_bytes());
            entries_unsorted.extend_from_slice(&raw);
        }
        let mut enc_u = TlvEncoder::new();
        enc_u
            .push(MANIFEST_TAG_SCHEMA_VERSION, &1u16.to_be_bytes())
            .unwrap();
        enc_u.push(MANIFEST_TAG_MANIFEST_ID, &[1u8; 16]).unwrap();
        enc_u
            .push(MANIFEST_TAG_GENERATION, &0u64.to_be_bytes())
            .unwrap();
        enc_u.push(MANIFEST_TAG_ENTRIES, &entries_unsorted).unwrap();
        assert_eq!(
            decode_manifest(&enc_u.finish()).unwrap_err(),
            ManifestError::InvalidFormat("entries not canonically sorted")
        );

        // Exceeding MAX_MANIFEST_ENTRIES rejected before allocation.
        let mut too_many = TlvEncoder::new();
        too_many
            .push(MANIFEST_TAG_SCHEMA_VERSION, &1u16.to_be_bytes())
            .unwrap();
        too_many.push(MANIFEST_TAG_MANIFEST_ID, &[1u8; 16]).unwrap();
        too_many
            .push(MANIFEST_TAG_GENERATION, &0u64.to_be_bytes())
            .unwrap();
        too_many
            .push(
                MANIFEST_TAG_ENTRIES,
                &((MAX_MANIFEST_ENTRIES as u32) + 1).to_be_bytes(),
            )
            .unwrap();
        assert_eq!(
            decode_manifest(&too_many.finish()).unwrap_err(),
            ManifestError::LimitExceeded("too many manifest entries")
        );

        // Exceeding MAX_MANIFEST_PLAINTEXT_SIZE rejected before parsing.
        let oversized = vec![0u8; MAX_MANIFEST_PLAINTEXT_SIZE + 1];
        assert_eq!(
            decode_manifest(&oversized).unwrap_err(),
            ManifestError::LimitExceeded("manifest plaintext exceeds max size")
        );
    }

    #[test]
    fn rejects_non_canonical_nfd_account_and_bad_pending_tag() {
        // NFD "Jose\u{0301}" instead of NFC "Jos\u{00E9}"
        let mut bad_entry = TlvEncoder::new();
        bad_entry.push(ENTRY_TAG_ENTRY_ID, &[1u8; 16]).unwrap();
        bad_entry
            .push(ENTRY_TAG_SERVICE_ID, b"example.com")
            .unwrap();
        bad_entry
            .push(ENTRY_TAG_ACCOUNT_ID, "Jose\u{0301}".as_bytes())
            .unwrap();
        bad_entry
            .push(ENTRY_TAG_PROTOCOL_ID, b"ck-cred-v1")
            .unwrap();
        bad_entry
            .push(ENTRY_TAG_CONFIRMED_REVISION, &0u64.to_be_bytes())
            .unwrap();
        bad_entry
            .push(ENTRY_TAG_CONFIRMED_TEMPLATE_ID, b"ck-template-standard-v1")
            .unwrap();
        let bad_entry_bytes = bad_entry.finish();

        let mut entries_raw = Vec::new();
        entries_raw.extend_from_slice(&1u32.to_be_bytes());
        entries_raw.extend_from_slice(&(bad_entry_bytes.len() as u32).to_be_bytes());
        entries_raw.extend_from_slice(&bad_entry_bytes);

        let mut enc = TlvEncoder::new();
        enc.push(MANIFEST_TAG_SCHEMA_VERSION, &1u16.to_be_bytes())
            .unwrap();
        enc.push(MANIFEST_TAG_MANIFEST_ID, &[1u8; 16]).unwrap();
        enc.push(MANIFEST_TAG_GENERATION, &0u64.to_be_bytes())
            .unwrap();
        enc.push(MANIFEST_TAG_ENTRIES, &entries_raw).unwrap();
        assert_eq!(
            decode_manifest(&enc.finish()).unwrap_err(),
            ManifestError::InvalidFormat("non-canonical account_id")
        );
    }

    #[test]
    fn rejects_entry_count_exceeding_remaining_bytes() {
        let mut enc = TlvEncoder::new();
        enc.push(MANIFEST_TAG_SCHEMA_VERSION, &1u16.to_be_bytes())
            .unwrap();
        enc.push(MANIFEST_TAG_MANIFEST_ID, &[1u8; 16]).unwrap();
        enc.push(MANIFEST_TAG_GENERATION, &0u64.to_be_bytes())
            .unwrap();
        enc.push(MANIFEST_TAG_ENTRIES, &100u32.to_be_bytes())
            .unwrap();
        assert_eq!(
            decode_manifest(&enc.finish()).unwrap_err(),
            ManifestError::InvalidFormat("truncated entries list")
        );
    }

    #[test]
    fn rejects_duplicate_keys_duplicate_ids_and_bad_pending_in_raw_tlv() {
        fn wrap_manifest(entries: &[Vec<u8>]) -> Vec<u8> {
            let mut entries_raw = Vec::new();
            entries_raw.extend_from_slice(&(entries.len() as u32).to_be_bytes());
            for e in entries {
                entries_raw.extend_from_slice(&(e.len() as u32).to_be_bytes());
                entries_raw.extend_from_slice(e);
            }
            let mut enc = TlvEncoder::new();
            enc.push(MANIFEST_TAG_SCHEMA_VERSION, &1u16.to_be_bytes())
                .unwrap();
            enc.push(MANIFEST_TAG_MANIFEST_ID, &[1u8; 16]).unwrap();
            enc.push(MANIFEST_TAG_GENERATION, &0u64.to_be_bytes())
                .unwrap();
            enc.push(MANIFEST_TAG_ENTRIES, &entries_raw).unwrap();
            enc.finish()
        }

        let k1 = EntryKey::new("a.example", "u", "ck-cred-v1").unwrap();
        let k2 = EntryKey::new("b.example", "u", "ck-cred-v1").unwrap();
        let e1 = encode_entry(
            &ManifestEntry::new(
                [0x10; 16],
                k1.clone(),
                0,
                TemplateId::StandardV1,
                RotationState::Idle,
            )
            .unwrap(),
        )
        .unwrap();
        let e1_dup_key = encode_entry(
            &ManifestEntry::new(
                [0x20; 16],
                k1,
                0,
                TemplateId::StandardV1,
                RotationState::Idle,
            )
            .unwrap(),
        )
        .unwrap();
        let e2_dup_id = encode_entry(
            &ManifestEntry::new(
                [0x10; 16],
                k2,
                0,
                TemplateId::StandardV1,
                RotationState::Idle,
            )
            .unwrap(),
        )
        .unwrap();

        assert_eq!(
            decode_manifest(&wrap_manifest(&[e1.clone(), e1_dup_key])).unwrap_err(),
            ManifestError::DuplicateEntry
        );
        assert_eq!(
            decode_manifest(&wrap_manifest(&[e1, e2_dup_id])).unwrap_err(),
            ManifestError::DuplicateEntryId
        );

        // Pending revision != confirmed_revision + 1
        let mut bad_pending = TlvEncoder::new();
        bad_pending
            .push(PENDING_TAG_REVISION, &5u64.to_be_bytes())
            .unwrap();
        bad_pending
            .push(PENDING_TAG_TEMPLATE_ID, b"ck-template-standard-v1")
            .unwrap();
        let mut bad_entry = TlvEncoder::new();
        bad_entry.push(ENTRY_TAG_ENTRY_ID, &[0x30; 16]).unwrap();
        bad_entry.push(ENTRY_TAG_SERVICE_ID, b"c.example").unwrap();
        bad_entry.push(ENTRY_TAG_ACCOUNT_ID, b"u").unwrap();
        bad_entry
            .push(ENTRY_TAG_PROTOCOL_ID, b"ck-cred-v1")
            .unwrap();
        bad_entry
            .push(ENTRY_TAG_CONFIRMED_REVISION, &1u64.to_be_bytes())
            .unwrap();
        bad_entry
            .push(ENTRY_TAG_CONFIRMED_TEMPLATE_ID, b"ck-template-standard-v1")
            .unwrap();
        bad_entry
            .push(ENTRY_TAG_PENDING_ROTATION, &bad_pending.finish())
            .unwrap();
        assert_eq!(
            decode_manifest(&wrap_manifest(&[bad_entry.finish()])).unwrap_err(),
            ManifestError::InvalidFormat("pending_revision must equal confirmed_revision + 1")
        );

        // Unknown pending tag (0x0099)
        let mut unk_pending = TlvEncoder::new();
        unk_pending
            .push(PENDING_TAG_REVISION, &2u64.to_be_bytes())
            .unwrap();
        unk_pending
            .push(PENDING_TAG_TEMPLATE_ID, b"ck-template-standard-v1")
            .unwrap();
        unk_pending.push(0x0099, b"extra").unwrap();
        let mut bad_entry2 = TlvEncoder::new();
        bad_entry2.push(ENTRY_TAG_ENTRY_ID, &[0x40; 16]).unwrap();
        bad_entry2.push(ENTRY_TAG_SERVICE_ID, b"c.example").unwrap();
        bad_entry2.push(ENTRY_TAG_ACCOUNT_ID, b"u").unwrap();
        bad_entry2
            .push(ENTRY_TAG_PROTOCOL_ID, b"ck-cred-v1")
            .unwrap();
        bad_entry2
            .push(ENTRY_TAG_CONFIRMED_REVISION, &1u64.to_be_bytes())
            .unwrap();
        bad_entry2
            .push(ENTRY_TAG_CONFIRMED_TEMPLATE_ID, b"ck-template-standard-v1")
            .unwrap();
        bad_entry2
            .push(ENTRY_TAG_PENDING_ROTATION, &unk_pending.finish())
            .unwrap();
        assert_eq!(
            decode_manifest(&wrap_manifest(&[bad_entry2.finish()])).unwrap_err(),
            ManifestError::InvalidFormat("unexpected pending rotation field count")
        );
    }

    #[test]
    fn accepts_max_entries_boundary() {
        let mut entries = Vec::with_capacity(MAX_MANIFEST_ENTRIES);
        for i in 0..MAX_MANIFEST_ENTRIES {
            let mut id = [0u8; 16];
            id[..8].copy_from_slice(&(i as u64).to_be_bytes());
            let key = EntryKey::new("example.com", &format!("u{i:04}"), "ck-cred-v1").unwrap();
            entries.push(
                ManifestEntry::new(id, key, 0, TemplateId::StandardV1, RotationState::Idle)
                    .unwrap(),
            );
        }
        let manifest = Manifest::from_parts([0x55; 16], 1, entries).unwrap();
        let encoded = encode_manifest(&manifest).unwrap();
        let decoded = decode_manifest(&encoded).unwrap();
        assert_eq!(decoded.entries().len(), MAX_MANIFEST_ENTRIES);
    }
}
