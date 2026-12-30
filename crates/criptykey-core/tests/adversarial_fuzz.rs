//! Deterministic adversarial and fuzz-style tests for `criptykey-core` parsers,
//! canonicalizers, template validation, rejection sampling, and manifest envelope
//! pre-KDF checks.
//!
//! Uses a seeded xorshift64* PRNG with zero extra dependencies so the suite runs
//! reproducibly offline inside `cargo test`.

use criptykey_core::canonical::{
    canonicalize_account, canonicalize_passphrase, canonicalize_service, MAX_ACCOUNT_BYTES,
    MAX_PASSPHRASE_BYTES, MAX_SERVICE_CANONICAL_BYTES,
};
use criptykey_core::kdf::{ARGON2_ITERATIONS, ARGON2_MEMORY_KIB, ARGON2_PARALLELISM};
use criptykey_core::manifest_crypto::{
    decrypt_manifest, MANIFEST_AEAD_ID, MANIFEST_AEAD_NONCE_LEN, MANIFEST_AEAD_TAG_LEN,
    MANIFEST_ARGON2_VERSION, MANIFEST_ENVELOPE_VERSION, MANIFEST_KDF_ID, MANIFEST_KDF_SALT_LEN,
    MANIFEST_MAGIC, MAX_MANIFEST_ENVELOPE_SIZE,
};
use criptykey_core::protocol::{
    CredentialProtocol, ManifestProtocol, TemplateId, MANIFEST_PROTOCOL_V1, MAX_IDENTIFIER_BYTES,
};
use criptykey_core::template::{
    rejection_sample_byte, validate_template_params, MAX_REQUIRED_CLASSES, MAX_TEMPLATE_LENGTH,
};
use criptykey_core::tlv::{decode_tlv, TlvEncoder};
use criptykey_core::CryptoError;

/// Deterministic xorshift64* PRNG for reproducible fuzz-style coverage.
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

    fn fill_bytes(&mut self, out: &mut [u8]) {
        for b in out {
            *b = self.next_byte();
        }
    }

    fn random_vec(&mut self, max_len: usize) -> Vec<u8> {
        let len = self.next_usize(max_len + 1);
        let mut buf = vec![0u8; len];
        self.fill_bytes(&mut buf);
        buf
    }
}

fn build_header_with_ct(ct_and_tag: &[u8]) -> Vec<u8> {
    let mut env = Vec::new();
    env.extend_from_slice(MANIFEST_MAGIC);
    env.extend_from_slice(&MANIFEST_ENVELOPE_VERSION.to_be_bytes());
    env.extend_from_slice(&(MANIFEST_PROTOCOL_V1.len() as u16).to_be_bytes());
    env.extend_from_slice(MANIFEST_PROTOCOL_V1.as_bytes());
    env.extend_from_slice(&(MANIFEST_KDF_ID.len() as u16).to_be_bytes());
    env.extend_from_slice(MANIFEST_KDF_ID.as_bytes());
    env.extend_from_slice(&MANIFEST_ARGON2_VERSION.to_be_bytes());
    env.extend_from_slice(&ARGON2_MEMORY_KIB.to_be_bytes());
    env.extend_from_slice(&ARGON2_ITERATIONS.to_be_bytes());
    env.extend_from_slice(&ARGON2_PARALLELISM.to_be_bytes());
    env.extend_from_slice(&[0x5Au8; MANIFEST_KDF_SALT_LEN]);
    env.extend_from_slice(&(MANIFEST_AEAD_ID.len() as u16).to_be_bytes());
    env.extend_from_slice(MANIFEST_AEAD_ID.as_bytes());
    env.extend_from_slice(&[0xA5u8; MANIFEST_AEAD_NONCE_LEN]);
    env.extend_from_slice(&(ct_and_tag.len() as u32).to_be_bytes());
    env.extend_from_slice(ct_and_tag);
    env
}

#[test]
fn fuzz_tlv_decoder_never_panics_and_roundtrips() {
    let mut rng = Rng::new(0xC1D0_71F0_0001_2026);

    // Pure random bytes (5,000 cases).
    for _ in 0..5_000 {
        let data = rng.random_vec(256);
        if let Ok(fields) = decode_tlv(&data) {
            // Verify strict ascending tag order and exact re-serialization.
            let mut enc = TlvEncoder::new();
            let mut prev = None;
            for f in fields {
                if let Some(p) = prev {
                    assert!(f.tag > p, "decoded tags not strictly ascending");
                }
                prev = Some(f.tag);
                enc.push(f.tag, f.value).unwrap();
            }
            assert_eq!(enc.finish(), data);
        }
    }

    // Crafted adversarial lengths (`u32::MAX`, `u32::MAX - 5`, exact boundary + 1).
    for bad_len in [1u32, 6, 1000, u32::MAX - 5, u32::MAX] {
        let mut buf = Vec::new();
        buf.extend_from_slice(&0x0001u16.to_be_bytes());
        buf.extend_from_slice(&bad_len.to_be_bytes());
        assert!(decode_tlv(&buf).is_err());
    }

    // Partial headers of length 1..=5 must fail.
    for trunc in 1..=5 {
        let buf = vec![0x00u8; trunc];
        assert!(decode_tlv(&buf).is_err());
    }

    // Structured random TLVs mutated by single-byte flips or truncation.
    for _ in 0..2_000 {
        let mut enc = TlvEncoder::new();
        let count = rng.next_usize(8);
        let mut tag = 0u16;
        for _ in 0..count {
            let step = (rng.next_usize(10) as u16) + 1;
            let Some(next) = tag.checked_add(step) else {
                break;
            };
            tag = next;
            let val = rng.random_vec(24);
            enc.push(tag, &val).unwrap();
        }
        let valid = enc.finish();
        let orig_fields = decode_tlv(&valid).unwrap();

        if !valid.is_empty() {
            let mut mutated = valid.clone();
            let idx = rng.next_usize(mutated.len());
            mutated[idx] ^= 1u8 << rng.next_usize(8);
            let _ = decode_tlv(&mutated);

            let trunc = rng.next_usize(valid.len());
            if let Ok(partial) = decode_tlv(&valid[..trunc]) {
                // Only valid when truncation lands exactly on a field boundary.
                assert!(partial.len() < orig_fields.len());
                let mut reenc = TlvEncoder::new();
                for f in partial {
                    reenc.push(f.tag, f.value).unwrap();
                }
                assert_eq!(reenc.finish(), &valid[..trunc]);
            }

            let mut extended = valid;
            extended.push(rng.next_byte());
            assert!(decode_tlv(&extended).is_err());
        }
    }
}

#[test]
fn adversarial_canonicalization_and_idempotence() {
    let mut rng = Rng::new(0xC1D0_71F0_0002_2026);

    // Random raw bytes (invalid UTF-8 heavy).
    for _ in 0..4_000 {
        let bytes = rng.random_vec(128);
        if let Ok(p) = canonicalize_passphrase(&bytes) {
            assert!(!p.is_empty() && p.len() <= MAX_PASSPHRASE_BYTES);
            assert_eq!(*canonicalize_passphrase(&p).unwrap(), *p);
        }
        if let Ok(a) = canonicalize_account(&bytes) {
            assert!(!a.is_empty() && a.len() <= MAX_ACCOUNT_BYTES);
            assert_eq!(canonicalize_account(&a).unwrap(), a);
        }
        if let Ok(s) = canonicalize_service(&bytes) {
            assert!(!s.is_empty() && s.len() <= MAX_SERVICE_CANONICAL_BYTES);
            assert!(s
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'.'));
            assert_eq!(canonicalize_service(s.as_bytes()).unwrap(), s);
        }
    }

    // Random valid Unicode strings drawn from a hostile alphabet (bidi, joiners,
    // combining marks, fullwidth dots, control chars, NUL, whitespace, punycode).
    let hostile_chars: &[char] = &[
        'a',
        'Z',
        '0',
        '-',
        '.',
        '_',
        '/',
        ':',
        '?',
        '#',
        '@',
        ' ',
        '\t',
        '\n',
        '\r',
        '\0',
        '\x1B',
        '\u{00E9}',
        '\u{0301}',
        '\u{00DF}',
        '\u{0F73}',
        '\u{200C}',
        '\u{200D}',
        '\u{202E}',
        '\u{2066}',
        '\u{2069}',
        '\u{3002}',
        '\u{FF0E}',
        '\u{FF61}',
        '\u{05D0}',
        '\u{0627}',
        '\u{4F8B}',
        '\u{1F510}',
    ];
    for _ in 0..4_000 {
        let count = rng.next_usize(40);
        let mut s = String::new();
        for _ in 0..count {
            s.push(hostile_chars[rng.next_usize(hostile_chars.len())]);
        }
        if let Ok(norm) = canonicalize_service(s.as_bytes()) {
            assert!(!norm.starts_with('.') && !norm.ends_with('.') && !norm.contains(".."));
            assert_eq!(canonicalize_service(norm.as_bytes()).unwrap(), norm);
        }
        if let Ok(acc) = canonicalize_account(s.as_bytes()) {
            assert_eq!(canonicalize_account(&acc).unwrap(), acc);
        }
        if let Ok(pass) = canonicalize_passphrase(s.as_bytes()) {
            assert_eq!(*canonicalize_passphrase(&pass).unwrap(), *pass);
        }
    }

    // Explicit adversarial service inputs: bidi overrides, joiners, NUL, controls,
    // percent encoding, brackets, IPv6 literals, punycode tricks, fullwidth slashes.
    let rejected_services = [
        "\0",
        "example.com\0.evil",
        "example\u{202E}moc.elpmxe",
        "example\u{2066}.com\u{2069}",
        "ex\u{200C}ample.com",
        "ex\u{200D}ample.com",
        "example.com\n",
        "example.com\r\n",
        "example.com\t",
        "ex%20ample.com",
        "[::1]",
        "::1",
        "example.com\\path",
        "xn--",
        "ab--cd.com",
        "example\u{FF0F}com",
        "example\u{FF1A}443",
        "example\u{3002}",
        "\u{3002}example.com",
        "a.\u{FF0E}b.com",
    ];
    for bad in rejected_services {
        assert!(
            canonicalize_service(bad.as_bytes()).is_err(),
            "expected rejection for adversarial service {bad:?}"
        );
    }

    // NFC expansion boundary test: U+0F73 (3 bytes UTF-8) expands in NFC to
    // U+0F71 U+0F72 (6 bytes UTF-8). Repeating 171 times = 513 bytes raw, 1026 bytes post-NFC.
    let expanding = "\u{0F73}".repeat(171);
    assert_eq!(expanding.len(), 513);
    assert!(expanding.len() <= MAX_PASSPHRASE_BYTES);
    assert_eq!(
        canonicalize_passphrase(expanding.as_bytes()).unwrap_err(),
        CryptoError::InvalidInput("master passphrase too long")
    );
    // 170 times = 510 bytes raw, 1020 bytes post-NFC (must succeed without realloc).
    let expanding_ok = "\u{0F73}".repeat(170);
    assert_eq!(expanding_ok.len(), 510);
    let canon = canonicalize_passphrase(expanding_ok.as_bytes()).unwrap();
    assert_eq!(canon.len(), 1020);
}

#[test]
fn fuzz_manifest_envelope_pre_kdf_rejects_malformed_inputs_without_kdf() {
    let mut rng = Rng::new(0xC1D0_71F0_0003_2026);

    // Pure random bytes (5,000 cases) with EMPTY passphrase so any accidental KDF
    // execution would fail differently (or take ~100ms each).
    for _ in 0..5_000 {
        let env = rng.random_vec(300);
        let err = decrypt_manifest(b"", &env).unwrap_err();
        assert!(
            matches!(
                err,
                CryptoError::InvalidManifest(_)
                    | CryptoError::UnsupportedProtocolVersion
                    | CryptoError::InvalidInput(_)
            ),
            "unexpected error for random envelope: {err:?}"
        );
    }

    // Mutate every single byte of a valid header (with empty ciphertext/tag) and
    // verify pre-KDF checks reject fast and deterministically.
    let base = build_header_with_ct(&[0u8; MANIFEST_AEAD_TAG_LEN]);
    // Header layout: magic(4) + ver(2) + proto(2+14) + kdf(2+8) + argon2_ver(4) + mem(4) + iter(4) + par(4) + salt(16) + aead(2+18) + nonce(24) + ct_len(4)
    let salt_start = 4 + 2 + 16 + 10 + 16;
    let salt_end = salt_start + MANIFEST_KDF_SALT_LEN;
    let nonce_start = salt_end + 20;
    let nonce_end = nonce_start + MANIFEST_AEAD_NONCE_LEN;

    for idx in 0..base.len() {
        let mut mutated = base.clone();
        mutated[idx] ^= 0xFF;
        // Skip salt/nonce/ciphertext/tag bytes (those pass pre-KDF and reach passphrase check).
        if (salt_start..salt_end).contains(&idx)
            || (nonce_start..nonce_end).contains(&idx)
            || idx >= base.len() - MANIFEST_AEAD_TAG_LEN
        {
            // With empty passphrase, reaching canonicalize_passphrase proves header parsed cleanly.
            assert_eq!(
                decrypt_manifest(b"", &mutated).unwrap_err(),
                CryptoError::InvalidInput("empty master passphrase")
            );
        } else {
            let err = decrypt_manifest(b"", &mutated).unwrap_err();
            assert!(
                matches!(
                    err,
                    CryptoError::InvalidManifest(_) | CryptoError::UnsupportedProtocolVersion
                ),
                "header offset {idx} was not rejected pre-KDF: {err:?}"
            );
        }
    }

    // Oversized envelope rejected immediately pre-KDF.
    let oversized = vec![b'C'; MAX_MANIFEST_ENVELOPE_SIZE + 1];
    assert_eq!(
        decrypt_manifest(b"", &oversized).unwrap_err(),
        CryptoError::InvalidManifest("envelope exceeds max size")
    );

    // Crafted identifier length > MAX_IDENTIFIER_BYTES (65) and 0.
    for id_len in [0u16, (MAX_IDENTIFIER_BYTES as u16) + 1, u16::MAX] {
        let mut env = Vec::new();
        env.extend_from_slice(MANIFEST_MAGIC);
        env.extend_from_slice(&MANIFEST_ENVELOPE_VERSION.to_be_bytes());
        env.extend_from_slice(&id_len.to_be_bytes());
        env.extend_from_slice(&[b'a'; 80]);
        assert_eq!(
            decrypt_manifest(b"", &env).unwrap_err(),
            CryptoError::InvalidManifest("invalid identifier length")
        );
    }

    // Non-ASCII identifier rejected pre-KDF.
    let mut non_ascii = Vec::new();
    non_ascii.extend_from_slice(MANIFEST_MAGIC);
    non_ascii.extend_from_slice(&MANIFEST_ENVELOPE_VERSION.to_be_bytes());
    non_ascii.extend_from_slice(&4u16.to_be_bytes());
    non_ascii.extend_from_slice(&[0xC3, 0xA9, b'v', b'1']);
    non_ascii.extend_from_slice(&[0u8; 120]);
    assert_eq!(
        decrypt_manifest(b"", &non_ascii).unwrap_err(),
        CryptoError::InvalidManifest("non-ascii identifier")
    );
}

#[test]
fn exhaustive_rejection_sampling_and_adversarial_template_and_protocol_ids() {
    // Exhaustive check across byte 0..=255 and alphabet_len 0..=300.
    for n in 0usize..=300 {
        if !(2..=256).contains(&n) {
            for b in 0u8..=255 {
                assert_eq!(rejection_sample_byte(b, n), None);
            }
            continue;
        }
        let mut counts = vec![0usize; n];
        let expected_limit = (256 / n) * n;
        let expected_per_bucket = 256 / n;
        let mut accepted = 0usize;
        for b in 0u8..=255 {
            match rejection_sample_byte(b, n) {
                Some(idx) => {
                    assert!(idx < n);
                    assert!((b as usize) < expected_limit);
                    counts[idx] += 1;
                    accepted += 1;
                }
                None => assert!((b as usize) >= expected_limit),
            }
        }
        assert_eq!(accepted, expected_limit);
        // Every symbol MUST occur exactly the same number of times (zero modulo bias).
        assert!(counts.iter().all(|&c| c == expected_per_bucket));
    }

    // Adversarial template parameter bounds.
    assert!(validate_template_params(0, b"ab", &[]).is_err());
    assert!(validate_template_params(MAX_TEMPLATE_LENGTH + 1, b"ab", &[]).is_err());
    assert!(validate_template_params(MAX_TEMPLATE_LENGTH, b"ab", &[]).is_ok());
    let unique_256: Vec<u8> = (0u8..=255).collect();
    assert!(validate_template_params(16, &unique_256, &[]).is_ok());
    let dup_256 = vec![0u8; 256];
    assert!(validate_template_params(16, &dup_256, &[]).is_err());
    let classes_17: Vec<&[u8]> = vec![b"a"; MAX_REQUIRED_CLASSES + 1];
    assert!(validate_template_params(32, b"ab", &classes_17).is_err());

    // Adversarial protocol & template IDs (case, null, trailing newline, non-ASCII, overlong).
    for bad in [
        "",
        "ck-cred-v1\0",
        "ck-cred-v1\n",
        "CK-CRED-V1",
        "ck-créd-v1",
        "ck-manifest-v1\0",
        "ck-template-standard-v1\0",
        &"a".repeat(MAX_IDENTIFIER_BYTES + 1),
    ] {
        assert!(CredentialProtocol::parse(bad).is_err());
        assert!(ManifestProtocol::parse(bad).is_err());
        assert!(TemplateId::parse(bad).is_err());
    }
}
