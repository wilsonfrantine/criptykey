//! Input canonicalization rules (`CRYPTO-SPEC.md` §4).

use crate::error::CryptoError;
use idna::uts46::{AsciiDenyList, DnsLength, Hyphens, Uts46};
use unicode_normalization::UnicodeNormalization;
use zeroize::Zeroizing;

/// Maximum raw and post-NFC byte length for `master_passphrase`.
pub const MAX_PASSPHRASE_BYTES: usize = 1024;
/// Maximum raw UTF-8 byte length for `service_id`.
pub const MAX_SERVICE_RAW_BYTES: usize = 1024;
/// Maximum canonical lowercase IDNA ASCII byte length for `service_id`.
pub const MAX_SERVICE_CANONICAL_BYTES: usize = 253;
/// Maximum raw and post-NFC byte length for `account_id`.
pub const MAX_ACCOUNT_BYTES: usize = 512;

/// Canonicalizes `master_passphrase` as Unicode NFC UTF-8, preserving all
/// whitespace and case exactly, and enforcing `1..=1024` bytes before and after NFC.
pub fn canonicalize_passphrase(raw: &[u8]) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    if raw.is_empty() {
        return Err(CryptoError::InvalidInput("empty master passphrase"));
    }
    if raw.len() > MAX_PASSPHRASE_BYTES {
        return Err(CryptoError::InvalidInput("master passphrase too long"));
    }
    let text = core::str::from_utf8(raw)
        .map_err(|_| CryptoError::InvalidInput("master passphrase is not valid utf-8"))?;
    let mut normalized = Zeroizing::new(String::with_capacity(MAX_PASSPHRASE_BYTES));
    for ch in text.nfc() {
        if normalized.len() + ch.len_utf8() > MAX_PASSPHRASE_BYTES {
            return Err(CryptoError::InvalidInput("master passphrase too long"));
        }
        normalized.push(ch);
    }
    if normalized.is_empty() {
        return Err(CryptoError::InvalidInput("empty master passphrase"));
    }
    let bytes = core::mem::take(&mut *normalized).into_bytes();
    Ok(Zeroizing::new(bytes))
}

/// Canonicalizes `account_id` as Unicode NFC UTF-8, preserving case and all
/// whitespace exactly, and enforcing `1..=512` bytes before and after NFC.
pub fn canonicalize_account(raw: &[u8]) -> Result<Vec<u8>, CryptoError> {
    if raw.is_empty() {
        return Err(CryptoError::InvalidInput("empty account identifier"));
    }
    if raw.len() > MAX_ACCOUNT_BYTES {
        return Err(CryptoError::InvalidInput("account identifier too long"));
    }
    let text = core::str::from_utf8(raw)
        .map_err(|_| CryptoError::InvalidInput("account identifier is not valid utf-8"))?;
    let normalized: String = text.nfc().collect();
    if normalized.is_empty() {
        return Err(CryptoError::InvalidInput("empty account identifier"));
    }
    if normalized.len() > MAX_ACCOUNT_BYTES {
        return Err(CryptoError::InvalidInput("account identifier too long"));
    }
    Ok(normalized.into_bytes())
}

fn is_dot_like(ch: char) -> bool {
    matches!(ch, '.' | '\u{3002}' | '\u{FF0E}' | '\u{FF61}')
}

/// Canonicalizes `service_id` using Unicode UTS #46 Non-Transitional with
/// `UseSTD3ASCIIRules = true`, `CheckHyphens = true`, `CheckBidi = true`,
/// `CheckJoiners = true`, and `VerifyDnsLength = true`.
///
/// Valid single-label hostnames (such as `localhost`) are permitted.
/// Trailing root dots (ASCII `.` and Unicode-mapped `\u{3002}`, `\u{FF0E}`,
/// `\u{FF61}`), leading dots, empty labels, URLs, ports, paths, spaces,
/// underscores, and invalid hyphens are rejected.
pub fn canonicalize_service(raw: &[u8]) -> Result<String, CryptoError> {
    if raw.is_empty() {
        return Err(CryptoError::InvalidInput("empty service identifier"));
    }
    if raw.len() > MAX_SERVICE_RAW_BYTES {
        return Err(CryptoError::InvalidInput("service identifier too long"));
    }
    let text = core::str::from_utf8(raw)
        .map_err(|_| CryptoError::InvalidInput("service identifier is not valid utf-8"))?;

    if text.chars().next().is_some_and(is_dot_like)
        || text.chars().next_back().is_some_and(is_dot_like)
    {
        return Err(CryptoError::InvalidInput(
            "service identifier must not start or end with a dot",
        ));
    }

    let ascii = Uts46::new()
        .to_ascii(
            text.as_bytes(),
            AsciiDenyList::STD3,
            Hyphens::Check,
            DnsLength::Verify,
        )
        .map_err(|_| CryptoError::InvalidInput("invalid service identifier"))?
        .into_owned();

    if ascii.is_empty() || ascii.len() > MAX_SERVICE_CANONICAL_BYTES {
        return Err(CryptoError::InvalidInput(
            "canonical service identifier out of bounds",
        ));
    }
    if ascii.starts_with('.') || ascii.ends_with('.') || ascii.contains("..") {
        return Err(CryptoError::InvalidInput("invalid service label structure"));
    }
    if !ascii
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'.')
    {
        return Err(CryptoError::InvalidInput(
            "canonical service identifier contains disallowed characters",
        ));
    }
    for label in ascii.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(CryptoError::InvalidInput("invalid service label length"));
        }
    }

    Ok(ascii)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn passphrase_and_account_nfc_and_whitespace_rules() {
        // NFC ("é") == NFD ("e\u{0301}")
        let p_nfc = canonicalize_passphrase("caf\u{00E9}".as_bytes()).unwrap();
        let p_nfd = canonicalize_passphrase("cafe\u{0301}".as_bytes()).unwrap();
        assert_eq!(*p_nfc, *p_nfd);

        // Whitespace and case preserved verbatim
        let ws = canonicalize_passphrase(b"  Lead Trail  ").unwrap();
        assert_eq!(&ws[..], b"  Lead Trail  ");

        let a_upper = canonicalize_account("  Alice@Example.COM  ".as_bytes()).unwrap();
        let a_lower = canonicalize_account("  alice@example.com  ".as_bytes()).unwrap();
        assert_ne!(a_upper, a_lower);
        assert_eq!(a_upper, b"  Alice@Example.COM  ");

        let a_nfc = canonicalize_account("Jos\u{00E9}".as_bytes()).unwrap();
        let a_nfd = canonicalize_account("Jose\u{0301}".as_bytes()).unwrap();
        assert_eq!(a_nfc, a_nfd);
    }

    #[test]
    fn rejects_empty_invalid_utf8_and_oversized() {
        assert!(canonicalize_passphrase(b"").is_err());
        assert!(canonicalize_passphrase(&[0xFF]).is_err());
        assert!(canonicalize_passphrase(&vec![b'a'; MAX_PASSPHRASE_BYTES + 1]).is_err());
        assert!(canonicalize_passphrase(&vec![b'a'; MAX_PASSPHRASE_BYTES]).is_ok());

        assert!(canonicalize_account(b"").is_err());
        assert!(canonicalize_account(&[0xFF]).is_err());
        assert!(canonicalize_account(&vec![b'a'; MAX_ACCOUNT_BYTES + 1]).is_err());
        assert!(canonicalize_account(&vec![b'a'; MAX_ACCOUNT_BYTES]).is_ok());
    }

    #[test]
    fn service_idna_uts46_non_transitional_valid_cases() {
        let cases = [
            ("GitHub.COM", "github.com"),
            ("localhost", "localhost"),
            ("LOCALHOST", "localhost"),
            ("intranet", "intranet"),
            ("sub-1.example.com", "sub-1.example.com"),
            ("m\u{00FC}nchen.de", "xn--mnchen-3ya.de"),
            ("\u{4F8B}\u{3048}.jp", "xn--r8jz45g.jp"),
            ("fa\u{00DF}.de", "xn--fa-hia.de"), // Non-transitional preserves ß
            (
                "\u{03B2}\u{03CC}\u{03BB}\u{03BF}\u{03C2}.com",
                "xn--nxasmm1c.com",
            ),
            ("caf\u{00E9}.com", "xn--caf-dma.com"),
            ("cafe\u{0301}.com", "xn--caf-dma.com"),
            ("xn--mnchen-3ya.de", "xn--mnchen-3ya.de"),
        ];

        for (input, expected) in cases {
            assert_eq!(
                canonicalize_service(input.as_bytes()).unwrap(),
                expected,
                "failed for input {input:?}"
            );
        }
    }

    #[test]
    fn service_idna_rejects_trailing_dots_urls_and_invalid_labels() {
        let invalid = [
            "",
            ".",
            "example.com.",
            "example.com\u{3002}",
            "example.com\u{FF0E}",
            "example.com\u{FF61}",
            ".example.com",
            "a..b.com",
            "https://example.com",
            "http://example.com",
            "example.com:443",
            "example.com/path",
            "example.com?q=1",
            "example.com#frag",
            "user@example.com",
            "example .com",
            " example.com",
            "example.com ",
            "my_service.com",
            "-example.com",
            "example-.com",
        ];

        for bad in invalid {
            assert!(
                canonicalize_service(bad.as_bytes()).is_err(),
                "expected error for {bad:?}"
            );
        }

        // Label > 63 bytes
        let long_label = format!("{}.com", "a".repeat(64));
        assert!(canonicalize_service(long_label.as_bytes()).is_err());

        // Canonical length > 253 bytes
        let long_domain = format!(
            "{}.{}.{}.{}.{}",
            "a".repeat(60),
            "b".repeat(60),
            "c".repeat(60),
            "d".repeat(60),
            "e".repeat(12)
        );
        assert_eq!(long_domain.len(), 256);
        assert!(canonicalize_service(long_domain.as_bytes()).is_err());

        // Raw length > 1024 bytes
        assert!(canonicalize_service(&vec![b'a'; MAX_SERVICE_RAW_BYTES + 1]).is_err());
        // Invalid UTF-8
        assert!(canonicalize_service(&[0xFF]).is_err());
    }
}
