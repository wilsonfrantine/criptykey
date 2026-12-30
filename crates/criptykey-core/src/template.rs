//! Template definitions, validation, rejection sampling, and candidate checks.

use crate::error::CryptoError;
use crate::protocol::TemplateId;
use crate::secret::GeneratedCredential;
use zeroize::Zeroizing;

/// Maximum template output length defined by `CRYPTO-SPEC.md` §8.
pub const MAX_TEMPLATE_LENGTH: usize = 128;
/// Maximum number of required character classes per template.
pub const MAX_REQUIRED_CLASSES: usize = 16;
/// Maximum candidate attempts per credential request (indices `0..=65_535`).
pub const MAX_CANDIDATE_ATTEMPTS: u64 = 65_536;

/// Ascending printable non-space ASCII alphabet (`!`..=`~`, 94 bytes).
const STANDARD_ALPHABET: [u8; 94] = make_range_array::<94>(0x21);
/// Ascending ASCII alphanumeric alphabet (`0`..=`9`, `A`..=`Z`, `a`..=`z`, 62 bytes).
const ALPHANUMERIC_ALPHABET: [u8; 62] = make_alphanumeric_alphabet();
/// Ascending ASCII numeric alphabet (`0`..=`9`, 10 bytes).
const NUMERIC_ALPHABET: [u8; 10] = make_range_array::<10>(b'0');

const CLASS_UPPER: [u8; 26] = make_range_array::<26>(b'A');
const CLASS_LOWER: [u8; 26] = make_range_array::<26>(b'a');
const CLASS_DIGIT: [u8; 10] = make_range_array::<10>(b'0');
const CLASS_SYMBOL: [u8; 32] = make_symbol_class();

const STANDARD_CLASSES: [&[u8]; 4] = [&CLASS_UPPER, &CLASS_LOWER, &CLASS_DIGIT, &CLASS_SYMBOL];
const ALPHANUMERIC_CLASSES: [&[u8]; 3] = [&CLASS_UPPER, &CLASS_LOWER, &CLASS_DIGIT];
const NUMERIC_CLASSES: [&[u8]; 0] = [];

const fn make_range_array<const N: usize>(start: u8) -> [u8; N] {
    let mut out = [0u8; N];
    let mut i = 0;
    while i < N {
        out[i] = start + (i as u8);
        i += 1;
    }
    out
}

const fn make_alphanumeric_alphabet() -> [u8; 62] {
    let mut out = [0u8; 62];
    let mut idx = 0;
    let mut b = b'0';
    while b <= b'9' {
        out[idx] = b;
        idx += 1;
        b += 1;
    }
    b = b'A';
    while b <= b'Z' {
        out[idx] = b;
        idx += 1;
        b += 1;
    }
    b = b'a';
    while b <= b'z' {
        out[idx] = b;
        idx += 1;
        b += 1;
    }
    out
}

const fn make_symbol_class() -> [u8; 32] {
    let mut out = [0u8; 32];
    let mut idx = 0;
    let mut b = 0x21u8;
    while b <= 0x7Eu8 {
        let is_alnum = b.is_ascii_digit() || b.is_ascii_uppercase() || b.is_ascii_lowercase();
        if !is_alnum {
            out[idx] = b;
            idx += 1;
        }
        b += 1;
    }
    out
}

/// Immutable specification of a credential output template.
#[derive(Debug, Clone, Copy)]
pub struct TemplateSpec {
    pub id: TemplateId,
    pub length: usize,
    pub alphabet: &'static [u8],
    pub required_classes: &'static [&'static [u8]],
}

impl TemplateSpec {
    /// Resolves a supported immutable template identifier to its definition.
    pub const fn for_id(id: TemplateId) -> Self {
        match id {
            TemplateId::StandardV1 => Self {
                id,
                length: 20,
                alphabet: &STANDARD_ALPHABET,
                required_classes: &STANDARD_CLASSES,
            },
            TemplateId::AlphanumericV1 => Self {
                id,
                length: 20,
                alphabet: &ALPHANUMERIC_ALPHABET,
                required_classes: &ALPHANUMERIC_CLASSES,
            },
            TemplateId::NumericV1 => Self {
                id,
                length: 16,
                alphabet: &NUMERIC_ALPHABET,
                required_classes: &NUMERIC_CLASSES,
            },
        }
    }

    /// Validates structural constraints defined in `CRYPTO-SPEC.md` §8.
    pub fn validate(&self) -> Result<(), CryptoError> {
        validate_template_params(self.length, self.alphabet, self.required_classes)
    }

    /// Returns `true` if every required class has at least one member in `candidate`.
    pub fn satisfies_classes(&self, candidate: &[u8]) -> bool {
        self.required_classes
            .iter()
            .all(|class| candidate.iter().any(|b| class.contains(b)))
    }
}

/// Validates arbitrary template parameters against protocol invariants.
pub fn validate_template_params(
    length: usize,
    alphabet: &[u8],
    required_classes: &[&[u8]],
) -> Result<(), CryptoError> {
    if length == 0 || length > MAX_TEMPLATE_LENGTH {
        return Err(CryptoError::UnsupportedTemplate);
    }
    if alphabet.len() < 2 || alphabet.len() > 256 {
        return Err(CryptoError::UnsupportedTemplate);
    }
    // Reject duplicate bytes in the alphabet.
    let mut seen = [false; 256];
    for &b in alphabet {
        if seen[b as usize] {
            return Err(CryptoError::UnsupportedTemplate);
        }
        seen[b as usize] = true;
    }
    if required_classes.len() > MAX_REQUIRED_CLASSES {
        return Err(CryptoError::UnsupportedTemplate);
    }
    // Each required class must be non-empty and a subset of the alphabet.
    for class in required_classes {
        if class.is_empty() {
            return Err(CryptoError::UnsupportedTemplate);
        }
        if !class.iter().all(|&b| seen[b as usize]) {
            return Err(CryptoError::UnsupportedTemplate);
        }
    }
    if required_classes.len() > length {
        return Err(CryptoError::UnsupportedTemplate);
    }
    Ok(())
}

/// Performs bias-free byte-to-alphabet rejection sampling.
///
/// For `2 <= alphabet_len <= 256`, computes `limit = floor(256 / n) * n`.
/// Bytes `>= limit` return `None`; accepted bytes return `Some(byte % n)`.
pub fn rejection_sample_byte(byte: u8, alphabet_len: usize) -> Option<usize> {
    if !(2..=256).contains(&alphabet_len) {
        return None;
    }
    let n = alphabet_len as u16;
    let limit = (256u16 / n) * n;
    let b = byte as u16;
    if b >= limit {
        None
    } else {
        Some((b % n) as usize)
    }
}

/// Generates a credential matching `spec` using a caller-provided per-candidate
/// byte stream source. Rejects entire candidates that fail required classes and
/// stops after `MAX_CANDIDATE_ATTEMPTS` complete attempts.
pub(crate) fn generate_from_streams<F>(
    spec: &TemplateSpec,
    mut next_byte_for_candidate: F,
) -> Result<GeneratedCredential, CryptoError>
where
    F: FnMut(u64) -> Result<u8, CryptoError>,
{
    spec.validate()?;

    let mut candidate = Zeroizing::new(Vec::with_capacity(spec.length));
    for candidate_index in 0..MAX_CANDIDATE_ATTEMPTS {
        candidate.clear();
        while candidate.len() < spec.length {
            let byte = next_byte_for_candidate(candidate_index)?;
            if let Some(idx) = rejection_sample_byte(byte, spec.alphabet.len()) {
                candidate.push(spec.alphabet[idx]);
            }
        }
        if spec.satisfies_classes(&candidate) {
            let out = core::mem::take(&mut *candidate);
            return GeneratedCredential::from_utf8_bytes(out)
                .ok_or(CryptoError::DerivationFailure("non-utf8 output"));
        }
    }

    Err(CryptoError::DerivationFailure("candidate limit exceeded"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn initial_templates_match_spec_and_ordering() {
        let std_spec = TemplateSpec::for_id(TemplateId::StandardV1);
        std_spec.validate().unwrap();
        assert_eq!(std_spec.length, 20);
        assert_eq!(std_spec.alphabet.len(), 94);
        assert_eq!(std_spec.alphabet[0], b'!');
        assert_eq!(std_spec.alphabet[93], b'~');
        assert!(std_spec.alphabet.windows(2).all(|w| w[0] < w[1]));
        assert_eq!(std_spec.required_classes.len(), 4);

        let alnum_spec = TemplateSpec::for_id(TemplateId::AlphanumericV1);
        alnum_spec.validate().unwrap();
        assert_eq!(alnum_spec.length, 20);
        assert_eq!(alnum_spec.alphabet.len(), 62);
        assert_eq!(alnum_spec.alphabet[0], b'0');
        assert_eq!(alnum_spec.alphabet[9], b'9');
        assert_eq!(alnum_spec.alphabet[10], b'A');
        assert_eq!(alnum_spec.alphabet[35], b'Z');
        assert_eq!(alnum_spec.alphabet[36], b'a');
        assert_eq!(alnum_spec.alphabet[61], b'z');
        assert!(alnum_spec.alphabet.windows(2).all(|w| w[0] < w[1]));
        assert_eq!(alnum_spec.required_classes.len(), 3);

        let num_spec = TemplateSpec::for_id(TemplateId::NumericV1);
        num_spec.validate().unwrap();
        assert_eq!(num_spec.length, 16);
        assert_eq!(num_spec.alphabet, b"0123456789");
        assert_eq!(num_spec.required_classes.len(), 0);
    }

    #[test]
    fn rejection_sampling_boundaries_avoid_modulo_bias() {
        // n = 10 -> floor(256/10)*10 = 250
        assert_eq!(rejection_sample_byte(0, 10), Some(0));
        assert_eq!(rejection_sample_byte(249, 10), Some(9));
        assert_eq!(rejection_sample_byte(250, 10), None);
        assert_eq!(rejection_sample_byte(255, 10), None);

        // n = 62 -> floor(256/62)*62 = 248
        assert_eq!(rejection_sample_byte(247, 62), Some(61));
        assert_eq!(rejection_sample_byte(248, 62), None);

        // n = 94 -> floor(256/94)*94 = 188
        assert_eq!(rejection_sample_byte(187, 94), Some(93));
        assert_eq!(rejection_sample_byte(188, 94), None);

        // n = 128 -> floor(256/128)*128 = 256 (all accepted)
        assert_eq!(rejection_sample_byte(255, 128), Some(127));

        // n = 256 -> all accepted
        assert_eq!(rejection_sample_byte(0, 256), Some(0));
        assert_eq!(rejection_sample_byte(255, 256), Some(255));

        // Out-of-range alphabet sizes return None
        assert_eq!(rejection_sample_byte(0, 0), None);
        assert_eq!(rejection_sample_byte(0, 1), None);
        assert_eq!(rejection_sample_byte(0, 257), None);
    }

    #[test]
    fn validates_template_invariants() {
        assert!(validate_template_params(0, b"ab", &[]).is_err());
        assert!(validate_template_params(MAX_TEMPLATE_LENGTH + 1, b"ab", &[]).is_err());
        assert!(validate_template_params(4, b"a", &[]).is_err());
        assert!(validate_template_params(4, b"aa", &[]).is_err());
        assert!(validate_template_params(4, b"ab", &[&[]]).is_err());
        assert!(validate_template_params(4, b"ab", &[b"c"]).is_err());
        assert!(validate_template_params(2, b"abc", &[b"a", b"b", b"c"]).is_err());

        let too_many_classes: [&[u8]; 17] = [b"a"; 17];
        assert!(validate_template_params(20, b"ab", &too_many_classes).is_err());
    }

    #[test]
    fn candidate_rejection_advances_index_and_fails_at_limit() {
        let spec = TemplateSpec::for_id(TemplateId::AlphanumericV1);
        let mut pos_by_candidate = 0usize;
        let mut last_candidate = 0u64;

        // Candidate 0 produces all '0' (missing uppercase & lowercase) -> discarded in full.
        // Candidate 1 produces alternating '0', 'A', 'a', ... -> accepted.
        let cred = generate_from_streams(&spec, |cand| {
            if cand != last_candidate {
                last_candidate = cand;
                pos_by_candidate = 0;
            }
            let b = if cand == 0 {
                0u8 // '0'
            } else {
                let choices = [0u8, 10u8, 36u8]; // '0', 'A', 'a'
                let v = choices[pos_by_candidate % 3];
                pos_by_candidate += 1;
                v
            };
            Ok(b)
        })
        .unwrap();

        assert_eq!(last_candidate, 1);
        assert_eq!(cred.len(), 20);
        assert!(spec.satisfies_classes(cred.as_str().as_bytes()));

        // Always returning '0' must fail after exactly MAX_CANDIDATE_ATTEMPTS attempts.
        let mut max_seen = 0u64;
        let err = generate_from_streams(&spec, |cand| {
            max_seen = cand;
            Ok(0u8)
        })
        .unwrap_err();
        assert_eq!(
            err,
            CryptoError::DerivationFailure("candidate limit exceeded")
        );
        assert_eq!(max_seen, MAX_CANDIDATE_ATTEMPTS - 1);
    }
}
