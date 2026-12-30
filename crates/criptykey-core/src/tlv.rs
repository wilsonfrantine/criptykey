//! Canonical binary TLV encoding and strict validation (`CRYPTO-SPEC.md` §4).
//!
//! Format per field: `tag: u16 (BE) || length: u32 (BE) || value: [u8; length]`.
//! Fields MUST appear in strictly ascending tag order with no duplicates,
//! no truncation, and no trailing bytes.

use crate::error::CryptoError;

/// Encodes fields in strictly ascending `u16` tag order.
#[derive(Debug, Default, Clone)]
pub struct TlvEncoder {
    buf: Vec<u8>,
    last_tag: Option<u16>,
}

impl TlvEncoder {
    /// Creates an empty encoder.
    pub fn new() -> Self {
        Self::default()
    }

    /// Appends a TLV field, rejecting duplicate or out-of-order tags.
    pub fn push(&mut self, tag: u16, value: &[u8]) -> Result<(), CryptoError> {
        if let Some(prev) = self.last_tag {
            if tag <= prev {
                return Err(CryptoError::InvalidInput("tlv tag out of order"));
            }
        }
        let len = u32::try_from(value.len())
            .map_err(|_| CryptoError::InvalidInput("tlv value exceeds u32 length"))?;
        self.buf.reserve(6 + value.len());
        self.buf.extend_from_slice(&tag.to_be_bytes());
        self.buf.extend_from_slice(&len.to_be_bytes());
        self.buf.extend_from_slice(value);
        self.last_tag = Some(tag);
        Ok(())
    }

    /// Consumes the encoder and returns the serialized TLV bytes.
    pub fn finish(self) -> Vec<u8> {
        self.buf
    }
}

/// Decoded TLV field referencing the input buffer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TlvField<'a> {
    pub tag: u16,
    pub value: &'a [u8],
}

/// Strictly decodes canonical TLV bytes enforcing ascending tag order and
/// rejecting truncated fields, duplicate tags, or trailing bytes.
pub fn decode_tlv(input: &[u8]) -> Result<Vec<TlvField<'_>>, CryptoError> {
    let mut cursor = 0usize;
    let mut last_tag: Option<u16> = None;
    let mut out = Vec::new();

    while cursor < input.len() {
        let header_end = cursor
            .checked_add(6)
            .filter(|&end| end <= input.len())
            .ok_or(CryptoError::InvalidInput("truncated tlv header"))?;
        let tag = u16::from_be_bytes([input[cursor], input[cursor + 1]]);
        let len = u32::from_be_bytes([
            input[cursor + 2],
            input[cursor + 3],
            input[cursor + 4],
            input[cursor + 5],
        ]) as usize;
        if let Some(prev) = last_tag {
            if tag <= prev {
                return Err(CryptoError::InvalidInput("tlv tag out of order"));
            }
        }
        let value_end = header_end
            .checked_add(len)
            .filter(|&end| end <= input.len())
            .ok_or(CryptoError::InvalidInput("truncated tlv value"))?;
        out.push(TlvField {
            tag,
            value: &input[header_end..value_end],
        });
        last_tag = Some(tag);
        cursor = value_end;
    }

    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodes_and_decodes_in_big_endian_ascending_order() {
        let mut enc = TlvEncoder::new();
        enc.push(0x0001, b"abc").unwrap();
        enc.push(0x0004, &42u64.to_be_bytes()).unwrap();
        let bytes = enc.finish();

        assert_eq!(
            bytes,
            [
                0x00, 0x01, 0x00, 0x00, 0x00, 0x03, b'a', b'b', b'c', 0x00, 0x04, 0x00, 0x00, 0x00,
                0x08, 0, 0, 0, 0, 0, 0, 0, 42
            ]
        );

        let decoded = decode_tlv(&bytes).unwrap();
        assert_eq!(decoded.len(), 2);
        assert_eq!(decoded[0].tag, 0x0001);
        assert_eq!(decoded[0].value, b"abc");
        assert_eq!(decoded[1].tag, 0x0004);
        assert_eq!(decoded[1].value, &42u64.to_be_bytes());
    }

    #[test]
    fn rejects_duplicate_out_of_order_and_truncated_fields() {
        let mut enc = TlvEncoder::new();
        enc.push(0x0002, b"x").unwrap();
        assert!(enc.push(0x0002, b"y").is_err());
        assert!(enc.push(0x0001, b"z").is_err());

        // Out-of-order raw bytes
        let out_of_order = [0x00, 0x02, 0, 0, 0, 0, 0x00, 0x01, 0, 0, 0, 0];
        assert!(decode_tlv(&out_of_order).is_err());

        // Duplicate raw bytes
        let dup = [0x00, 0x01, 0, 0, 0, 0, 0x00, 0x01, 0, 0, 0, 0];
        assert!(decode_tlv(&dup).is_err());

        // Truncated header / trailing bytes
        assert!(decode_tlv(&[0x00, 0x01, 0x00]).is_err());
        // Truncated value
        assert!(decode_tlv(&[0x00, 0x01, 0, 0, 0, 2, b'a']).is_err());
    }
}
