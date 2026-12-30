//! Deterministic HMAC-SHA-256 candidate byte stream.

use crate::error::CryptoError;
use hmac::{Hmac, Mac};
use sha2::Sha256;
use zeroize::{Zeroize, ZeroizeOnDrop};

type HmacSha256 = Hmac<Sha256>;

/// Exact ASCII domain label for the candidate stream (`CRYPTO-SPEC.md` §7).
pub const CANDIDATE_STREAM_LABEL: &[u8] = b"CriptyKey/v2/candidate-stream";

/// Deterministic HMAC-SHA-256 stream for a single `(context_key, candidate_index)`.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct CandidateStream {
    context_key: [u8; 32],
    candidate_index: u64,
    next_block_index: u32,
    exhausted: bool,
    block: [u8; 32],
    offset: usize,
}

impl core::fmt::Debug for CandidateStream {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("CandidateStream")
            .field("candidate_index", &self.candidate_index)
            .field("next_block_index", &self.next_block_index)
            .field("offset", &self.offset)
            .finish_non_exhaustive()
    }
}

impl CandidateStream {
    /// Creates a new stream starting at block index `0`.
    pub fn new(context_key: &[u8; 32], candidate_index: u64) -> Self {
        Self::with_start_block(context_key, candidate_index, 0)
    }

    pub(crate) fn with_start_block(
        context_key: &[u8; 32],
        candidate_index: u64,
        start_block_index: u32,
    ) -> Self {
        Self {
            context_key: *context_key,
            candidate_index,
            next_block_index: start_block_index,
            exhausted: false,
            block: [0u8; 32],
            offset: 32,
        }
    }

    /// Returns the next deterministic byte, failing closed on `u32` block counter overflow.
    pub fn next_byte(&mut self) -> Result<u8, CryptoError> {
        if self.offset >= self.block.len() {
            if self.exhausted {
                return Err(CryptoError::DerivationFailure("block counter overflow"));
            }
            let block_index = self.next_block_index;
            let mut mac = HmacSha256::new_from_slice(&self.context_key)
                .map_err(|_| CryptoError::DerivationFailure("invalid hmac key"))?;
            mac.update(CANDIDATE_STREAM_LABEL);
            mac.update(&self.candidate_index.to_be_bytes());
            mac.update(&block_index.to_be_bytes());
            let mut tag = mac.finalize().into_bytes();
            self.block.copy_from_slice(&tag);
            tag.zeroize();
            self.offset = 0;

            match block_index.checked_add(1) {
                Some(next) => self.next_block_index = next,
                None => self.exhausted = true,
            }
        }
        let b = self.block[self.offset];
        self.offset += 1;
        Ok(b)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_direct_hmac_sha256_block_computation() {
        let key = [0x42u8; 32];
        let mut stream = CandidateStream::new(&key, 7);
        let mut got = [0u8; 32];
        for slot in &mut got {
            *slot = stream.next_byte().unwrap();
        }

        let mut mac = HmacSha256::new_from_slice(&key).unwrap();
        mac.update(b"CriptyKey/v2/candidate-stream");
        mac.update(&7u64.to_be_bytes());
        mac.update(&0u32.to_be_bytes());
        let expected = mac.finalize().into_bytes();
        assert_eq!(got, expected.as_slice());

        // Block 1 check
        let mut got1 = [0u8; 32];
        for slot in &mut got1 {
            *slot = stream.next_byte().unwrap();
        }
        let mut mac1 = HmacSha256::new_from_slice(&key).unwrap();
        mac1.update(b"CriptyKey/v2/candidate-stream");
        mac1.update(&7u64.to_be_bytes());
        mac1.update(&1u32.to_be_bytes());
        let expected1 = mac1.finalize().into_bytes();
        assert_eq!(got1, expected1.as_slice());
    }

    #[test]
    fn fails_closed_on_block_counter_overflow() {
        let key = [0x11u8; 32];
        let mut stream = CandidateStream::with_start_block(&key, 0, u32::MAX);
        for _ in 0..32 {
            assert!(stream.next_byte().is_ok());
        }
        assert_eq!(
            stream.next_byte(),
            Err(CryptoError::DerivationFailure("block counter overflow"))
        );
    }
}
