//! Best-effort immediate cleanup for UI passphrase and secret text buffers (`D-035`).

use core::fmt;

use criptykey_core::canonical::MAX_PASSPHRASE_BYTES;
use zeroize::{Zeroize, Zeroizing};

/// Maximum number of non-empty words that can fit in [`MAX_PASSPHRASE_BYTES`]
/// when separated by single ASCII spaces (e.g. 512 single-byte words + 511 spaces = 1023 bytes).
const MAX_PASSPHRASE_WORDS: usize = MAX_PASSPHRASE_BYTES.div_ceil(2);

/// Error returned when a word or combined passphrase cannot be stored in [`PassphraseAccumulator`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PushWordError {
    /// The word was empty.
    Empty,
    /// The word contained whitespace characters.
    ContainsWhitespace,
    /// Storing the word or combined passphrase would exceed [`MAX_PASSPHRASE_BYTES`].
    LimitExceeded,
}

/// Outcome of processing a typed, pasted, or revealed text chunk in "Por palavras" mode.
///
/// The `Debug` implementation intentionally redacts `remaining_word`.
#[derive(Clone, PartialEq, Eq, Default)]
pub struct ChunkOutcome {
    /// Trailing incomplete word to keep in the active text field (empty if the chunk ended in whitespace).
    pub remaining_word: Zeroizing<String>,
    /// `true` if leading, consecutive, or non-space whitespace was ignored or normalized.
    pub had_extra_whitespace: bool,
    /// `true` if committing a word or keeping the trailing word would exceed [`MAX_PASSPHRASE_BYTES`].
    pub hit_limit: bool,
    /// Number of completed words committed into the accumulator.
    pub committed_words: usize,
}

impl fmt::Debug for ChunkOutcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ChunkOutcome")
            .field("remaining_word", &"[REDACTED]")
            .field("had_extra_whitespace", &self.had_extra_whitespace)
            .field("hit_limit", &self.hit_limit)
            .field("committed_words", &self.committed_words)
            .finish()
    }
}

/// Zeroizes the tail slice `bytes[new_len..]` in place prior to truncation.
#[inline]
fn zeroize_tail(bytes: &mut [u8], new_len: usize) {
    bytes[new_len..].zeroize();
}

/// Single pre-allocated accumulator for completed passphrase words in "Por palavras" mode.
///
/// Design invariants (`D-035`):
/// - `bytes` is pre-allocated to [`MAX_PASSPHRASE_BYTES`] (`1024`) and never reallocates.
/// - `lengths` stores only byte lengths of completed words (never plaintext) and is
///   pre-allocated to `MAX_PASSPHRASE_WORDS`.
/// - Words are joined internally with a single ASCII space (`b' '`).
/// - Removed words are explicitly zeroized before `truncate`.
/// - The `Debug` implementation redacts the buffer contents.
///
/// Note: UI widget internals, `SharedString`, IME caches, and OS text buffers remain
/// outside Rust's control (best-effort cleanup).
pub struct PassphraseAccumulator {
    bytes: Zeroizing<Vec<u8>>,
    lengths: Vec<usize>,
}

impl PassphraseAccumulator {
    /// Creates an empty accumulator with pre-allocated capacity [`MAX_PASSPHRASE_BYTES`].
    #[must_use]
    pub fn new() -> Self {
        Self {
            bytes: Zeroizing::new(Vec::with_capacity(MAX_PASSPHRASE_BYTES)),
            lengths: Vec::with_capacity(MAX_PASSPHRASE_WORDS),
        }
    }

    /// Number of completed words currently stored in the accumulator.
    #[must_use]
    pub fn word_count(&self) -> usize {
        self.lengths.len()
    }

    /// Whether the accumulator currently holds zero completed words.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.lengths.is_empty()
    }

    /// Byte length of the completed words joined with single ASCII spaces.
    #[must_use]
    pub fn bytes_len(&self) -> usize {
        self.bytes.len()
    }

    /// Allocated capacity of the internal byte buffer (expected to remain [`MAX_PASSPHRASE_BYTES`]).
    #[must_use]
    pub fn capacity(&self) -> usize {
        self.bytes.capacity()
    }

    /// Computes the total UTF-8 byte length if `current` were appended as the next word
    /// (with a single ASCII space separator when both the accumulator and `current` are non-empty).
    #[must_use]
    pub fn total_bytes_with(&self, current: &str) -> usize {
        if current.is_empty() {
            self.bytes.len()
        } else if self.bytes.is_empty() {
            current.len()
        } else {
            self.bytes
                .len()
                .saturating_add(1)
                .saturating_add(current.len())
        }
    }

    /// Appends a single non-empty word containing no whitespace, without reallocating.
    pub fn push_word(&mut self, word: &str) -> Result<(), PushWordError> {
        if word.is_empty() {
            return Err(PushWordError::Empty);
        }
        if word.chars().any(char::is_whitespace) {
            return Err(PushWordError::ContainsWhitespace);
        }
        let needed = self.total_bytes_with(word);
        if needed > MAX_PASSPHRASE_BYTES {
            return Err(PushWordError::LimitExceeded);
        }
        if !self.lengths.is_empty() {
            self.bytes.push(b' ');
        }
        self.bytes.extend_from_slice(word.as_bytes());
        self.lengths.push(word.len());
        Ok(())
    }

    /// Removes the last completed word, explicitly zeroizing the removed bytes
    /// (including any preceding space separator) before truncating.
    ///
    /// Returns `true` if a word was removed, or `false` if the accumulator was empty.
    pub fn pop_last_word(&mut self) -> bool {
        let Some(word_len) = self.lengths.pop() else {
            return false;
        };
        let remove_len = if self.lengths.is_empty() {
            word_len
        } else {
            word_len.saturating_add(1)
        };
        let new_len = self.bytes.len().saturating_sub(remove_len);
        zeroize_tail(&mut self.bytes, new_len);
        self.bytes.truncate(new_len);
        true
    }

    /// Processes a typed or pasted text chunk in "Por palavras" mode.
    ///
    /// Completed words (terminated by whitespace) are pushed into the accumulator;
    /// any trailing incomplete word is returned in [`ChunkOutcome::remaining_word`].
    /// `chunk` is zeroized and cleared before returning.
    pub fn ingest_pasted_or_edited_chunk(&mut self, chunk: &mut String) -> ChunkOutcome {
        let outcome = self.ingest_str(chunk.as_str());
        chunk.zeroize();
        outcome
    }

    /// Replaces the accumulator contents from the full text shown while the reveal toggle was open.
    ///
    /// Words terminated by whitespace are re-collapsed into the accumulator; a trailing word
    /// without whitespace is returned in [`ChunkOutcome::remaining_word`] to stay in the input field.
    /// `revealed` is zeroized and cleared before returning.
    pub fn replace_from_revealed_text(&mut self, revealed: &mut String) -> ChunkOutcome {
        self.clear();
        let outcome = self.ingest_str(revealed.as_str());
        revealed.zeroize();
        outcome
    }

    /// Exports a temporary full passphrase string for display while the reveal toggle is open.
    ///
    /// When the accumulator is non-empty and `current` is empty, a trailing single ASCII space
    /// is appended so that closing the reveal toggle without edits re-collapses all completed words
    /// instead of moving the last completed word back into the input field.
    #[must_use]
    pub fn export_revealed_text(&self, current: &str) -> Zeroizing<String> {
        let extra_sep = usize::from(!self.bytes.is_empty());
        let cap = self
            .bytes
            .len()
            .saturating_add(extra_sep)
            .saturating_add(current.len());
        let mut out = Zeroizing::new(String::with_capacity(cap));
        if let Ok(committed) = core::str::from_utf8(&self.bytes) {
            out.push_str(committed);
        }
        if !self.bytes.is_empty() {
            out.push(' ');
        }
        out.push_str(current);
        out
    }

    /// Joins completed words and `current` with a single ASCII space, zeroizes both the
    /// accumulator and `current`, and returns the combined UTF-8 bytes.
    ///
    /// Both `self` and `current` are always cleared before returning, even on [`PushWordError::LimitExceeded`].
    pub fn take_with_current(
        &mut self,
        current: &mut String,
    ) -> Result<Zeroizing<Vec<u8>>, PushWordError> {
        let outcome = self.ingest_str(current.as_str());
        current.zeroize();

        if outcome.hit_limit {
            self.clear();
            return Err(PushWordError::LimitExceeded);
        }

        let remaining = outcome.remaining_word.as_str();
        let total = self.total_bytes_with(remaining);
        if total > MAX_PASSPHRASE_BYTES {
            self.clear();
            return Err(PushWordError::LimitExceeded);
        }

        let mut combined = Zeroizing::new(Vec::with_capacity(total));
        combined.extend_from_slice(&self.bytes);
        if !remaining.is_empty() {
            if !self.bytes.is_empty() {
                combined.push(b' ');
            }
            combined.extend_from_slice(remaining.as_bytes());
        }

        self.clear();
        Ok(combined)
    }

    /// Zeroizes all stored bytes and word lengths while preserving the pre-allocated capacity.
    pub fn clear(&mut self) {
        self.bytes.zeroize();
        self.lengths.zeroize();
    }

    fn ingest_str(&mut self, text: &str) -> ChunkOutcome {
        let mut outcome = ChunkOutcome::default();
        if text.is_empty() {
            return outcome;
        }

        let mut chars = text.char_indices().peekable();

        // Any leading whitespace is either a leading space (empty accumulator)
        // or a duplicate space after the previous completed word's separator.
        while let Some(&(_, ch)) = chars.peek() {
            if ch.is_whitespace() {
                outcome.had_extra_whitespace = true;
                chars.next();
            } else {
                break;
            }
        }

        while let Some((start, _)) = chars.peek().copied() {
            let mut end = text.len();
            while let Some(&(idx, ch)) = chars.peek() {
                if ch.is_whitespace() {
                    end = idx;
                    break;
                }
                chars.next();
            }
            let word = &text[start..end];

            let mut ws_count = 0usize;
            let mut saw_non_space_ws = false;
            while let Some(&(_, ch)) = chars.peek() {
                if ch.is_whitespace() {
                    ws_count += 1;
                    if ch != ' ' {
                        saw_non_space_ws = true;
                    }
                    chars.next();
                } else {
                    break;
                }
            }

            if ws_count == 0 {
                if self.total_bytes_with(word) > MAX_PASSPHRASE_BYTES {
                    outcome.hit_limit = true;
                } else {
                    outcome.remaining_word = Zeroizing::new(word.to_owned());
                }
                break;
            }

            if ws_count > 1 || saw_non_space_ws {
                outcome.had_extra_whitespace = true;
            }

            match self.push_word(word) {
                Ok(()) => outcome.committed_words += 1,
                Err(_) => {
                    outcome.hit_limit = true;
                    break;
                }
            }
        }

        outcome
    }
}

impl Default for PassphraseAccumulator {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for PassphraseAccumulator {
    fn drop(&mut self) {
        self.clear();
    }
}

impl fmt::Debug for PassphraseAccumulator {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PassphraseAccumulator")
            .field("word_count", &self.lengths.len())
            .field("bytes_len", &self.bytes.len())
            .field("bytes", &"[REDACTED]")
            .finish()
    }
}

/// Copies the UTF-8 bytes of `buffer` into a [`Zeroizing<Vec<u8>>`] and
/// immediately zeroizes and clears `buffer` in place (best-effort).
///
/// Always call this before validation or session unlock so that a plain
/// `String` holding a master passphrase is never retained in controller state.
///
/// Note: UI widget internals, IME caches, and OS text buffers may still retain
/// transient copies outside Rust's control.
pub fn take_passphrase_buffer(buffer: &mut String) -> Zeroizing<Vec<u8>> {
    let bytes = Zeroizing::new(buffer.as_bytes().to_vec());
    buffer.zeroize();
    bytes
}

/// Immediately zeroizes and clears a mutable sensitive `String` buffer.
pub fn clear_sensitive_string(buffer: &mut String) {
    buffer.zeroize();
}

#[cfg(test)]
mod tests {
    use super::{
        clear_sensitive_string, take_passphrase_buffer, zeroize_tail, PassphraseAccumulator,
        PushWordError,
    };
    use criptykey_core::canonical::MAX_PASSPHRASE_BYTES;

    #[test]
    fn take_passphrase_buffer_copies_utf8_and_clears_source() {
        let mut input = String::from("senha-mestre-ção-🔐");
        let expected = input.as_bytes().to_vec();

        let captured = take_passphrase_buffer(&mut input);

        assert_eq!(captured.as_slice(), expected.as_slice());
        assert!(input.is_empty());
    }

    #[test]
    fn clear_sensitive_string_empties_buffer() {
        let mut secret = String::from("temporary-credential");
        clear_sensitive_string(&mut secret);
        assert!(secret.is_empty());
    }

    #[test]
    fn take_passphrase_buffer_handles_empty_input() {
        let mut input = String::new();
        let captured = take_passphrase_buffer(&mut input);
        assert!(captured.is_empty());
        assert!(input.is_empty());
    }

    #[test]
    fn new_accumulator_preallocates_without_words() {
        let acc = PassphraseAccumulator::new();
        assert_eq!(acc.capacity(), MAX_PASSPHRASE_BYTES);
        assert_eq!(acc.word_count(), 0);
        assert_eq!(acc.bytes_len(), 0);
        assert!(acc.is_empty());
    }

    #[test]
    fn debug_redacts_sensitive_contents() {
        let mut acc = PassphraseAccumulator::new();
        acc.push_word("segredo-mestre").unwrap();
        let dbg = format!("{acc:?}");
        assert!(!dbg.contains("segredo-mestre"));
        assert!(dbg.contains("[REDACTED]"));

        let mut chunk = String::from("outra-palavra");
        let outcome = acc.ingest_pasted_or_edited_chunk(&mut chunk);
        let outcome_dbg = format!("{outcome:?}");
        assert!(!outcome_dbg.contains("outra-palavra"));
        assert!(outcome_dbg.contains("[REDACTED]"));
    }

    #[test]
    fn push_word_rejects_empty_and_whitespace() {
        let mut acc = PassphraseAccumulator::new();
        assert_eq!(acc.push_word(""), Err(PushWordError::Empty));
        assert_eq!(
            acc.push_word("duas palavras"),
            Err(PushWordError::ContainsWhitespace)
        );
        assert_eq!(
            acc.push_word("tab\t"),
            Err(PushWordError::ContainsWhitespace)
        );
        assert!(acc.is_empty());
    }

    #[test]
    fn utf8_multibyte_words_roundtrip_and_count_bytes() {
        let mut acc = PassphraseAccumulator::new();
        assert_eq!(acc.push_word("ação"), Ok(())); // 6 bytes
        assert_eq!(acc.bytes_len(), 6);
        assert_eq!(acc.push_word("🔐"), Ok(())); // 4 bytes + 1 space
        assert_eq!(acc.bytes_len(), 11);
        assert_eq!(acc.word_count(), 2);
        assert_eq!(acc.total_bytes_with(""), 11);
        assert_eq!(acc.total_bytes_with("café"), 17); // 11 + 1 + 5

        let mut current = String::from("café");
        let out = acc.take_with_current(&mut current).unwrap();
        assert_eq!(out.as_slice(), "ação 🔐 café".as_bytes());
        assert!(current.is_empty());
        assert!(acc.is_empty());
        assert_eq!(acc.capacity(), MAX_PASSPHRASE_BYTES);
    }

    #[test]
    fn exact_1024_byte_limit_succeeds_and_overflow_does_not_reallocate() {
        let mut acc = PassphraseAccumulator::new();
        let exact = "a".repeat(MAX_PASSPHRASE_BYTES);
        assert_eq!(acc.push_word(&exact), Ok(()));
        assert_eq!(acc.bytes_len(), MAX_PASSPHRASE_BYTES);
        assert_eq!(acc.capacity(), MAX_PASSPHRASE_BYTES);

        assert_eq!(acc.push_word("b"), Err(PushWordError::LimitExceeded));
        assert_eq!(acc.bytes_len(), MAX_PASSPHRASE_BYTES);
        assert_eq!(acc.word_count(), 1);
        assert_eq!(acc.capacity(), MAX_PASSPHRASE_BYTES);

        // Two words totaling exactly 1024 bytes with the single space separator.
        acc.clear();
        let w1 = "x".repeat(512);
        let w2 = "y".repeat(511);
        assert_eq!(acc.push_word(&w1), Ok(()));
        assert_eq!(acc.total_bytes_with(&w2), MAX_PASSPHRASE_BYTES);
        assert_eq!(acc.push_word(&w2), Ok(()));
        assert_eq!(acc.bytes_len(), MAX_PASSPHRASE_BYTES);
        assert_eq!(acc.capacity(), MAX_PASSPHRASE_BYTES);

        let mut extra = String::from("z");
        let outcome = acc.ingest_pasted_or_edited_chunk(&mut extra);
        assert!(outcome.hit_limit);
        assert!(outcome.remaining_word.is_empty());
        assert_eq!(outcome.committed_words, 0);
        assert!(extra.is_empty());
        assert_eq!(acc.capacity(), MAX_PASSPHRASE_BYTES);

        let mut take_extra = String::from("z");
        assert_eq!(
            acc.take_with_current(&mut take_extra),
            Err(PushWordError::LimitExceeded)
        );
        assert!(take_extra.is_empty());
        assert!(acc.is_empty());
        assert_eq!(acc.bytes_len(), 0);
        assert_eq!(acc.capacity(), MAX_PASSPHRASE_BYTES);
    }

    #[test]
    fn overflow_with_pasted_multiword_stops_without_reallocation() {
        let mut acc = PassphraseAccumulator::new();
        let first = "a".repeat(1020);
        let mut chunk = format!("{first} bb cc ");
        let outcome = acc.ingest_pasted_or_edited_chunk(&mut chunk);

        assert!(chunk.is_empty());
        assert_eq!(outcome.committed_words, 2); // 1020 + 1 + 2 = 1023
        assert!(outcome.hit_limit); // + 1 + 2 = 1026 > 1024
        assert!(outcome.remaining_word.is_empty());
        assert_eq!(acc.bytes_len(), 1023);
        assert_eq!(acc.capacity(), MAX_PASSPHRASE_BYTES);
    }

    #[test]
    fn pop_last_word_removes_word_and_separator_and_zeroize_tail_wipes_bytes() {
        let mut raw = b"casa verde azul".to_vec();
        zeroize_tail(&mut raw, 10);
        assert_eq!(&raw[..10], b"casa verde");
        assert_eq!(&raw[10..], &[0u8; 5]);

        let mut acc = PassphraseAccumulator::new();
        assert!(!acc.pop_last_word());

        acc.push_word("ação").unwrap();
        acc.push_word("verde").unwrap();
        acc.push_word("🔐").unwrap();
        assert_eq!(acc.word_count(), 3);
        assert_eq!(acc.bytes.as_slice(), "ação verde 🔐".as_bytes());

        assert!(acc.pop_last_word());
        assert_eq!(acc.word_count(), 2);
        assert_eq!(acc.bytes.as_slice(), "ação verde".as_bytes());
        assert_eq!(acc.capacity(), MAX_PASSPHRASE_BYTES);

        assert!(acc.pop_last_word());
        assert_eq!(acc.word_count(), 1);
        assert_eq!(acc.bytes.as_slice(), "ação".as_bytes());

        assert!(acc.pop_last_word());
        assert_eq!(acc.word_count(), 0);
        assert_eq!(acc.bytes_len(), 0);
        assert!(!acc.pop_last_word());
    }

    #[test]
    fn extra_whitespace_flags_leading_duplicate_trailing_and_non_space() {
        let mut acc = PassphraseAccumulator::new();

        // Single leading space.
        let mut leading = String::from(" casa");
        let o1 = acc.ingest_pasted_or_edited_chunk(&mut leading);
        assert!(leading.is_empty());
        assert!(o1.had_extra_whitespace);
        assert_eq!(o1.committed_words, 0);
        assert_eq!(o1.remaining_word.as_str(), "casa");

        // Normal single trailing space.
        let mut normal = String::from("casa ");
        let o2 = acc.ingest_pasted_or_edited_chunk(&mut normal);
        assert!(!o2.had_extra_whitespace);
        assert_eq!(o2.committed_words, 1);
        assert!(o2.remaining_word.is_empty());

        // Single space right after a completed word is an extra space.
        let mut dup = String::from(" ");
        let o3 = acc.ingest_pasted_or_edited_chunk(&mut dup);
        assert!(o3.had_extra_whitespace);
        assert_eq!(o3.committed_words, 0);
        assert!(o3.remaining_word.is_empty());

        // Double space between words.
        let mut double = String::from("verde  azul ");
        let o4 = acc.ingest_pasted_or_edited_chunk(&mut double);
        assert!(o4.had_extra_whitespace);
        assert_eq!(o4.committed_words, 2);
        assert!(o4.remaining_word.is_empty());

        // Tab/newline whitespace is normalized and flagged.
        let mut non_space = String::from("sol\tlua\nmar");
        let o5 = acc.ingest_pasted_or_edited_chunk(&mut non_space);
        assert!(o5.had_extra_whitespace);
        assert_eq!(o5.committed_words, 2);
        assert_eq!(o5.remaining_word.as_str(), "mar");

        let mut cur = o5.remaining_word.as_str().to_owned();
        let out = acc.take_with_current(&mut cur).unwrap();
        assert_eq!(out.as_slice(), b"casa verde azul sol lua mar");
    }

    #[test]
    fn paste_multiple_words_and_revealed_toggle_roundtrip() {
        let mut acc = PassphraseAccumulator::new();

        let mut pasted = String::from("um dois tres");
        let o = acc.ingest_pasted_or_edited_chunk(&mut pasted);
        assert!(pasted.is_empty());
        assert!(!o.had_extra_whitespace);
        assert!(!o.hit_limit);
        assert_eq!(o.committed_words, 2);
        assert_eq!(o.remaining_word.as_str(), "tres");

        // Revealing with an active word returns no trailing space.
        let mut revealed = acc.export_revealed_text(o.remaining_word.as_str());
        assert_eq!(revealed.as_str(), "um dois tres");

        let restored = acc.replace_from_revealed_text(&mut revealed);
        assert!(revealed.is_empty());
        assert!(!restored.had_extra_whitespace);
        assert!(!restored.hit_limit);
        assert_eq!(acc.word_count(), 2);
        assert_eq!(restored.remaining_word.as_str(), "tres");

        // Revealing with empty active word keeps trailing space so closing re-collapses all words.
        acc.push_word("tres").unwrap();
        let mut revealed_all = acc.export_revealed_text("");
        assert_eq!(revealed_all.as_str(), "um dois tres ");

        let restored_all = acc.replace_from_revealed_text(&mut revealed_all);
        assert!(revealed_all.is_empty());
        assert!(!restored_all.had_extra_whitespace);
        assert_eq!(acc.word_count(), 3);
        assert!(restored_all.remaining_word.is_empty());
    }

    #[test]
    fn replace_from_revealed_text_handles_empty_and_whitespace_only() {
        let mut acc = PassphraseAccumulator::new();
        acc.push_word("inicial").unwrap();

        let mut empty = String::new();
        let o_empty = acc.replace_from_revealed_text(&mut empty);
        assert!(acc.is_empty());
        assert!(o_empty.remaining_word.is_empty());
        assert!(!o_empty.had_extra_whitespace);
        assert!(!o_empty.hit_limit);

        acc.push_word("outra").unwrap();
        let mut ws_only = String::from("   ");
        let o_ws = acc.replace_from_revealed_text(&mut ws_only);
        assert!(ws_only.is_empty());
        assert!(acc.is_empty());
        assert!(o_ws.remaining_word.is_empty());
        assert!(o_ws.had_extra_whitespace);
    }

    #[test]
    fn take_with_current_handles_whitespace_in_current_and_clears_state() {
        let mut acc = PassphraseAccumulator::new();
        acc.push_word("alfa").unwrap();
        let mut current = String::from("  beta   gama  ");

        let out = acc.take_with_current(&mut current).unwrap();
        assert_eq!(out.as_slice(), b"alfa beta gama");
        assert!(current.is_empty());
        assert!(acc.is_empty());
        assert_eq!(acc.bytes_len(), 0);
        assert_eq!(acc.capacity(), MAX_PASSPHRASE_BYTES);
    }

    #[test]
    fn clear_resets_state_and_preserves_preallocated_capacity() {
        let mut acc = PassphraseAccumulator::new();
        acc.push_word("segredo").unwrap();
        acc.push_word("forte").unwrap();
        assert_eq!(acc.word_count(), 2);

        acc.clear();
        assert_eq!(acc.word_count(), 0);
        assert_eq!(acc.bytes_len(), 0);
        assert_eq!(acc.capacity(), MAX_PASSPHRASE_BYTES);
    }
}
