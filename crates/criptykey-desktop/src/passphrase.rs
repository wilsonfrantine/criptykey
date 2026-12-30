//! Best-effort immediate cleanup for UI passphrase and secret text buffers (`D-035`).

use zeroize::{Zeroize, Zeroizing};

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
    use super::{clear_sensitive_string, take_passphrase_buffer};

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
}
