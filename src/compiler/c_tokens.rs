//! Word tokens shared by the preprocessed C/C++ source scanners.
use std::ops::Range;

const fn identifier_start(byte: u8) -> bool {
    byte.is_ascii_alphabetic() || matches!(byte, b'_' | b'$') || !byte.is_ascii()
}

pub(super) const fn identifier_continue(byte: u8) -> bool {
    identifier_start(byte) || byte.is_ascii_digit()
}

const fn exponent_marker(byte: u8) -> bool {
    matches!(byte, b'e' | b'E' | b'p' | b'P')
}

/// Length of an identifier or preprocessing number at a token boundary.
/// Preprocessing numbers deliberately have a broader grammar than valid
/// numeric literals, including exponent signs and digit separators.
pub(super) fn word_len(bytes: &[u8]) -> usize {
    let Some(&first) = bytes.first() else {
        return 0;
    };
    if identifier_start(first) {
        return bytes
            .iter()
            .take_while(|&&byte| identifier_continue(byte))
            .count();
    }
    if !first.is_ascii_digit() && !(first == b'.' && bytes.get(1).is_some_and(u8::is_ascii_digit)) {
        return 0;
    }
    let mut end = 1;
    while let Some(&byte) = bytes.get(end) {
        if identifier_continue(byte)
            || byte == b'.'
            || (matches!(byte, b'+' | b'-') && exponent_marker(bytes[end - 1]))
        {
            end += 1;
        } else if byte == b'\''
            && bytes
                .get(end + 1)
                .is_some_and(|&next| identifier_continue(next))
        {
            end += 2;
        } else {
            break;
        }
    }
    end
}

/// Recover the complete word containing a sparse lexical candidate, without
/// tokenizing unrelated source. The floor is a known boundary after the last
/// consumed word, literal or comment. Previous apostrophes have already been
/// classified, so a backward search never crosses a quoted token.
pub(super) fn word_at(bytes: &[u8], floor: usize, candidate: usize) -> Option<Range<usize>> {
    let mut start = candidate;
    while start > floor {
        let previous = bytes[start - 1];
        if identifier_continue(previous)
            || previous == b'.'
            || (matches!(previous, b'+' | b'-')
                && start - floor >= 2
                && exponent_marker(bytes[start - 2]))
        {
            start -= 1;
        } else {
            break;
        }
    }
    while start <= candidate {
        let len = word_len(&bytes[start..]);
        if len > candidate - start {
            return Some(start..start + len);
        }
        start += len.max(1);
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn word_tokens_include_preprocessing_numbers_and_extended_identifiers() {
        for token in [
            b"1'000".as_slice(),
            b"0x1'f.fp+2",
            b".5e-1'0",
            b"0b1010'0110",
            b"1e+asm",
            b"0x1p-asm",
            b"x$asm",
            "变量asm".as_bytes(),
        ] {
            let bytes = [token, b" ;"].concat();
            assert_eq!(word_len(&bytes), token.len());
            // Start from the first quote, if present; subsequent candidates
            // inside a consumed number are skipped by the caller.
            let candidate = memchr::memchr(b'\'', token).unwrap_or(token.len() - 1);
            assert_eq!(word_at(&bytes, 0, candidate), Some(0..token.len()));
        }
        assert_eq!(word_at(b"foo.e+1'000", 0, 7), Some(6..11));
        assert_eq!(word_at(b"foo1'x'", 0, 4), None);
        assert_eq!(word_at(b"1'", 0, 1), None);
        assert_eq!(word_at(b"1'000;asm", 6, 6), Some(6..9));
    }
}
