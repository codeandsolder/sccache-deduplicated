//! Canonical binary representation shared by wire messages and persistent
//! identities. Individual protocols own framing, schema versions and budgets.

use bincode::Options as _;

/// Fixed-width little-endian encoding, rejecting trailing bytes.
#[must_use = "use the canonical encoding to serialize or decode metadata"]
pub fn encoding() -> impl bincode::Options {
    bincode::DefaultOptions::new()
        .with_fixint_encoding()
        .with_little_endian()
        .reject_trailing_bytes()
}

/// Decode exactly one bounded binary value.
///
/// Bincode's slice deserializer does not enforce its configured size limit.
/// Check the actual buffer against the caller's budget before decoding.
///
/// # Errors
/// Returns an error for an oversized buffer or malformed value.
pub fn decode<'a, T: serde::Deserialize<'a>>(bytes: &'a [u8], limit: u64) -> bincode::Result<T> {
    if u64::try_from(bytes.len()).map_or(true, |length| length > limit) {
        return Err(bincode::ErrorKind::SizeLimit.into());
    }
    encoding().deserialize(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wire_bytes_and_exact_budget_are_stable() -> bincode::Result<()> {
        // Explicit fixture: one u32, then the length and elements of a vector.
        let bytes = [0x78, 0x56, 0x34, 0x12, 3, 0, 0, 0, 0, 0, 0, 0, 1, 2, 3];
        let value = (0x1234_5678_u32, vec![1_u8, 2, 3]);
        assert_eq!(encoding().serialize(&value)?, bytes);
        assert_eq!(decode::<(u32, Vec<u8>)>(&bytes, 15)?, value);
        assert!(decode::<(u32, Vec<u8>)>(&bytes, 14).is_err());
        assert!(decode::<(u32, Vec<u8>)>(&bytes[..14], 15).is_err());
        let mut trailing = bytes.to_vec();
        trailing.push(0);
        assert!(decode::<(u32, Vec<u8>)>(&trailing, 16).is_err());
        assert!(decode::<Vec<u8>>(&u64::MAX.to_le_bytes(), 8).is_err());
        Ok(())
    }
}
