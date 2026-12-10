//! Canonical typed metadata encoding for wire messages and persistent identities.
//! Framing and schema versions belong to the owning protocols.

mod budget;

use budget::{Budget, Guard};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::io::{self, Read, Write};

pub use postcard::Error;
pub type Result<T> = std::result::Result<T, Error>;

/// Default ceiling for local metadata without a narrower protocol budget.
pub const MAX_METADATA_BYTES: u64 = 256 * 1024 * 1024;

/// Domain separator for typed hashes; raw content hashes are unchanged.
pub const IDENTITY_DOMAIN: &[u8] = b"sccache-typed-postcard-v1\0";

#[derive(Clone, Copy)]
pub struct Codec {
    limit: u64,
}

#[must_use]
pub const fn encoding() -> Codec {
    Codec {
        limit: MAX_METADATA_BYTES,
    }
}

impl Codec {
    #[must_use]
    pub const fn with_limit(self, limit: u64) -> Self {
        Self { limit }
    }

    /// The exact size of the new encoding, without allocating its output.
    ///
    /// # Errors
    /// The value cannot be encoded within the configured limit.
    pub fn encoded_size(self, value: &(impl Serialize + ?Sized)) -> Result<u64> {
        let size = postcard::experimental::serialized_size(value)? as u64;
        if size > self.limit {
            return Err(Error::SerializeBufferFull);
        }
        Ok(size)
    }

    /// # Errors
    /// The value cannot be encoded within the configured limit.
    pub fn encode(self, value: &(impl Serialize + ?Sized)) -> Result<Vec<u8>> {
        let mut bytes = Vec::new();
        self.encode_into(&mut bytes, value)?;
        Ok(bytes)
    }

    /// Encode directly into a writer (including a digest), without staging
    /// the entire payload or allowing writes beyond its byte budget.
    ///
    /// # Errors
    /// Encoding, the byte budget, or the destination write failed.
    pub fn encode_into(self, writer: impl Write, value: &(impl Serialize + ?Sized)) -> Result<()> {
        self.encoded_size(value)?;
        postcard::to_io(
            value,
            LimitedWriter {
                writer,
                remaining: self.limit,
            },
        )?;
        Ok(())
    }

    /// Decode exactly one bounded value from an existing frame.
    ///
    /// # Errors
    /// Malformed, oversized, truncated or trailing data, or exhausted decode resources.
    pub fn decode<'de, T: Deserialize<'de>>(self, bytes: &'de [u8]) -> Result<T> {
        decode(bytes, self.limit)
    }

    /// Decode exactly the declared number of bytes from a reader, without
    /// accumulating the entire frame in memory.
    ///
    /// # Errors
    /// Invalid frame size, malformed/truncated data, or trailing bytes.
    pub fn decode_from<T: DeserializeOwned>(self, reader: impl Read, length: u64) -> Result<T> {
        if length > self.limit {
            return Err(Error::DeserializeBadEncoding);
        }
        let budget = Budget::new(length, true);
        let mut decoder = postcard::Deserializer::from_flavor(OwnedReader {
            reader,
            remaining: length,
            scratch: Vec::new(),
        });
        let value = T::deserialize(Guard::new(&mut decoder, &budget))?;
        if decoder.finalize()? != 0 {
            return Err(Error::DeserializeBadEncoding);
        }
        Ok(value)
    }
}

/// # Errors
/// Malformed, oversized, truncated or trailing data, or exhausted decode resources.
pub fn decode<'de, T: Deserialize<'de>>(bytes: &'de [u8], limit: u64) -> Result<T> {
    let length = bytes.len() as u64;
    if length > limit {
        return Err(Error::DeserializeBadEncoding);
    }
    let budget = Budget::new(length, false);
    let mut decoder = postcard::Deserializer::from_bytes(bytes);
    let value = T::deserialize(Guard::new(&mut decoder, &budget))?;
    if !decoder.finalize()?.is_empty() {
        return Err(Error::DeserializeBadEncoding);
    }
    Ok(value)
}

struct LimitedWriter<W> {
    writer: W,
    remaining: u64,
}

impl<W: Write> Write for LimitedWriter<W> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if bytes.len() as u64 > self.remaining {
            return Err(io::Error::other("native codec output limit"));
        }
        let written = self.writer.write(bytes)?;
        self.remaining -= written as u64;
        Ok(written)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.writer.flush()
    }
}

/// The owned Serde adapter routes string and byte decoding to temporary
/// reads, so borrowed values never escape this streaming reader.
struct OwnedReader<R> {
    reader: R,
    remaining: u64,
    scratch: Vec<u8>,
}

impl<'de, R: Read + 'de> postcard::de_flavors::Flavor<'de> for OwnedReader<R> {
    type Remainder = u64;
    type Source = R;

    fn pop(&mut self) -> Result<u8> {
        if self.remaining == 0 {
            return Err(Error::DeserializeUnexpectedEnd);
        }
        let mut byte = [0];
        self.reader
            .read_exact(&mut byte)
            .map_err(|_| Error::DeserializeUnexpectedEnd)?;
        self.remaining -= 1;
        Ok(byte[0])
    }

    fn size_hint(&self) -> Option<usize> {
        usize::try_from(self.remaining).ok()
    }

    fn try_take_n(&mut self, _count: usize) -> Result<&'de [u8]> {
        Err(Error::WontImplement)
    }

    fn try_take_n_temp<'a>(&'a mut self, count: usize) -> Result<&'a [u8]>
    where
        'de: 'a,
    {
        let count = count as u64;
        if count > self.remaining {
            return Err(Error::DeserializeUnexpectedEnd);
        }
        self.scratch.clear();
        // Grow only with bytes actually received, not a claimed string length.
        (&mut self.reader)
            .take(count)
            .read_to_end(&mut self.scratch)
            .map_err(|_| Error::DeserializeUnexpectedEnd)?;
        if self.scratch.len() as u64 != count {
            return Err(Error::DeserializeUnexpectedEnd);
        }
        self.remaining -= count;
        Ok(&self.scratch)
    }

    fn finalize(self) -> Result<Self::Remainder> {
        Ok(self.remaining)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    #[test]
    fn exact_framing_and_canonical_bytes() -> Result<()> {
        let value = (300_u32, vec![1_u8, 2, 3]);
        let bytes = [0xac, 2, 3, 1, 2, 3];
        let codec = encoding().with_limit(6);
        assert_eq!(codec.encode(&value)?, bytes);
        assert_eq!(codec.encoded_size(&value)?, 6);
        assert_eq!(codec.decode::<(u32, Vec<u8>)>(&bytes)?, value);
        assert!(decode::<(u32, Vec<u8>)>(&bytes, 5).is_err());
        assert!(codec.decode::<(u32, Vec<u8>)>(&bytes[..5]).is_err());
        assert!(
            encoding()
                .decode::<(u32, Vec<u8>)>(&[0xac, 2, 3, 1, 2, 3, 0])
                .is_err()
        );
        assert!(codec.with_limit(5).encode(&value).is_err());
        Ok(())
    }

    #[test]
    fn malformed_collection_lengths_and_zero_width_elements_are_bounded() -> Result<()> {
        let claim = encoding().encode(&u64::MAX)?;
        assert!(encoding().decode::<Vec<u8>>(&claim).is_err());
        assert!(encoding().decode::<Vec<()>>(&claim).is_err());
        assert!(encoding().decode::<Vec<[(); 32]>>(&claim).is_err());
        assert!(encoding().decode::<BTreeMap<u8, ()>>(&claim).is_err());
        assert!(encoding().decode::<String>(&claim).is_err());
        assert!(
            encoding()
                .decode_from::<String>(claim.as_slice(), claim.len() as u64)
                .is_err()
        );
        Ok(())
    }

    #[test]
    fn streaming_reads_only_the_declared_frame() -> Result<()> {
        let value = BTreeMap::from([("alpha".to_owned(), vec![Some(3_u64), None])]);
        let codec = encoding();
        let mut bytes = codec.encode(&value)?;
        let len = bytes.len() as u64;
        bytes.extend_from_slice(b"next frame");
        let mut reader = bytes.as_slice();
        assert_eq!(
            codec.decode_from::<BTreeMap<String, Vec<Option<u64>>>>(&mut reader, len)?,
            value
        );
        assert_eq!(reader, b"next frame");
        assert!(
            codec
                .decode_from::<BTreeMap<String, Vec<Option<u64>>>>(bytes.as_slice(), len + 1)
                .is_err()
        );
        assert!(
            codec
                .decode_from::<BTreeMap<String, Vec<Option<u64>>>>(bytes.as_slice(), len - 1)
                .is_err()
        );
        Ok(())
    }
}
