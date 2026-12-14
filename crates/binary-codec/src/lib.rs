//! Canonical typed metadata encoding for wire messages and persistent identities.
//! Framing and schema versions belong to the owning protocols.

mod budget;

use budget::{Budget, Guard};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::io::{BufReader, Read, Write};

pub use postcard::Error;
pub type Result<T> = std::result::Result<T, Error>;

/// Default ceiling for local metadata without a narrower protocol budget.
pub const MAX_METADATA_BYTES: u64 = 256 * 1024 * 1024;

/// Domain separator for typed hashes; raw content hashes are unchanged.
const IDENTITY_DOMAIN: &[u8] = b"sccache-typed-postcard-v1\0";

#[derive(Clone, Copy)]
pub struct Codec {
    limit: u64,
}

#[must_use = "use the codec to encode or decode bounded metadata"]
pub const fn encoding() -> Codec {
    Codec {
        limit: MAX_METADATA_BYTES,
    }
}

impl Codec {
    #[must_use = "use the codec with its updated metadata limit"]
    pub const fn with_limit(mut self, limit: u64) -> Self {
        self.limit = limit;
        self
    }

    /// Hash a typed value in its schema-specific domain without staging the
    /// serialized payload. All typed identities share the codec generation.
    ///
    /// # Errors
    /// The value cannot be encoded within the configured limit.
    pub fn digest(self, domain: &[u8], value: &(impl Serialize + ?Sized)) -> Result<[u8; 32]> {
        Ok(self.digest_with_size(domain, value)?.0)
    }

    /// Hash and measure the same canonical serialization in one pass.
    /// # Errors
    /// The value cannot be encoded within the configured limit.
    pub fn digest_with_size(
        self,
        domain: &[u8],
        value: &(impl Serialize + ?Sized),
    ) -> Result<([u8; 32], u64)> {
        let mut hasher = blake3::Hasher::new();
        hasher.update(IDENTITY_DOMAIN);
        hasher.update(domain);
        let remaining = self.encode_remaining(&mut hasher, value)?;
        Ok((*hasher.finalize().as_bytes(), self.limit - remaining))
    }

    /// The exact size of the new encoding, without allocating its output.
    ///
    /// # Errors
    /// The value cannot be encoded within the configured limit.
    pub fn encoded_size(self, value: &(impl Serialize + ?Sized)) -> Result<u64> {
        postcard::serialize_with_flavor(
            value,
            SizeCounter {
                size: 0,
                limit: self.limit,
            },
        )
    }

    /// # Errors
    /// The value cannot be encoded within the configured limit.
    pub fn encode(self, value: &(impl Serialize + ?Sized)) -> Result<Vec<u8>> {
        let mut bytes = Vec::new();
        self.encode_append(&mut bytes, value)?;
        Ok(bytes)
    }

    /// Append a single bounded encoded value to an existing buffer.
    /// The limit applies only to the appended bytes, not the existing prefix.
    ///
    /// # Errors
    /// Encoding or allocation failed. The original bytes remain unchanged.
    pub fn encode_append(
        self,
        bytes: &mut Vec<u8>,
        value: &(impl Serialize + ?Sized),
    ) -> Result<()> {
        let start = bytes.len();
        let limit = usize::try_from(self.limit).unwrap_or(usize::MAX);
        let max_len = start.saturating_add(limit);
        let result = postcard::serialize_with_flavor(value, VecWriter { bytes, max_len });
        if result.is_err() {
            bytes.truncate(start);
        }
        result
    }

    /// Encode directly into a writer (including a digest), without staging
    /// the entire payload or allowing writes beyond its byte budget.
    ///
    /// # Errors
    /// Encoding, the byte budget, or the destination write failed. The
    /// destination may contain an incomplete prefix on error; callers must
    /// discard it or publish it only after successful encoding.
    pub fn encode_into(self, writer: impl Write, value: &(impl Serialize + ?Sized)) -> Result<()> {
        self.encode_remaining(writer, value).map(|_| ())
    }

    fn encode_remaining(
        self,
        writer: impl Write,
        value: &(impl Serialize + ?Sized),
    ) -> Result<u64> {
        postcard::serialize_with_flavor(
            value,
            BufferedWriter {
                writer,
                remaining: self.limit,
                buffer: [0; 4096],
                used: 0,
            },
        )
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
        // Postcard reads scalar bytes individually. Bound read-ahead to the
        // frame, but amortize underlying reads and decompression over blocks.
        let capacity =
            usize::try_from(length.min(64 * 1024)).map_err(|_| Error::DeserializeBadEncoding)?;
        let reader = BufReader::with_capacity(capacity, reader.take(length));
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

struct SizeCounter {
    size: u64,
    limit: u64,
}

impl postcard::ser_flavors::Flavor for SizeCounter {
    type Output = u64;

    fn try_push(&mut self, _: u8) -> Result<()> {
        self.add(1)
    }

    fn try_extend(&mut self, bytes: &[u8]) -> Result<()> {
        self.add(bytes.len() as u64)
    }

    fn finalize(self) -> Result<Self::Output> {
        Ok(self.size)
    }
}

impl SizeCounter {
    fn add(&mut self, count: u64) -> Result<()> {
        self.size = self
            .size
            .checked_add(count)
            .filter(|&size| size <= self.limit)
            .ok_or(Error::SerializeBufferFull)?;
        Ok(())
    }
}

/// Grow the destination only as actual encoded bytes arrive. In particular,
/// do not serialize every value a second time just to estimate capacity.
struct VecWriter<'a> {
    bytes: &'a mut Vec<u8>,
    max_len: usize,
}

impl VecWriter<'_> {
    #[inline]
    fn reserve(&mut self, additional: usize) -> Result<()> {
        let len = self.bytes.len();
        let required = len
            .checked_add(additional)
            .filter(|&required| required <= self.max_len)
            .ok_or(Error::SerializeBufferFull)?;
        if required > self.bytes.capacity() {
            let capacity = self
                .bytes
                .capacity()
                .saturating_mul(2)
                .max(64)
                .max(required)
                .min(self.max_len);
            self.bytes
                .try_reserve_exact(capacity - len)
                .map_err(|_| Error::SerializeBufferFull)?;
        }
        Ok(())
    }
}

impl postcard::ser_flavors::Flavor for VecWriter<'_> {
    type Output = ();

    #[inline]
    fn try_push(&mut self, byte: u8) -> Result<()> {
        self.reserve(1)?;
        self.bytes.push(byte);
        Ok(())
    }

    #[inline]
    fn try_extend(&mut self, bytes: &[u8]) -> Result<()> {
        self.reserve(bytes.len())?;
        self.bytes.extend_from_slice(bytes);
        Ok(())
    }

    fn finalize(self) -> Result<()> {
        Ok(())
    }
}

/// Coalesce scalar writes for files and digest sinks without a heap allocation.
struct BufferedWriter<W> {
    writer: W,
    remaining: u64,
    buffer: [u8; 4096],
    used: usize,
}

impl<W: Write> BufferedWriter<W> {
    fn drain(&mut self) -> Result<()> {
        self.writer
            .write_all(&self.buffer[..self.used])
            .map_err(|_| Error::SerializeBufferFull)?;
        self.used = 0;
        Ok(())
    }
}

impl<W: Write> postcard::ser_flavors::Flavor for BufferedWriter<W> {
    type Output = u64;

    #[inline]
    fn try_push(&mut self, byte: u8) -> Result<()> {
        self.remaining = self
            .remaining
            .checked_sub(1)
            .ok_or(Error::SerializeBufferFull)?;
        if self.used == self.buffer.len() {
            self.drain()?;
        }
        self.buffer[self.used] = byte;
        self.used += 1;
        Ok(())
    }

    fn try_extend(&mut self, bytes: &[u8]) -> Result<()> {
        self.remaining = self
            .remaining
            .checked_sub(bytes.len() as u64)
            .ok_or(Error::SerializeBufferFull)?;
        if bytes.len() > self.buffer.len() - self.used {
            self.drain()?;
        }
        if bytes.len() >= self.buffer.len() {
            self.writer
                .write_all(bytes)
                .map_err(|_| Error::SerializeBufferFull)?;
        } else {
            let end = self.used + bytes.len();
            self.buffer[self.used..end].copy_from_slice(bytes);
            self.used = end;
        }
        Ok(())
    }

    fn finalize(mut self) -> Result<u64> {
        self.drain()?;
        Ok(self.remaining)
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
    fn typed_digest_is_domain_separated_and_bounded() -> Result<()> {
        let value = (300_u32, vec![1_u8, 2, 3]);
        let codec = encoding();
        let data = codec.encode(&value)?;
        let expected = blake3::hash(
            &[
                b"sccache-typed-postcard-v1\0".as_slice(),
                b"fixture\0",
                data.as_slice(),
            ]
            .concat(),
        );
        assert_eq!(codec.digest(b"fixture\0", &value)?, *expected.as_bytes());
        assert_eq!(
            codec.digest_with_size(b"fixture\0", &value)?,
            (*expected.as_bytes(), data.len() as u64)
        );
        assert_ne!(
            codec.digest(b"fixture\0", &value)?,
            codec.digest(b"other\0", &value)?
        );
        assert!(codec.with_limit(5).digest(b"fixture\0", &value).is_err());
        Ok(())
    }

    #[test]
    fn append_rolls_back_on_limit_and_streams_only_within_budget() -> Result<()> {
        let value = vec![42_u8; 10_000];
        let codec = encoding();
        let data = codec.encode(&value)?;
        let size = data.len() as u64;
        let mut prefixed = b"prefix".to_vec();
        assert!(
            codec
                .with_limit(size - 1)
                .encode_append(&mut prefixed, &value)
                .is_err()
        );
        assert_eq!(prefixed, b"prefix");
        codec
            .with_limit(size)
            .encode_append(&mut prefixed, &value)?;
        assert_eq!(&prefixed[..6], b"prefix");
        assert_eq!(&prefixed[6..], data);
        let mut streamed = Vec::new();
        assert!(
            codec
                .with_limit(size - 1)
                .encode_into(&mut streamed, &value)
                .is_err()
        );
        assert!((streamed.len() as u64) < size);
        assert!(data.starts_with(&streamed));
        streamed.clear();
        codec.with_limit(size).encode_into(&mut streamed, &value)?;
        assert_eq!(streamed, data);
        assert_eq!(codec.encoded_size(&value)?, size);
        Ok(())
    }

    #[test]
    fn malformed_collection_lengths_and_zero_width_elements_are_bounded() -> Result<()> {
        let claim = encoding().encode(&u64::MAX)?;
        assert!(encoding().decode::<Vec<u8>>(&claim).is_err());
        assert!(encoding().decode::<Vec<()>>(&claim).is_err());
        assert!(encoding().decode::<Vec<[(); 32]>>(&claim).is_err());
        assert!(encoding().decode::<BTreeMap<u8, u8>>(&claim).is_err());
        assert!(encoding().decode::<String>(&claim).is_err());
        assert!(
            encoding()
                .decode_from::<String>(claim.as_slice(), claim.len() as u64)
                .is_err()
        );
        Ok(())
    }

    #[test]
    fn excessive_nesting_is_rejected_in_both_decoders() -> Result<()> {
        #[derive(Serialize, Deserialize)]
        struct Node(Option<Box<Self>>);
        let mut node = Node(None);
        for _ in 0..200 {
            node = Node(Some(Box::new(node)));
        }
        let codec = encoding();
        let bytes = codec.encode(&node)?;
        assert!(codec.decode::<Node>(&bytes).is_err());
        assert!(
            codec
                .decode_from::<Node>(bytes.as_slice(), bytes.len() as u64)
                .is_err()
        );
        Ok(())
    }

    #[test]
    fn small_encoded_values_cannot_amplify_collection_allocation_or_work() -> Result<()> {
        let codec = encoding();
        let zero_width = vec![[[(); 32]; 32]; 200];
        let bytes = codec.encode(&zero_width)?;
        assert!(codec.decode::<Vec<[[(); 32]; 32]>>(&bytes).is_err());
        let ordinary = vec![(); 20];
        assert_eq!(
            codec.decode::<Vec<()>>(&codec.encode(&ordinary)?)?,
            ordinary
        );

        // These sequences have identical encoded bytes and traversal cost,
        // but the second would allocate far more decoded element storage.
        let small = vec![None::<u8>; 2_000];
        let large = vec![None::<[u64; 32]>; 2_000];
        let bytes = codec.encode(&small)?;
        assert_eq!(codec.encode(&large)?, bytes);
        assert_eq!(codec.decode::<Vec<Option<u8>>>(&bytes)?, small);
        assert!(codec.decode::<Vec<Option<[u64; 32]>>>(&bytes).is_err());
        assert!(
            codec
                .decode_from::<Vec<Option<[u64; 32]>>>(bytes.as_slice(), bytes.len() as u64)
                .is_err()
        );
        Ok(())
    }

    #[test]
    fn streaming_metadata_amortizes_underlying_reads_without_crossing_frames() -> Result<()> {
        struct Counted<'a> {
            bytes: &'a [u8],
            reads: usize,
        }

        impl Read for Counted<'_> {
            fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
                self.reads += 1;
                self.bytes.read(buffer)
            }
        }

        let codec = encoding();
        let value = (0..4096_u32)
            .map(|index| (format!("usr/lib/compiler/{index}/header.h"), vec![index; 8]))
            .collect::<BTreeMap<_, _>>();
        let mut bytes = codec.encode(&value)?;
        let length = bytes.len() as u64;
        bytes.extend_from_slice(b"next frame");
        let mut reader = Counted {
            bytes: &bytes,
            reads: 0,
        };
        let decoded: BTreeMap<String, Vec<u32>> = codec.decode_from(&mut reader, length)?;
        assert_eq!(decoded, value);
        assert_eq!(reader.bytes, b"next frame");
        // Even with a real metadata-shaped map, read calls scale with the
        // encoded byte blocks rather than the number of decoded scalars.
        assert!(
            reader.reads
                <= usize::try_from(length.div_ceil(4096))
                    .map_err(|_| Error::DeserializeBadEncoding)?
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
