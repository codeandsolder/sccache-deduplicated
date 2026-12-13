//! Shared logical byte accounting and exact content verification.
use crate::{BlobRef, ContentId};
use anyhow::{Context, Result, ensure};
use std::io::{self, Read, Write};

// Logical content accounting is independent of the physical representation.
pub struct BlobDigest {
    hash: blake3::Hasher,
    size: u64,
    bound: Option<u64>,
}

impl BlobDigest {
    pub fn new(bound: Option<u64>) -> Self {
        Self {
            hash: blake3::Hasher::new(),
            size: 0,
            bound,
        }
    }

    pub fn update(&mut self, bytes: &[u8]) -> Result<()> {
        let size = self
            .size
            .checked_add(u64::try_from(bytes.len())?)
            .context("logical blob length overflow")?;
        if let Some(expected) = self.bound {
            ensure!(
                size <= expected,
                crate::BlobIntegrityError::Length {
                    expected,
                    actual: size
                }
            );
        }
        self.size = size;
        self.hash.update(bytes);
        Ok(())
    }

    pub fn finish(self) -> BlobRef {
        BlobRef {
            id: ContentId(*self.hash.finalize().as_bytes()),
            size: self.size,
        }
    }

    pub const fn size(&self) -> u64 {
        self.size
    }
}

/// Read a stream with bounded memory, retrying interrupted reads.
/// A callback owns the interpretation of each completed read.
#[cfg(feature = "store")]
pub fn read_blocks(
    reader: impl Read,
    consume: impl FnMut(&[u8]) -> Result<()>,
    read_error: impl Fn(io::Error) -> anyhow::Error,
) -> Result<()> {
    read_blocks_sized(reader, 128 * 1024, consume, read_error)
}

fn read_bounded_blocks(
    reader: impl Read,
    size: u64,
    consume: impl FnMut(&[u8]) -> Result<()>,
) -> Result<()> {
    let limit = size.saturating_add(1);
    read_blocks_sized(
        reader.take(limit),
        usize::try_from(limit.min(128 * 1024))?,
        consume,
        anyhow::Error::from,
    )
}

fn read_blocks_sized(
    mut reader: impl Read,
    capacity: usize,
    mut consume: impl FnMut(&[u8]) -> Result<()>,
    read_error: impl Fn(io::Error) -> anyhow::Error,
) -> Result<()> {
    let mut buffer = vec![0_u8; capacity];
    loop {
        match reader.read(&mut buffer) {
            Ok(0) => return Ok(()),
            Ok(count) => consume(&buffer[..count])?,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(read_error(error)),
        }
    }
}

/// Verify an exact-length stream, stopping at one byte beyond the limit.
/// The digest is useful only after the actual length has been checked.
#[cfg(all(target_os = "linux", feature = "mapping"))]
pub fn hash_exact(reader: impl Read, size: u64) -> Result<BlobRef> {
    let mut digest = BlobDigest::new(Some(size));
    read_bounded_blocks(reader, size, |bytes| digest.update(bytes))?;
    finish_exact(digest, size)
}

fn finish_exact(digest: BlobDigest, expected: u64) -> Result<BlobRef> {
    let actual = digest.finish();
    ensure!(
        actual.size == expected,
        crate::BlobIntegrityError::Length {
            expected,
            actual: actual.size
        }
    );
    Ok(actual)
}

/// Hash only the bytes a sink accepted. Reject an oversized write before
/// touching the destination, including when a short-writing sink is used.
pub struct DigestWriter<W> {
    writer: W,
    size: u64,
    digest: BlobDigest,
}

impl<W: Write> DigestWriter<W> {
    pub fn new(writer: W, size: u64) -> Self {
        Self {
            writer,
            size,
            digest: BlobDigest::new(Some(size)),
        }
    }

    pub fn finish(self) -> Result<BlobRef> {
        finish_exact(self.digest, self.size)
    }
}

impl<W: Write> Write for DigestWriter<W> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let remaining = self.size - self.digest.size();
        if u64::try_from(bytes.len()).map_err(io::Error::other)? > remaining {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "blob exceeds declared length",
            ));
        }
        let count = self.writer.write(bytes)?;
        self.digest
            .update(&bytes[..count])
            .map_err(io::Error::other)?;
        Ok(count)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.writer.flush()
    }
}

/// Consume and verify an exact logical blob in one pass.
///
/// The consumer may decode bounded data but must not publish effects before
/// this returns.
/// Buffer the underlying stream so small codec reads do not repeatedly
/// decompress frames or incur individual positional reads.
///
/// # Errors
/// A decode, read, length or digest mismatch.
pub fn read_verified<T>(
    reader: impl Read,
    expected: BlobRef,
    consume: impl FnOnce(&mut dyn Read) -> Result<T>,
) -> Result<T> {
    struct DigestReader<R> {
        reader: R,
        digest: BlobDigest,
    }

    impl<R: Read> Read for DigestReader<R> {
        fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
            let count = self.reader.read(bytes)?;
            self.digest
                .update(&bytes[..count])
                .map_err(io::Error::other)?;
            Ok(count)
        }
    }

    let mut reader = io::BufReader::with_capacity(
        128 * 1024,
        DigestReader {
            reader,
            digest: BlobDigest::new(Some(expected.size)),
        },
    );
    let value = consume(&mut reader)?;
    let mut trailing = [0];
    ensure!(
        reader.read(&mut trailing)? == 0,
        "unconsumed logical blob data"
    );
    expected.verify(reader.into_inner().digest.finish())?;
    Ok(value)
}

/// Copy exact logical bytes to a private destination and verify their identity.
///
/// # Errors
/// Invalid content, length or stream I/O.
pub fn copy_verified(reader: impl Read, blob: BlobRef, destination: impl Write) -> Result<()> {
    let mut sink = DigestWriter::new(destination, blob.size);
    read_bounded_blocks(reader, blob.size, |bytes| {
        sink.write_all(bytes)?;
        Ok(())
    })?;
    blob.verify(sink.finish()?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verified_reader_does_not_accept_partial_or_corrupt_decoding() -> Result<()> {
        let bytes = b"abcdef";
        let expected = BlobRef {
            id: ContentId::of(bytes),
            size: bytes.len() as u64,
        };
        let consume = |reader: &mut dyn Read| -> Result<[u8; 6]> {
            let mut decoded = [0; 6];
            reader.read_exact(&mut decoded)?;
            Ok(decoded)
        };
        assert_eq!(read_verified(bytes.as_slice(), expected, consume)?, *bytes);
        for bad in [b"abc".as_slice(), b"abcdefg", b"abcdeg"] {
            assert!(read_verified(bad, expected, consume).is_err());
        }
        assert!(
            read_verified(bytes.as_slice(), expected, |reader| {
                let mut first = [0];
                reader.read_exact(&mut first)?;
                Ok(first)
            })
            .is_err()
        );
        Ok(())
    }

    #[test]
    fn verified_copy_handles_short_writes_and_rejects_bad_content() -> Result<()> {
        struct ShortWriter(Vec<u8>);
        impl Write for ShortWriter {
            fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
                let count = bytes.len().min(3);
                self.0.extend_from_slice(&bytes[..count]);
                Ok(count)
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        let bytes = b"verified bytes";
        let expected = BlobRef {
            id: ContentId::of(bytes),
            size: u64::try_from(bytes.len())?,
        };
        let mut output = ShortWriter(Vec::new());
        copy_verified(bytes.as_slice(), expected, &mut output)?;
        assert_eq!(output.0, bytes);
        for malformed in [b"short".as_slice(), b"verified byte!", b"verified bytes!"] {
            assert!(copy_verified(malformed, expected, io::sink()).is_err());
        }
        copy_verified(
            b"".as_slice(),
            BlobRef {
                id: ContentId::of(b""),
                size: 0,
            },
            io::sink(),
        )?;
        // A provider cannot make a staging sink accept bytes beyond its bound.
        let mut output = Vec::new();
        let mut sink = DigestWriter::new(&mut output, expected.size);
        assert!(sink.write_all(b"verified bytes!").is_err());
        assert!(sink.finish().is_err());
        assert_eq!(output, [] as [u8; 0]);
        Ok(())
    }
}
