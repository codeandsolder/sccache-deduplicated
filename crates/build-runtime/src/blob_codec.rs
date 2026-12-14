//! Immutable, seekable compressed CAS payloads. Blob identity always hashes decoded bytes.
//! Original upstream archives can retain their exact source bytes without an envelope.
#[cfg(unix)]
use std::os::unix::fs::FileExt;
#[cfg(windows)]
use std::os::windows::fs::FileExt;
use std::{
    fs::File,
    io::{self, Read, Seek, SeekFrom, Write},
};

use anyhow::{Context, Result, ensure};

#[cfg(test)]
use crate::ContentId;
use crate::{
    BlobRef,
    blob_digest::{BlobDigest, read_blocks},
    physical_io::{seek_target, transfer_at},
};

const MAGIC: [u8; 16] = *b"SC-CAS-ZSTD-0002";
const CHUNK: usize = 256 * 1024;
const HEADER: u64 = 32;
const RAW_CHUNK: u32 = 1 << 31;

/// A receiver-side write, staging or execution failure. Changing the content
/// source cannot repair this failure. The original error remains in the chain.
#[derive(Debug, Clone, Copy)]
pub struct BlobDestinationError;

impl std::fmt::Display for BlobDestinationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("native CAS destination failed")
    }
}

impl std::error::Error for BlobDestinationError {}

/// A CAS entry's physical format, recorded in the index independently of its content hash.
/// Original upstream package archives are raw even if they begin with the encoded-file magic.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum BlobEncoding {
    Raw = 0,
    ZstdChunks = 1,
}

impl BlobEncoding {
    #[must_use = "the receiver requires the physical encoding to decode transferred CAS bytes"]
    pub const fn http_value(self) -> &'static str {
        match self {
            Self::Raw => "raw",
            Self::ZstdChunks => "zstd-chunks",
        }
    }

    /// Decode the representation descriptor returned by the native CAS server.
    ///
    /// # Errors
    /// Returns an error for unsupported or absent physical formats.
    pub fn from_http_value(value: &str) -> Result<Self> {
        match value {
            "raw" => Ok(Self::Raw),
            "zstd-chunks" => Ok(Self::ZstdChunks),
            _ => anyhow::bail!("unsupported CAS physical format: {value}"),
        }
    }
}

impl TryFrom<u8> for BlobEncoding {
    type Error = anyhow::Error;

    fn try_from(value: u8) -> Result<Self> {
        match value {
            0 => Ok(Self::Raw),
            1 => Ok(Self::ZstdChunks),
            _ => anyhow::bail!("unknown CAS physical encoding: {value}"),
        }
    }
}

#[derive(Clone, Copy)]
struct Part {
    offset: u64,
    widths: ChunkWidths,
}

#[derive(Default)]
struct FrameCache {
    index: Option<usize>,
    physical: Vec<u8>,
    decoder: FrameDecoder,
}

fn frame_read_error(error: anyhow::Error) -> io::Error {
    if error
        .downcast_ref::<io::Error>()
        .is_some_and(is_invalid_blob_payload)
    {
        invalid_blob_data(error)
    } else {
        io::Error::other(error)
    }
}

impl FrameCache {
    fn load(&mut self, file: &File, index: usize, part: Part) -> io::Result<&[u8]> {
        if self.index != Some(index) {
            // Invalidate before changing either reusable buffer. A failed
            // read or decode cannot expose bytes from the previous frame.
            self.index = None;
            self.physical.resize(part.widths.stored, 0);
            read_at(file, &mut self.physical, part.offset)?;
            self.decoder
                .decode(&self.physical, part.widths)
                .map_err(frame_read_error)?;
            self.index = Some(index);
        }
        Ok(self.decoder.decoded(&self.physical, part.widths))
    }

    fn read_full(
        &mut self,
        file: &File,
        index: usize,
        part: Part,
        out: &mut [u8],
    ) -> io::Result<()> {
        if self.index == Some(index) {
            out.copy_from_slice(self.decoder.decoded(&self.physical, part.widths));
        } else if part.widths.raw {
            read_at(file, out, part.offset)?;
        } else {
            // The caller already owns a complete frame-sized destination.
            // Reuse only the compressed scratch and decoder, not a second
            // plaintext buffer that would have to be copied into out.
            self.index = None;
            self.physical.resize(part.widths.stored, 0);
            read_at(file, &mut self.physical, part.offset)?;
            FrameDecoder::decompress(&mut self.decoder.context, &self.physical, out)
                .map_err(frame_read_error)?;
        }
        Ok(())
    }
}

/// An individually addressable raw-content blob; compressed parts are independent
/// Zstandard frames and raw parts avoid expansion for incompressible inputs.
pub struct BlobReader {
    file: File,
    parts: Vec<Part>,
    pending_layout: Option<(u64, u32)>,
    #[cfg(unix)]
    stored_len: u64,
    plain_len: u64,
    encoded: bool,
    position: u64,
    current: Option<Box<FrameCache>>,
    deferred_error: Option<io::Error>,
}

fn read_at(file: &File, buffer: &mut [u8], offset: u64) -> io::Result<()> {
    transfer_at(
        buffer.len(),
        offset,
        io::ErrorKind::UnexpectedEof,
        |done, offset| {
            #[cfg(unix)]
            {
                file.read_at(&mut buffer[done..], offset)
            }
            #[cfg(windows)]
            {
                file.seek_read(&mut buffer[done..], offset)
            }
            #[cfg(not(any(unix, windows)))]
            {
                let mut cloned = file.try_clone()?;
                cloned.seek(SeekFrom::Start(offset))?;
                cloned.read(&mut buffer[done..])
            }
        },
    )
}

/// Sequential physical reads without changing the open file description's
/// offset. A shortened inode is an error, not an apparently valid EOF.
#[cfg(all(unix, feature = "store"))]
struct PhysicalStream<'a> {
    file: &'a File,
    len: u64,
    offset: u64,
}

#[cfg(all(unix, feature = "store"))]
impl Read for PhysicalStream<'_> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        let count = usize::try_from(self.len.saturating_sub(self.offset).min(out.len() as u64))
            .map_err(io::Error::other)?;
        read_at(self.file, &mut out[..count], self.offset)?;
        self.offset += count as u64;
        Ok(count)
    }
}

fn write_at(file: &File, bytes: &[u8], offset: u64) -> io::Result<()> {
    transfer_at(
        bytes.len(),
        offset,
        io::ErrorKind::WriteZero,
        |done, offset| {
            #[cfg(unix)]
            {
                file.write_at(&bytes[done..], offset)
            }
            #[cfg(windows)]
            {
                file.seek_write(&bytes[done..], offset)
            }
            #[cfg(not(any(unix, windows)))]
            {
                let mut cloned = file.try_clone()?;
                cloned.seek(SeekFrom::Start(offset))?;
                cloned.write(&bytes[done..])
            }
        },
    )
}

fn invalid_blob_data(error: impl Into<Box<dyn std::error::Error + Send + Sync>>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, error)
}

pub fn is_invalid_blob_payload(error: &io::Error) -> bool {
    error.raw_os_error().is_none()
        && matches!(
            error.kind(),
            io::ErrorKind::InvalidData | io::ErrorKind::UnexpectedEof
        )
}

// The zstd API exposes typed error codes. Only errors attributable to the
// input frame or its declared output bound describe corrupt content.
fn classify_frame_error(error: io::Error) -> io::Error {
    use zstd::zstd_safe::zstd_sys::ZSTD_ErrorCode as Code;
    let invalid = error
        .get_ref()
        .and_then(|source| source.downcast_ref::<zstd::Error>())
        .is_some_and(|source| {
            [
                Code::ZSTD_error_prefix_unknown,
                Code::ZSTD_error_version_unsupported,
                Code::ZSTD_error_frameParameter_unsupported,
                Code::ZSTD_error_frameParameter_windowTooLarge,
                Code::ZSTD_error_corruption_detected,
                Code::ZSTD_error_checksum_wrong,
                Code::ZSTD_error_literals_headerWrong,
                Code::ZSTD_error_dictionary_corrupted,
                Code::ZSTD_error_dictionary_wrong,
                Code::ZSTD_error_dstSize_tooSmall,
                Code::ZSTD_error_srcSize_wrong,
            ]
            .into_iter()
            .any(|kind| source.is(kind))
        });
    if invalid {
        invalid_blob_data(error)
    } else {
        error
    }
}

impl BlobReader {
    /// Open a CAS object using its explicit physical encoding from the durable index.
    ///
    /// # Errors
    /// Returns an error if the on-disk file or its chunk directory is malformed.
    pub fn open(file: File, encoding: BlobEncoding) -> Result<Self> {
        let stored_len = file.metadata()?.len();
        let mut reader =
            Self::open_with_length(file, encoding, stored_len, None).map_err(|(_, error)| error)?;
        reader.load_layout()?;
        Ok(reader)
    }

    /// The durable index, not the physical file's header, owns the logical
    /// size. Validate the fixed header without scanning frames. Published
    /// content already passed ingestion verification; logical reads validate
    /// framing as they decode.
    #[cfg(all(unix, feature = "store"))]
    pub(crate) fn open_indexed(
        file: File,
        encoding: BlobEncoding,
        stored_len: u64,
        expected_len: u64,
    ) -> std::result::Result<Self, (File, io::Error)> {
        Self::open_with_length(file, encoding, stored_len, Some(expected_len))
    }

    fn open_with_length(
        file: File,
        encoding: BlobEncoding,
        stored_len: u64,
        expected_len: Option<u64>,
    ) -> std::result::Result<Self, (File, io::Error)> {
        let (plain_len, pending_layout) =
            match Self::read_header(&file, encoding, stored_len, expected_len) {
                Ok(layout) => layout,
                Err(error) => return Err((file, error)),
            };
        Ok(Self {
            file,
            parts: Vec::new(),
            pending_layout,
            #[cfg(unix)]
            stored_len,
            plain_len,
            encoded: encoding != BlobEncoding::Raw,
            position: 0,
            current: None,
            deferred_error: None,
        })
    }

    fn read_header(
        file: &File,
        encoding: BlobEncoding,
        stored_len: u64,
        expected_len: Option<u64>,
    ) -> io::Result<(u64, Option<(u64, u32)>)> {
        if encoding == BlobEncoding::Raw {
            if expected_len.is_some_and(|expected| expected != stored_len) {
                return Err(invalid_blob_data("raw CAS logical length mismatch"));
            }
            return Ok((stored_len, None));
        }
        if stored_len < HEADER {
            return Err(invalid_blob_data("truncated encoded CAS header"));
        }
        let mut header = [0_u8; 32];
        read_at(file, &mut header, 0)?;
        let (plain_len, count) = parse_header(&header).map_err(invalid_blob_data)?;
        if expected_len.is_some_and(|expected| expected != plain_len) {
            return Err(invalid_blob_data("encoded CAS logical length mismatch"));
        }
        // Every canonical frame has at most its plaintext length plus
        // eight framing bytes. Reject trailing/excess payload before any
        // allocation or per-frame positional I/O.
        if stored_len > physical_bound(plain_len, encoding).map_err(invalid_blob_data)? {
            return Err(invalid_blob_data("encoded CAS exceeds physical size bound"));
        }
        if u64::from(count) > (stored_len - HEADER) / 9 {
            return Err(invalid_blob_data(
                "CAS chunk index exceeds physical payload bounds",
            ));
        }
        Ok((plain_len, Some((stored_len, count))))
    }

    fn load_layout(&mut self) -> io::Result<()> {
        let Some((stored_len, count)) = self.pending_layout else {
            return Ok(());
        };
        let plain_len = self.plain_len;
        let file = &self.file;
        let mut offset = HEADER;
        // An untrusted sparse file must not allocate its full claimed index
        // before any frame has actually been checked.
        let mut parts =
            Vec::with_capacity(usize::try_from(count.min(1024)).map_err(invalid_blob_data)?);
        let mut decoded = 0_u64;
        for _ in 0..count {
            let mut raw = [0_u8; 8];
            let payload = offset
                .checked_add(8)
                .filter(|&end| end <= stored_len)
                .ok_or_else(|| invalid_blob_data("CAS chunk header exceeds physical file"))?;
            read_at(file, &mut raw, offset)?;
            let remaining = plain_len
                .checked_sub(decoded)
                .ok_or_else(|| invalid_blob_data("CAS chunk position exceeds content"))?;
            let widths = parse_widths(raw, remaining).map_err(invalid_blob_data)?;
            let end = payload
                .checked_add(u64::try_from(widths.stored).map_err(invalid_blob_data)?)
                .filter(|&end| end <= stored_len)
                .ok_or_else(|| invalid_blob_data("CAS frame exceeds physical file"))?;
            parts.push(Part {
                offset: payload,
                widths,
            });
            offset = end;
            decoded = decoded
                .checked_add(u64::try_from(widths.plain).map_err(invalid_blob_data)?)
                .ok_or_else(|| invalid_blob_data("CAS content size overflow"))?;
        }
        if decoded != plain_len || offset != stored_len {
            return Err(invalid_blob_data("CAS payload length mismatch"));
        }
        self.parts = parts;
        self.pending_layout = None;
        Ok(())
    }

    #[cfg(all(unix, feature = "store"))]
    pub(crate) const fn physical_file(&self) -> &File {
        &self.file
    }

    #[cfg(all(test, unix, feature = "store"))]
    fn verify_content(&mut self, expected: BlobRef) -> Result<()> {
        self.copy_verified_to(expected, io::sink())?;
        self.current = None;
        self.deferred_error = None;
        self.position = 0;
        Ok(())
    }

    /// Verify a whole blob during exclusive legacy namespace migration.
    /// Ordinary immutable CAS reads never need to hash it again.
    #[cfg(all(unix, feature = "store"))]
    pub(crate) fn copy_verified_to(
        &self,
        expected: BlobRef,
        destination: impl Write,
    ) -> Result<()> {
        transfer(
            PhysicalStream {
                file: &self.file,
                len: self.stored_len,
                offset: 0,
            },
            io::sink(),
            destination,
            expected,
            if self.encoded {
                BlobEncoding::ZstdChunks
            } else {
                BlobEncoding::Raw
            },
        )
    }

    /// Decode already admitted immutable content without hashing it again.
    /// Keep bounded framing and length checks and preserve the reader cursor.
    #[cfg(all(unix, feature = "store"))]
    pub(crate) fn copy_trusted_to(&self, expected: BlobRef, destination: impl Write) -> Result<()> {
        let encoding = if self.encoded {
            BlobEncoding::ZstdChunks
        } else {
            BlobEncoding::Raw
        };
        let mut physical = io::sink();
        let ingest = BlobIngest::trusted_copy(&mut physical, expected, encoding)?;
        drive_transfer(
            PhysicalStream {
                file: &self.file,
                len: self.stored_len,
                offset: 0,
            },
            physical,
            destination,
            ingest,
        )
    }

    #[cfg(all(unix, feature = "store"))]
    pub(crate) fn into_file(self) -> File {
        self.file
    }

    #[must_use = "the decoded length must be validated against the logical CAS reference"]
    pub const fn len(&self) -> u64 {
        self.plain_len
    }

    #[must_use = "empty logical files are handled without attempting to load a chunk"]
    pub const fn is_empty(&self) -> bool {
        self.plain_len == 0
    }

    #[must_use = "the caller must not expose encoded physical bytes as logical content"]
    pub const fn is_encoded(&self) -> bool {
        self.encoded
    }

    // Do not advance the logical cursor until this part was successfully
    // decoded. Every failed part leaves its offset retryable.
    fn read_decoded_part(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.load_layout()?;
        let idx = usize::try_from(self.position / CHUNK as u64).map_err(io::Error::other)?;
        let offset = usize::try_from(self.position % CHUNK as u64).map_err(io::Error::other)?;
        let part = *self
            .parts
            .get(idx)
            .ok_or_else(|| io::Error::other("invalid chunk index"))?;
        let cache = self.current.get_or_insert_with(Box::default);
        let count = buf.len().min(part.widths.plain.saturating_sub(offset));
        if count == 0 {
            return Err(io::Error::other("invalid CAS chunk seek"));
        }
        if offset == 0 && count == part.widths.plain {
            cache.read_full(&self.file, idx, part, &mut buf[..count])?;
        } else {
            let chunk = cache.load(&self.file, idx, part)?;
            buf[..count].copy_from_slice(&chunk[offset..offset + count]);
        }
        self.position += count as u64;
        Ok(count)
    }
}

impl Read for BlobReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        if let Some(error) = self.deferred_error.take() {
            return Err(error);
        }
        if self.position >= self.plain_len {
            return Ok(0);
        }
        let n = usize::try_from((self.plain_len - self.position).min(buf.len() as u64))
            .map_err(io::Error::other)?;
        if !self.encoded {
            // A raw file shortened after open is an I/O failure, not EOF
            // at its advertised logical length. An exact positional read
            // never advances this cursor on failure.
            read_at(&self.file, &mut buf[..n], self.position)?;
            self.position += n as u64;
            return Ok(n);
        }
        let mut written = 0;
        while written < n {
            match self.read_decoded_part(&mut buf[written..n]) {
                Ok(count) => written += count,
                Err(error) if written == 0 => return Err(error),
                Err(error) => {
                    // Read cannot return Err after consuming bytes. Return
                    // the completed prefix and report the original error
                    // on the next nonempty read at this position.
                    self.deferred_error = Some(error);
                    break;
                }
            }
        }
        Ok(written)
    }
}

impl Seek for BlobReader {
    fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
        let target = seek_target(self.position, self.plain_len, pos)?;
        if target != self.position {
            self.deferred_error = None;
            self.position = target;
        }
        Ok(self.position)
    }
}

/// Store original bytes while hashing them. Native ZFS compression operates
/// below the file API, with no application-level frame overhead.
///
/// # Errors
/// Returns an error if the stream fails or exceeds the stated bound.
pub fn encode_raw(reader: impl Read, target: &mut File, bound: Option<u64>) -> Result<BlobRef> {
    let mut digest = BlobDigest::new(bound);
    read_blocks(
        reader,
        |bytes| {
            digest.update(bytes)?;
            target.write_all(bytes)?;
            Ok(())
        },
        anyhow::Error::from,
    )?;
    Ok(digest.finish())
}

pub fn encode_as(
    encoding: BlobEncoding,
    reader: impl Read,
    file: &mut File,
    bound: Option<u64>,
) -> Result<BlobRef> {
    match encoding {
        BlobEncoding::Raw => encode_raw(reader, file, bound),
        BlobEncoding::ZstdChunks => encode(reader, file, bound),
    }
}

fn frame_header(plain: usize, stored: usize, raw: bool) -> Result<[u8; 8]> {
    ensure!(
        valid_widths(stored, plain, raw),
        "invalid encoded CAS frame"
    );
    let stored = u32::try_from(stored)? | if raw { RAW_CHUNK } else { 0 };
    let mut header = [0; 8];
    header[..4].copy_from_slice(&stored.to_le_bytes());
    header[4..].copy_from_slice(&u32::try_from(plain)?.to_le_bytes());
    Ok(header)
}

fn write_physical_frame(
    file: &mut impl Write,
    plain: usize,
    physical: &[u8],
    raw: bool,
) -> Result<()> {
    file.write_all(&frame_header(plain, physical.len(), raw)?)
        .context(BlobDestinationError)?;
    file.write_all(physical).context(BlobDestinationError)?;
    Ok(())
}

/// One compression context and output allocation per stream. Each frame
/// remains an independent standard Zstd frame, with raw bypass if larger.
#[derive(Default)]
struct FrameEncoder {
    context: Option<zstd::bulk::Compressor<'static>>,
    encoded: Vec<u8>,
}

impl FrameEncoder {
    fn compress(&mut self, bytes: &[u8]) -> Result<bool> {
        let context = match &mut self.context {
            Some(context) => context,
            slot @ None => {
                slot.insert(zstd::bulk::Compressor::new(1).context(BlobDestinationError)?)
            }
        };
        self.encoded.clear();
        self.encoded
            .try_reserve(zstd::zstd_safe::compress_bound(bytes.len()))
            .context(BlobDestinationError)?;
        let count = context
            .compress_to_buffer(bytes, &mut self.encoded)
            .context(BlobDestinationError)?;
        Ok(count < bytes.len())
    }

    fn write(&mut self, file: &mut impl Write, bytes: &[u8]) -> Result<()> {
        if self.compress(bytes)? {
            write_physical_frame(file, bytes.len(), &self.encoded, false)
        } else {
            write_physical_frame(file, bytes.len(), bytes, true)
        }
    }
}

#[cfg(all(unix, feature = "async-io"))]
mod executor;
#[cfg(all(unix, feature = "async-io"))]
pub use executor::{
    CasCodec, CasCodecConfig, EncodedWindow, FrameCredits, cas_codec_statistics,
    configure_cas_codec, configured_cas_codec,
};

fn transport_header(size: u64) -> Result<[u8; 32]> {
    let mut header = [0_u8; 32];
    header[..16].copy_from_slice(&MAGIC);
    header[16..24].copy_from_slice(&size.to_le_bytes());
    header[24..28].copy_from_slice(&u32::try_from(CHUNK)?.to_le_bytes());
    header[28..].copy_from_slice(&u32::try_from(size.div_ceil(CHUNK as u64))?.to_le_bytes());
    Ok(header)
}

/// A canonical wire frame owns its payload independently of the small header.
pub struct WireFrame {
    header: [u8; 8],
    payload: bytes::Bytes,
}

impl WireFrame {
    fn new(plain: usize, payload: impl Into<bytes::Bytes>, raw: bool) -> Result<Self> {
        let payload = payload.into();
        let header = frame_header(plain, payload.len(), raw)?;
        Ok(Self { header, payload })
    }

    /// Transfer the header and payload without copying the latter.
    #[must_use = "the returned chunks contain the encoded frame"]
    pub fn into_chunks(self) -> [bytes::Bytes; 2] {
        [bytes::Bytes::copy_from_slice(&self.header), self.payload]
    }
}

/// Demand-driven canonical wire compression of an already verified raw file.
/// The logical size is known before the first byte, so no temporary archive
/// or seek-back operation is necessary.
pub struct BlobWireEncoder {
    remaining: u64,
    encoder: FrameEncoder,
}

impl BlobWireEncoder {
    /// Start a stream and return its final canonical header.
    ///
    /// # Errors
    /// Returns an error if the stream exceeds the format's chunk count.
    pub fn new(size: u64) -> Result<(Self, [u8; 32])> {
        Ok((
            Self {
                remaining: size,
                encoder: FrameEncoder::default(),
            },
            transport_header(size)?,
        ))
    }

    /// Exact number of input bytes required for the next frame. Zero means EOF.
    #[must_use = "determines the exact size of the next input frame"]
    pub fn next_frame_size(&self) -> usize {
        usize::try_from(self.remaining)
            .unwrap_or(usize::MAX)
            .min(CHUNK)
    }

    /// Encode one independent frame, moving the original allocation on raw
    /// bypass and otherwise leaving it available for the next input read.
    ///
    /// # Errors
    /// Returns an error for a noncanonical input length or codec failure.
    pub fn frame(&mut self, bytes: &mut Vec<u8>) -> Result<WireFrame> {
        let width = bytes.len();
        ensure!(
            width != 0 && width == self.next_frame_size(),
            "noncanonical CAS frame length"
        );
        let frame = if self.encoder.compress(bytes)? {
            WireFrame::new(width, std::mem::take(&mut self.encoder.encoded), false)?
        } else {
            WireFrame::new(width, std::mem::take(bytes), true)?
        };
        self.remaining -= u64::try_from(width)?;
        Ok(frame)
    }
}

fn write_encoded_header(file: &File, size: u64, chunks: u32) -> Result<()> {
    let header = transport_header(size)?;
    ensure!(
        u32::from_le_bytes(header[28..].try_into()?) == chunks,
        "noncanonical encoded CAS frame count"
    );
    // All three final fields are contiguous and already encoded.
    write_at(file, &header[16..], 16)?;
    Ok(())
}

fn parse_header(header: &[u8; 32]) -> Result<(u64, u32)> {
    ensure!(header[..16] == MAGIC, "invalid encoded CAS marker");
    let size = u64::from_le_bytes(header[16..24].try_into()?);
    let chunk = u32::from_le_bytes(header[24..28].try_into()?);
    let count = u32::from_le_bytes(header[28..].try_into()?);
    ensure!(
        chunk as usize == CHUNK && u64::from(count) == size.div_ceil(CHUNK as u64),
        "invalid encoded CAS declaration"
    );
    Ok((size, count))
}

fn validate_transport_header(header: &[u8; 32], expected: BlobRef) -> Result<u32> {
    let (size, count) = parse_header(header)?;
    ensure!(
        size == expected.size,
        "invalid native content stream length"
    );
    Ok(count)
}

#[derive(Clone, Copy)]
struct ChunkWidths {
    stored: usize,
    plain: usize,
    raw: bool,
}

/// Maximum canonical container length, before filesystem allocation rounding.
pub fn physical_bound(size: u64, encoding: BlobEncoding) -> Result<u64> {
    match encoding {
        BlobEncoding::Raw => Ok(size),
        BlobEncoding::ZstdChunks => {
            let frames = size.div_ceil(CHUNK as u64);
            u32::try_from(frames).context("too many CAS chunks")?;
            size.checked_add(HEADER)
                .and_then(|bytes| bytes.checked_add(frames * 8))
                .context("CAS physical size overflow")
        }
    }
}

const fn valid_widths(stored: usize, plain: usize, raw: bool) -> bool {
    plain > 0 && plain <= CHUNK && stored > 0 && if raw { stored == plain } else { stored < plain }
}

fn parse_widths(widths: [u8; 8], remaining: u64) -> Result<ChunkWidths> {
    let word = u32::from_le_bytes(widths[..4].try_into()?);
    let stored = usize::try_from(word & !RAW_CHUNK)?;
    let plain = usize::try_from(u32::from_le_bytes(widths[4..].try_into()?))?;
    let raw = word & RAW_CHUNK != 0;
    ensure!(
        plain == usize::try_from(remaining.min(CHUNK as u64))?,
        "noncanonical CAS chunk position"
    );
    ensure!(
        valid_widths(stored, plain, raw),
        "invalid CAS chunk lengths"
    );
    Ok(ChunkWidths { stored, plain, raw })
}

/// Keep one decoder and one bounded plaintext buffer for an entire
/// transported blob. Raw frames borrow their input without decoding or
/// allocating; a compressed frame never expands beyond its validated size.
#[derive(Default)]
struct FrameDecoder {
    context: Option<zstd::bulk::Decompressor<'static>>,
    plaintext: Vec<u8>,
}

impl FrameDecoder {
    fn decoded<'a>(&'a self, data: &'a [u8], widths: ChunkWidths) -> &'a [u8] {
        if widths.raw {
            data
        } else {
            &self.plaintext[..widths.plain]
        }
    }

    fn decode<'a>(&'a mut self, data: &'a [u8], widths: ChunkWidths) -> Result<&'a [u8]> {
        ensure!(
            data.len() == widths.stored,
            invalid_blob_data("invalid native stored chunk")
        );
        if widths.raw {
            ensure!(
                data.len() == widths.plain,
                invalid_blob_data("invalid native raw chunk")
            );
            return Ok(data);
        }
        // Reuse initialized space, including after a short final frame.
        // Limiting the slice, not merely the allocation, enforces the
        // advertised plaintext bound on every independent frame.
        if self.plaintext.len() < widths.plain {
            self.plaintext.resize(widths.plain, 0);
        }
        let output = &mut self.plaintext[..widths.plain];
        Self::decompress(&mut self.context, data, output)?;
        Ok(output)
    }

    fn decompress(
        context: &mut Option<zstd::bulk::Decompressor<'static>>,
        data: &[u8],
        output: &mut [u8],
    ) -> Result<()> {
        let context = match context {
            Some(context) => context,
            slot @ None => {
                slot.insert(zstd::bulk::Decompressor::new().context(BlobDestinationError)?)
            }
        };
        let count = context
            .decompress_to_buffer(data, output)
            .map_err(classify_frame_error)?;
        ensure!(
            count == output.len(),
            invalid_blob_data("invalid native decoded chunk")
        );
        Ok(())
    }
}

#[cfg(unix)]
mod ingest;
#[cfg(unix)]
pub use ingest::BlobIngest;

// A blocking reader can give ownership of a full frame to the shared
// encoder, or retain its buffer for the next synchronous CPU frame.
trait FrameSink {
    fn frame(&mut self, file: &mut File, bytes: Vec<u8>) -> Result<Vec<u8>>;
    fn finish(&mut self, _file: &mut File) -> Result<()> {
        Ok(())
    }
}

#[derive(Default)]
struct CpuFrames(FrameEncoder);
impl FrameSink for CpuFrames {
    fn frame(&mut self, file: &mut File, bytes: Vec<u8>) -> Result<Vec<u8>> {
        self.0.write(file, &bytes)?;
        Ok(bytes)
    }
}

/// Write one immutable compressed representation while hashing its logical
/// content.
///
/// This is one compression pass with bounded buffering. Blocking callers
/// use the configured shared executor when credits are available.
/// # Errors
/// Returns an error for input/output failure, excessive content, or an encoding error.
pub fn encode(reader: impl Read, file: &mut File, bound: Option<u64>) -> Result<BlobRef> {
    #[cfg(all(unix, feature = "async-io"))]
    if let Some(codec) = configured_cas_codec() {
        return codec.encode_reader(reader, file, bound);
    }
    encode_with(reader, file, bound, &mut CpuFrames::default())
}

fn encode_with(
    mut reader: impl Read,
    file: &mut File,
    bound: Option<u64>,
    sink: &mut impl FrameSink,
) -> Result<BlobRef> {
    file.write_all(&transport_header(0)?)?;
    let mut digest = BlobDigest::new(bound);
    let mut chunks = 0_u32;
    let mut buffer = Vec::new();
    loop {
        buffer.resize(CHUNK, 0);
        let mut used = 0;
        while used < CHUNK {
            match reader.read(&mut buffer[used..]) {
                Ok(0) => break,
                Ok(n) => used += n,
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(error) => return Err(error.into()),
            }
        }
        if used == 0 {
            break;
        }
        buffer.truncate(used);
        digest.update(&buffer)?;
        chunks = chunks.checked_add(1).context("too many CAS chunks")?;
        buffer = sink.frame(file, buffer)?;
    }
    sink.finish(file)?;
    let reference = digest.finish();
    write_encoded_header(file, reference.size, chunks)?;
    Ok(reference)
}

/// Read and validate a transported physical CAS payload.
///
/// Both encodings preserve content identity over the decoded bytes and reject
/// streams with incorrect length or digest.
///
/// # Errors
/// Returns an error for invalid content, truncation, or an I/O failure.
pub fn transfer(
    reader: impl Read,
    physical: impl Write,
    plaintext: impl Write,
    expected: BlobRef,
    encoding: BlobEncoding,
) -> Result<()> {
    let mut physical = physical;
    let ingest = BlobIngest::new(&mut physical, expected, encoding, encoding)?;
    drive_transfer(reader, physical, plaintext, ingest)
}

fn drive_transfer(
    reader: impl Read,
    mut physical: impl Write,
    mut plaintext: impl Write,
    mut ingest: BlobIngest,
) -> Result<()> {
    read_blocks(
        reader,
        |bytes| ingest.feed(&mut physical, bytes, &mut plaintext),
        anyhow::Error::from,
    )?;
    ingest.finish(&mut physical)
}

#[cfg(test)]
pub fn corrupt_second_frame_fixture() -> Result<(BlobReader, Vec<u8>)> {
    let mut file = tempfile::tempfile()?;
    let mut input = vec![0x42; CHUNK];
    input.extend_from_slice(&[0x76; 4096]);
    encode(input.as_slice(), &mut file, None)?;
    let reader = BlobReader::open(file.try_clone()?, BlobEncoding::ZstdChunks)?;
    let second = reader
        .parts
        .get(1)
        .context("missing second fixture frame")?;
    ensure!(!second.widths.raw, "fixture second frame is not compressed");
    write_at(&file, &vec![0; second.widths.stored], second.offset)?;
    Ok((reader, input))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn transfer_distinguishes_reader_and_destination_io_errors() -> Result<()> {
        struct BrokenIo(i32);
        impl Read for BrokenIo {
            fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
                Err(io::Error::from_raw_os_error(self.0))
            }
        }
        impl Write for BrokenIo {
            fn write(&mut self, _: &[u8]) -> io::Result<usize> {
                Err(io::Error::from_raw_os_error(self.0))
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        let bytes = b"native CAS error provenance";
        let blob = BlobRef {
            id: ContentId::of(bytes),
            size: bytes.len() as u64,
        };
        let mut encoded = tempfile::tempfile()?;
        assert_eq!(encode(&bytes[..], &mut encoded, None)?, blob);
        encoded.rewind()?;
        let mut framed = Vec::new();
        encoded.read_to_end(&mut framed)?;
        for (wire, encoding) in [
            (bytes.as_slice(), BlobEncoding::Raw),
            (framed.as_slice(), BlobEncoding::ZstdChunks),
        ] {
            // Errno alone cannot classify a failure: readers can report the
            // same errors as writers (including EIO from a local CAS file).
            for errno in [5, 28, 30] {
                let read =
                    transfer(BrokenIo(errno), io::sink(), io::sink(), blob, encoding).unwrap_err();
                assert!(!read.is::<BlobDestinationError>(), "{read:#}");
                for error in [
                    transfer(wire, BrokenIo(errno), io::sink(), blob, encoding).unwrap_err(),
                    transfer(wire, io::sink(), BrokenIo(errno), blob, encoding).unwrap_err(),
                ] {
                    assert!(error.is::<BlobDestinationError>(), "{error:#}");
                    assert_eq!(
                        error
                            .downcast_ref::<io::Error>()
                            .and_then(io::Error::raw_os_error),
                        Some(errno)
                    );
                }
            }
            let wrong = BlobRef {
                id: ContentId::of(b"wrong digest"),
                ..blob
            };
            let error = transfer(wire, io::sink(), io::sink(), wrong, encoding).unwrap_err();
            assert!(!error.is::<BlobDestinationError>(), "{error:#}");
        }
        Ok(())
    }

    #[test]
    fn stream_verification_preserves_both_representations_and_rejects_bad_content() -> Result<()> {
        struct ShortReads<'a> {
            remaining: &'a [u8],
            interrupted: bool,
        }

        impl Read for ShortReads<'_> {
            fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
                self.interrupted = !self.interrupted;
                if self.interrupted {
                    return Err(io::ErrorKind::Interrupted.into());
                }
                let count = output.len().min(19_919);
                self.remaining.read(&mut output[..count])
            }
        }

        for size in [0, 1, CHUNK - 1, CHUNK, CHUNK + 23] {
            let mut input = vec![0; size];
            blake3::Hasher::new()
                .finalize_xof()
                .fill(&mut input[..size / 2]);
            let mut raw = tempfile::tempfile()?;
            let reference = encode_raw(input.as_slice(), &mut raw, Some(u64::try_from(size)?))?;
            assert_eq!(reference.id, ContentId::of(&input));
            assert_eq!(reference.size, u64::try_from(size)?);
            let mut compressed = tempfile::tempfile()?;
            assert_eq!(encode(input.as_slice(), &mut compressed, None)?, reference);
            compressed.rewind()?;
            let mut framed = Vec::new();
            compressed.read_to_end(&mut framed)?;
            for (wire, encoding) in [
                (input.as_slice(), BlobEncoding::Raw),
                (framed.as_slice(), BlobEncoding::ZstdChunks),
            ] {
                let mut physical = Vec::new();
                let mut plain = Vec::new();
                transfer(
                    ShortReads {
                        remaining: wire,
                        interrupted: false,
                    },
                    &mut physical,
                    &mut plain,
                    reference,
                    encoding,
                )?;
                assert_eq!(physical, wire);
                assert_eq!(plain, input);

                let incorrect = BlobRef {
                    id: ContentId::of(b"not the content"),
                    ..reference
                };
                let error = transfer(wire, io::sink(), io::sink(), incorrect, encoding)
                    .err()
                    .context("wrong logical identity accepted")?;
                assert!(matches!(
                    error.downcast_ref::<crate::BlobIntegrityError>(),
                    Some(crate::BlobIntegrityError::Digest)
                ));
                let mut trailing = wire.to_vec();
                trailing.push(1);
                assert!(
                    transfer(
                        trailing.as_slice(),
                        io::sink(),
                        io::sink(),
                        reference,
                        encoding
                    )
                    .is_err()
                );
                if !wire.is_empty() {
                    assert!(
                        transfer(
                            &wire[..wire.len() - 1],
                            io::sink(),
                            io::sink(),
                            reference,
                            encoding
                        )
                        .is_err()
                    );
                }
            }
        }
        Ok(())
    }

    #[test]
    fn canonical_container_bound_covers_all_frame_boundaries() -> Result<()> {
        for size in [
            0,
            1,
            31,
            32,
            4095,
            4096,
            CHUNK - 1,
            CHUNK,
            CHUNK + 1,
            3 * CHUNK + 1,
        ] {
            for random in [false, true] {
                let mut input = vec![0; size];
                if random {
                    blake3::Hasher::new().finalize_xof().fill(&mut input);
                }
                let mut file = tempfile::tempfile()?;
                let expected = encode(input.as_slice(), &mut file, Some(size as u64))?;
                let bound = physical_bound(expected.size, BlobEncoding::ZstdChunks)?;
                assert!(file.metadata()?.len() <= bound);
                assert_eq!(
                    bound,
                    32 + expected.size + 8 * expected.size.div_ceil(CHUNK as u64)
                );
                assert_eq!(
                    physical_bound(expected.size, BlobEncoding::Raw)?,
                    expected.size
                );
            }
        }
        let max = u64::from(u32::MAX) * CHUNK as u64;
        assert!(physical_bound(max, BlobEncoding::ZstdChunks).is_ok());
        assert!(physical_bound(max + 1, BlobEncoding::ZstdChunks).is_err());
        assert!(physical_bound(u64::MAX, BlobEncoding::ZstdChunks).is_err());
        Ok(())
    }

    #[test]
    fn expanding_compressed_final_frame_rejected_by_all_readers() -> Result<()> {
        let input = b"x";
        let expected = BlobRef {
            id: ContentId::of(input),
            size: 1,
        };
        let expanded = zstd::bulk::compress(input, 1)?;
        assert!(expanded.len() > input.len());
        let mut wire = transport_header(expected.size)?.to_vec();
        wire.extend_from_slice(&u32::try_from(expanded.len())?.to_le_bytes());
        wire.extend_from_slice(&1_u32.to_le_bytes());
        wire.extend_from_slice(&expanded);
        let mut file = tempfile::tempfile()?;
        file.write_all(&wire)?;
        assert!(BlobReader::open(file, BlobEncoding::ZstdChunks).is_err());
        assert!(
            transfer(
                wire.as_slice(),
                Vec::new(),
                Vec::new(),
                expected,
                BlobEncoding::ZstdChunks
            )
            .is_err()
        );
        for target in [BlobEncoding::Raw, BlobEncoding::ZstdChunks] {
            let mut out = Vec::new();
            let mut ingest = BlobIngest::new(&mut out, expected, BlobEncoding::ZstdChunks, target)?;
            assert!(ingest.feed(&mut out, &wire, &mut io::sink()).is_err());
            assert!(out.len() as u64 <= HEADER);
        }
        Ok(())
    }

    #[test]
    fn read_reports_successful_prefix_then_original_chunk_error() -> Result<()> {
        let (mut reader, input) = corrupt_second_frame_fixture()?;
        let mut bytes = vec![0; input.len()];
        assert_eq!(reader.read(&mut bytes)?, CHUNK);
        assert_eq!(&bytes[..CHUNK], &input[..CHUNK]);
        assert_eq!(reader.stream_position()?, CHUNK as u64);
        assert_eq!(reader.read(&mut [])?, 0);
        let error = reader.read(&mut bytes).expect_err("corrupt frame");
        assert_eq!(reader.stream_position()?, CHUNK as u64);
        let retry = reader.read(&mut bytes).expect_err("retry corrupt frame");
        assert_eq!(error.to_string(), retry.to_string());
        assert_eq!(reader.stream_position()?, CHUNK as u64);
        // Seek away clears deferred failure and returns the valid prefix.
        reader.seek(SeekFrom::Start(0))?;
        reader.read_exact(&mut bytes[..CHUNK])?;
        assert_eq!(&bytes[..CHUNK], &input[..CHUNK]);
        reader.seek(SeekFrom::Start(0))?;
        assert!(reader.read_exact(&mut bytes).is_err());
        assert_eq!(reader.stream_position()?, CHUNK as u64);
        reader.seek(SeekFrom::Start((CHUNK - 10) as u64))?;
        assert_eq!(reader.read(&mut bytes[..20])?, 10);
        assert_eq!(&bytes[..10], &input[CHUNK - 10..CHUNK]);
        reader.seek(SeekFrom::Start(0))?;
        assert_eq!(reader.read(&mut bytes[..10])?, 10);
        Ok(())
    }

    #[cfg(all(unix, feature = "store"))]
    #[test]
    fn indexed_reader_rejects_wrong_logical_lengths_in_both_encodings() -> Result<()> {
        let bytes = b"actual content";
        for encoding in [BlobEncoding::Raw, BlobEncoding::ZstdChunks] {
            let mut file = tempfile::tempfile()?;
            match encoding {
                BlobEncoding::Raw => file.write_all(bytes)?,
                BlobEncoding::ZstdChunks => {
                    encode(bytes.as_slice(), &mut file, None)?;
                }
            }
            let physical = file.metadata()?.len();
            let size = u64::try_from(bytes.len())?;
            for invalid in [size - 1, size + 1, u64::MAX] {
                let error =
                    BlobReader::open_indexed(file.try_clone()?, encoding, physical, invalid)
                        .err()
                        .context("wrong indexed logical size accepted")?;
                assert_eq!(error.1.kind(), io::ErrorKind::InvalidData);
            }
            let mut reader = BlobReader::open_indexed(file, encoding, physical, size)
                .map_err(|(_, error)| error)?;
            let mut content = Vec::new();
            reader.read_to_end(&mut content)?;
            assert_eq!(content, bytes);
        }
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn whole_blob_verification_and_copy_preserve_seekable_content() -> Result<()> {
        let mut mixed = vec![0x42; CHUNK * 2 + 17];
        blake3::Hasher::new()
            .finalize_xof()
            .fill(&mut mixed[CHUNK..CHUNK * 2]);
        for bytes in [&[][..], b"short".as_slice(), mixed.as_slice()] {
            for encoding in [BlobEncoding::Raw, BlobEncoding::ZstdChunks] {
                let mut file = tempfile::tempfile()?;
                let expected = encode_as(encoding, bytes, &mut file, None)?;
                let len = file.metadata()?.len();
                let mut reader = BlobReader::open_indexed(file, encoding, len, expected.size)
                    .map_err(|(_, error)| error)?;
                let offset = expected.size / 2;
                reader.seek(SeekFrom::Start(offset))?;
                let mut copy = Vec::new();
                reader.copy_verified_to(expected, &mut copy)?;
                assert_eq!(copy, bytes);
                copy.clear();
                reader.copy_trusted_to(expected, &mut copy)?;
                assert_eq!(copy, bytes);
                assert_eq!(reader.stream_position()?, offset);
                reader.verify_content(expected)?;
                let mut actual = Vec::new();
                reader.read_to_end(&mut actual)?;
                assert_eq!(actual, bytes);
                let mut wrong = expected;
                wrong.id = ContentId::of(b"unrelated");
                assert!(reader.copy_verified_to(wrong, io::sink()).is_err());
            }
        }
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn streaming_verification_classifies_malformed_resident_frames() -> Result<()> {
        let input = vec![0x42; CHUNK + 17];
        let mut file = tempfile::tempfile()?;
        let expected = encode(input.as_slice(), &mut file, None)?;
        let len = file.metadata()?.len();
        let mut reader = BlobReader::open_indexed(
            file.try_clone()?,
            BlobEncoding::ZstdChunks,
            len,
            expected.size,
        )
        .map_err(|(_, error)| error)?;
        // Change a declared plaintext width without changing the physical size.
        write_at(&file, &1_u32.to_le_bytes(), HEADER + 4)?;
        let err = reader
            .verify_content(expected)
            .expect_err("invalid frame geometry");
        assert!(
            err.downcast_ref::<io::Error>()
                .is_some_and(is_invalid_blob_payload)
        );
        Ok(())
    }

    #[test]
    fn truncated_raw_file_fails_without_advancing_logical_cursor() -> Result<()> {
        let mut file = tempfile::tempfile()?;
        file.write_all(b"abcdefgh")?;
        let mut reader = BlobReader::open(file.try_clone()?, BlobEncoding::Raw)?;
        file.set_len(4)?;
        let mut bytes = [0; 8];
        let error = reader.read(&mut bytes).expect_err("physical truncation");
        assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);
        assert_eq!(reader.stream_position()?, 0);
        write_at(&file, b"efgh", 4)?;
        reader.read_exact(&mut bytes)?;
        assert_eq!(&bytes, b"abcdefgh");
        assert_eq!(reader.read(&mut bytes)?, 0);
        Ok(())
    }

    #[test]
    fn positional_io_retries_interruptions_and_rejects_short_transfers() -> Result<()> {
        let mut attempts = 0;
        let mut offsets = Vec::new();
        transfer_at(5, 12, io::ErrorKind::UnexpectedEof, |done, offset| {
            attempts += 1;
            if attempts == 1 {
                return Err(io::ErrorKind::Interrupted.into());
            }
            offsets.push((done, offset));
            Ok((5 - done).min(2))
        })?;
        assert_eq!(offsets, [(0, 12), (2, 14), (4, 16)]);
        for short in [io::ErrorKind::UnexpectedEof, io::ErrorKind::WriteZero] {
            assert_eq!(
                transfer_at(1, 0, short, |_, _| Ok(0)).unwrap_err().kind(),
                short
            );
        }
        Ok(())
    }

    #[test]
    fn verified_random_access_and_raw_blocks() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let p = tmp.path().join("blob");
        // Compressed, incompressible, and short compressed frames exercise
        // repeated changes of physical encoding and decoded buffer width.
        let mut input = vec![0x42; 2 * CHUNK + 4096];
        blake3::Hasher::new()
            .finalize_xof()
            .fill(&mut input[CHUNK..2 * CHUNK]);
        input[2 * CHUNK..].fill(0x76);
        let mut f = File::create(&p)?;
        let reference = encode(input.as_slice(), &mut f, None)?;
        assert_eq!(reference.id, ContentId::of(&input));
        drop(f);
        let mut decoded = BlobReader::open(File::open(&p)?, BlobEncoding::ZstdChunks)?;
        assert_eq!(decoded.len(), input.len() as u64);
        for (start, length) in [
            (250_000, 50_000),
            (2 * CHUNK - 1024, 4096),
            (0, 100),
            (2 * CHUNK + 17, 1000),
            (CHUNK + 93, 512),
            (2 * CHUNK - 5, 15),
        ] {
            decoded.seek(SeekFrom::Start(u64::try_from(start)?))?;
            let mut subset = vec![0_u8; length];
            decoded.read_exact(&mut subset)?;
            assert_eq!(&subset, &input[start..start + length]);
        }
        decoded.seek(SeekFrom::Start(0))?;
        let mut output = Vec::new();
        decoded.read_to_end(&mut output)?;
        assert_eq!(output, input);
        let received = tmp.path().join("received");
        let mut saved = File::create(&received)?;
        transfer(
            File::open(&p)?,
            &mut saved,
            io::sink(),
            reference,
            BlobEncoding::ZstdChunks,
        )?;
        drop(saved);
        assert_eq!(std::fs::read(p)?, std::fs::read(received)?);
        Ok(())
    }

    #[test]
    fn plain_physical_file_has_no_encoded_envelope_even_when_header_sized() -> Result<()> {
        let temporary = tempfile::tempdir()?;
        let path = temporary.path().join("raw");
        std::fs::write(&path, vec![0xa5; usize::try_from(HEADER)?])?;
        let decoded = BlobReader::open(File::open(&path)?, BlobEncoding::Raw)?;
        assert!(!decoded.is_encoded());
        assert_eq!(decoded.len(), HEADER);
        Ok(())
    }

    #[test]
    fn incompressible_chunks_remain_raw_and_seekable() -> Result<()> {
        let temporary = tempfile::tempdir()?;
        let file_path = temporary.path().join("entropy");
        let mut bytes = vec![0_u8; 300_000];
        blake3::Hasher::new().finalize_xof().fill(&mut bytes);
        let mut target = File::create(&file_path)?;
        let reference = encode(bytes.as_slice(), &mut target, None)?;
        drop(target);
        let physical = std::fs::read(&file_path)?;
        let physical_header = u32::from_le_bytes(physical[32..36].try_into()?);
        assert_ne!(
            physical_header & RAW_CHUNK,
            0,
            "incompressible input should not waste CPU on subsequent decoding"
        );
        assert!(physical.len() < bytes.len() + 64);
        let mut decoded = BlobReader::open(File::open(&file_path)?, BlobEncoding::ZstdChunks)?;
        let mut output = Vec::new();
        decoded.read_to_end(&mut output)?;
        assert_eq!(output, bytes);
        let mut copied = File::create(temporary.path().join("wire"))?;
        transfer(
            File::open(file_path)?,
            &mut copied,
            io::sink(),
            reference,
            BlobEncoding::ZstdChunks,
        )?;
        Ok(())
    }

    #[test]
    fn aligned_and_partial_reads_cross_raw_and_compressed_frames() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let path = temp.path().join("mixed");
        let mut bytes = vec![0x31; 2 * CHUNK + 97];
        blake3::Hasher::new()
            .finalize_xof()
            .fill(&mut bytes[CHUNK..2 * CHUNK]);
        encode(bytes.as_slice(), &mut File::create(&path)?, None)?;
        let mut reader = BlobReader::open(File::open(&path)?, BlobEncoding::ZstdChunks)?;
        let mut output = vec![0; bytes.len()];
        reader.read_exact(&mut output)?;
        assert_eq!(output, bytes);
        reader.seek(SeekFrom::Start(CHUNK as u64 - 17))?;
        let mut crossing = [0; 40];
        reader.read_exact(&mut crossing)?;
        assert_eq!(crossing, bytes[CHUNK - 17..CHUNK + 23]);
        reader.seek(SeekFrom::Start(CHUNK as u64))?;
        reader.read_exact(&mut output[..CHUNK])?;
        assert_eq!(output[..CHUNK], bytes[CHUNK..2 * CHUNK]);
        reader.read_exact(&mut output[..97])?;
        assert_eq!(output[..97], bytes[2 * CHUNK..]);
        Ok(())
    }

    #[test]
    fn reject_noncanonical_chunk_layout_even_when_total_plaintext_matches() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("tampered");
        let data = vec![0x44_u8; CHUNK + 8000];
        let mut file = File::create(&path)?;
        let reference = encode(data.as_slice(), &mut file, None)?;
        drop(file);
        let mut corrupted = std::fs::read(&path)?;
        let first_stored =
            usize::try_from(u32::from_le_bytes(corrupted[32..36].try_into()?) & !RAW_CHUNK)?;
        let second_header = 40 + first_stored;
        let first = u32::try_from(CHUNK - 10)?;
        let last = 8010_u32;
        corrupted[36..40].copy_from_slice(&first.to_le_bytes());
        corrupted[second_header + 4..second_header + 8].copy_from_slice(&last.to_le_bytes());
        std::fs::write(&path, &corrupted)?;
        assert!(BlobReader::open(File::open(&path)?, BlobEncoding::ZstdChunks).is_err());
        assert!(
            transfer(
                corrupted.as_slice(),
                io::sink(),
                io::sink(),
                reference,
                BlobEncoding::ZstdChunks,
            )
            .is_err()
        );
        Ok(())
    }

    #[test]
    fn decoder_reuses_storage_and_limits_each_frame_to_its_declared_size() -> Result<()> {
        let mut decoder = FrameDecoder::default();
        let data = vec![42; CHUNK];
        let encoded = zstd::bulk::compress(&data, 1)?;
        let widths = ChunkWidths {
            stored: encoded.len(),
            plain: data.len(),
            raw: false,
        };
        assert_eq!(decoder.decode(&encoded, widths)?, data);
        let capacity = decoder.plaintext.capacity();
        let allocation = decoder.plaintext.as_ptr();
        let raw = [3_u8; 17];
        assert_eq!(
            decoder.decode(
                &raw,
                ChunkWidths {
                    stored: raw.len(),
                    plain: raw.len(),
                    raw: true
                }
            )?,
            raw
        );
        let shorter = vec![31; 19];
        let tail = zstd::bulk::compress(&shorter, 1)?;
        let tail_widths = ChunkWidths {
            stored: tail.len(),
            plain: shorter.len(),
            raw: false,
        };
        assert_eq!(decoder.decode(&tail, tail_widths)?, shorter);
        assert_eq!(decoder.plaintext.capacity(), capacity);
        assert_eq!(decoder.plaintext.as_ptr(), allocation);
        assert!(
            decoder
                .decode(
                    &encoded,
                    ChunkWidths {
                        plain: 19,
                        ..widths
                    }
                )
                .is_err()
        );
        assert_eq!(decoder.decode(&tail, tail_widths)?, shorter);
        Ok(())
    }

    #[test]
    fn corruption_and_extra_bytes_rejected() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let path = tmp.path().join("blob");
        let mut file = File::create(&path)?;
        let expected = encode(&b"native-immutable-artifact"[..], &mut file, None)?;
        drop(file);
        let mut data = std::fs::read(&path)?;
        data.extend(b"trailing");
        let mut dest = File::create(tmp.path().join("result"))?;
        assert!(
            transfer(
                data.as_slice(),
                &mut dest,
                io::sink(),
                expected,
                BlobEncoding::ZstdChunks
            )
            .is_err()
        );
        data.truncate(data.len() - 8);
        data[35] ^= 0x01;
        assert!(
            transfer(
                data.as_slice(),
                &mut dest,
                io::sink(),
                expected,
                BlobEncoding::ZstdChunks
            )
            .is_err()
        );
        Ok(())
    }
}
