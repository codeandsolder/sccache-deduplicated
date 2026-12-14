//! Incremental physical CAS ingestion. The caller owns I/O scheduling; this
//! state machine never waits for input and buffers at most one codec frame.

use super::{
    BlobDestinationError, BlobEncoding, BlobRef, CHUNK, ChunkWidths, FrameDecoder, FrameEncoder,
    Result, Write, invalid_blob_data, parse_widths, transport_header, validate_transport_header,
};
use crate::blob_digest::BlobDigest;
use anyhow::{Context, ensure};

#[derive(Clone, Copy)]
enum InputState {
    Raw,
    Header,
    Widths,
    Frame(ChunkWidths),
    Complete,
}

pub struct BlobIngest {
    expected: BlobRef,
    target: BlobEncoding,
    state: InputState,
    pending: Vec<u8>,
    decoder: FrameDecoder,
    encoder: FrameEncoder,
    digest: Option<BlobDigest>,
    seen: u64,
}

impl BlobIngest {
    pub(crate) fn new(
        file: &mut impl Write,
        expected: BlobRef,
        source: BlobEncoding,
        target: BlobEncoding,
    ) -> Result<Self> {
        Self::with_digest(
            file,
            expected,
            source,
            target,
            Some(BlobDigest::new(Some(expected.size))),
        )
    }

    // Only the local immutable CAS reader uses this path. Physical framing
    // and exact logical length remain mandatory; no redundant payload hash.
    #[cfg(all(unix, feature = "store"))]
    pub fn trusted_copy(
        file: &mut impl Write,
        expected: BlobRef,
        source: BlobEncoding,
    ) -> Result<Self> {
        Self::with_digest(file, expected, source, source, None)
    }

    fn with_digest(
        file: &mut impl Write,
        expected: BlobRef,
        source: BlobEncoding,
        target: BlobEncoding,
        digest: Option<BlobDigest>,
    ) -> Result<Self> {
        if source == BlobEncoding::Raw && target == BlobEncoding::ZstdChunks {
            // The negotiated size fixes the header before the first frame.
            file.write_all(&transport_header(expected.size)?)
                .context(BlobDestinationError)?;
        }
        Ok(Self {
            expected,
            target,
            state: match source {
                BlobEncoding::Raw => InputState::Raw,
                BlobEncoding::ZstdChunks => InputState::Header,
            },
            pending: Vec::new(),
            decoder: FrameDecoder::default(),
            encoder: FrameEncoder::default(),
            digest,
            seen: 0,
        })
    }

    pub(crate) fn requires_codec_pool(&self) -> bool {
        !matches!(self.state, InputState::Raw) || self.target == BlobEncoding::ZstdChunks
    }

    pub(crate) fn feed(
        &mut self,
        file: &mut impl Write,
        mut input: &[u8],
        plaintext: &mut impl Write,
    ) -> Result<()> {
        if matches!(self.state, InputState::Raw) {
            return self.feed_raw(file, input, plaintext);
        }
        while !input.is_empty() {
            let need = match self.state {
                InputState::Header => 32,
                InputState::Widths => 8,
                InputState::Frame(widths) => widths.stored,
                InputState::Complete => {
                    return Err(invalid_blob_data("trailing native CAS content").into());
                }
                InputState::Raw => unreachable!("raw ingestion handled separately"),
            };
            if self.pending.is_empty() && input.len() >= need {
                let (part, remaining) = input.split_at(need);
                self.finish_part(part, file, plaintext)?;
                input = remaining;
            } else {
                let count = input.len().min(need - self.pending.len());
                self.pending.extend_from_slice(&input[..count]);
                input = &input[count..];
                if self.pending.len() == need {
                    // Reuse the allocation only for parts split across reads.
                    let mut part = std::mem::take(&mut self.pending);
                    self.finish_part(&part, file, plaintext)?;
                    part.clear();
                    self.pending = part;
                }
            }
        }
        Ok(())
    }

    fn feed_raw(
        &mut self,
        file: &mut impl Write,
        mut bytes: &[u8],
        plaintext: &mut impl Write,
    ) -> Result<()> {
        Self::account(self.expected, &mut self.seen, &mut self.digest, bytes)?;
        plaintext.write_all(bytes).context(BlobDestinationError)?;
        if self.target == BlobEncoding::Raw {
            file.write_all(bytes).context(BlobDestinationError)?;
            return Ok(());
        }
        while !bytes.is_empty() {
            if self.pending.is_empty() && bytes.len() >= CHUNK {
                self.encoder.write(file, &bytes[..CHUNK])?;
                bytes = &bytes[CHUNK..];
            } else {
                let count = bytes.len().min(CHUNK - self.pending.len());
                self.pending.extend_from_slice(&bytes[..count]);
                bytes = &bytes[count..];
                if self.pending.len() == CHUNK {
                    self.flush_raw_chunk(file)?;
                }
            }
        }
        Ok(())
    }

    fn flush_raw_chunk(&mut self, file: &mut impl Write) -> Result<()> {
        if !self.pending.is_empty() {
            self.encoder.write(file, &self.pending)?;
            self.pending.clear();
        }
        Ok(())
    }

    fn finish_part(
        &mut self,
        part: &[u8],
        file: &mut impl Write,
        plaintext: &mut impl Write,
    ) -> Result<()> {
        self.state = match self.state {
            InputState::Header => {
                let count = validate_transport_header(part.try_into()?, self.expected)
                    .map_err(invalid_blob_data)?;
                if self.target == BlobEncoding::ZstdChunks {
                    file.write_all(part).context(BlobDestinationError)?;
                }
                if count == 0 {
                    InputState::Complete
                } else {
                    InputState::Widths
                }
            }
            InputState::Widths => {
                let remaining = self
                    .expected
                    .size
                    .checked_sub(self.seen)
                    .context("CAS transfer chunk position overflow")?;
                let widths =
                    parse_widths(part.try_into()?, remaining).map_err(invalid_blob_data)?;
                if self.target == BlobEncoding::ZstdChunks {
                    file.write_all(part).context(BlobDestinationError)?;
                }
                InputState::Frame(widths)
            }
            InputState::Frame(widths) => {
                let bytes = self.decoder.decode(part, widths)?;
                Self::account(self.expected, &mut self.seen, &mut self.digest, bytes)?;
                plaintext.write_all(bytes).context(BlobDestinationError)?;
                match self.target {
                    BlobEncoding::Raw => file.write_all(bytes).context(BlobDestinationError)?,
                    BlobEncoding::ZstdChunks => {
                        file.write_all(part).context(BlobDestinationError)?;
                    }
                }
                if self.seen == self.expected.size {
                    InputState::Complete
                } else {
                    InputState::Widths
                }
            }
            _ => unreachable!("only complete framed input parts are processed"),
        };
        Ok(())
    }

    fn account(
        expected: BlobRef,
        seen: &mut u64,
        digest: &mut Option<BlobDigest>,
        bytes: &[u8],
    ) -> Result<()> {
        let next = if let Some(digest) = digest {
            digest.update(bytes)?;
            digest.size()
        } else {
            let next = seen
                .checked_add(bytes.len() as u64)
                .context("logical blob length overflow")?;
            ensure!(
                next <= expected.size,
                crate::BlobIntegrityError::Length {
                    expected: expected.size,
                    actual: next
                }
            );
            next
        };
        *seen = next;
        Ok(())
    }

    pub(crate) fn finish(mut self, file: &mut impl Write) -> Result<()> {
        ensure!(
            matches!(self.state, InputState::Raw | InputState::Complete),
            std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "truncated native CAS content"
            )
        );
        if let Some(digest) = self.digest {
            self.expected.verify(digest.finish())?;
        } else {
            ensure!(
                self.seen == self.expected.size,
                crate::BlobIntegrityError::Length {
                    expected: self.expected.size,
                    actual: self.seen
                }
            );
        }
        if matches!(self.state, InputState::Raw)
            && self.target == BlobEncoding::ZstdChunks
            && !self.pending.is_empty()
        {
            self.encoder.write(file, &self.pending)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ContentId;
    use std::io::sink;
    use std::{
        fs::File,
        io::{Read, Seek, SeekFrom},
    };

    fn contents(file: &mut File) -> Result<Vec<u8>> {
        file.seek(SeekFrom::Start(0))?;
        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes)?;
        Ok(bytes)
    }

    #[test]
    fn arbitrary_boundaries_preserve_all_physical_encodings() -> Result<()> {
        for size in [0, 1, CHUNK - 1, CHUNK, CHUNK + 1, 3 * CHUNK + 17] {
            let mut raw = vec![0; size];
            blake3::Hasher::new()
                .finalize_xof()
                .fill(&mut raw[..size / 2]);
            let mut encoded = tempfile::tempfile()?;
            let expected = super::super::encode(raw.as_slice(), &mut encoded, None)?;
            let encoded = contents(&mut encoded)?;
            for (source, wire) in [
                (BlobEncoding::Raw, &raw),
                (BlobEncoding::ZstdChunks, &encoded),
            ] {
                for (target, canonical) in [
                    (BlobEncoding::Raw, &raw),
                    (BlobEncoding::ZstdChunks, &encoded),
                ] {
                    let mut staged = tempfile::tempfile()?;
                    let mut ingest = BlobIngest::new(&mut staged, expected, source, target)?;
                    let mut offset = 0;
                    let mut width = 1;
                    while offset < wire.len() {
                        let end = (offset + width).min(wire.len());
                        ingest.feed(&mut staged, &wire[offset..end], &mut sink())?;
                        offset = end;
                        width = (width * 3).min(97_531);
                    }
                    ingest.finish(&mut staged)?;
                    assert_eq!(&contents(&mut staged)?, canonical);
                }
            }
        }
        Ok(())
    }

    #[test]
    fn framed_input_rejects_corruption_truncation_and_trailing_bytes() -> Result<()> {
        let raw = vec![42; CHUNK + 1];
        let mut encoded = tempfile::tempfile()?;
        let expected = super::super::encode(raw.as_slice(), &mut encoded, None)?;
        let encoded = contents(&mut encoded)?;
        for end in [0, 1, 31, 32, 39, encoded.len() - 1] {
            let mut target = tempfile::tempfile()?;
            let mut ingest = BlobIngest::new(
                &mut target,
                expected,
                BlobEncoding::ZstdChunks,
                BlobEncoding::Raw,
            )?;
            ingest.feed(&mut target, &encoded[..end], &mut sink())?;
            assert!(ingest.finish(&mut target).is_err());
        }
        for offset in [0, 16, 24, 28, 32, 36] {
            let mut corrupt = encoded.clone();
            corrupt[offset] ^= 0x80;
            let mut target = tempfile::tempfile()?;
            let mut ingest = BlobIngest::new(
                &mut target,
                expected,
                BlobEncoding::ZstdChunks,
                BlobEncoding::Raw,
            )?;
            let result = ingest
                .feed(&mut target, &corrupt, &mut sink())
                .and_then(|()| ingest.finish(&mut target));
            assert!(result.is_err(), "corruption at offset {offset} accepted");
        }
        let mut target = tempfile::tempfile()?;
        let mut ingest = BlobIngest::new(
            &mut target,
            expected,
            BlobEncoding::ZstdChunks,
            BlobEncoding::Raw,
        )?;
        ingest.feed(&mut target, &encoded, &mut sink())?;
        assert!(ingest.feed(&mut target, &[0], &mut sink()).is_err());
        let mut target = tempfile::tempfile()?;
        let wrong = BlobRef {
            id: ContentId::of(b"wrong"),
            ..expected
        };
        let mut ingest = BlobIngest::new(
            &mut target,
            wrong,
            BlobEncoding::ZstdChunks,
            BlobEncoding::Raw,
        )?;
        ingest.feed(&mut target, &encoded, &mut sink())?;
        assert!(ingest.finish(&mut target).is_err());
        Ok(())
    }
}
