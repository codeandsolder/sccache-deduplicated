//! Seekable view over an immutable source and synthesized archive records.
use super::Segment;
use anyhow::{Context, Result, ensure};
use std::{
    io::{self, Read, Seek, SeekFrom},
    sync::Arc,
};

/// A projected archive can be served directly from retained source ranges.
/// No byte outside a declared segment is read from the original.
pub struct ProjectionReader<R> {
    source: R,
    segments: Arc<Vec<Segment>>,
    ends: Vec<u64>,
    length: u64,
    position: u64,
}

impl<R: Read + Seek> ProjectionReader<R> {
    pub(super) fn new(
        mut source: R,
        original: u64,
        length: u64,
        segments: Arc<Vec<Segment>>,
    ) -> Result<Self> {
        ensure!(
            source.seek(SeekFrom::End(0))? == original,
            "archive projection source length mismatch"
        );
        let mut ends = Vec::with_capacity(segments.len());
        let mut end = 0u64;
        for segment in segments.iter() {
            let size = match segment {
                Segment::Bytes(bytes) => u64::try_from(bytes.len())?,
                Segment::Original { offset, length } => {
                    ensure!(
                        offset
                            .checked_add(*length)
                            .is_some_and(|end| end <= original),
                        "archive projection range outside declared content"
                    );
                    *length
                }
            };
            end = end
                .checked_add(size)
                .context("archive projection size overflow")?;
            ensure!(end <= length, "archive projection exceeds declared size");
            ends.push(end);
        }
        ensure!(end == length, "archive projection length mismatch");
        Ok(Self {
            source,
            segments,
            ends,
            length,
            position: 0,
        })
    }
}

impl<R: Read + Seek> Read for ProjectionReader<R> {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        if output.is_empty() || self.position >= self.length {
            return Ok(0);
        }
        let index = self.ends.partition_point(|end| *end <= self.position);
        let start = if index == 0 { 0 } else { self.ends[index - 1] };
        let relative = self.position - start;
        let length = usize::try_from(
            (self.ends[index] - self.position)
                .min(u64::try_from(output.len()).map_err(io::Error::other)?),
        )
        .map_err(io::Error::other)?;
        match &self.segments[index] {
            Segment::Bytes(bytes) => {
                let offset = usize::try_from(relative).map_err(io::Error::other)?;
                output[..length].copy_from_slice(&bytes[offset..offset + length]);
            }
            Segment::Original { offset, .. } => {
                self.source.seek(SeekFrom::Start(offset + relative))?;
                self.source.read_exact(&mut output[..length])?;
            }
        }
        self.position += u64::try_from(length).map_err(io::Error::other)?;
        Ok(length)
    }
}

impl<R: Read + Seek> Seek for ProjectionReader<R> {
    fn seek(&mut self, from: SeekFrom) -> io::Result<u64> {
        let position = match from {
            SeekFrom::Start(offset) => i128::from(offset),
            SeekFrom::End(offset) => i128::from(self.length) + i128::from(offset),
            SeekFrom::Current(offset) => i128::from(self.position) + i128::from(offset),
        };
        self.position = u64::try_from(position).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid archive projection offset",
            )
        })?;
        Ok(self.position)
    }
}
