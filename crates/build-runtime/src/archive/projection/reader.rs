//! Seekable view over an immutable source and synthesized archive records.
use super::Segment;
use anyhow::{Context, Result, ensure};
use std::{
    io::{self, Read, Seek, SeekFrom},
    sync::Arc,
};

// The layout is verified when a recipe is built or decoded, not when each
// individual consumer opens a reader. All readers share this immutable index.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct ProjectionLayout {
    pub(super) segments: Vec<Segment>,
    pub(super) ends: Vec<u64>,
    original: u64,
    length: u64,
}

impl ProjectionLayout {
    pub(super) fn new(original: u64, length: u64, segments: Vec<Segment>) -> Result<Self> {
        let mut ends = Vec::with_capacity(segments.len());
        let mut end = 0u64;
        for segment in &segments {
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
            segments,
            ends,
            original,
            length,
        })
    }
}

// Derived offsets are never sent on the wire. Retain the existing serialized
// segment list, so every receiver reconstructs its own verified index.
impl serde::Serialize for ProjectionLayout {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        serde::Serialize::serialize(&self.segments, serializer)
    }
}

/// A seekable view over immutable source ranges and synthesized bytes.
pub struct ProjectionReader<R> {
    source: R,
    layout: Arc<ProjectionLayout>,
    position: u64,
}

impl<R: Read + Seek> ProjectionReader<R> {
    /// Construct a checked byte projection for another structured artifact.
    #[cfg(all(target_os = "linux", feature = "store"))]
    pub(crate) fn from_segments(
        source: R,
        original: u64,
        length: u64,
        segments: Vec<Segment>,
    ) -> Result<Self> {
        Self::new(
            source,
            Arc::new(ProjectionLayout::new(original, length, segments)?),
        )
    }

    pub(super) fn new(mut source: R, layout: Arc<ProjectionLayout>) -> Result<Self> {
        ensure!(
            source.seek(SeekFrom::End(0))? == layout.original,
            "archive projection source length mismatch"
        );
        Ok(Self {
            source,
            layout,
            position: 0,
        })
    }
}

impl<R: Read + Seek> Read for ProjectionReader<R> {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        if output.is_empty() || self.position >= self.layout.length {
            return Ok(0);
        }
        let index = self
            .layout
            .ends
            .partition_point(|end| *end <= self.position);
        let start = if index == 0 {
            0
        } else {
            self.layout.ends[index - 1]
        };
        let relative = self.position - start;
        let length = usize::try_from(
            (self.layout.ends[index] - self.position)
                .min(u64::try_from(output.len()).map_err(io::Error::other)?),
        )
        .map_err(io::Error::other)?;
        match &self.layout.segments[index] {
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
        self.position = crate::physical_io::seek_target(self.position, self.layout.length, from)?;
        Ok(self.position)
    }
}
