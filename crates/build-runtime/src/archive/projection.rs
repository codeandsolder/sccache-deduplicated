//! Link-facing projection of an immutable Rust library archive.
//!
//! Keep original object members as ranges; only archive headers/index and the
//! excluded metadata wrapper need synthesized bytes. The exact frontend blob
//! remains the authority for Rust metadata and is never modified.

use super::{parse_gnu_archive, serialize_gnu_archive, write_symbol_names};
use crate::{BlobRef, ContentId};
use anyhow::{Context, Result, ensure};
use object::read::{ReadCache, ReadRef, archive::ArchiveMember};
use serde::{Deserialize, Serialize};
use std::{
    io::{self, Read, Seek, SeekFrom, Write},
    sync::Arc,
};

mod elf;
#[cfg(all(target_os = "linux", feature = "store"))]
mod incremental;
#[cfg(all(target_os = "linux", feature = "store"))]
pub(crate) use incremental::normalized_reader;
mod reader;
pub use reader::ProjectionReader;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
enum Segment {
    Original { offset: u64, length: u64 },
    Bytes(Vec<u8>),
}

/// Derived bytes and identity of a link archive. The version is part of the
/// derivation contract, not part of the projected file's content digest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArchiveProjection {
    version: u8,
    original: BlobRef,
    projected: BlobRef,
    segments: Arc<Vec<Segment>>,
}

impl ArchiveProjection {
    /// Derive the projection from exact producer bytes. Unsupported archive
    /// formats or metadata wrappers retain their original representation.
    /// # Errors
    /// Returns an error for inconsistent source identity or malformed archive indexes.
    pub fn derive(original: BlobRef, data: &[u8]) -> Result<Option<Self>> {
        let projection = Self::derive_verified(original, &mut io::Cursor::new(data))?;
        if projection.is_some() {
            ensure!(
                original.id == ContentId::of(data),
                "archive projection source identity mismatch"
            );
        }
        Ok(projection)
    }

    /// Derive from an already authenticated, immutable producer or owner blob.
    /// Archive parsing reads only member headers, names, index and the metadata
    /// wrapper. The projected digest then streams retained object ranges; no
    /// archive-sized allocation or second complete archive is required.
    /// # Errors
    /// Returns an error for inconsistent length, malformed indexes or I/O.
    pub fn derive_verified(
        original: BlobRef,
        source: &mut (impl Read + Seek),
    ) -> Result<Option<Self>> {
        ensure!(
            source.seek(SeekFrom::End(0))? == original.size,
            "archive projection source length mismatch"
        );
        if original.size < 8 {
            return Ok(None);
        }
        let Some(recipe) = projection_recipe(source)? else {
            return Ok(None);
        };
        let mut output = io::sink();
        let mut sink = VerifiedWriter {
            output: &mut output,
            digest: blake3::Hasher::new(),
            remaining: recipe.size,
        };
        let segments = Arc::new(recipe.segments);
        let mut reader =
            ProjectionReader::new(source, original.size, recipe.size, Arc::clone(&segments))?;
        io::copy(&mut reader, &mut sink)?;
        ensure!(sink.remaining == 0, "archive projection length mismatch");
        Ok(Some(Self {
            version: 1,
            original,
            projected: BlobRef {
                id: ContentId(*sink.digest.finalize().as_bytes()),
                size: recipe.size,
            },
            segments,
        }))
    }

    /// The immutable original archive whose ranges the recipe references.
    #[must_use = "the recipe is bound to this exact original blob"]
    pub const fn original(&self) -> BlobRef {
        self.original
    }

    /// Digest and length of the actual reconstructed linker input.
    #[must_use = "the projected identity describes actual reconstructed bytes"]
    pub const fn projected(&self) -> BlobRef {
        self.projected
    }

    // Account allocated capacities, not the much smaller serialized recipe.
    #[cfg(all(unix, feature = "store"))]
    pub(crate) fn retained_bytes(&self) -> Result<usize> {
        let header = self
            .segments
            .capacity()
            .checked_mul(std::mem::size_of::<Segment>())
            .and_then(|bytes| bytes.checked_add(std::mem::size_of::<Self>() + 512))
            .context("archive projection metadata overflow")?;
        self.segments.iter().try_fold(header, |bytes, segment| {
            let allocation = match segment {
                Segment::Bytes(bytes) => bytes.capacity(),
                Segment::Original { .. } => 0,
            };
            bytes
                .checked_add(allocation)
                .context("archive projection metadata overflow")
        })
    }

    /// Open a seekable projected archive backed by an authenticated original
    /// CAS blob and a trusted derivation receipt. No new resident archive is
    /// created. The normal CAS transfer/ingestion path verifies the advertised
    /// projected digest; arbitrary partial reads alone do not authenticate it.
    /// # Errors
    /// Returns an error for an incompatible receipt, source or range layout.
    pub fn reader<R: Read + Seek>(
        &self,
        original: BlobRef,
        source: R,
    ) -> Result<ProjectionReader<R>> {
        ensure!(self.version == 1, "unsupported archive projection version");
        ensure!(
            original == self.original,
            "archive projection original reference mismatch"
        );
        ProjectionReader::new(
            source,
            self.original.size,
            self.projected.size,
            Arc::clone(&self.segments),
        )
    }

    /// Reconstruct and verify the projected bytes into a private staging sink.
    /// The caller must supply an authenticated original and trusted receipt and
    /// publish only on success. Skipped metadata is not read.
    /// # Errors
    /// Returns an error for unsupported recipes, invalid ranges, or a digest/length mismatch.
    pub fn materialize(
        &self,
        original: BlobRef,
        source: &mut (impl Read + Seek),
        output: &mut impl Write,
    ) -> Result<()> {
        let mut reader = self.reader(original, source)?;
        let mut sink = VerifiedWriter {
            output,
            digest: blake3::Hasher::new(),
            remaining: self.projected.size,
        };
        io::copy(&mut reader, &mut sink)?;
        ensure!(
            sink.remaining == 0
                && ContentId(*sink.digest.finalize().as_bytes()) == self.projected.id,
            "archive projection content mismatch"
        );
        Ok(())
    }
}

// GNU headers precede member contents. The declared member size also counts
// any BSD-style inline name; support mixed extended names without pointer
// arithmetic or reading object payloads. Thin archives are rejected earlier.
fn member_range(member: &ArchiveMember<'_>) -> Result<(u64, Segment)> {
    let header = member
        .header()
        .context("GNU archive member has no standard header")?;
    let (offset, length) = member.file_range();
    let declared: u64 = std::str::from_utf8(&header.size)?.trim_ascii().parse()?;
    let prefix = declared
        .checked_sub(length)
        .context("invalid archive member length")?;
    let start = offset
        .checked_sub(prefix)
        .and_then(|offset| offset.checked_sub(60))
        .context("invalid archive member offset")?;
    Ok((start, Segment::Original { offset, length }))
}

/// GNU stores the symbol-name stream in the first special archive member,
/// after the count and member-offset words. Reuse its exact bytes when
/// canonical serialization emits that same ordered stream. Ignore original
/// trailing padding; the serializer owns the new index width and padding.
fn original_symbol_names<'a, R: ReadRef<'a>>(
    data: R,
    symbols: &[(&[u8], usize)],
    name_bytes: usize,
) -> Option<Segment> {
    let mut offset = 8;
    let header = data.read::<object::archive::Header>(&mut offset).ok()?;
    let word = match header.name.trim_ascii() {
        b"/" => 4_usize,
        b"/SYM64/" => 8,
        _ => return None,
    };
    let length: u64 = std::str::from_utf8(&header.size)
        .ok()?
        .trim_ascii()
        .parse()
        .ok()?;
    let offsets = word.checked_mul(symbols.len().checked_add(1)?)?;
    // Use the entire table slice already cached by the archive parser, not
    // a second overlapping read of a potentially multi-megabyte string table.
    let index = data.read_bytes_at(offset, length).ok()?;
    let names = index.get(offsets..offsets.checked_add(name_bytes)?)?;
    let mut remaining = names;
    for (name, _) in symbols {
        remaining = remaining.strip_prefix(*name)?.strip_prefix(&[0])?;
    }
    if !remaining.is_empty() {
        return None;
    }
    Some(Segment::Original {
        offset: offset.checked_add(u64::try_from(offsets).ok()?)?,
        length: u64::try_from(name_bytes).ok()?,
    })
}

fn projection_recipe(source: &mut (impl Read + Seek)) -> Result<Option<RecipeWriter>> {
    let cache = ReadCache::new(source);
    if (&cache)
        .read_bytes_at(0, 8)
        .map_err(|()| anyhow::anyhow!("read archive magic"))?
        != object::archive::MAGIC
    {
        return Ok(None);
    }
    let Some(mut archive) = parse_gnu_archive(&cache, member_range)? else {
        return Ok(None);
    };
    let mut candidates = archive
        .members
        .iter_mut()
        .enumerate()
        .filter(|(_, (name, _))| *name == b"lib.rmeta");
    let Some((ordinal, (_, segment))) = candidates.next() else {
        return Ok(None);
    };
    if candidates.next().is_some()
        || archive
            .symbols
            .as_ref()
            .is_some_and(|symbols| symbols.iter().any(|(_, target)| *target == ordinal))
    {
        return Ok(None);
    }
    let Segment::Original { offset, length } = *segment else {
        anyhow::bail!("expected original archive range")
    };
    let wrapper = (&cache)
        .read_bytes_at(offset, length)
        .map_err(|()| anyhow::anyhow!("read metadata wrapper"))?;
    let Some(wrapper) = elf::project(wrapper) else {
        return Ok(None);
    };
    *segment = Segment::Bytes(wrapper);
    let mut recipe = RecipeWriter::default();
    serialize_gnu_archive(
        &mut recipe,
        &archive.members,
        archive.symbols.as_deref(),
        Segment::len,
        RecipeWriter::append_member,
        |output, symbols, name_bytes| {
            if name_bytes == 0 {
                return Ok(());
            }
            if let Some(range) = original_symbol_names(&cache, symbols, name_bytes) {
                output.append_member(&range)
            } else {
                write_symbol_names(output, symbols)
            }
        },
    )?;
    Ok(Some(recipe))
}

impl Segment {
    fn len(&self) -> Result<usize> {
        Ok(match self {
            Self::Original { length, .. } => usize::try_from(*length)?,
            Self::Bytes(bytes) => bytes.len(),
        })
    }
}

#[derive(Default)]
struct RecipeWriter {
    size: u64,
    segments: Vec<Segment>,
}

impl RecipeWriter {
    fn extend_size(&mut self, length: u64) -> io::Result<()> {
        self.size = self
            .size
            .checked_add(length)
            .ok_or_else(|| io::Error::other("archive projection size overflow"))?;
        Ok(())
    }
    fn append_member(&mut self, segment: &Segment) -> Result<()> {
        match segment {
            Segment::Bytes(bytes) => self.write_all(bytes)?,
            Segment::Original { offset, length } => {
                self.extend_size(*length)?;
                self.segments.push(Segment::Original {
                    offset: *offset,
                    length: *length,
                });
            }
        }
        Ok(())
    }
}

impl Write for RecipeWriter {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        if data.is_empty() {
            return Ok(0);
        }
        self.extend_size(u64::try_from(data.len()).map_err(io::Error::other)?)?;
        if let Some(Segment::Bytes(bytes)) = self.segments.last_mut() {
            bytes.extend_from_slice(data);
        } else {
            self.segments.push(Segment::Bytes(data.to_vec()));
        }
        Ok(data.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

struct VerifiedWriter<'a, W> {
    output: &'a mut W,
    digest: blake3::Hasher,
    remaining: u64,
}

impl<W: Write> Write for VerifiedWriter<'_, W> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let length = u64::try_from(bytes.len()).map_err(io::Error::other)?;
        if length > self.remaining {
            return Err(io::Error::other("archive projection exceeds declared size"));
        }
        let count = self.output.write(bytes)?;
        self.digest.update(&bytes[..count]);
        self.remaining -= u64::try_from(count).map_err(io::Error::other)?;
        Ok(count)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.output.flush()
    }
}

#[cfg(test)]
pub(super) mod tests;
