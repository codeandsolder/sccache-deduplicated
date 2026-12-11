//! Shared GNU archive parsing and deterministic serialization.

use anyhow::{Context, Result};
use object::read::{
    ReadRef,
    archive::{ArchiveFile, ArchiveMember},
};
use std::{borrow::Cow, io::Write};

mod projection;
#[cfg(all(target_os = "linux", feature = "store"))]
pub(crate) use projection::Segment;
#[cfg(all(target_os = "linux", feature = "store"))]
pub(crate) use projection::normalized_reader;
#[cfg(all(test, unix, feature = "store"))]
pub(crate) use projection::tests::small_test_archive;
pub use projection::{ArchiveProjection, ProjectionReader};

struct GnuArchive<'a, D> {
    members: Vec<(&'a [u8], D)>,
    symbols: Option<Vec<(&'a [u8], usize)>>,
}

/// Rebuild a GNU archive, resolving thin member contents through the caller.
/// # Errors
/// Returns an error for malformed indexes, missing thin members or overflow.
pub fn canonical_gnu_archive(
    data: &[u8],
    mut thin_member: impl FnMut(&[u8]) -> Result<Vec<u8>>,
) -> Result<Option<Vec<u8>>> {
    let base = data.as_ptr().addr();
    parse_gnu_archive(data, |member| {
        let header = member
            .header()
            .context("GNU archive member has no standard header")?;
        let offset = std::ptr::from_ref(header)
            .addr()
            .checked_sub(base)
            .context("archive header outside data")?;
        let content = if member.is_thin() {
            Cow::Owned(thin_member(member.name())?)
        } else {
            Cow::Borrowed(member.data(data)?)
        };
        Ok((u64::try_from(offset)?, content))
    })?
    .map(|archive| write_gnu_archive(&archive.members, archive.symbols.as_deref()))
    .transpose()
}

fn parse_gnu_archive<'a, R: ReadRef<'a>, D>(
    data: R,
    mut identify: impl FnMut(&ArchiveMember<'a>) -> Result<(u64, D)>,
) -> Result<Option<GnuArchive<'a, D>>> {
    use object::read::archive::ArchiveKind;
    let Ok(archive) = ArchiveFile::parse(data) else {
        return Ok(None);
    };
    if !archive.is_thin() && !matches!(archive.kind(), ArchiveKind::Gnu | ArchiveKind::Gnu64) {
        return Ok(None);
    }
    let mut members = Vec::new();
    let mut ordinals = std::collections::HashMap::new();
    for (ordinal, member) in archive.members().enumerate() {
        let member = member?;
        let (offset, content) = identify(&member)?;
        anyhow::ensure!(
            ordinals.insert(offset, ordinal).is_none(),
            "duplicate archive member offset"
        );
        members.push((member.name(), content));
    }
    let symbols = archive
        .symbols()?
        .map(|symbols| {
            symbols
                .map(|symbol| {
                    let symbol = symbol?;
                    let ordinal = *ordinals
                        .get(&symbol.offset().0)
                        .context("archive symbol references missing member")?;
                    Ok((symbol.name(), ordinal))
                })
                .collect::<Result<Vec<_>>>()
        })
        .transpose()?;
    Ok(Some(GnuArchive { members, symbols }))
}

/// Serialize an ordered member list and optional symbol-to-ordinal index.
/// # Errors
/// Returns an error for unrepresentable archive layout or invalid ordinals.
pub fn write_gnu_archive(
    members: &[GnuMember<'_>],
    symbols: Option<&[(&[u8], usize)]>,
) -> Result<Vec<u8>> {
    let mut output = Vec::new();
    serialize_gnu_archive(
        &mut output,
        members,
        symbols,
        |bytes| Ok(bytes.len()),
        |output, bytes| Ok(output.write_all(bytes)?),
        |output, symbols, _| write_symbol_names(output, symbols),
    )?;
    Ok(output)
}

/// Ordered GNU archive member name and content.
///
/// Canonical serialization preserves member/symbol order and recomputes
/// index offsets using the smallest valid index word width.
pub type GnuMember<'a> = (&'a [u8], Cow<'a, [u8]>);

fn serialize_gnu_archive<D, W: Write>(
    output: &mut W,
    members: &[(&[u8], D)],
    symbols: Option<&[(&[u8], usize)]>,
    size: impl Fn(&D) -> Result<usize>,
    mut emit: impl FnMut(&mut W, &D) -> Result<()>,
    emit_symbol_names: impl FnOnce(&mut W, &[(&[u8], usize)], usize) -> Result<()>,
) -> Result<()> {
    let (headers, names) = gnu_member_headers(members)?;
    let symbol_name_bytes =
        symbols
            .unwrap_or_default()
            .iter()
            .try_fold(0usize, |size, (name, _)| {
                size.checked_add(name.len())
                    .and_then(|size| size.checked_add(1))
                    .context("archive index too large")
            })?;
    let index_size = |word: usize, count: usize| -> Result<usize> {
        word.checked_mul(count.checked_add(1).context("archive index too large")?)
            .and_then(|offsets| offsets.checked_add(symbol_name_bytes))
            .context("archive index too large")
    };
    let offsets_for = |word: usize| -> Result<Vec<usize>> {
        let mut offset = 8usize;
        if let Some(symbols) = symbols {
            offset = offset
                .checked_add(gnu_record_size(index_size(word, symbols.len())?)?)
                .context("archive too large")?;
        }
        if symbols.is_none() || !names.is_empty() {
            offset = offset
                .checked_add(gnu_record_size(names.len())?)
                .context("archive too large")?;
        }
        let mut offsets = Vec::with_capacity(members.len());
        for (_, bytes) in members {
            offsets.push(offset);
            offset = offset
                .checked_add(gnu_record_size(size(bytes)?)?)
                .context("archive too large")?;
        }
        Ok(offsets)
    };
    let mut word = 4usize;
    let mut offsets = offsets_for(word)?;
    if offsets.iter().any(|offset| u32::try_from(*offset).is_err())
        || symbols.is_some_and(|symbols| u32::try_from(symbols.len()).is_err())
    {
        word = 8;
        offsets = offsets_for(word)?;
    }
    output.write_all(&object::archive::MAGIC)?;
    if let Some(symbols) = symbols {
        let length = index_size(word, symbols.len())?;
        write_gnu_header(
            output,
            if word == 4 { b"/" } else { b"/SYM64/" },
            length,
            true,
        )?;
        let append_word = |output: &mut W, value: usize| -> Result<()> {
            if word == 4 {
                output.write_all(&u32::try_from(value)?.to_be_bytes())?;
            } else {
                output.write_all(&u64::try_from(value)?.to_be_bytes())?;
            }
            Ok(())
        };
        append_word(output, symbols.len())?;
        for (_, ordinal) in symbols {
            append_word(
                output,
                *offsets
                    .get(*ordinal)
                    .context("archive symbol ordinal out of range")?,
            )?;
        }
        emit_symbol_names(output, symbols, symbol_name_bytes)?;
        write_gnu_padding(output, length)?;
    }
    if symbols.is_none() || !names.is_empty() {
        append_gnu_record(output, b"//", &names, true)?;
    }
    for ((_, bytes), header) in members.iter().zip(headers) {
        let length = size(bytes)?;
        write_gnu_header(output, &header, length, false)?;
        emit(output, bytes)?;
        write_gnu_padding(output, length)?;
    }
    Ok(())
}

fn write_symbol_names(output: &mut impl Write, symbols: &[(&[u8], usize)]) -> Result<()> {
    for (name, _) in symbols {
        output.write_all(name)?;
        output.write_all(&[0])?;
    }
    Ok(())
}

fn gnu_member_headers<D>(members: &[(&[u8], D)]) -> Result<(Vec<Vec<u8>>, Vec<u8>)> {
    let mut names = Vec::new();
    let mut name_offsets = std::collections::HashMap::new();
    let mut headers = Vec::new();
    for (name, _) in members {
        if !name.is_empty()
            && name.len() < 16
            && !name.contains(&b'/')
            && !name.contains(&b'\n')
            && !name.starts_with(b"#1/")
        {
            let mut short = name.to_vec();
            short.push(b'/');
            headers.push(short);
        } else {
            anyhow::ensure!(
                !name.windows(2).any(|pair| pair == b"/\n"),
                "unrepresentable GNU archive member name"
            );
            let offset = *name_offsets.entry(*name).or_insert_with(|| {
                let offset = names.len();
                names.extend_from_slice(name);
                names.extend_from_slice(b"/\n");
                offset
            });
            headers.push(format!("/{offset}").into_bytes());
        }
    }
    Ok((headers, names))
}

fn gnu_record_size(size: usize) -> Result<usize> {
    60usize
        .checked_add(size)
        .and_then(|size| size.checked_add(size % 2))
        .context("archive member too large")
}

fn append_gnu_record(
    output: &mut impl Write,
    name: &[u8],
    bytes: &[u8],
    special: bool,
) -> Result<()> {
    write_gnu_header(output, name, bytes.len(), special)?;
    output.write_all(bytes)?;
    write_gnu_padding(output, bytes.len())
}

fn write_gnu_header(
    output: &mut impl Write,
    name: &[u8],
    length: usize,
    special: bool,
) -> Result<()> {
    anyhow::ensure!(
        name.len() <= 16 && u64::try_from(length)? <= 9_999_999_999u64,
        "archive member exceeds GNU header limits"
    );
    output.write_all(name)?;
    output.write_all(&[b' '; 16][..16 - name.len()])?;
    writeln!(
        output,
        "{:<12}{:<6}{:<6}{:<8}{length:<10}`",
        0,
        0,
        0,
        if special { "0" } else { "644" }
    )?;
    Ok(())
}

fn write_gnu_padding(output: &mut impl Write, length: usize) -> Result<()> {
    if length % 2 != 0 {
        output.write_all(b"\n")?;
    }
    Ok(())
}
