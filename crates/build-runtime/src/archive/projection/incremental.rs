//! Rustc uses a random seven-character base36 invocation suffix for CGU
//! temporary files during incremental compilation. When publishing an rlib,
//! normalize those names and their structured rmeta-link references together.
//! Equal-length edits retain every archive member and symbol-table offset.
use super::{ProjectionLayout, ProjectionReader, Segment};
use anyhow::{Context, Result, ensure};
use object::{
    Object, ObjectKind, ObjectSection,
    archive::Header,
    read::{
        Bytes, ReadCache, ReadRef,
        archive::{ArchiveFile, ArchiveKind, ArchiveMember},
    },
};
use std::{
    collections::{BTreeMap, BTreeSet},
    io::{Read, Seek},
    sync::Arc,
};

const NONCE_LEN: usize = 7;
const CANONICAL_NONCE: &[u8; NONCE_LEN] = b"0000000";

fn names_table<'a, R: ReadRef<'a>>(data: R) -> Option<(u64, &'a [u8])> {
    let mut offset = 8;
    let mut header = data.read::<Header>(&mut offset).ok()?;
    if matches!(header.name.trim_ascii_end(), b"/" | b"/SYM64/") {
        let size: u64 = std::str::from_utf8(header.size.trim_ascii())
            .ok()?
            .parse()
            .ok()?;
        offset = offset.checked_add(size)?.checked_next_multiple_of(2)?;
        header = data.read::<Header>(&mut offset).ok()?;
    }
    if header.name.trim_ascii_end() != b"//" {
        return None;
    }
    let size: u64 = std::str::from_utf8(header.size.trim_ascii())
        .ok()?
        .parse()
        .ok()?;
    Some((offset, data.read_bytes_at(offset, size).ok()?))
}

fn name_offset(member: &ArchiveMember<'_>, names: &[u8]) -> Option<usize> {
    let offset: usize =
        std::str::from_utf8(member.header()?.name.trim_ascii_end().strip_prefix(b"/")?)
            .ok()?
            .parse()
            .ok()?;
    let suffix = names.get(offset..)?.strip_prefix(member.name())?;
    suffix.starts_with(b"/\n").then_some(offset)
}

fn rust_string<'a>(input: &mut Bytes<'a>) -> Option<&'a [u8]> {
    let length = usize::try_from(input.read_uleb128().ok()?).ok()?;
    let value = input.read_bytes(length).ok()?.0;
    std::str::from_utf8(value).ok()?;
    (*input.read::<u8>().ok()? == 0xc1).then_some(value)
}

type RustObjectNames<'a> = (Vec<(usize, &'a [u8])>, BTreeSet<&'a [u8]>);

fn link_names(section: &[u8]) -> Option<RustObjectNames<'_>> {
    // rustc_codegen_ssa::back::rmeta_link::RmetaLink encodes
    // Vec<String>, Vec<Option<String>>, then the opaque-file trailer.
    let bytes = section.strip_suffix(b"rust-end-file")?;
    let mut input = Bytes(bytes);
    let count = usize::try_from(input.read_uleb128().ok()?).ok()?;
    if count > input.len() {
        return None;
    }
    let mut objects = Vec::new();
    for _ in 0..count {
        let name = rust_string(&mut input)?;
        let offset = bytes
            .len()
            .checked_sub(input.len())?
            .checked_sub(name.len() + 1)?;
        objects.push((offset, name));
    }
    let count = usize::try_from(input.read_uleb128().ok()?).ok()?;
    if count > input.len() {
        return None;
    }
    let mut native = BTreeSet::new();
    for _ in 0..count {
        match *input.read::<u8>().ok()? {
            0 => (),
            1 => {
                native.insert(rust_string(&mut input)?);
            }
            _ => return None,
        }
    }
    input.is_empty().then_some((objects, native))
}

fn nonce_offset(name: &[u8]) -> Option<usize> {
    let stem = name.strip_suffix(b".rcgu.o")?;
    let start = stem.len().checked_sub(NONCE_LEN)?;
    if *stem.get(start.checked_sub(1)?)? != b'.' {
        return None;
    }
    let nonce = stem.get(start..)?;
    if !nonce
        .iter()
        .all(|byte| byte.is_ascii_digit() || byte.is_ascii_lowercase())
    {
        return None;
    }
    u32::from_str_radix(std::str::from_utf8(nonce).ok()?, 36).ok()?;
    Some(start)
}

fn metadata_range<'a, R: ReadRef<'a>>(
    member: &ArchiveMember<'a>,
    data: R,
) -> Option<(u64, &'a [u8])> {
    let wrapper = member.data(data).ok()?;
    let file = object::File::parse(wrapper).ok()?;
    if file.format() != object::BinaryFormat::Elf || file.kind() != ObjectKind::Relocatable {
        return None;
    }
    let mut sections = file
        .sections()
        .filter(|section| section.name_bytes().ok() == Some(b".rmeta-link"));
    let section = sections.next()?;
    if sections.next().is_some() {
        return None;
    }
    let (offset, length) = section.file_range()?;
    let start = usize::try_from(offset).ok()?;
    let end = start.checked_add(usize::try_from(length).ok()?)?;
    let bytes = wrapper.get(start..end)?;
    if bytes != section.data().ok()? {
        return None;
    }
    Some((member.file_range().0.checked_add(offset)?, bytes))
}

fn patches<'a, R: ReadRef<'a>>(data: R) -> Option<BTreeSet<u64>> {
    let archive = ArchiveFile::parse(data).ok()?;
    if archive.is_thin() || !matches!(archive.kind(), ArchiveKind::Gnu | ArchiveKind::Gnu64) {
        return None;
    }
    let mut members = BTreeMap::new();
    for member in archive.members() {
        let member = member.ok()?;
        members
            .entry(member.name())
            .and_modify(|previous| *previous = None)
            .or_insert(Some(member));
    }
    members.get(b"lib.rmeta".as_slice())?.as_ref()?;
    let link = members.get(b"lib.rmeta-link".as_slice())?.as_ref()?;
    let (link_offset, section) = metadata_range(link, data)?;
    let (objects, native) = link_names(section)?;
    let (table_offset, names) = names_table(data)?;
    let mut result = BTreeSet::new();
    let mut seen_names = BTreeSet::new();
    let mut nonce = None;
    for (offset, name) in objects {
        let member = members.get(name)?.as_ref()?;
        if !seen_names.insert(name) || native.contains(name) {
            return None;
        }
        let Some(start) = nonce_offset(name) else {
            continue;
        };
        let suffix = name.get(start..start.checked_add(NONCE_LEN)?)?;
        if nonce.is_some_and(|previous| previous != suffix) {
            return None;
        }
        nonce = Some(suffix);
        let mut canonical = name.to_vec();
        canonical[start..start + NONCE_LEN].copy_from_slice(CANONICAL_NONCE);
        if canonical != name && members.contains_key(canonical.as_slice()) {
            return None;
        }
        let position = name_offset(member, names)?.checked_add(start)?;
        result.insert(table_offset.checked_add(u64::try_from(position).ok()?)?);
        result.insert(link_offset.checked_add(u64::try_from(offset.checked_add(start)?).ok()?)?);
    }
    Some(result)
}

pub fn normalized_reader<R: Read + Seek>(
    mut source: R,
    length: u64,
) -> Result<ProjectionReader<R>> {
    // The parser only reads archive headers, the GNU name table, and the
    // link metadata wrapper. Stream object data without loading it in RAM.
    let offsets = {
        let cache = ReadCache::new(&mut source);
        patches(&cache).unwrap_or_default()
    };
    let mut segments = Vec::new();
    let mut position = 0;
    for offset in offsets {
        ensure!(offset >= position, "overlapping Rust archive name edits");
        if offset != position {
            segments.push(Segment::Original {
                offset: position,
                length: offset - position,
            });
        }
        segments.push(Segment::Bytes(CANONICAL_NONCE.to_vec()));
        position = offset
            .checked_add(NONCE_LEN as u64)
            .context("archive name offset overflow")?;
    }
    ensure!(position <= length, "Rust archive name edit outside result");
    if position < length {
        segments.push(Segment::Original {
            offset: position,
            length: length - position,
        });
    }
    ProjectionReader::new(
        source,
        Arc::new(ProjectionLayout::new(length, length, segments)?),
    )
}
