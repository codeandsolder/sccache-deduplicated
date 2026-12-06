//! Repack a relocatable ELF metadata wrapper without the excluded payload.
//! Keep section indices, native notes, attributes, flags and symbol tables.
use object::{
    Endian, Endianness, Object, ObjectSymbol, elf,
    read::elf::{ElfFile, ElfFile32, ElfFile64, FileHeader, SectionHeader},
};
use std::{mem::size_of, ops::Range};

pub(super) fn project(bytes: &[u8]) -> Option<Vec<u8>> {
    match object::FileKind::parse(bytes).ok()? {
        object::FileKind::Elf32 => project_elf(&ElfFile32::<Endianness>::parse(bytes).ok()?, bytes),
        object::FileKind::Elf64 => project_elf(&ElfFile64::<Endianness>::parse(bytes).ok()?, bytes),
        _ => None,
    }
}

fn project_elf<'a, E: FileHeader<Endian = Endianness>>(
    file: &ElfFile<'a, E>,
    bytes: &'a [u8],
) -> Option<Vec<u8>> {
    let endian = file.endian();
    let header = file.elf_header();
    let sections = file.elf_section_table();
    if header.e_type(endian) != elf::ET_REL
        || header.e_phnum(endian) != 0
        || header.e_phoff(endian).into() != 0
        || usize::from(header.e_ehsize(endian)) != size_of::<E>()
        || usize::from(header.e_shentsize(endian)) != size_of::<E::SectionHeader>()
        || sections.len() != usize::from(header.e_shnum(endian))
    {
        return None;
    }
    let (metadata, section) = sections.section_by_name(endian, b".rmeta")?;
    if metadata.0 == 0
        || section.sh_type(endian) != elf::SHT_PROGBITS
        || section.sh_flags(endian) != elf::SHF_EXCLUDE
        || section.sh_link(endian) != 0
        || section.sh_info(endian) != 0
        || !section
            .data(endian, bytes)
            .ok()?
            .get(..40)?
            .starts_with(b"rust\0\0\0\x0c")
    {
        return None;
    }
    if file
        .symbols()
        .any(|symbol| symbol.section_index() == Some(metadata))
    {
        return None;
    }
    for (index, section) in sections.enumerate().skip(1) {
        if index != metadata
            && (sections.section_name(endian, section).ok()? == b".rmeta"
                || usize::try_from(section.sh_link(endian)).ok()? == metadata.0
                || section.sh_type(endian) == elf::SHT_GROUP
                || (section.has_info_link(endian)
                    || matches!(section.sh_type(endian), elf::SHT_REL | elf::SHT_RELA))
                    && usize::try_from(section.sh_info(endian)).ok()? == metadata.0)
        {
            return None;
        }
    }
    let layout = Layout {
        endian,
        word: if header.is_type_64() { 8 } else { 4 },
    };
    let mut output = bytes.get(..size_of::<E>())?.to_vec();
    let mut headers = Vec::new();
    let table_start = usize::try_from(header.e_shoff(endian).into()).ok()?;
    let table_end =
        table_start.checked_add(sections.len().checked_mul(size_of::<E::SectionHeader>())?)?;
    let mut used = vec![0..size_of::<E>(), table_start..table_end];
    for (index, section) in sections.enumerate() {
        let mut record = object::pod::bytes_of(section).to_vec();
        if index.0 != 0 {
            let alignment = usize::try_from(section.sh_addralign(endian).into())
                .ok()?
                .max(1);
            let offset = align(output.len(), alignment, bytes.len())?;
            layout.word_at(&mut record, 8 + 2 * layout.word, offset)?;
            if let Some((start, length)) = section.file_range(endian) {
                let range = range(start, length, bytes.len())?;
                if !range.is_empty() {
                    used.push(range.clone());
                }
                if index == metadata {
                    layout.word_at(&mut record, 8 + 3 * layout.word, 0)?;
                } else {
                    if offset.checked_add(range.len())? > bytes.len() {
                        return None;
                    }
                    output.resize(offset, 0);
                    output.extend_from_slice(&bytes[range]);
                }
            }
        }
        headers.extend(record);
    }
    // Reject overlapping ranges or nonzero data outside recognized sections.
    // Padding is not a link input, but arbitrary hidden payloads may be.
    if !zero_padding(bytes, &mut used) {
        return None;
    }
    let table = align(output.len(), layout.word, bytes.len())?;
    output.resize(table, 0);
    layout.word_at(&mut output, 24 + 2 * layout.word, table)?;
    output.extend(headers);
    Some(output)
}

struct Layout {
    endian: Endianness,
    word: usize,
}
impl Layout {
    fn word_at(&self, bytes: &mut [u8], at: usize, value: usize) -> Option<()> {
        let target = bytes.get_mut(at..at.checked_add(self.word)?)?;
        if self.word == 4 {
            target.copy_from_slice(&self.endian.write_u32(u32::try_from(value).ok()?));
        } else {
            target.copy_from_slice(&self.endian.write_u64(u64::try_from(value).ok()?));
        }
        Some(())
    }
}

fn range(start: u64, length: u64, limit: usize) -> Option<Range<usize>> {
    let start = usize::try_from(start).ok()?;
    let end = start.checked_add(usize::try_from(length).ok()?)?;
    (end <= limit).then_some(start..end)
}

fn align(offset: usize, alignment: usize, limit: usize) -> Option<usize> {
    if !alignment.is_power_of_two() {
        return None;
    }
    let result = offset.checked_next_multiple_of(alignment)?;
    (result <= limit).then_some(result)
}

fn zero_padding(bytes: &[u8], used: &mut [Range<usize>]) -> bool {
    used.sort_unstable_by_key(|range| range.start);
    let mut end = 0;
    for range in used {
        let Some(padding) = bytes.get(end..range.start) else {
            return false;
        };
        if padding.iter().any(|byte| *byte != 0) {
            return false;
        }
        end = range.end;
    }
    bytes
        .get(end..)
        .is_some_and(|padding| padding.iter().all(|byte| *byte == 0))
}
