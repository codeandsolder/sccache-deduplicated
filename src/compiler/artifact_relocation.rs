//! Caller-side relocation of typed companion references in verified artifacts.

mod elf;
pub mod gcov;

#[derive(Debug)]
pub struct RelocationFailure;

impl std::fmt::Display for RelocationFailure {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("compiler companion delivery relocation failed")
    }
}

impl std::error::Error for RelocationFailure {}

/// A source projection cannot represent a real caller pathname. Retry
/// the same remote compiler invocation in its physical namespace.
#[derive(Debug)]
pub struct SourceProjectionFailure;

impl std::fmt::Display for SourceProjectionFailure {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("source projection does not preserve runtime pathname traversal")
    }
}

impl std::error::Error for SourceProjectionFailure {}

use anyhow::{Context, Result, bail, ensure};
use elf::{Editor, OffsetReference};
use gimli::{
    AttributeValue, Dwarf, DwarfFileType, DwarfSections, EndianSlice, Reader, Relocate,
    RelocateReader, RunTimeEndian, SectionId, UnitHeader,
};
use object::{Object, ObjectSection, RelocationMap};
use std::{collections::BTreeSet, sync::Arc};

#[derive(Clone, Debug)]
struct Relocations(Arc<RelocationMap>);

impl Relocate for Relocations {
    fn relocate_address(&self, offset: usize, value: u64) -> gimli::Result<u64> {
        Ok(self.0.relocate(offset as u64, value))
    }

    fn relocate_offset(&self, offset: usize, value: usize) -> gimli::Result<usize> {
        usize::try_from(self.0.relocate(offset as u64, value as u64))
            .map_err(|_| gimli::Error::UnsupportedOffset)
    }
}

struct SectionData {
    bytes: Vec<u8>,
    relocations: Relocations,
}

type DwarfReader<'a> = RelocateReader<EndianSlice<'a, RunTimeEndian>, Relocations>;

fn section_name(id: SectionId, companion: bool) -> Option<&'static str> {
    if companion {
        id.dwo_name()
    } else {
        Some(id.name())
    }
}

fn section_index(file: &object::File<'_>, id: SectionId, companion: bool) -> Option<usize> {
    file.section_by_name(section_name(id, companion)?)
        .map(|section| section.index().0)
}

fn dwarf_sections(file: &object::File<'_>, companion: bool) -> Result<DwarfSections<SectionData>> {
    DwarfSections::load(|id| {
        let section = section_name(id, companion).and_then(|name| file.section_by_name(name));
        let (bytes, relocations) = if let Some(section) = section {
            (elf::section_data(&section)?, section.relocation_map()?)
        } else {
            (Vec::new(), RelocationMap::default())
        };
        Ok(SectionData {
            bytes,
            relocations: Relocations(Arc::new(relocations)),
        })
    })
}

#[derive(Default)]
struct References {
    names: BTreeSet<OffsetReference>,
    other_index_uses: BTreeSet<(usize, usize)>,
}

struct Scan<'a, 'b> {
    dwarf: &'a Dwarf<DwarfReader<'b>>,
    file: &'a object::File<'b>,
    companion: bool,
    expected: &'a [u8],
}

impl<'b> Scan<'_, 'b> {
    fn unit(
        &self,
        header: UnitHeader<DwarfReader<'b>>,
        id: SectionId,
        references: &mut References,
    ) -> Result<()> {
        let unit = self.dwarf.unit(header)?;
        let width = usize::from(unit.header.format().word_size());
        let mut entries = unit.entries_raw(None)?;
        while !entries.is_empty() {
            let Some(abbrev) = entries.read_abbreviation()? else {
                continue;
            };
            for spec in abbrev.attributes() {
                let position = entries.next_offset().to_unit_section_offset(&unit.header).0;
                let attr = entries.read_attribute(*spec)?;
                let name = matches!(
                    attr.name(),
                    gimli::DW_AT_dwo_name | gimli::DW_AT_GNU_dwo_name
                );
                let value = attr.raw_value();
                let indexed = if let AttributeValue::DebugStrOffsetsIndex(index) = &value {
                    let section =
                        section_index(self.file, SectionId::DebugStrOffsets, self.companion)
                            .context("missing string offsets section")?;
                    let offset = unit
                        .str_offsets_base
                        .0
                        .checked_add(
                            index
                                .0
                                .checked_mul(width)
                                .context("string index overflow")?,
                        )
                        .context("string offset overflow")?;
                    if !name {
                        references.other_index_uses.insert((section, offset));
                    }
                    Some((section, offset, self.dwarf.string_offset(&unit, *index)?.0))
                } else {
                    None
                };
                if !name {
                    continue;
                }
                let actual = self.dwarf.attr_string(&unit, value.clone())?;
                ensure!(
                    actual.to_slice()?.as_ref() == self.expected,
                    "unexpected DWARF companion reference"
                );
                ensure!(
                    spec.form() != gimli::DW_FORM_indirect,
                    "indirect companion filename form"
                );
                let (section, offset, value) = match value {
                    AttributeValue::DebugStrRef(reference) => (
                        section_index(self.file, id, self.companion)
                            .context("missing DWARF info section")?,
                        position,
                        reference.0,
                    ),
                    AttributeValue::DebugStrOffsetsIndex(_) => {
                        indexed.context("missing indexed string reference")?
                    }
                    _ => bail!("unsupported DWARF companion filename form"),
                };
                references.names.insert(OffsetReference {
                    section,
                    offset,
                    width,
                    value,
                });
            }
        }
        Ok(())
    }
}

/// Relocate only the `DW_AT_dwo_name` (including GNU DWARF4) attributes.
/// A string referenced by unrelated attributes is never overwritten.
pub fn split_dwarf(
    bytes: &[u8],
    companion: bool,
    expected: &[u8],
    destination: &[u8],
) -> Result<Vec<u8>> {
    let mut editor = Editor::new(bytes)?;
    let references = {
        let file = editor.file();
        let sections = dwarf_sections(file, companion)?;
        let endian = if file.is_little_endian() {
            RunTimeEndian::Little
        } else {
            RunTimeEndian::Big
        };
        let mut dwarf = sections.borrow(|section| {
            RelocateReader::new(
                EndianSlice::new(&section.bytes, endian),
                section.relocations.clone(),
            )
        });
        if companion {
            dwarf.file_type = DwarfFileType::Dwo;
        }
        let scan = Scan {
            dwarf: &dwarf,
            file,
            companion,
            expected,
        };
        let mut references = References::default();
        let mut units = dwarf.units();
        while let Some(header) = units.next()? {
            scan.unit(header, SectionId::DebugInfo, &mut references)?;
        }
        let mut units = dwarf.type_units();
        while let Some(header) = units.next()? {
            scan.unit(header, SectionId::DebugTypes, &mut references)?;
        }
        references
    };
    if references.names.is_empty() {
        // GCC's split companion itself has no filename reference.
        ensure!(companion, "missing skeleton companion reference");
        return Ok(bytes.to_vec());
    }
    let strings = section_index(editor.file(), SectionId::DebugStr, companion)
        .context("missing DWARF string table")?;
    let new = editor.append_string(strings, destination)?;
    for reference in references.names {
        ensure!(
            !references
                .other_index_uses
                .contains(&(reference.section, reference.offset)),
            "companion string index shared with unrelated attributes"
        );
        editor.retarget(reference, strings, new)?;
    }
    editor.finish()
}
