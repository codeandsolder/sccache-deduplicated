//! Edit section contents and typed absolute section-offset relocations in
//! an ELF relocatable object. Leave all unrelated sections, symbols and
//! section indices intact; never search/replace arbitrary artifact bytes.

use anyhow::{Context, Result, bail, ensure};
use object::{
    Object, ObjectSection, ObjectSymbol, RelocationEncoding, RelocationKind, RelocationTarget,
    SectionIndex, read::CompressionFormat,
};
use std::{
    collections::BTreeMap,
    io::{Read, Write},
};

#[derive(Clone, Copy)]
pub(super) struct Layout {
    word: usize,
    little: bool,
    table: usize,
    entry: usize,
}

impl Layout {
    pub(super) fn read(bytes: &[u8]) -> Result<Self> {
        ensure!(bytes.starts_with(b"\x7fELF"), "not ELF");
        let word = match bytes.get(4) {
            Some(1) => 4,
            Some(2) => 8,
            _ => bail!("invalid ELF class"),
        };
        let little = match bytes.get(5) {
            Some(1) => true,
            Some(2) => false,
            _ => bail!("invalid ELF byte order"),
        };
        let mut layout = Self {
            word,
            little,
            table: 0,
            entry: 0,
        };
        layout.table =
            usize::try_from(layout.number(bytes, if word == 4 { 32 } else { 40 }, word)?)?;
        layout.entry =
            usize::try_from(layout.number(bytes, if word == 4 { 46 } else { 58 }, 2)?)?;
        ensure!(
            layout.table != 0 && layout.entry >= if word == 4 { 40 } else { 64 },
            "invalid section table"
        );
        Ok(layout)
    }

    fn number(self, bytes: &[u8], offset: usize, width: usize) -> Result<u64> {
        let field = bytes
            .get(offset..offset.checked_add(width).context("ELF field overflow")?)
            .context("truncated ELF field")?;
        ensure!((1..=8).contains(&width), "unsupported ELF field width");
        let mut result = [0; 8];
        if self.little {
            result[..width].copy_from_slice(field);
            Ok(u64::from_le_bytes(result))
        } else {
            result[8 - width..].copy_from_slice(field);
            Ok(u64::from_be_bytes(result))
        }
    }

    fn put(self, bytes: &mut [u8], offset: usize, width: usize, value: u64) -> Result<()> {
        ensure!((1..=8).contains(&width), "unsupported ELF field width");
        ensure!(
            width == 8 || value < (1_u64 << (width * 8)),
            "ELF field overflow"
        );
        let field = bytes
            .get_mut(offset..offset.checked_add(width).context("ELF field overflow")?)
            .context("truncated ELF field")?;
        if self.little {
            field.copy_from_slice(&value.to_le_bytes()[..width]);
        } else {
            field.copy_from_slice(&value.to_be_bytes()[8 - width..]);
        }
        Ok(())
    }

    fn header(self, index: usize) -> Result<usize> {
        self.table
            .checked_add(
                self.entry
                    .checked_mul(index)
                    .context("ELF section index overflow")?,
            )
            .context("ELF section header overflow")
    }

    fn field(
        self,
        bytes: &[u8],
        index: usize,
        elf32: usize,
        elf64: usize,
        width: usize,
    ) -> Result<u64> {
        self.number(
            bytes,
            self.header(index)?
                .checked_add(if self.word == 4 { elf32 } else { elf64 })
                .context("ELF field overflow")?,
            width,
        )
    }

    fn replace(self, bytes: &mut Vec<u8>, index: usize, data: &[u8]) -> Result<()> {
        let header = self.header(index)?;
        let align = usize::try_from(self.field(bytes, index, 32, 48, self.word)?)?.max(1);
        ensure!(align.is_power_of_two(), "invalid ELF section alignment");
        let offset = bytes
            .len()
            .checked_next_multiple_of(align)
            .context("ELF section size overflow")?;
        bytes.resize(offset, 0);
        bytes.extend_from_slice(data);
        self.put(
            bytes,
            header + if self.word == 4 { 16 } else { 24 },
            self.word,
            u64::try_from(offset)?,
        )?;
        self.put(
            bytes,
            header + if self.word == 4 { 20 } else { 32 },
            self.word,
            u64::try_from(data.len())?,
        )
    }

    fn signed(self, bytes: &[u8], offset: usize) -> Result<i128> {
        let value = self.number(bytes, offset, self.word)?;
        Ok(if self.word == 4 {
            i128::from(i32::from_ne_bytes(u32::try_from(value)?.to_ne_bytes()))
        } else {
            i128::from(i64::from_ne_bytes(value.to_ne_bytes()))
        })
    }

    fn put_signed(self, bytes: &mut [u8], offset: usize, value: i128) -> Result<()> {
        let value = if self.word == 4 {
            u64::from(u32::from_ne_bytes(i32::try_from(value)?.to_ne_bytes()))
        } else {
            u64::from_ne_bytes(i64::try_from(value)?.to_ne_bytes())
        };
        self.put(bytes, offset, self.word, value)
    }
}

pub(super) fn section_data<'a>(section: &impl ObjectSection<'a>) -> Result<Vec<u8>> {
    let compressed = section.compressed_data()?;
    let mut output = Vec::new();
    let limit = compressed
        .uncompressed_size
        .checked_add(1)
        .context("debug section size overflow")?;
    match compressed.format {
        CompressionFormat::None => return Ok(compressed.data.to_vec()),
        CompressionFormat::Zlib => {
            flate2::read::ZlibDecoder::new(compressed.data)
                .take(limit)
                .read_to_end(&mut output)?;
        }
        CompressionFormat::Zstandard => {
            zstd::stream::read::Decoder::new(compressed.data)?
                .take(limit)
                .read_to_end(&mut output)?;
        }
        _ => bail!("unsupported debug compression"),
    }
    ensure!(
        u64::try_from(output.len())? == compressed.uncompressed_size,
        "invalid compressed debug section size"
    );
    Ok(output)
}

fn encode_section<'a>(
    layout: Layout,
    section: &impl ObjectSection<'a>,
    bytes: &[u8],
) -> Result<Vec<u8>> {
    let compressed = section.compressed_data()?;
    if compressed.format == CompressionFormat::None {
        return Ok(bytes.to_vec());
    }
    let raw = section.data()?;
    let header_size = raw
        .len()
        .checked_sub(compressed.data.len())
        .context("invalid compressed section")?;
    let mut result = raw[..header_size].to_vec();
    let size = u64::try_from(bytes.len())?;
    if result.starts_with(b"ZLIB") {
        ensure!(header_size == 12, "invalid GNU compression header");
        result[4..12].copy_from_slice(&size.to_be_bytes());
    } else {
        ensure!(
            header_size == if layout.word == 4 { 12 } else { 24 },
            "invalid ELF compression header"
        );
        layout.put(&mut result, layout.word, layout.word, size)?;
    }
    match compressed.format {
        CompressionFormat::Zlib => {
            let mut writer =
                flate2::write::ZlibEncoder::new(result, flate2::Compression::default());
            writer.write_all(bytes)?;
            Ok(writer.finish()?)
        }
        CompressionFormat::Zstandard => {
            result.extend(zstd::stream::encode_all(bytes, 0)?);
            Ok(result)
        }
        _ => bail!("unsupported debug compression"),
    }
}

/// A typed reference to a string-table offset, not a byte occurrence.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct OffsetReference {
    pub section: usize,
    pub offset: usize,
    pub width: usize,
    pub value: usize,
}

pub(super) struct Editor<'a> {
    original: &'a [u8],
    file: object::File<'a>,
    layout: Layout,
    changes: BTreeMap<usize, Vec<u8>>,
}

impl<'a> Editor<'a> {
    pub(super) fn new(original: &'a [u8]) -> Result<Self> {
        let file = object::File::parse(original)?;
        ensure!(
            file.format() == object::BinaryFormat::Elf
                && file.kind() == object::ObjectKind::Relocatable,
            "not relocatable ELF"
        );
        Ok(Self {
            original,
            file,
            layout: Layout::read(original)?,
            changes: BTreeMap::new(),
        })
    }

    pub(super) const fn file(&self) -> &object::File<'a> {
        &self.file
    }

    fn change(&mut self, index: usize) -> Result<&mut Vec<u8>> {
        match self.changes.entry(index) {
            std::collections::btree_map::Entry::Occupied(entry) => Ok(entry.into_mut()),
            std::collections::btree_map::Entry::Vacant(entry) => Ok(entry.insert(section_data(
                &self.file.section_by_index(SectionIndex(index))?,
            )?)),
        }
    }

    pub(super) fn append_string(&mut self, index: usize, value: &[u8]) -> Result<usize> {
        ensure!(!value.contains(&0), "NUL in companion filename");
        let align = usize::try_from(
            self.file
                .section_by_index(SectionIndex(index))?
                .align()
                .max(1),
        )?;
        ensure!(align.is_power_of_two(), "invalid string section alignment");
        let table = self.change(index)?;
        let offset = table
            .len()
            .checked_next_multiple_of(align)
            .context("string table overflow")?;
        table.resize(offset, 0);
        table.extend_from_slice(value);
        table.push(0);
        Ok(offset)
    }

    /// Resolve a typed absolute relocation, including an implicit REL
    /// addend, to the referenced section and offset.
    pub(super) fn absolute_reference(
        &self,
        section: usize,
        offset: usize,
        width: usize,
    ) -> Result<(usize, OffsetReference)> {
        let data = self.file.section_by_index(SectionIndex(section))?;
        let mut relocations = data.relocations().filter(|(at, _)| *at == offset as u64);
        let (_, relocation) = relocations.next().context("missing absolute reference")?;
        ensure!(
            relocations.next().is_none()
                && relocation.kind() == RelocationKind::Absolute
                && relocation.encoding() == RelocationEncoding::Generic
                && usize::from(relocation.size()) == width * 8,
            "unsupported absolute reference"
        );
        let (target, symbol_offset) = match relocation.target() {
            RelocationTarget::Section(index) => (index, 0),
            RelocationTarget::Symbol(index) => {
                let symbol = self.file.symbol_by_index(index)?;
                let target = symbol
                    .section_index()
                    .context("absolute reference has no section")?;
                let base = self.file.section_by_index(target)?.address();
                (
                    target,
                    symbol
                        .address()
                        .checked_sub(base)
                        .context("invalid symbol address")?,
                )
            }
            _ => bail!("unsupported absolute reference target"),
        };
        let implicit = if relocation.has_implicit_addend() {
            self.layout.number(&section_data(&data)?, offset, width)?
        } else {
            0
        };
        let value = usize::try_from(
            i128::from(symbol_offset) + i128::from(relocation.addend()) + i128::from(implicit),
        )?;
        Ok((
            target.0,
            OffsetReference {
                section,
                offset,
                width,
                value,
            },
        ))
    }

    fn adjust_rela(&mut self, reference: OffsetReference, delta: i128) -> Result<()> {
        let layout = self.layout;
        let mut location = None;
        for section in self.file.sections() {
            let index = section.index().0;
            if layout.field(self.original, index, 4, 4, 4)? != u64::from(object::elf::SHT_RELA.0)
                || layout.field(self.original, index, 28, 44, 4)?
                    != u64::try_from(reference.section)?
            {
                continue;
            }
            let size = usize::try_from(layout.field(self.original, index, 36, 56, layout.word)?)?;
            let data = section.data()?;
            ensure!(
                size >= 3 * layout.word && data.len().is_multiple_of(size),
                "invalid ELF RELA table"
            );
            for offset in (0..data.len()).step_by(size) {
                if layout.number(data, offset, layout.word)? == u64::try_from(reference.offset)? {
                    ensure!(
                        location
                            .replace((index, offset + 2 * layout.word))
                            .is_none(),
                        "multiple ELF offset relocations"
                    );
                }
            }
        }
        let (index, offset) = location.context("missing explicit ELF addend")?;
        let data = self.change(index)?;
        let addend = layout.signed(data, offset)?;
        layout.put_signed(
            data,
            offset,
            addend.checked_add(delta).context("ELF addend overflow")?,
        )
    }

    pub(super) fn retarget(
        &mut self,
        reference: OffsetReference,
        strings: usize,
        new: usize,
    ) -> Result<()> {
        let layout = self.layout;
        let section = self
            .file
            .section_by_index(SectionIndex(reference.section))?;
        let mut relocations = section
            .relocations()
            .filter(|(offset, _)| *offset == reference.offset as u64);
        let relocation = relocations.next().map(|(_, relocation)| relocation);
        ensure!(
            relocations.next().is_none(),
            "multiple ELF relocations at string reference"
        );
        let delta = i128::try_from(new)? - i128::try_from(reference.value)?;
        if let Some(ref relocation) = relocation {
            ensure!(
                relocation.kind() == RelocationKind::Absolute
                    && relocation.encoding() == RelocationEncoding::Generic
                    && usize::from(relocation.size()) == reference.width * 8,
                "unsupported string reference relocation"
            );
            let target = match relocation.target() {
                RelocationTarget::Section(index) => Some(index),
                RelocationTarget::Symbol(index) => {
                    self.file.symbol_by_index(index)?.section_index()
                }
                _ => None,
            };
            ensure!(
                target == Some(SectionIndex(strings)),
                "relocation targets a different string table"
            );
            if !relocation.has_implicit_addend() {
                return self.adjust_rela(reference, delta);
            }
        }
        let data = self.change(reference.section)?;
        let value = i128::from(layout.number(data, reference.offset, reference.width)?);
        if relocation.is_none() {
            ensure!(
                usize::try_from(value)? == reference.value,
                "raw string offset differs"
            );
        }
        layout.put(
            data,
            reference.offset,
            reference.width,
            u64::try_from(value.checked_add(delta).context("ELF offset overflow")?)?,
        )
    }

    pub(super) fn finish(self) -> Result<Vec<u8>> {
        let mut bytes = self.original.to_vec();
        for (index, data) in self.changes {
            let data = encode_section(
                self.layout,
                &self.file.section_by_index(SectionIndex(index))?,
                &data,
            )?;
            self.layout.replace(&mut bytes, index, &data)?;
        }
        Ok(bytes)
    }
}
