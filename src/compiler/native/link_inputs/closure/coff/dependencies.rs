//! COFF objects select further linker inputs through `.drectve` and
//! `CodeView` type-server records. Inspect archive members without invoking
//! the linker or copying the archive into a discovery scratch directory.
use anyhow::{Context, Result, ensure};
use object::{
    FileKind, ReadRef, pe,
    read::{ReadCache, coff::CoffHeader},
};
use std::{
    collections::BTreeSet,
    ffi::OsStr,
    fs::File,
    os::unix::ffi::OsStrExt as _,
    path::{Path, PathBuf},
};

use crate::compiler::response_files::{Dialect, ResponseBudget};

#[derive(Default)]
pub(super) struct Dependencies {
    pub libraries: BTreeSet<PathBuf>,
    pub exports: bool,
    pub type_servers: BTreeSet<PathBuf>,
    pub thin_members: Vec<PathBuf>,
    /// Unknown serialized input formats cannot establish a movable
    /// filesystem contract. Keep their exact bytes and physical namespace.
    pub opaque: bool,
}

impl Dependencies {
    pub(super) fn read(path: &Path, debug: bool, budget: &mut ResponseBudget) -> Result<Self> {
        let cache = ReadCache::new(File::open(path)?);
        let mut result = Self::default();
        if matches!(FileKind::parse(&cache), Ok(FileKind::Archive)) {
            let archive = object::read::archive::ArchiveFile::parse(&cache)?;
            for member in archive.members() {
                let member = member?;
                budget.charge_argument(OsStr::from_bytes(member.name()))?;
                if member.is_thin() {
                    let path = PathBuf::from(OsStr::from_bytes(member.name()));
                    result.thin_members.push(path);
                } else {
                    let (offset, size) = member.file_range();
                    result.inspect_member(cache.range(offset, size), debug, budget)?;
                }
            }
        } else {
            result.inspect_member(&cache, debug, budget)?;
        }
        Ok(result)
    }

    fn inspect_member<'a, R: ReadRef<'a>>(
        &mut self,
        data: R,
        debug: bool,
        budget: &mut ResponseBudget,
    ) -> Result<()> {
        budget.charge(32)?;
        match FileKind::parse(data) {
            Ok(FileKind::Coff) => {
                self.inspect_coff::<_, pe::ImageFileHeader>(data, debug, budget)?;
            }
            Ok(FileKind::CoffBig) => {
                self.inspect_coff::<_, pe::AnonObjectHeaderBigobj>(data, debug, budget)?;
            }
            Ok(FileKind::CoffImport | FileKind::Pe32 | FileKind::Pe64) => {}
            _ => {
                // PDB and compiled resource inputs are byte payloads; the
                // linker does not resolve further files from these formats.
                let pdb = data
                    .read_bytes_at(0, 32)
                    .is_ok_and(|magic| magic == b"Microsoft C/C++ MSF 7.00\r\n\x1aDS\0\0\0");
                let resource = data
                    .read_bytes_at(0, 16)
                    .is_ok_and(|magic| magic == b"\0\0\0\0\x20\0\0\0\xff\xff\0\0\xff\xff\0\0");
                self.opaque |= !pdb && !resource;
            }
        }
        Ok(())
    }

    fn inspect_coff<'a, R: ReadRef<'a>, H: CoffHeader>(
        &mut self,
        data: R,
        debug: bool,
        budget: &mut ResponseBudget,
    ) -> Result<()> {
        let mut offset = 0;
        let header = H::parse(data, &mut offset)?;
        budget.charge(
            u64::from(header.number_of_sections()) * size_of::<pe::ImageSectionHeader>() as u64,
        )?;
        let sections = header.sections(data, offset)?;
        let mut directives = None;
        let mut types = None;
        let mut precompiled = false;
        for section in sections.iter() {
            let name = section_name(data, header, section)?;
            match name {
                // LLD's ObjFile stores the last .drectve it sees.
                b".drectve" => directives = section.coff_file_range(),
                b".debug$T" if types.is_none() => types = section.coff_file_range(),
                b".debug$P" => {
                    precompiled |= section.coff_file_range().is_some_and(|(_, size)| size > 4);
                }
                // Fat LTO and ARM64 hybrid objects have another interpreted
                // codegen/dependency representation.
                b".llvmbc" | b".llvm.lto" | b".hybmp$x" => self.opaque = true,
                _ => {}
            }
        }
        if let Some((offset, size)) = directives {
            ensure!(
                u64::from(size) <= budget.remaining_bytes(),
                "COFF directives exceed remaining discovery metadata budget"
            );
            self.read_directives(read_range(data, offset.into(), size.into())?, budget)?;
        }
        if debug
            && !precompiled
            && let Some((offset, size)) = types
            && let Some(path) = type_server(data, offset.into(), size.into())?
        {
            budget.charge_argument(path.as_os_str())?;
            self.type_servers.insert(path);
        }
        Ok(())
    }
}

fn read_range<'a, R: ReadRef<'a>>(data: R, offset: u64, size: u64) -> Result<&'a [u8]> {
    data.read_bytes_at(offset, size)
        .map_err(|()| anyhow::anyhow!("invalid COFF data range at {offset} of length {size}"))
}

/// Section names of interest are at most nine bytes. Read the section
/// headers and the required prefix of a long name, not the entire symbol
/// or string table of every member of a large library.
fn section_name<'a, R: ReadRef<'a>, H: CoffHeader>(
    data: R,
    header: &H,
    section: &'a pe::ImageSectionHeader,
) -> Result<&'a [u8]> {
    let Some(offset) = section.name_offset()? else {
        return Ok(section.raw_name());
    };
    ensure!(
        header.pointer_to_symbol_table() != 0,
        "missing COFF string table"
    );
    let table = u64::from(header.pointer_to_symbol_table())
        .checked_add(u64::from(header.number_of_symbols()) * size_of::<H::SymbolBytes>() as u64)
        .context("COFF string table offset overflow")?;
    let size = u32::from_le_bytes(read_range(data, table, 4)?.try_into()?);
    ensure!(
        (4..size).contains(&offset),
        "invalid COFF section name offset"
    );
    let bytes = read_range(
        data,
        table
            .checked_add(u64::from(offset))
            .context("COFF section name overflow")?,
        u64::from((size - offset).min(10)),
    )?;
    Ok(bytes.split(|byte| *byte == 0).next().unwrap_or_default())
}

/// Directives always use LLVM's Windows command-line tokenizer, even on
/// Unix and even when the linker's response files use POSIX quoting.
impl Dependencies {
    fn read_directives(&mut self, bytes: &[u8], budget: &mut ResponseBudget) -> Result<()> {
        let words = Dialect::windows_environment_words(OsStr::from_bytes(bytes), budget)?;
        for word in &words {
            let Some((name, value)) = super::joined_option_parts(word.as_bytes()) else {
                continue;
            };
            if name.eq_ignore_ascii_case(b"defaultlib") {
                self.libraries
                    .insert(super::library_path(&super::path(value)));
            } else if name.eq_ignore_ascii_case(b"export") {
                self.exports = true;
            }
        }
        Ok(())
    }
}

/// A `/Zi` object names an external PDB in the first `LF_TYPESERVER2`
/// record after the C13 signature. Read only that record, not the
/// potentially large type stream.
fn type_server<'a, R: ReadRef<'a>>(data: R, offset: u64, size: u64) -> Result<Option<PathBuf>> {
    if size < 8 {
        return Ok(None);
    }
    let header = read_range(data, offset, 8)?;
    if header[..4] != [4, 0, 0, 0] || header[6..8] != [0x15, 0x15] {
        return Ok(None);
    }
    let record_size = u64::from(u16::from_le_bytes([header[4], header[5]])) + 2;
    ensure!(
        record_size >= 25 && record_size <= size - 4,
        "invalid CodeView type-server record"
    );
    let record = read_range(data, offset + 4, record_size)?;
    let name = record[24..]
        .split(|byte| *byte == 0)
        .next()
        .context("missing CodeView type-server name")?;
    ensure!(
        !name.is_empty() && record[24..].contains(&0),
        "invalid CodeView type-server name"
    );
    Ok(Some(PathBuf::from(OsStr::from_bytes(name))))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn directive_libraries_use_windows_quoting_and_case_insensitive_options() -> Result<()> {
        let mut dependencies = Dependencies::default();
        dependencies.read_directives(
            br#" /DeFaUlTlIb:"dir with spaces\dep.lib" -defaultlib:plain /NODEFAULTLIB:ignored /include:symbol /EXPORT:exported "#,
            &mut ResponseBudget::default(),
        )?;
        assert!(dependencies.exports);
        assert_eq!(
            dependencies.libraries,
            BTreeSet::from([
                PathBuf::from(r"dir with spaces\dep.lib"),
                PathBuf::from("plain.lib"),
            ])
        );
        Ok(())
    }

    #[test]
    fn type_server_reads_only_the_first_length_delimited_record() -> Result<()> {
        let name = b"C:\\build\\types.pdb\0";
        let mut bytes = vec![4, 0, 0, 0];
        bytes.extend(u16::try_from(22 + name.len())?.to_le_bytes());
        bytes.extend([0x15, 0x15]);
        bytes.extend([0; 20]);
        bytes.extend(name);
        assert_eq!(
            type_server(bytes.as_slice(), 0, bytes.len() as u64)?,
            Some(PathBuf::from(r"C:\build\types.pdb"))
        );
        assert!(type_server(bytes.as_slice(), 0, 8).is_err());
        bytes[6] = 0;
        assert_eq!(type_server(bytes.as_slice(), 0, bytes.len() as u64)?, None);
        Ok(())
    }
}
