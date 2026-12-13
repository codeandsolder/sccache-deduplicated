//! Read only the ELF identity and dynamic tags relevant to link-time search.
//! No target code or library is executed during dependency discovery.
use std::{
    collections::BTreeSet,
    ffi::{OsStr, OsString},
    fs::File,
    io::Read,
    os::unix::{
        ffi::{OsStrExt, OsStringExt},
        fs::MetadataExt as _,
    },
    path::{Path, PathBuf},
};

use anyhow::{Result, ensure};
use object::{ReadRef, read::ReadCache};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct Identity {
    class: u8,
    endian: u8,
    machine: u16,
}

/// A container's relative references depend on its selected parent directory,
/// not just the identity of its bytes.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct RelativeFileIdentity {
    device: u64,
    inode: u64,
    parent: PathBuf,
}

impl RelativeFileIdentity {
    pub(super) fn new(file: &File, path: &Path) -> Result<Self> {
        let metadata = file.metadata()?;
        Ok(Self {
            device: metadata.dev(),
            inode: metadata.ino(),
            parent: selected_parent(path).canonicalize()?,
        })
    }
}

fn selected_parent(path: &Path) -> &Path {
    path.parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
}

enum ArchiveProbe {
    File(Result<PathBuf>),
    End(RelativeFileIdentity),
}

impl Identity {
    fn header(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < 20 || !bytes.starts_with(b"\x7fELF") {
            return None;
        }
        let machine = [bytes[18], bytes[19]];
        Some(Self {
            class: bytes[4],
            endian: bytes[5],
            machine: match bytes[5] {
                1 => u16::from_le_bytes(machine),
                2 => u16::from_be_bytes(machine),
                _ => return None,
            },
        })
    }

    pub(super) fn read(path: &Path) -> Result<Option<Self>> {
        let mut active = BTreeSet::new();
        let mut pending = vec![ArchiveProbe::File(Ok(path.to_owned()))];
        while let Some(probe) = pending.pop() {
            match probe {
                ArchiveProbe::File(path) => {
                    let path = path?;
                    let mut file = sccache_bounded_io::open_regular(&path)?;
                    let mut prefix = Vec::new();
                    (&mut file).take(64).read_to_end(&mut prefix)?;
                    if let Some(identity) = Self::header(&prefix) {
                        return Ok(Some(identity));
                    }
                    if !prefix.starts_with(b"!<arch>\n") && !prefix.starts_with(b"!<thin>\n") {
                        continue;
                    }
                    let thin = prefix.starts_with(b"!<thin>\n");
                    let key = thin
                        .then(|| RelativeFileIdentity::new(&file, &path))
                        .transpose()?;
                    let cache = ReadCache::new(file);
                    let archive = object::read::archive::ArchiveFile::parse(&cache)?;
                    if let Some(key) = key {
                        let parent = selected_parent(&path);
                        ensure!(active.insert(key.clone()), "recursive thin archive");
                        pending.push(ArchiveProbe::End(key));
                        let mut members = Vec::new();
                        for member in archive.members() {
                            // Defer a malformed later member until visited:
                            // the first identifiable object determines identity.
                            members.push(ArchiveProbe::File(
                                member
                                    .map(|member| parent.join(OsStr::from_bytes(member.name())))
                                    .map_err(Into::into),
                            ));
                        }
                        pending.extend(members.into_iter().rev());
                    } else {
                        for member in archive.members() {
                            let (offset, size) = member?.file_range();
                            if size >= 20
                                && let Some(identity) = Self::header(
                                    cache.read_bytes_at(offset, size.min(64)).map_err(|()| {
                                        anyhow::anyhow!("invalid archive member range")
                                    })?,
                                )
                            {
                                return Ok(Some(identity));
                            }
                        }
                    }
                }
                ArchiveProbe::End(key) => {
                    active.remove(&key);
                }
            }
        }
        Ok(None)
    }

    pub(super) const fn lib_directory(self) -> &'static str {
        if self.class == 2 { "lib64" } else { "lib" }
    }
}

#[derive(Default)]
pub(super) struct DynamicInfo {
    pub soname: Option<OsString>,
    pub needed: Vec<OsString>,
    pub rpath: Vec<PathBuf>,
    pub runpath: Option<Vec<PathBuf>>,
    pub identity: Option<Identity>,
}

impl DynamicInfo {
    pub(super) fn read(path: &Path) -> Result<Option<Self>> {
        Self::read_opened(sccache_bounded_io::open_regular(path)?)
    }

    pub(super) fn read_opened(file: File) -> Result<Option<Self>> {
        let cache = ReadCache::new(file);
        let Ok(header) = cache.read_bytes_at(0, 20) else {
            return Ok(None);
        };
        let Some(identity) = Identity::header(header) else {
            return Ok(None);
        };
        // Relocatable inputs need only their ELF header, not symbol tables.
        let kind = if identity.endian == 1 {
            u16::from_le_bytes([header[16], header[17]])
        } else {
            u16::from_be_bytes([header[16], header[17]])
        };
        if kind != object::elf::ET_DYN.0 {
            return Ok(None);
        }
        let mut result = Self {
            identity: Some(identity),
            ..Self::default()
        };
        macro_rules! read_table {
            ($file:expr) => {{
                let file = $file;
                let table = file
                    .elf_section_table()
                    .dynamic_table(file.endian(), file.data())?;
                for entry in &table {
                    match entry.tag {
                        object::elf::DT_NEEDED => result
                            .needed
                            .push(OsString::from_vec(table.string(entry)?.to_vec())),
                        object::elf::DT_SONAME => {
                            result.soname = Some(OsString::from_vec(table.string(entry)?.to_vec()))
                        }
                        object::elf::DT_RPATH => {
                            result.rpath =
                                std::env::split_paths(OsStr::from_bytes(table.string(entry)?))
                                    .collect()
                        }
                        object::elf::DT_RUNPATH => {
                            result.runpath = Some(
                                std::env::split_paths(OsStr::from_bytes(table.string(entry)?))
                                    .collect(),
                            )
                        }
                        _ => {}
                    }
                }
            }};
        }
        match object::File::parse(&cache)? {
            object::File::Elf32(file) => read_table!(file),
            object::File::Elf64(file) => read_table!(file),
            _ => anyhow::bail!("unexpected ELF format"),
        }
        Ok(Some(result))
    }

    pub(super) fn has_libc(&self) -> bool {
        self.needed
            .iter()
            .any(|name| name.as_bytes().starts_with(b"libc.so"))
    }
}
