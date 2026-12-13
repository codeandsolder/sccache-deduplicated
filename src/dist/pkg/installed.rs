//! Selection witnesses for installed toolchain trees.
//! A read-only bind mount is not an immutable installation: other mounts
//! may still change its files. Validate the observed directory memberships,
//! lexical links, followed targets and absent selection probes.
use crate::build_runtime::{FileVersion, MetadataClock};
use rustix::{
    fs::{Access, AtFlags, CWD, FileType, accessat, lstat, stat},
    io::Errno,
};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    os::unix::ffi::OsStrExt,
    path::Path,
};

/// Filesystem selection observations independent of the walker's metadata API.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum InventoryObservation {
    Lookup,
    Directory,
    File,
    Symlink,
    Other,
}

impl From<walkdir::FileType> for InventoryObservation {
    fn from(kind: walkdir::FileType) -> Self {
        if kind.is_dir() {
            Self::Directory
        } else if kind.is_file() {
            Self::File
        } else if kind.is_symlink() {
            Self::Symlink
        } else {
            Self::Other
        }
    }
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
enum Stamp {
    Present(FileVersion),
    Absent(i32),
}

impl Stamp {
    fn capture(result: rustix::io::Result<rustix::fs::Stat>) -> Option<Self> {
        match result {
            Ok(stat) if FileVersion::from(&stat).is_mature() => {
                Some(Self::Present(FileVersion::from(&stat)))
            }
            Err(error @ (Errno::NOENT | Errno::NOTDIR)) => Some(Self::Absent(error.raw_os_error())),
            _ => None,
        }
    }
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Lookup {
    lexical: Stamp,
    followed: Option<Stamp>,
}

impl Lookup {
    fn capture(path: &Path) -> Option<Self> {
        let lexical = lstat(path);
        let symlink = lexical
            .as_ref()
            .is_ok_and(|stat| FileType::from_raw_mode(stat.st_mode) == FileType::Symlink);
        Some(Self {
            lexical: Stamp::capture(lexical)?,
            followed: if symlink {
                Some(Stamp::capture(stat(path))?)
            } else {
                None
            },
        })
    }
}

/// Directory membership and the path-resolution topology of a selected
/// inventory. Regular-file versions and their content identities are carried
/// separately by `InstalledTreeRecord`; no data is opened during validation.
#[derive(Default, Serialize, Deserialize)]
pub struct InventoryWitness {
    clock: Option<MetadataClock>,
    lookups: BTreeMap<Vec<u8>, Lookup>,
    ancestors: BTreeSet<Vec<u8>>,
    enumerated: BTreeSet<Vec<u8>>,
    volatile: bool,
}

impl InventoryWitness {
    pub(crate) fn observe(&mut self, path: &Path) {
        if self.volatile {
            return;
        }
        if self.clock.is_none() {
            self.clock = MetadataClock::capture();
        }
        let Some(lookup) = Lookup::capture(path) else {
            self.volatile = true;
            return;
        };
        let key = path.as_os_str().as_bytes();
        if let Some(previous) = self.lookups.get(key) {
            self.volatile |= *previous != lookup;
        } else {
            self.lookups.insert(key.to_vec(), lookup);
        }
    }

    /// Membership discovery also requires the ability to enumerate the
    /// directory under the current credentials and mount namespace.
    pub(crate) fn observe_directory(&mut self, path: &Path) {
        self.observe(path);
        if accessat(
            CWD,
            path,
            Access::READ_OK | Access::EXEC_OK,
            AtFlags::EACCESS,
        )
        .is_ok()
        {
            self.enumerated.insert(path.as_os_str().as_bytes().to_vec());
        } else {
            self.volatile = true;
        }
    }

    /// The walker includes every visited directory, even empty ones, and
    /// ignored non-regular entries. A selected ordinary file is verified by
    /// the prepared tree's exact source locator instead.
    pub(crate) fn observe_entry(&mut self, path: &Path, kind: InventoryObservation) {
        match kind {
            InventoryObservation::Directory => self.observe_directory(path),
            InventoryObservation::File => {}
            InventoryObservation::Lookup
            | InventoryObservation::Symlink
            | InventoryObservation::Other => self.observe(path),
        }
    }

    /// A traversed ancestor is not an enumerated directory. Unrelated
    /// additions in /home or /usr do not affect its normalized placement.
    /// But replacing it with a symlink would change the physical topology.
    pub(super) fn ancestor(&mut self, path: &Path) {
        if self.volatile {
            return;
        }
        match lstat(path) {
            Ok(metadata) if FileType::from_raw_mode(metadata.st_mode) == FileType::Directory => {
                self.ancestors.insert(path.as_os_str().as_bytes().to_vec());
            }
            Ok(metadata) if FileType::from_raw_mode(metadata.st_mode) == FileType::RegularFile => {}
            _ => self.volatile = true,
        }
    }

    pub(crate) fn current(&self) -> bool {
        fn path(bytes: &[u8]) -> &Path {
            Path::new(std::ffi::OsStr::from_bytes(bytes))
        }
        !self.volatile
            && self.clock.is_some_and(MetadataClock::is_current)
            && self
                .lookups
                .iter()
                .all(|(name, previous)| Lookup::capture(path(name)).as_ref() == Some(previous))
            && self.ancestors.iter().all(|name| {
                lstat(path(name)).is_ok_and(|metadata| {
                    FileType::from_raw_mode(metadata.st_mode) == FileType::Directory
                }) && accessat(CWD, path(name), Access::EXEC_OK, AtFlags::EACCESS).is_ok()
            })
            && self.enumerated.iter().all(|name| {
                accessat(
                    CWD,
                    path(name),
                    Access::READ_OK | Access::EXEC_OK,
                    AtFlags::EACCESS,
                )
                .is_ok()
            })
            && self.clock.is_some_and(MetadataClock::is_current)
    }
}

/// Exact file placements already supplied by an installed inventory.
/// A freshly selected alias is still discovered in the runtime layer.
#[derive(Clone, Serialize, Deserialize)]
pub struct InstalledFiles {
    pub(super) destinations: BTreeMap<Vec<u8>, Vec<u8>>,
}

impl InstalledFiles {
    pub(crate) fn merge(&mut self, other: Self) -> anyhow::Result<()> {
        for (destination, source) in other.destinations {
            match self.destinations.entry(destination) {
                std::collections::btree_map::Entry::Vacant(slot) => {
                    slot.insert(source);
                }
                std::collections::btree_map::Entry::Occupied(slot) => {
                    anyhow::ensure!(
                        slot.get() == &source,
                        "conflicting installed file placements"
                    );
                }
            }
        }
        Ok(())
    }
}
