//! A portable memo of a selected local installation tree. The supervisor
//! retains metadata, not a second local object store. Reopening missing
//! bytes still uses the original version-checked source locator.
use super::*;
use rustix::fs::{Access, AtFlags, FileType, accessat, lstat};
use serde::{Deserialize, Serialize};

#[derive(Serialize, Deserialize)]
struct LocalFile {
    #[serde(with = "serde_bytes")]
    path: Vec<u8>,
    version: FileVersion,
}

/// Previously verified regular-file identities and their lazy content
/// locators. The caller must additionally witness selection and topology
/// (directory membership, symlinks, and negative lookups).
#[derive(Serialize, Deserialize)]
pub struct InstalledTreeRecord {
    manifest: TreeManifest,
    files: BTreeMap<ContentId, Vec<LocalFile>>,
    hardlinks: BTreeMap<TreePath, FileVersion>,
}

impl InstalledTreeRecord {
    /// Capture only a fully local, mature, already verified tree.
    pub fn from_prepared(tree: &PreparedTree) -> Option<Self> {
        let files = tree
            .content
            .0
            .iter()
            .map(|(id, source)| {
                let Some(PreparedSource::File(locators)) = &source.local else {
                    return None;
                };
                if !source.references.is_empty() {
                    return None;
                }
                let paths = std::iter::once(&locators.primary)
                    .chain(&locators.alternatives)
                    .map(|file| {
                        Some(LocalFile {
                            path: file.installation_path()?.as_os_str().as_bytes().to_vec(),
                            version: FileVersion::from(&file.stat),
                        })
                    })
                    .collect::<Option<Vec<_>>>()?;
                Some((*id, paths))
            })
            .collect::<Option<BTreeMap<_, _>>>()?;
        Some(Self {
            manifest: (*tree.manifest).clone(),
            files,
            hardlinks: (*tree.hardlink_sources).clone(),
        })
    }

    /// Check every local locator under the current caller credentials.
    /// This does no data opens, hashing, or descriptor IPC. Fresh or changed
    /// observations cannot authorize reuse, even if a filename is unchanged.
    pub fn restore(self) -> Result<Option<PreparedTree>> {
        let (id, blobs) = self.manifest.identity_and_blobs()?;
        ensure!(
            self.files.keys().eq(blobs.keys()),
            "installed tree source closure mismatch"
        );
        let mut sources = ContentSources::default();
        for (digest, files) in self.files {
            ensure!(!files.is_empty(), "installed tree has no source locator");
            let blob = BlobRef {
                id: digest,
                size: blobs[&digest],
            };
            for file in files {
                let path = PathBuf::from(std::ffi::OsStr::from_bytes(&file.path));
                ensure!(path.is_absolute(), "relative installed source locator");
                let Ok(stat) = lstat(&path) else {
                    return Ok(None);
                };
                if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile
                    || !file.version.is_mature()
                    || FileVersion::from(&stat) != file.version
                    || u64::try_from(stat.st_size)? != blob.size
                    || accessat(CWD, &path, Access::READ_OK, AtFlags::EACCESS).is_err()
                {
                    return Ok(None);
                }
                sources.add_file(blob, PreparedFile::path(path, None, stat, true))?;
            }
        }
        Ok(Some(PreparedTree {
            id,
            manifest: Arc::new(self.manifest),
            content: sources.finish(&blobs)?,
            hardlink_sources: Arc::new(self.hardlinks),
        }))
    }
}

impl PreparedTree {
    /// Union independently selected toolchain inventories. Overlapping
    /// placements must identify the same inode metadata and content.
    /// Keep all verified local locators and reference providers.
    pub fn union(self, other: Self) -> Result<Self> {
        ensure!(
            self.manifest.root == other.manifest.root,
            "different tree root metadata"
        );
        let mut manifest = (*self.manifest).clone();
        for (path, entry) in &other.manifest.entries {
            match manifest.entries.entry(path.clone()) {
                Entry::Vacant(slot) => {
                    slot.insert(entry.clone());
                }
                Entry::Occupied(slot) => ensure!(
                    slot.get() == entry,
                    "conflicting toolchain inventory at {path:?}"
                ),
            }
        }
        let mut hardlinks = (*self.hardlink_sources).clone();
        for (path, version) in other.hardlink_sources.iter() {
            ensure!(
                hardlinks
                    .insert(path.clone(), *version)
                    .is_none_or(|old| old == *version),
                "conflicting toolchain inode provenance"
            );
        }
        let mut sources = ContentSources((*self.content.0).clone());
        for (&id, source) in other.content.0.iter() {
            let blob = BlobRef {
                id,
                size: source.size,
            };
            match &source.local {
                Some(PreparedSource::File(files)) => {
                    for file in std::iter::once(&files.primary).chain(&files.alternatives) {
                        sources.add_file(blob, file.clone())?;
                    }
                }
                Some(PreparedSource::Bytes(bytes)) => sources.add_bytes(blob, Arc::clone(bytes))?,
                None => {}
            }
            for provider in &source.references {
                sources.add_reference(blob, provider.clone())?;
            }
        }
        let (id, blobs) = manifest.identity_and_blobs()?;
        Ok(Self {
            id,
            manifest: Arc::new(manifest),
            content: sources.finish(&blobs)?,
            hardlink_sources: Arc::new(hardlinks),
        })
    }
}
