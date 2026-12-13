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
    clock: crate::MetadataClock,
    manifest: TreeManifest,
    files: BTreeMap<ContentId, Vec<LocalFile>>,
    hardlinks: BTreeMap<TreePath, FileVersion>,
}

impl InstalledTreeRecord {
    /// Capture only a fully local, mature, already verified tree.
    #[must_use = "only a complete mature record can authorize reuse"]
    pub fn from_prepared(tree: &PreparedTree) -> Option<Self> {
        let clock = crate::MetadataClock::capture()?;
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
                            path: file
                                .installation_path(clock)?
                                .as_os_str()
                                .as_bytes()
                                .to_vec(),
                            version: FileVersion::from(&file.stat),
                        })
                    })
                    .collect::<Option<Vec<_>>>()?;
                Some((*id, paths))
            })
            .collect::<Option<BTreeMap<_, _>>>()?;
        Some(Self {
            clock,
            manifest: (*tree.manifest).clone(),
            files,
            hardlinks: (*tree.hardlink_sources).clone(),
        })
    }

    /// Check every local locator under the current caller credentials.
    /// This does no data opens, hashing, or descriptor IPC. Fresh or changed
    /// observations cannot authorize reuse, even if a filename is unchanged.
    ///
    /// # Errors
    /// Invalid manifest or inconsistent content closure in the retained record.
    pub fn restore(self) -> Result<Option<PreparedTree>> {
        if !self.clock.is_current() {
            return Ok(None);
        }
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
                let Some(stat) = current_file(&path, file.version, blob.size) else {
                    return Ok(None);
                };
                sources.add_file(blob, PreparedFile::path(path, None, stat, Some(self.clock)))?;
            }
        }
        if !self.clock.is_current() {
            return Ok(None);
        }
        Ok(Some(PreparedTree {
            id,
            manifest: Arc::new(self.manifest),
            content: sources.finish(&blobs)?,
            hardlink_sources: Arc::new(self.hardlinks),
        }))
    }
}

// A locator admitted from a mature observation must still be readable and
// identify the same regular inode in the caller's current namespace.
fn current_file(path: &Path, version: FileVersion, size: u64) -> Option<Stat> {
    let stat = lstat(path).ok()?;
    (FileType::from_raw_mode(stat.st_mode) == FileType::RegularFile
        && version.is_mature()
        && FileVersion::from(&stat) == version
        && u64::try_from(stat.st_size).ok()? == size
        && accessat(CWD, path, Access::READ_OK, AtFlags::EACCESS).is_ok())
    .then_some(stat)
}

impl PreparedTree {
    /// Whether a freshly selected duplicate file still has the exact mature
    /// local provenance admitted for this placement.
    #[must_use = "only a verified current placement can be reused"]
    pub fn has_current_local_file(&self, destination: &TreePath, path: &Path) -> bool {
        let Some(TreeEntry::File { blob, .. }) = self.manifest.entries.get(destination) else {
            return false;
        };
        let Some(PreparedSource::File(locators)) = self
            .content
            .0
            .get(&blob.id)
            .and_then(|source| source.local.as_ref())
        else {
            return false;
        };
        let Some(clock) = crate::MetadataClock::capture() else {
            return false;
        };
        std::iter::once(&locators.primary)
            .chain(&locators.alternatives)
            .any(|locator| {
                locator.installation_path(clock) == Some(path)
                    && current_file(path, FileVersion::from(&locator.stat), blob.size).is_some()
            })
    }

    /// Reject conflicting observations of the same installed placement
    /// before composing independently selected immutable layers.
    ///
    /// # Errors
    /// Different entries or caller inode provenance for an overlapping path.
    pub fn validate_installation_overlap(&self, other: &Self) -> Result<()> {
        let (small, large) = if self.manifest.entries.len() <= other.manifest.entries.len() {
            (self, other)
        } else {
            (other, self)
        };
        for (path, entry) in &small.manifest.entries {
            if let Some(previous) = large.manifest.entries.get(path) {
                ensure!(
                    previous == entry
                        && small.hardlink_sources.get(path) == large.hardlink_sources.get(path),
                    "conflicting toolchain inventory at {path:?}"
                );
            }
        }
        Ok(())
    }
}
