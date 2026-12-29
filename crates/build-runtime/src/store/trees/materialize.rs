use std::{
    collections::BTreeMap,
    ffi::OsStr,
    fs::{self, OpenOptions},
    io,
    os::unix::{ffi::OsStrExt, fs::symlink},
    path::{Path, PathBuf},
    sync::Arc,
};

use anyhow::{Context, Result, ensure};
use tempfile::TempDir;

use super::{TreeLease, overlay::OverlayPlan};
use crate::tree_fs::{apply_metadata, restore_mutable_directories, set_timestamp};
use crate::{
    BlobRef, MaterializationStats, MaterializedTree, TreeEntry, TreeMetadata, TreePath,
    materialize_tree,
};

/// Private file bindings for changed entries of a composed tree.
/// The target lease pins its blobs; the cached base holds the unchanged files.
pub struct OverlayFiles {
    lease: Arc<TreeLease>,
    directory: TempDir,
    pub(super) replacements: BTreeMap<TreePath, PathBuf>,
    pub(crate) stats: MaterializationStats,
}

impl OverlayFiles {
    pub(super) const fn lease(&self) -> &Arc<TreeLease> {
        &self.lease
    }

    pub(super) fn manifest(&self) -> &crate::TreeManifest {
        self.lease.manifest()
    }
}

impl Drop for OverlayFiles {
    fn drop(&mut self) {
        // Per-action directory overlays are immutable inside the sandbox,
        // but may have mode 000 or other restrictive metadata. Restore only
        // directory modes, without following symlinks, before TempDir cleanup.
        for path in self.replacements.values() {
            if path.is_dir() {
                restore_mutable_directories(path);
            }
        }
    }
}

impl TreeLease {
    /// Materialize only planned private file and complete directory overlays
    /// from the target lease, preserving original mode, mtime and hardlinks.
    pub(crate) fn materialize_overlays(
        self: Arc<Self>,
        plan: &OverlayPlan,
        parent: &Path,
        check: &mut crate::Checkpoint<'_>,
    ) -> Result<OverlayFiles> {
        let directory = tempfile::Builder::new()
            .prefix("build-file-overlays-")
            .tempdir_in(parent)?;
        // Own the partially materialized subtrees from the outset. Any
        // mid-operation failure runs the same safe cleanup as success, even
        // if an already-created child directory has restrictive permissions.
        let mut overlays = OverlayFiles {
            lease: self,
            directory,
            replacements: BTreeMap::new(),
            stats: MaterializationStats::default(),
        };
        for (index, path) in plan.files.iter().enumerate() {
            check()?;
            let Some(TreeEntry::File { blob, metadata }) =
                overlays.lease.manifest().entries.get(path)
            else {
                anyhow::bail!("overlay source must be a regular file");
            };
            let physical = overlays.directory.path().join(format!("file-{index}"));
            overlays
                .lease
                .materialize_file(*blob, &physical, &mut overlays.stats, check)?;
            apply_metadata(&physical, *metadata)?;
            ensure!(
                overlays
                    .replacements
                    .insert(path.clone(), physical)
                    .is_none(),
                "duplicate overlay path"
            );
        }
        for (index, anchor) in plan.directories.iter().enumerate() {
            check()?;
            let physical = overlays.directory.path().join(format!("dir-{index}"));
            ensure!(
                overlays
                    .replacements
                    .insert(anchor.clone(), physical.clone())
                    .is_none(),
                "duplicate overlay directory"
            );
            overlays.lease.materialize_overlay_subtree(
                Some(anchor),
                &physical,
                &mut overlays.stats,
                false,
                check,
            )?;
        }
        Ok(overlays)
    }

    /// Copy an admitted writable region from the exact backing lease, not
    /// by reopening every path through its FUSE presentation. Preserve the
    /// modes exposed by that presentation and use independent reflinked or
    /// streamed destination inodes.
    pub(super) fn materialize_writable_subtree(
        &self,
        anchor: Option<&TreePath>,
        destination: &Path,
        check: &mut crate::Checkpoint<'_>,
    ) -> Result<MaterializationStats> {
        let mut stats = MaterializationStats::default();
        self.materialize_overlay_subtree(anchor, destination, &mut stats, true, check)?;
        Ok(stats)
    }

    /// Build a complete private subtree of the exact target manifest.
    fn materialize_overlay_subtree(
        &self,
        anchor: Option<&TreePath>,
        destination: &Path,
        stats: &mut MaterializationStats,
        virtual_modes: bool,
        check: &mut crate::Checkpoint<'_>,
    ) -> Result<()> {
        let manifest = self.manifest();
        let root_metadata = if let Some(anchor) = anchor {
            let Some(TreeEntry::Directory(metadata)) = manifest.entries.get(anchor) else {
                anyhow::bail!("overlay anchor must be a directory");
            };
            *metadata
        } else {
            manifest.root
        };
        let apply = |path: &Path, mut metadata: TreeMetadata| {
            if virtual_modes {
                // VirtualFs::node_attr exposes ordinary permission bits.
                metadata.mode &= 0o777;
            }
            apply_metadata(path, metadata)
        };
        let prefix = anchor.map_or_else(Vec::new, |path| [path.as_bytes(), b"/"].concat());
        check()?;
        fs::create_dir(destination)?;
        let mut links = Vec::new();
        let mut dirs = Vec::new();
        for (path, entry) in manifest.entries.range::<[u8], _>((
            std::ops::Bound::Included(prefix.as_slice()),
            std::ops::Bound::Unbounded,
        )) {
            let Some(remainder) = path.as_bytes().strip_prefix(prefix.as_slice()) else {
                break;
            };
            check()?;
            let physical = destination.join(OsStr::from_bytes(remainder));
            match entry {
                TreeEntry::Directory(_) => {
                    fs::create_dir(&physical)?;
                    dirs.push((physical, entry));
                }
                TreeEntry::File { blob, metadata } => {
                    self.materialize_file(*blob, &physical, stats, check)?;
                    apply(&physical, *metadata)?;
                }
                TreeEntry::Symlink { target, modified } => {
                    symlink(OsStr::from_bytes(target), &physical)?;
                    set_timestamp(&physical, *modified)?;
                }
                TreeEntry::Hardlink(target) => {
                    let referent = target
                        .as_bytes()
                        .strip_prefix(prefix.as_slice())
                        .context("overlay hardlink target crosses subtree boundary")?;
                    links.push((destination.join(OsStr::from_bytes(referent)), physical));
                }
            }
        }
        // Hardlink target may sort after its aliases; create all target inodes
        // first, preserving one inode and st_nlink across the entire group.
        for (target, alias) in links {
            check()?;
            fs::hard_link(target, alias)?;
        }
        // Parent metadata is applied last so creation does not disturb mtime.
        for (path, entry) in dirs.into_iter().rev() {
            check()?;
            if let TreeEntry::Directory(metadata) = entry {
                apply(&path, *metadata)?;
            }
        }
        check()?;
        apply(destination, root_metadata)?;
        check()
    }

    /// Materialize a validated tree in a fresh private directory on the
    /// selected filesystem. Try a filesystem copy-on-write clone for each regular file,
    /// then a streamed copy if cloning is unsupported. Never hardlink a CAS
    /// inode into a consumer tree: permissions and writers must be isolated.
    ///
    /// # Errors
    /// Returns an error for invalid data or failed filesystem operations.
    pub fn materialize(
        &self,
        parent: &Path,
        check: &mut crate::Checkpoint<'_>,
    ) -> Result<MaterializedTree> {
        let mut stats = MaterializationStats::default();
        let mut tree = materialize_tree(self.manifest(), parent, check, |blob, path, check| {
            self.materialize_file(blob, path, &mut stats, check)
        })?;
        tree.stats = stats;
        Ok(tree)
    }

    fn materialize_file(
        &self,
        blob: BlobRef,
        path: &Path,
        stats: &mut MaterializationStats,
        check: &mut crate::Checkpoint<'_>,
    ) -> Result<()> {
        check()?;
        let decoded = self.open_decoded(blob.id)?;
        let mut destination = crate::process_spawn::ProtectedFile::open(|| {
            OpenOptions::new().write(true).create_new(true).open(path)
        })?;
        let cloned = !decoded.is_encoded()
            && crate::try_reflink(decoded.physical_file(), &destination)
                .context("clone native content into build tree")?;
        if cloned {
            stats.cloned_files = stats
                .cloned_files
                .checked_add(1)
                .context("clone count overflow")?;
        } else {
            // The destination belongs exclusively to us, including if
            // an unsupported clone attempt modified part of its size.
            destination.set_len(0)?;
            let copied = io::copy(
                &mut crate::checkpoint::CheckedReader::new(decoded, check),
                &mut destination,
            )?;
            ensure!(copied == blob.size, "incomplete tree file copy");
            stats.copied_files = stats
                .copied_files
                .checked_add(1)
                .context("copy count overflow")?;
            stats.copied_bytes = stats
                .copied_bytes
                .checked_add(copied)
                .context("copied size overflow")?;
        }
        ensure!(
            destination.metadata()?.len() == blob.size,
            "tree file length mismatch"
        );
        Ok(())
    }
}

#[cfg(test)]
mod cleanup_tests {
    use super::*;
    use crate::{NativeStore, TreeEntry, TreePath};
    use std::fs::File;

    fn verify_private_region(
        region: &Path,
        physical: &File,
        bytes: &[u8],
        metadata: TreeMetadata,
        directory: TreeMetadata,
    ) -> Result<()> {
        use std::os::unix::fs::MetadataExt as _;
        let path = region.join("source.rlib");
        let stat = fs::metadata(&path)?;
        assert_eq!(stat.mode() & 0o7777, metadata.mode);
        assert_eq!(region.metadata()?.mode() & 0o7777, directory.mode & 0o777);
        assert_eq!(stat.mtime(), metadata.modified.seconds);
        assert_eq!(stat.mtime_nsec(), i64::from(metadata.modified.nanoseconds));
        assert_eq!(
            region.metadata()?.mtime_nsec(),
            i64::from(directory.modified.nanoseconds)
        );
        assert_eq!(stat.nlink(), 2);
        assert_eq!(stat.ino(), fs::metadata(region.join("alias.rlib"))?.ino());
        assert_ne!(
            (stat.dev(), stat.ino()),
            (physical.metadata()?.dev(), physical.metadata()?.ino())
        );
        assert_eq!(fs::read(&path)?, bytes);
        assert_eq!(
            fs::read_link(region.join("tool-link"))?,
            Path::new("source.rlib")
        );
        assert!(!region.join("out-adjacent").exists());
        fs::write(&path, b"private changed data")?;
        assert_eq!(
            fs::read(region.join("alias.rlib"))?,
            b"private changed data"
        );
        Ok(())
    }

    #[test]
    fn writable_region_uses_reflink_or_cross_device_copy_without_sharing_inodes() -> Result<()> {
        use std::{io::Read as _, os::unix::fs::MetadataExt as _};
        let temp = tempfile::tempdir()?;
        let store = NativeStore::open(&temp.path().join("store"))?;
        let bytes = b"private Rust dependency payload".repeat(64 * 1024);
        let staged = store.stage(bytes.as_slice())?;
        let blob = staged.reference();
        let anchor = TreePath::new(b"out".to_vec())?;
        let source = TreePath::new(b"out/source.rlib".to_vec())?;
        let directory = TreeMetadata {
            mode: 0o1770,
            modified: crate::TreeTimestamp {
                seconds: 1_153_704_090,
                nanoseconds: 123_456_789,
            },
        };
        let metadata = TreeMetadata {
            mode: 0o640,
            modified: directory.modified,
        };
        let lease = store.publish_tree_pinned(
            &crate::TreeManifest {
                root: TreeMetadata::COMPILER_DIRECTORY,
                entries: BTreeMap::from([
                    (anchor.clone(), TreeEntry::Directory(directory)),
                    (source.clone(), TreeEntry::File { blob, metadata }),
                    (
                        TreePath::new(b"out/alias.rlib".to_vec())?,
                        TreeEntry::Hardlink(source),
                    ),
                    (
                        TreePath::new(b"out/tool-link".to_vec())?,
                        TreeEntry::Symlink {
                            target: b"source.rlib".to_vec(),
                            modified: metadata.modified,
                        },
                    ),
                    (
                        TreePath::new(b"out-adjacent".to_vec())?,
                        TreeEntry::File { blob, metadata },
                    ),
                ]),
            },
            vec![staged],
        )?;
        let (physical, encoding) = lease.open_physical(blob.id)?;
        let probe = tempfile::tempfile_in(temp.path())?;
        let clone_supported =
            encoding == crate::BlobEncoding::Raw && crate::try_reflink(&physical, &probe)?;
        let same = temp.path().join("same");
        let start = std::time::Instant::now();
        let stats = lease.materialize_writable_subtree(Some(&anchor), &same, &mut || Ok(()))?;
        let same_elapsed = start.elapsed();
        let cross = tempfile::tempdir_in("/dev/shm")?;
        assert_ne!(physical.metadata()?.dev(), cross.path().metadata()?.dev());
        let other = cross.path().join("other");
        let start = std::time::Instant::now();
        let fallback = lease.materialize_writable_subtree(Some(&anchor), &other, &mut || Ok(()))?;
        let fallback_elapsed = start.elapsed();
        assert_eq!(fallback.cloned_files, 0);
        assert_eq!(fallback.copied_files, 1);
        assert_eq!(fallback.copied_bytes, blob.size);
        assert_eq!(stats.cloned_files, u64::from(clone_supported));
        assert_eq!(stats.copied_files, u64::from(!clone_supported));
        assert_eq!(
            stats.copied_bytes,
            if clone_supported { 0 } else { blob.size }
        );
        for region in [&same, &other] {
            verify_private_region(region, &physical, &bytes, metadata, directory)?;
        }
        let mut original = Vec::new();
        lease.open_blob(blob.id)?.read_to_end(&mut original)?;
        assert_eq!(original, bytes);
        eprintln!(
            "writable region fixture: {} logical bytes; same-device {stats:?} in {same_elapsed:?}; other-device {fallback:?} in {fallback_elapsed:?}",
            blob.size
        );
        Ok(())
    }

    #[test]
    fn cancelled_writable_fallback_removes_partial_private_region() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let input = temp.path().join("input");
        fs::create_dir_all(input.join("out"))?;
        fs::write(input.join("out/large.rlib"), vec![7; 4 * 1024 * 1024])?;
        let store = NativeStore::open(&temp.path().join("store"))?;
        let lease = store.capture_tree(&input)?;
        // The small tmpfs fixture forces the independent copy fallback.
        let scratch = tempfile::tempdir_in("/dev/shm")?;
        let mut mounted = store.mount_tree_protected(
            0,
            lease,
            scratch.path(),
            &[PathBuf::from("out")],
            &mut || Ok(()),
        )?;
        let mut observed_partial = false;
        let result = mounted.mark_writable(Path::new("out"), &mut || {
            for entry in fs::read_dir(scratch.path())? {
                let path = entry?.path().join("mutable-0/large.rlib");
                if let Ok(stat) = path.metadata()
                    && stat.len() > 0
                    && stat.len() < 4 * 1024 * 1024
                {
                    observed_partial = true;
                    anyhow::bail!("cancelled writable copy");
                }
            }
            Ok(())
        });
        assert!(result.is_err());
        assert!(observed_partial);
        assert!(mounted.writable_path(Path::new("out")).is_err());
        drop(mounted);
        assert_eq!(fs::read_dir(scratch.path())?.count(), 0);
        Ok(())
    }

    #[test]
    fn cancelled_materialization_removes_partially_copied_tree() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let input = temp.path().join("input");
        fs::create_dir(&input)?;
        let size = 4 * 1024 * 1024;
        File::create(input.join("data"))?.set_len(size)?;
        let store = NativeStore::open(&temp.path().join("store"))?;
        let lease = store.capture_tree(&input)?;
        let scratch = temp.path().join("scratch");
        fs::create_dir(&scratch)?;
        let mut partial = false;
        let result = lease.materialize(&scratch, &mut || {
            for entry in fs::read_dir(&scratch)? {
                let path = entry?.path().join("root/data");
                if let Ok(metadata) = path.metadata()
                    && metadata.len() > 0
                    && metadata.len() < size
                {
                    partial = true;
                    anyhow::bail!("cancelled during materialization");
                }
            }
            Ok(())
        });
        assert!(result.is_err());
        assert!(partial);
        assert_eq!(fs::read_dir(&scratch)?.count(), 0);
        Ok(())
    }

    #[test]
    fn failed_directory_overlay_cleans_partially_constructed_scratch() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let input = temp.path().join("input");
        fs::create_dir_all(input.join("src/work/inner"))?;
        fs::write(input.join("src/work/inner/good"), b"good")?;
        fs::write(input.join("src/work/zz-broken"), b"missing blob")?;
        let store = NativeStore::open(&temp.path().join("store"))?;
        let lease = store.capture_tree(&input)?;
        let missing_path = TreePath::new(b"src/work/zz-broken".to_vec())?;
        let Some(TreeEntry::File { blob, .. }) = lease.manifest().entries.get(&missing_path) else {
            anyhow::bail!("test blob not captured");
        };
        // Model a storage read failure after the region root, nested
        // directories and preceding regular files have been created.
        fs::remove_file(lease.state.data.inner.generated_blob_path(blob.id))?;
        let scratch = temp.path().join("scratch");
        fs::create_dir(&scratch)?;
        let plan = OverlayPlan {
            files: Vec::new(),
            directories: vec![TreePath::new(b"src/work".to_vec())?],
            materialized_entries: 4,
        };
        assert!(
            Arc::new(lease)
                .materialize_overlays(&plan, &scratch, &mut || Ok(()))
                .is_err()
        );
        assert_eq!(fs::read_dir(&scratch)?.count(), 0);
        Ok(())
    }
}
