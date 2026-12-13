//! Metadata and mutation detection for regular source files and snapshots.
use anyhow::{Result, ensure};
use rustix::fs::Stat;
use rustix::{
    fd::AsFd,
    fs::{AtFlags, CWD, Dir, FileType, Mode, OFlags, fstat, openat, readlinkat, statat},
};
use std::{collections::BTreeMap, ffi::OsStr, os::unix::ffi::OsStrExt};
use std::{fs::File, os::fd::AsRawFd, path::PathBuf};

pub use crate::file_version::{FileVersion, version_is_mature};
use crate::{BlobRef, TreeEntry, TreeManifest, TreePath};
use crate::{TreeMetadata, TreeTimestamp};

/// Clone the complete file into an independent destination inode when the
/// filesystem supports it. A false result means that the caller must reset
/// its private destination and use ordinary copying.
/// # Errors
/// Returns unexpected filesystem errors rather than treating them as lack
/// of cloning support.
pub fn try_reflink(source: &File, destination: &File) -> std::io::Result<bool> {
    use rustix::io::Errno;
    match rustix::fs::ioctl_ficlone(destination, source) {
        Ok(()) => Ok(true),
        Err(Errno::OPNOTSUPP | Errno::XDEV | Errno::INVAL | Errno::NOTTY | Errno::NOSYS) => {
            Ok(false)
        }
        Err(error) => Err(error.into()),
    }
}

pub fn descriptor_path(file: &File) -> PathBuf {
    PathBuf::from(format!("/proc/self/fd/{}", file.as_raw_fd()))
}

pub fn timestamp(stat: &Stat) -> Result<TreeTimestamp> {
    Ok(TreeTimestamp {
        seconds: stat.st_mtime,
        nanoseconds: u32::try_from(stat.st_mtime_nsec)?,
    })
}

pub fn metadata(stat: &Stat) -> Result<TreeMetadata> {
    Ok(TreeMetadata {
        mode: stat.st_mode & 0o7777,
        modified: timestamp(stat)?,
    })
}

pub fn same_version(before: &Stat, after: &Stat) -> bool {
    FileVersion::from(before) == FileVersion::from(after)
}

pub fn unchanged(before: &Stat, after: &Stat) -> Result<()> {
    ensure!(
        same_version(before, after),
        "native snapshot changed during capture"
    );
    Ok(())
}

/// Hash the complete regular inode using positional reads. A shared descriptor
/// may have been read or seeked by its owner; neither its offset nor its path
/// is part of the content identity.
pub fn hash_file(file: &File, stat: &Stat, check: &mut crate::Checkpoint<'_>) -> Result<BlobRef> {
    use std::io::{self, Read};
    use std::os::unix::fs::FileExt;

    struct Positional<'a> {
        file: &'a File,
        offset: u64,
    }
    impl Read for Positional<'_> {
        fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
            let count = self.file.read_at(bytes, self.offset)?;
            self.offset += u64::try_from(count).map_err(io::Error::other)?;
            Ok(count)
        }
    }
    let size = u64::try_from(stat.st_size)?;
    let reader = Positional { file, offset: 0 };
    let blob =
        crate::blob_digest::hash_exact(crate::checkpoint::CheckedReader::new(reader, check), size)?;
    unchanged(stat, &fstat(file)?)?;
    log::trace!(target: "native_digest_read", "source bytes={} blob={}", blob.size, blake3::Hash::from_bytes(blob.id.0).to_hex());
    Ok(blob)
}

/// Reopen the data of a pinned regular inode, not its original pathname.
pub fn open_pinned_data(file: &File, stat: &Stat) -> Result<File> {
    ensure!(
        FileType::from_raw_mode(stat.st_mode) == FileType::RegularFile,
        "capture source is not a regular file"
    );
    unchanged(stat, &fstat(file)?)?;
    let data = File::from(openat(
        CWD,
        descriptor_path(file),
        OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NONBLOCK,
        Mode::empty(),
    )?);
    unchanged(stat, &fstat(&data)?)?;
    Ok(data)
}

/// Snapshot a quiescent directory through its descriptor. File handling is
/// delegated to the caller; directory topology, symlinks, hardlinks, and
/// mutation checks have a single implementation. The callback receives an
/// identity-only descriptor; it may resolve retained content without reading it.
pub fn capture_tree(
    fd: &impl AsFd,
    check: &mut crate::Checkpoint<'_>,
    file_sink: impl FnMut(&TreePath, File, &Stat, &mut crate::Checkpoint<'_>) -> Result<BlobRef>,
) -> Result<TreeManifest> {
    check()?;
    let stat = fstat(fd)?;
    ensure!(
        FileType::from_raw_mode(stat.st_mode) == FileType::Directory,
        "capture root is not a directory"
    );
    let mut capture = Capture {
        file_sink,
        entries: BTreeMap::new(),
        links: BTreeMap::new(),
    };
    capture.directory(fd, b"", check)?;
    unchanged(&stat, &fstat(fd)?)?;
    let manifest = TreeManifest {
        root: metadata(&stat)?,
        entries: capture.entries,
    };
    manifest.validate()?;
    check()?;
    Ok(manifest)
}

struct Capture<F> {
    file_sink: F,
    entries: BTreeMap<TreePath, TreeEntry>,
    links: BTreeMap<(u64, u64), (TreePath, FileVersion)>,
}

impl<F: FnMut(&TreePath, File, &Stat, &mut crate::Checkpoint<'_>) -> Result<BlobRef>> Capture<F> {
    fn directory(
        &mut self,
        dir: &impl AsFd,
        prefix: &[u8],
        check: &mut crate::Checkpoint<'_>,
    ) -> Result<()> {
        check()?;
        let mut names = Vec::new();
        for entry in Dir::read_from(dir)? {
            check()?;
            let entry = entry?;
            let name = entry.file_name().to_bytes();
            if name != b"." && name != b".." {
                names.push(name.to_vec());
            }
        }
        names.sort_unstable();
        for name in names {
            check()?;
            let mut path = prefix.to_vec();
            if !path.is_empty() {
                path.push(b'/');
            }
            path.extend_from_slice(&name);
            let relative = TreePath::new(path)?;
            let name = OsStr::from_bytes(&name);
            let stat = statat(dir, name, AtFlags::SYMLINK_NOFOLLOW)?;
            let entry = match FileType::from_raw_mode(stat.st_mode) {
                FileType::Directory => {
                    let child = openat(
                        dir,
                        name,
                        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
                        Mode::empty(),
                    )?;
                    unchanged(&stat, &fstat(&child)?)?;
                    self.directory(&child, relative.as_bytes(), check)?;
                    unchanged(&stat, &fstat(&child)?)?;
                    TreeEntry::Directory(metadata(&stat)?)
                }
                FileType::RegularFile | FileType::Symlink => {
                    self.inode_entry(dir, name, &relative, &stat, check)?
                }
                _ => anyhow::bail!("unsupported entry in native snapshot"),
            };
            unchanged(&stat, &statat(dir, name, AtFlags::SYMLINK_NOFOLLOW)?)?;
            self.entries.insert(relative, entry);
        }
        Ok(())
    }

    fn inode_entry(
        &mut self,
        dir: &impl AsFd,
        name: &OsStr,
        path: &TreePath,
        stat: &Stat,
        check: &mut crate::Checkpoint<'_>,
    ) -> Result<TreeEntry> {
        let identity = (stat.st_dev, stat.st_ino);
        if let Some((target, first_version)) = self.links.get(&identity) {
            ensure!(
                *first_version == FileVersion::from(stat),
                "native snapshot hardlink changed between aliases"
            );
            return Ok(TreeEntry::Hardlink(target.clone()));
        }
        let file = File::from(openat(
            dir,
            name,
            OFlags::PATH | OFlags::CLOEXEC | OFlags::NOFOLLOW,
            Mode::empty(),
        )?);
        unchanged(stat, &fstat(&file)?)?;
        let entry = match FileType::from_raw_mode(stat.st_mode) {
            FileType::RegularFile => TreeEntry::File {
                blob: (self.file_sink)(path, file, stat, check)?,
                metadata: metadata(stat)?,
            },
            FileType::Symlink => {
                let target = readlinkat(&file, "", Vec::new())?.into_bytes();
                unchanged(stat, &fstat(&file)?)?;
                TreeEntry::Symlink {
                    target,
                    modified: timestamp(stat)?,
                }
            }
            _ => anyhow::bail!("unsupported linked inode in native snapshot"),
        };
        if stat.st_nlink > 1 {
            self.links
                .insert(identity, (path.clone(), FileVersion::from(stat)));
        }
        Ok(entry)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustix::fs::fstat;

    #[test]
    fn metadata_only_tree_walk_observes_cancellation() -> Result<()> {
        let directory = tempfile::tempdir()?;
        for index in 0..32 {
            std::os::unix::fs::symlink("target", directory.path().join(index.to_string()))?;
        }
        let root = File::open(directory.path())?;
        let mut calls = 0;
        let error = capture_tree(
            &root,
            &mut || {
                calls += 1;
                ensure!(calls < 12, "cancelled during directory traversal");
                Ok(())
            },
            |_, _, _, _| anyhow::bail!("no file callback expected"),
        )
        .expect_err("cancelled tree");
        assert!(
            error
                .to_string()
                .contains("cancelled during directory traversal")
        );
        Ok(())
    }

    #[test]
    fn hardlink_aliases_must_match_first_captured_inode_version() -> Result<()> {
        use std::{fs, io::Read as _};

        let temp = tempfile::tempdir()?;
        fs::write(temp.path().join("a"), b"original")?;
        fs::hard_link(temp.path().join("a"), temp.path().join("b"))?;
        let dir = File::open(temp.path())?;
        let a = TreePath::new(b"a".to_vec())?;
        let b = TreePath::new(b"b".to_vec())?;
        let mut capture = Capture {
            file_sink: |_: &TreePath, file: File, stat: &Stat, _: &mut crate::Checkpoint<'_>| {
                let mut bytes = Vec::new();
                open_pinned_data(&file, stat)?.read_to_end(&mut bytes)?;
                Ok(BlobRef {
                    id: crate::ContentId::of(&bytes),
                    size: u64::try_from(stat.st_size)?,
                })
            },
            entries: BTreeMap::new(),
            links: BTreeMap::new(),
        };
        let first = statat(&dir, "a", AtFlags::SYMLINK_NOFOLLOW)?;
        assert!(matches!(
            capture.inode_entry(&dir, OsStr::new("a"), &a, &first, &mut || Ok(()))?,
            TreeEntry::File { .. }
        ));
        let alias = statat(&dir, "b", AtFlags::SYMLINK_NOFOLLOW)?;
        assert_eq!(
            capture.inode_entry(&dir, OsStr::new("b"), &b, &alias, &mut || Ok(()))?,
            TreeEntry::Hardlink(a)
        );
        // Change the shared inode between observations. Different size
        // makes the regression independent of filesystem timestamp granularity.
        fs::write(temp.path().join("b"), b"changed content")?;
        let changed = statat(&dir, "b", AtFlags::SYMLINK_NOFOLLOW)?;
        assert!(
            capture
                .inode_entry(&dir, OsStr::new("b"), &b, &changed, &mut || Ok(()))
                .is_err()
        );
        Ok(())
    }

    #[test]
    fn metadata_cache_rejects_fresh_and_future_timestamps() -> Result<()> {
        let file = tempfile::tempfile()?;
        let recent = fstat(&file)?;
        assert!(!version_is_mature(&recent));
        let mut mature = recent;
        mature.st_ctime -= 10;
        mature.st_mtime -= 10;
        assert!(version_is_mature(&mature));
        let mut future = mature;
        future.st_ctime += 30;
        assert!(!version_is_mature(&future));
        Ok(())
    }
}
