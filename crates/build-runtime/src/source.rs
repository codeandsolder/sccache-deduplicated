//! Metadata and mutation detection for regular source files and snapshots.
use anyhow::{Result, ensure};
use rustix::fs::Stat;
#[cfg(feature = "store")]
use rustix::{
    fd::AsFd,
    fs::{AtFlags, Dir, FileType, Mode, OFlags, fstat, openat, readlinkat, statat},
};
#[cfg(feature = "store")]
use std::{collections::BTreeMap, ffi::OsStr, os::unix::ffi::OsStrExt};
use std::{fs::File, os::fd::AsRawFd, path::PathBuf};

pub(crate) use crate::file_version::{FileVersion, version_is_mature};
#[cfg(feature = "store")]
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

/// Snapshot a quiescent directory through its descriptor. File handling is
/// delegated to the caller; directory topology, symlinks, hardlinks, and
/// mutation checks have a single implementation.
#[cfg(feature = "store")]
pub fn capture_tree(
    fd: &impl AsFd,
    file_sink: impl FnMut(&TreePath, File, &Stat) -> Result<BlobRef>,
) -> Result<TreeManifest> {
    let stat = fstat(fd)?;
    let mut capture = Capture {
        file_sink,
        entries: BTreeMap::new(),
        links: BTreeMap::new(),
    };
    capture.directory(fd, b"")?;
    unchanged(&stat, &fstat(fd)?)?;
    let manifest = TreeManifest {
        root: metadata(&stat)?,
        entries: capture.entries,
    };
    manifest.validate()?;
    Ok(manifest)
}

#[cfg(feature = "store")]
struct Capture<F> {
    file_sink: F,
    entries: BTreeMap<TreePath, TreeEntry>,
    links: BTreeMap<(u64, u64), (TreePath, FileVersion)>,
}

#[cfg(feature = "store")]
impl<F: FnMut(&TreePath, File, &Stat) -> Result<BlobRef>> Capture<F> {
    fn directory(&mut self, dir: &impl AsFd, prefix: &[u8]) -> Result<()> {
        let mut names = Vec::new();
        for entry in Dir::read_from(dir)? {
            let entry = entry?;
            let name = entry.file_name().to_bytes();
            if name != b"." && name != b".." {
                names.push(name.to_vec());
            }
        }
        names.sort_unstable();
        for name in names {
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
                    self.directory(&child, relative.as_bytes())?;
                    unchanged(&stat, &fstat(&child)?)?;
                    TreeEntry::Directory(metadata(&stat)?)
                }
                FileType::RegularFile => self.regular(dir, name, &relative, &stat)?,
                FileType::Symlink => TreeEntry::Symlink {
                    target: readlinkat(dir, name, Vec::new())?.into_bytes(),
                    modified: timestamp(&stat)?,
                },
                _ => anyhow::bail!("unsupported entry in native snapshot"),
            };
            unchanged(&stat, &statat(dir, name, AtFlags::SYMLINK_NOFOLLOW)?)?;
            self.entries.insert(relative, entry);
        }
        Ok(())
    }

    fn regular(
        &mut self,
        dir: &impl AsFd,
        name: &OsStr,
        path: &TreePath,
        stat: &Stat,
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
            OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK,
            Mode::empty(),
        )?);
        unchanged(stat, &fstat(&file)?)?;
        let reference = (self.file_sink)(path, file, stat)?;
        if stat.st_nlink > 1 {
            self.links
                .insert(identity, (path.clone(), FileVersion::from(stat)));
        }
        Ok(TreeEntry::File {
            blob: reference,
            metadata: metadata(stat)?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustix::fs::fstat;

    #[cfg(feature = "store")]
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
            file_sink: |_: &TreePath, mut file: File, stat: &Stat| {
                let mut bytes = Vec::new();
                file.read_to_end(&mut bytes)?;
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
            capture.regular(&dir, OsStr::new("a"), &a, &first)?,
            TreeEntry::File { .. }
        ));
        let alias = statat(&dir, "b", AtFlags::SYMLINK_NOFOLLOW)?;
        assert_eq!(
            capture.regular(&dir, OsStr::new("b"), &b, &alias)?,
            TreeEntry::Hardlink(a)
        );
        // Change the shared inode between observations. Different size
        // makes the regression independent of filesystem timestamp granularity.
        fs::write(temp.path().join("b"), b"changed content")?;
        let changed = statat(&dir, "b", AtFlags::SYMLINK_NOFOLLOW)?;
        assert!(
            capture
                .regular(&dir, OsStr::new("b"), &b, &changed)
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
