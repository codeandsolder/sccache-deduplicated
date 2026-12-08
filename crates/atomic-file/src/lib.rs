//! Publish complete files from same-directory temporary inodes. The caller
//! chooses whether replacing an existing name is permitted and whether
//! recovery after power loss requires synchronizing the filesystem.

use std::{io, path::Path};

use anyhow::Result;
use tempfile::NamedTempFile;

/// Visibility is atomic for every mode; persistence guarantees differ.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Durability {
    /// Runtime-only marker or independently recoverable output.
    Atomic,
    /// Synchronize the file before publication; directory durability is
    /// either advisory or the responsibility of a larger transaction.
    File,
    /// Also synchronize the containing directory on Unix.
    Full,
}

fn parent(path: &Path) -> &Path {
    path.parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
}

/// Synchronize the directory entry after an enclosing transaction commits.
/// On non-Unix targets only file synchronization is provided.
///
/// # Errors
/// Returns an error if directory synchronization fails.
pub fn sync_parent(path: &Path) -> io::Result<()> {
    #[cfg(unix)]
    std::fs::File::open(parent(path))?.sync_all()?;
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

fn prepare(
    path: &Path,
    durability: Durability,
    write: impl FnOnce(&mut NamedTempFile) -> Result<()>,
) -> Result<NamedTempFile> {
    let mut temporary = NamedTempFile::new_in(parent(path))?;
    write(&mut temporary)?;
    if durability != Durability::Atomic {
        temporary.as_file().sync_all()?;
    }
    Ok(temporary)
}

fn finish(path: &Path, durability: Durability) -> Result<()> {
    if durability == Durability::Full {
        sync_parent(path)?;
    }
    Ok(())
}

/// Replace a destination with a complete file.
///
/// Readers see either the old inode or the complete replacement. A failed writer leaves the old name
/// untouched. A directory-sync failure occurs after visibility changed.
///
/// # Errors
/// Returns a writer, filesystem or durability error.
pub fn replace(
    path: &Path,
    durability: Durability,
    write: impl FnOnce(&mut NamedTempFile) -> Result<()>,
) -> Result<()> {
    prepare(path, durability, write)?
        .persist(path)
        .map_err(|error| error.error)?;
    finish(path, durability)
}

/// Publish only if the destination does not exist. A concurrent winner is
/// left untouched, and returns false. Errors from the writer are never
/// interpreted as an existing destination.
///
/// # Errors
/// Returns a writer, filesystem or durability error.
pub fn create_if_absent(
    path: &Path,
    durability: Durability,
    write: impl FnOnce(&mut NamedTempFile) -> Result<()>,
) -> Result<bool> {
    match prepare(path, durability, write)?.persist_noclobber(path) {
        Ok(_) => {
            finish(path, durability)?;
            Ok(true)
        }
        Err(error) if error.error.kind() == io::ErrorKind::AlreadyExists => Ok(false),
        Err(error) => Err(error.error.into()),
    }
}

/// Publish a new name, rejecting an existing destination.
///
/// # Errors
/// Returns an already-exists error for a concurrent or earlier publisher,
/// or a writer, filesystem or durability error.
pub fn create_new(
    path: &Path,
    durability: Durability,
    write: impl FnOnce(&mut NamedTempFile) -> Result<()>,
) -> Result<()> {
    if !create_if_absent(path, durability, write)? {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "publication destination exists",
        )
        .into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        fs,
        io::{Read, Write},
        sync::Barrier,
        thread,
    };

    #[test]
    fn failed_writes_preserve_existing_files_and_create_does_not_clobber() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("metadata");
        for durability in [Durability::Atomic, Durability::File, Durability::Full] {
            replace(&path, durability, |file| Ok(file.write_all(b"old")?))?;
            let old = fs::File::open(&path)?;
            assert!(
                replace(&path, durability, |file| {
                    file.write_all(b"partial")?;
                    anyhow::bail!("serialization interrupted");
                })
                .is_err()
            );
            assert_eq!(fs::read(&path)?, b"old");
            assert!(create_new(&path, durability, |file| Ok(file.write_all(b"ignored")?)).is_err());
            let writer_error = create_if_absent(&path, durability, |_| {
                Err(io::Error::from(io::ErrorKind::AlreadyExists).into())
            });
            assert!(writer_error.is_err());
            replace(&path, durability, |file| Ok(file.write_all(b"new")?))?;
            assert_eq!(fs::read(&path)?, b"new");
            let mut original = Vec::new();
            (&old).read_to_end(&mut original)?;
            assert_eq!(original, b"old");
            assert_eq!(fs::read_dir(directory.path())?.count(), 1);
        }
        Ok(())
    }

    #[test]
    fn concurrent_new_publications_leave_one_complete_winner() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("identity");
        let barrier = Barrier::new(2);
        let write = |bytes: &[u8]| {
            barrier.wait();
            create_if_absent(&path, Durability::Full, |file| {
                file.write_all(bytes)?;
                Ok(())
            })
        };
        let (first, second) = thread::scope(|scope| {
            let first = scope.spawn(|| write(b"identity A"));
            let second = scope.spawn(|| write(b"identity B"));
            Ok::<_, anyhow::Error>((
                first
                    .join()
                    .map_err(|_| anyhow::anyhow!("publisher panicked"))??,
                second
                    .join()
                    .map_err(|_| anyhow::anyhow!("publisher panicked"))??,
            ))
        })?;
        assert_ne!(first, second);
        let expected = if first { b"identity A" } else { b"identity B" };
        assert_eq!(fs::read(&path)?, expected);
        assert_eq!(fs::read_dir(directory.path())?.count(), 1);
        Ok(())
    }
}
