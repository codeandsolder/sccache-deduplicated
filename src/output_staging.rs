//! Same-filesystem, private output staging without retaining one descriptor per file.
//! Directory-relative operations bind reopens and publication to the original
//! private directory inode. Other users cannot replace files inside it.
use anyhow::{Context, Result, ensure};
use rustix::fs::{CWD, Mode, OFlags, open, openat, renameat};
use sccache_build::process_spawn::ProtectedFile;
use std::{
    collections::BTreeMap,
    fs::{self, File, Metadata},
    os::unix::fs::{MetadataExt, PermissionsExt},
    path::{Path, PathBuf},
    sync::Arc,
};
use tempfile::TempDir;

/// Resolve an output parent without creating anything. Preserve the existing
/// kernel-resolved prefix and append only normal, absent path components.
pub(crate) fn resolve_output_parent(parent: &Path) -> Result<(&Path, PathBuf)> {
    ensure!(parent.is_absolute(), "output parent is not absolute");
    let mut existing = parent;
    let mut missing = Vec::new();
    loop {
        match fs::symlink_metadata(existing) {
            Ok(_) => {
                let mut resolved = existing.canonicalize()?;
                ensure!(resolved.is_dir(), "output parent is not a directory");
                resolved.extend(missing.into_iter().rev());
                return Ok((existing, resolved));
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                missing.push(
                    existing
                        .file_name()
                        .context("missing output parent component")?,
                );
                existing = existing
                    .parent()
                    .context("missing existing output ancestor")?;
            }
            Err(error) => return Err(error.into()),
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct Inode {
    device: u64,
    number: u64,
    owner: u32,
}

impl Inode {
    fn of(metadata: &Metadata) -> Self {
        Self {
            device: metadata.dev(),
            number: metadata.ino(),
            owner: metadata.uid(),
        }
    }
}

struct Directory {
    temp: Option<TempDir>,
    inode: Inode,
}

impl Directory {
    fn path(&self) -> Result<&Path> {
        self.temp
            .as_ref()
            .map(TempDir::path)
            .context("closed result staging directory")
    }

    fn open(&self) -> Result<File> {
        let directory = File::from(open(
            self.path()?,
            OFlags::PATH | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )?);
        let metadata = directory.metadata()?;
        ensure!(
            metadata.is_dir()
                && !Mode::from_bits_truncate(metadata.mode()).intersects(Mode::RWXG | Mode::RWXO)
                && Inode::of(&metadata) == self.inode,
            "result staging directory was replaced or is not private"
        );
        Ok(directory)
    }

    fn new(parent: &Path) -> Result<Self> {
        let temp = tempfile::Builder::new()
            .prefix(".sccache-result-")
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir_in(parent)?;
        let metadata = fs::symlink_metadata(temp.path())?;
        ensure!(
            metadata.is_dir()
                && !Mode::from_bits_truncate(metadata.mode()).intersects(Mode::RWXG | Mode::RWXO),
            "result staging directory is not private"
        );
        Ok(Self {
            temp: Some(temp),
            inode: Inode::of(&metadata),
        })
    }
}

impl Drop for Directory {
    fn drop(&mut self) {
        if let Some(temp) = self.temp.take() {
            if fs::symlink_metadata(temp.path())
                .is_ok_and(|metadata| metadata.is_dir() && Inode::of(&metadata) == self.inode)
            {
                if let Err(error) = temp.close() {
                    log::warn!("could not reclaim private result staging: {error}");
                }
            } else {
                // Never recursively delete an unrelated replacement.
                let _ = temp.keep();
            }
        }
    }
}

#[derive(Default)]
pub struct StageDirectories(BTreeMap<PathBuf, (Arc<Directory>, u64)>);

impl StageDirectories {
    pub(super) fn create(&mut self, parent: &Path) -> Result<(StagedFile, ProtectedFile)> {
        self.create_with_access(parent, OFlags::RDWR)
    }

    /// A retained result needs metadata publication, never a data writer.
    pub(super) fn create_reference(
        &mut self,
        parent: &Path,
    ) -> Result<(StagedFile, ProtectedFile)> {
        self.create_with_access(parent, OFlags::RDONLY)
    }

    fn create_with_access(
        &mut self,
        parent: &Path,
        access: OFlags,
    ) -> Result<(StagedFile, ProtectedFile)> {
        let (directory, next) = match self.0.entry(parent.to_owned()) {
            std::collections::btree_map::Entry::Occupied(slot) => slot.into_mut(),
            std::collections::btree_map::Entry::Vacant(slot) => {
                slot.insert((Arc::new(Directory::new(parent)?), 0))
            }
        };
        let name = next.to_string();
        *next = next
            .checked_add(1)
            .context("result staging file count overflow")?;
        let root = directory.open()?;
        let file = ProtectedFile::open(|| -> Result<File> {
            Ok(File::from(openat(
                &root,
                name.as_str(),
                access | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::RUSR | Mode::WUSR,
            )?))
        })?;
        let inode = Inode::of(&file.metadata()?);
        Ok((
            StagedFile {
                directory: Arc::clone(directory),
                name,
                inode,
            },
            file,
        ))
    }
}

/// A private inode that can be reopened on demand. No file or directory
/// descriptor survives staging, apart from descriptors actually doing I/O.
pub struct StagedFile {
    directory: Arc<Directory>,
    name: String,
    inode: Inode,
}

impl StagedFile {
    fn verify(&self, file: &File) -> Result<()> {
        let metadata = file.metadata()?;
        ensure!(
            metadata.is_file() && Inode::of(&metadata) == self.inode,
            "result staging file was replaced"
        );
        Ok(())
    }

    pub(super) fn open(&self) -> Result<ProtectedFile> {
        let root = self.directory.open()?;
        let file = ProtectedFile::open(|| -> Result<File> {
            Ok(File::from(openat(
                &root,
                self.name.as_str(),
                OFlags::RDWR | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
                Mode::empty(),
            )?))
        })?;
        self.verify(&file)?;
        Ok(file)
    }

    pub(super) fn persist(self, destination: &Path) -> Result<()> {
        self.persist_at(CWD, destination)
    }

    /// The verified result may create compiler-selected directories, but
    /// only at publication and without following substituted symlinks.
    pub(super) fn persist_creating_parents(self, destination: &Path, mode: u32) -> Result<()> {
        use rustix::{fs::mkdirat, io::Errno};
        use std::path::Component;
        let flags = OFlags::PATH | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let parent = destination
            .parent()
            .context("missing generated output parent")?;
        let mut current = open("/", flags, Mode::empty())?;
        for component in parent.strip_prefix("/")?.components() {
            let Component::Normal(name) = component else {
                anyhow::bail!("noncanonical generated output parent");
            };
            current = match openat(&current, name, flags, Mode::empty()) {
                Ok(directory) => directory,
                Err(Errno::NOENT) => {
                    match mkdirat(&current, name, Mode::from_bits_truncate(mode)) {
                        Ok(()) | Err(Errno::EXIST) => {}
                        Err(error) => return Err(error.into()),
                    }
                    openat(&current, name, flags, Mode::empty())?
                }
                Err(error) => return Err(error.into()),
            };
        }
        let name = destination
            .file_name()
            .context("missing generated output filename")?;
        self.persist_at(current, Path::new(name))
    }

    fn persist_at(self, directory: impl std::os::fd::AsFd, destination: &Path) -> Result<()> {
        let root = self.directory.open()?;
        // O_PATH also permits publishing a mode-000 output without reopening
        // its data. A symlink descriptor fails the regular-file check.
        let file = File::from(openat(
            &root,
            self.name.as_str(),
            OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )?);
        self.verify(&file)?;
        renameat(&root, self.name.as_str(), directory, destination)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn executable_publication_excludes_writers_from_unrelated_children() -> Result<()> {
        use std::{
            os::{fd::AsRawFd, unix::process::CommandExt},
            process::{Command, Stdio},
        };
        let temp = tempfile::tempdir()?;
        let mut directories = StageDirectories::default();
        let (staged, mut writer) = directories.create(temp.path())?;
        let duplicate = writer.try_clone()?;
        writer.write_all(b"#!/bin/sh\nexit 0\n")?;
        writer.set_permissions(fs::Permissions::from_mode(0o700))?;
        let inherited = [writer.as_raw_fd(), duplicate.as_raw_fd()];
        let mut command = Command::new("/bin/cat");
        command.stdin(Stdio::piped()).stdout(Stdio::null());
        let mut child = sccache_build::process_spawn::launch(|guard| {
            guard.prepare(&mut command);
            // SAFETY: query only the child's descriptor table before exec,
            // using async-signal-safe fcntl. The writer copies must already
            // have been closed by the production launch hook.
            unsafe {
                command.pre_exec(move || {
                    for fd in inherited {
                        if libc::fcntl(fd, libc::F_GETFD) != -1 {
                            return Err(std::io::Error::from_raw_os_error(libc::ETXTBSY));
                        }
                    }
                    Ok(())
                });
            }
            command.spawn()
        })?;
        drop(writer);
        drop(duplicate);
        let destination = temp.path().join("executable");
        let result = staged.persist(&destination).and_then(|()| {
            ensure!(
                Command::new(&destination).status()?.success(),
                "published executable failed"
            );
            ensure!(
                child.try_wait()?.is_none(),
                "unrelated child must still be running"
            );
            Ok(())
        });
        drop(child.stdin.take());
        ensure!(child.wait()?.success(), "unrelated child failed");
        result
    }

    #[test]
    fn generated_file_publication_does_not_follow_substituted_parent() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let mut directories = StageDirectories::default();
        let root = temp.path().canonicalize()?;
        let (staged, mut writer) = directories.create(&root)?;
        writer.write_all(b"verified")?;
        drop(writer);
        let unrelated = root.join("unrelated");
        fs::create_dir(&unrelated)?;
        std::os::unix::fs::symlink(&unrelated, root.join("repository"))?;
        assert!(
            staged
                .persist_creating_parents(&root.join("repository/artifact"), 0o755)
                .is_err()
        );
        assert!(!unrelated.join("artifact").exists());
        Ok(())
    }

    #[test]
    fn replaced_private_directory_is_never_used_or_removed() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let mut directories = StageDirectories::default();
        let (staged, file) = directories.create(temp.path())?;
        drop(file);
        let path = staged.directory.path()?.to_owned();
        fs::rename(&path, temp.path().join("original"))?;
        fs::create_dir(&path)?;
        fs::write(path.join("unrelated"), b"preserve")?;
        assert!(staged.open().is_err());
        assert!(staged.persist(&temp.path().join("target")).is_err());
        drop(directories);
        assert_eq!(fs::read(path.join("unrelated"))?, b"preserve");
        Ok(())
    }

    #[test]
    fn replaced_staged_inode_is_never_reopened_or_published() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let mut directories = StageDirectories::default();
        let (staged, mut file) = directories.create(temp.path())?;
        file.write_all(b"verified")?;
        let path = staged.directory.path()?.join(&staged.name);
        fs::rename(&path, temp.path().join("original"))?;
        fs::write(&path, b"replacement")?;
        drop(file);
        assert!(staged.open().is_err());
        let target = temp.path().join("target");
        assert!(staged.persist(&target).is_err());
        assert!(!target.exists());
        drop(directories);
        assert!(!path.exists());
        Ok(())
    }
}
