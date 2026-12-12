//! Keep result writers out of child processes, including before exec.
//!
//! CLOEXEC is not close-on-fork. An inherited writable file description can
//! cause ETXTBSY after the publisher has closed its own descriptor. Coordinate
//! descriptor acquisition/close with the spawn handshake and explicitly close
//! the inherited copies in the child. No gate is held during data transfer.
use std::{
    collections::BTreeSet,
    fs::File,
    io::{self, Read, Seek, SeekFrom, Write},
    mem::ManuallyDrop,
    ops::Deref,
    os::{
        fd::{AsFd, AsRawFd, BorrowedFd, RawFd},
        unix::process::CommandExt,
    },
    process::Command,
    sync::{RwLock, RwLockReadGuard, RwLockWriteGuard},
};

static WRITERS: RwLock<BTreeSet<RawFd>> = RwLock::new(BTreeSet::new());

fn registry() -> io::Result<RwLockWriteGuard<'static, BTreeSet<RawFd>>> {
    WRITERS
        .write()
        .map_err(|_| io::Error::other("publication descriptor registry poisoned"))
}

fn normalize_descriptor(file: File) -> io::Result<File> {
    // The child's stdio setup can replace descriptors 0 through 2 before
    // pre_exec, so never record those numbers as private output descriptors.
    if file.as_raw_fd() <= 2 {
        return Ok(File::from(rustix::io::fcntl_dupfd_cloexec(&file, 3)?));
    }
    Ok(file)
}

pub struct LaunchGuard(RwLockReadGuard<'static, BTreeSet<RawFd>>);

impl LaunchGuard {
    fn acquire() -> io::Result<Self> {
        Ok(Self(WRITERS.read().map_err(|_| {
            io::Error::other("publication descriptor registry poisoned")
        })?))
    }

    /// Attach the writer-close hook before hooks that remap FDs or install filters.
    pub fn prepare(&self, command: &mut Command) {
        if self.0.is_empty() {
            return;
        }
        let descriptors: Vec<_> = self.0.iter().copied().collect();
        // SAFETY: acquisition/close of registered files is excluded until
        // spawn returns. Only their inherited copies are closed, in the
        // child, using async-signal-safe close syscalls. None are stdio or
        // descriptors intentionally passed to the child.
        unsafe {
            command.pre_exec(move || {
                for &fd in &descriptors {
                    rustix::io::close(fd);
                }
                Ok(())
            });
        }
    }
}

/// A descriptor for private output data, never passed to a child process.
///
/// All writable aliases must use this ownership type (including duplicates
/// and `SCM_RIGHTS` recipients). Sharing it by reference does not duplicate
/// its descriptor. No synchronization is held during I/O.
#[derive(Debug)]
pub struct ProtectedFile(ManuallyDrop<File>);

impl ProtectedFile {
    /// Acquire a descriptor under the same gate as process creation.
    /// # Errors
    /// The acquisition or registry operation failed.
    pub fn open<E: From<io::Error>>(open: impl FnOnce() -> Result<File, E>) -> Result<Self, E> {
        let mut registry = registry()?;
        let file = normalize_descriptor(open()?)?;
        registry.insert(file.as_raw_fd());
        drop(registry);
        Ok(Self(ManuallyDrop::new(file)))
    }

    /// Acquire a batch of descriptors, e.g. via `SCM_RIGHTS`, atomically
    /// with respect to unrelated child creation.
    /// # Errors
    /// The acquisition or registry operation failed.
    pub fn batch<E: From<io::Error>>(
        open: impl FnOnce() -> Result<Vec<File>, E>,
    ) -> Result<Vec<Self>, E> {
        let mut registry = registry()?;
        let opened = open()?
            .into_iter()
            .map(normalize_descriptor)
            .collect::<io::Result<Vec<_>>>()?;
        let files = opened
            .into_iter()
            .map(|file| {
                registry.insert(file.as_raw_fd());
                Self(ManuallyDrop::new(file))
            })
            .collect();
        drop(registry);
        Ok(files)
    }

    /// Duplicate the protected open file description without an untracked
    /// interval between dup and registration.
    /// # Errors
    /// The descriptor could not be duplicated.
    pub fn try_clone(&self) -> io::Result<Self> {
        Self::open(|| self.0.try_clone())
    }
}

impl Drop for ProtectedFile {
    fn drop(&mut self) {
        let mut registry = WRITERS
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let fd = self.0.as_raw_fd();
        // SAFETY: the File is owned here and is dropped exactly once.
        // Keep its number registered until the actual close has completed.
        unsafe { ManuallyDrop::drop(&mut self.0) };
        registry.remove(&fd);
    }
}

impl Deref for ProtectedFile {
    type Target = File;
    fn deref(&self) -> &File {
        &self.0
    }
}
impl AsFd for ProtectedFile {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.0.as_fd()
    }
}
impl AsRawFd for ProtectedFile {
    fn as_raw_fd(&self) -> RawFd {
        self.0.as_raw_fd()
    }
}
impl Read for &ProtectedFile {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        (&***self).read(buf)
    }
}
impl Write for &ProtectedFile {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        (&***self).write(buf)
    }
    fn flush(&mut self) -> io::Result<()> {
        (&***self).flush()
    }
}
impl Seek for &ProtectedFile {
    fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
        (&***self).seek(pos)
    }
}
impl Read for ProtectedFile {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        (&*self).read(buf)
    }
}
impl Write for ProtectedFile {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        (&*self).write(buf)
    }
    fn flush(&mut self) -> io::Result<()> {
        (&*self).flush()
    }
}
impl Seek for ProtectedFile {
    fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
        (&*self).seek(pos)
    }
}

/// Start a process under the descriptor registry gate.
///
/// The closure must return when the spawn handshake ends, not when the command
/// finishes running. It must not acquire protected files or re-enter the gate.
/// # Errors
/// Returns the launch error or an error if the registry is poisoned.
pub fn launch<T, E: From<io::Error>>(
    start: impl FnOnce(&LaunchGuard) -> Result<T, E>,
) -> Result<T, E> {
    let guard = LaunchGuard::acquire()?;
    start(&guard)
}

/// Spawn a single-use command, closing all inherited publication writers.
/// # Errors
/// Returns the process creation error or registry error.
pub fn spawn(mut command: Command) -> io::Result<std::process::Child> {
    launch(|guard| {
        guard.prepare(&mut command);
        command.spawn()
    })
}

/// Capture a command's stdout and stderr with closed stdin.
/// # Errors
/// Returns the launch or output collection error.
pub fn output(mut command: Command) -> io::Result<std::process::Output> {
    use std::process::Stdio;
    command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    spawn(command)?.wait_with_output()
}
