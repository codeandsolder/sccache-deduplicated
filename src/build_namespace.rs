//! Build-scoped filesystem and descendant ownership, independent of the frontend.
//! Stable scratch coordinates intentionally remain unchanged across frontend migration.

use anyhow::{Context, Result, ensure};
use std::{
    env,
    fs::{self, File, OpenOptions, TryLockError},
    io,
    os::{
        fd::AsRawFd,
        unix::{
            ffi::OsStrExt,
            fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
            process::CommandExt,
        },
    },
    path::{Path, PathBuf},
    process::{Child, Command},
    sync::atomic::{AtomicBool, Ordering},
};

const PREFIX: &str = "lease-";
const DESCENDANTS: &str = ".descendants";
const PRIMARY_BASE: &str = "/tmp/sccache-cargo";
const PRIMARY_LEASE: &str = "lease-primary";

/// An exclusive runtime owns its private /tmp for one top-level build
/// invocation. Other callers can share a host or a shell runtime and need
/// independently allocated scratch paths.
#[derive(Clone, Copy)]
pub enum ScratchLayout {
    Unique,
    RuntimePrimary,
}

pub struct ScratchLease {
    process: ProcessLease,
    pub layout: ScratchLayout,
}

/// Own the path and its descendant lifetime independently of the storage
/// policy. Scratch is reclaimed; publication generations remain available.
pub struct ProcessLease {
    pub path: PathBuf,
    // The launcher keeps this private lock even while relinquishing its
    // inherited descriptor and waiting for build descendants.
    owner: Option<PrivateLock>,
    descendants: Option<File>,
    inherited: AtomicBool,
}

fn open_directory(path: &Path) -> std::io::Result<File> {
    OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(path)
}

fn open_descendants(path: &Path, create: bool) -> io::Result<File> {
    OpenOptions::new()
        .read(true)
        .write(create)
        .create_new(create)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path.join(DESCENDANTS))
}

/// A lock that is never intentionally inherited. Explicit unlocking means
/// an unrelated concurrent fork's transient CLOEXEC descriptor cannot
/// prolong it.
struct PrivateLock(File);

impl PrivateLock {
    fn acquire(file: File) -> Result<Self> {
        file.lock()?;
        Ok(Self(file))
    }

    fn try_acquire(file: File) -> Result<Option<Self>> {
        match file.try_lock() {
            Ok(()) => Ok(Some(Self(file))),
            Err(TryLockError::WouldBlock) => Ok(None),
            Err(TryLockError::Error(error)) => Err(error.into()),
        }
    }
}

impl Drop for PrivateLock {
    fn drop(&mut self) {
        if let Err(error) = self.0.unlock() {
            log::warn!("could not unlock private build scratch lock: {error}");
        }
    }
}

pub fn scratch_base(layout: ScratchLayout) -> Result<PathBuf> {
    // SAFETY: geteuid is a side-effect-free query of the calling process.
    let uid = unsafe { libc::geteuid() };
    let base = match layout {
        ScratchLayout::Unique => env::temp_dir().join(format!("sccache-cargo-{uid}")),
        ScratchLayout::RuntimePrimary => PathBuf::from(PRIMARY_BASE),
    };
    match fs::DirBuilder::new().mode(0o700).create(&base) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(error) => return Err(error.into()),
    }
    let metadata = fs::symlink_metadata(&base)?;
    ensure!(
        metadata.is_dir() && metadata.uid() == uid && metadata.mode().trailing_zeros() >= 6,
        "build scratch root must be a private directory owned by the caller"
    );
    Ok(base)
}

/// Serialize creation and reclamation under the same base-directory lock.
/// A crash at any initialization boundary leaves a reclaimable root.
struct ScratchRoot<'a> {
    base: &'a Path,
    _lock: PrivateLock,
}

impl<'a> ScratchRoot<'a> {
    fn lock(base: &'a Path) -> Result<Self> {
        Ok(Self {
            base,
            _lock: PrivateLock::acquire(open_directory(base)?)?,
        })
    }

    fn reap(&self, path: &Path) -> Result<bool> {
        ensure!(
            path.parent() == Some(self.base),
            "scratch root parent mismatch"
        );
        let file = match open_directory(path) {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
            Err(error) => return Err(error.into()),
        };
        let Some(owner) = PrivateLock::try_acquire(file)? else {
            return Ok(false);
        };
        // Initialization holds the base lock, so a missing descendant lock
        // is an abandoned partial initialization, never a live creator.
        let _descendants = match open_descendants(path, false) {
            Ok(file) => {
                ensure!(file.metadata()?.is_file(), "invalid build descendant lock");
                let Some(lock) = PrivateLock::try_acquire(file)? else {
                    return Ok(false);
                };
                Some(lock)
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => None,
            Err(error) => return Err(error.into()),
        };
        let opened = owner.0.metadata()?;
        let named = fs::symlink_metadata(path)?;
        ensure!(
            named.is_dir() && (named.dev(), named.ino()) == (opened.dev(), opened.ino()),
            "build scratch directory changed during reclamation"
        );
        // A killed launcher closes the FUSE connection but may leave a
        // dead mountpoint. Both launcher and descendant locks are free.
        let mount = path.join("intermediates");
        if fs::metadata(&mount).is_err_and(|error| error.raw_os_error() == Some(libc::ENOTCONN)) {
            ensure!(
                Command::new("fusermount3")
                    .arg("-u")
                    .arg(&mount)
                    .status()?
                    .success(),
                "could not detach expired build mount"
            );
        }
        fs::remove_dir_all(path)?;
        Ok(true)
    }

    fn reap_all(&self) -> Result<()> {
        for entry in fs::read_dir(self.base)? {
            let entry = entry?;
            if entry.file_type()?.is_dir()
                && entry.file_name().as_bytes().starts_with(PREFIX.as_bytes())
                && let Err(error) = self.reap(&entry.path())
            {
                log::warn!(
                    "could not reclaim build scratch {}: {error:#}",
                    entry.path().display()
                );
            }
        }
        Ok(())
    }
}

fn reap(path: &Path) -> Result<bool> {
    ScratchRoot::lock(path.parent().context("missing build scratch parent")?)?.reap(path)
}

impl ScratchLease {
    pub fn create(base: &Path, layout: ScratchLayout) -> Result<Self> {
        let root = ScratchRoot::lock(base)?;
        root.reap_all()?;
        let mut builder = tempfile::Builder::new();
        match layout {
            ScratchLayout::Unique => builder.prefix(PREFIX),
            // Atomic create, never share a live primary lease. Every
            // independently launched runtime has a different private /tmp.
            ScratchLayout::RuntimePrimary => builder.prefix(PRIMARY_LEASE).rand_bytes(0),
        };
        let directory = builder.tempdir_in(base)?;
        let owner = PrivateLock::acquire(open_directory(directory.path())?)?;
        let descendants = open_descendants(directory.path(), true)?;
        descendants.lock()?;
        let result = Self {
            process: ProcessLease::new(directory.keep(), owner, descendants),
            layout,
        };
        drop(root);
        Ok(result)
    }

    pub fn wait_for_descendants(&mut self) -> Result<()> {
        self.process.wait_for_descendants()
    }

    pub fn root(&self) -> &Path {
        &self.process.path
    }

    pub fn spawn(&self, command: Command) -> Result<Child> {
        self.process.spawn(command)
    }
}

impl ProcessLease {
    const fn new(path: PathBuf, owner: PrivateLock, descendants: File) -> Self {
        Self {
            path,
            owner: Some(owner),
            descendants: Some(descendants),
            inherited: AtomicBool::new(false),
        }
    }

    /// The publication coordinate is stable. A competing writer must wait
    /// for the prior owner and any surviving descendants, including after
    /// an interrupted launcher, before rotating its generation.
    pub fn open_publication(path: PathBuf) -> Result<Self> {
        fs::create_dir_all(&path)?;
        let owner = PrivateLock::acquire(open_directory(&path)?)?;
        let opened = owner.0.metadata()?;
        let named = fs::symlink_metadata(&path)?;
        ensure!(
            named.is_dir() && (named.dev(), named.ino()) == (opened.dev(), opened.ino()),
            "publication scope changed while acquiring ownership"
        );
        let descendants = match open_descendants(&path, true) {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                open_descendants(&path, false)?
            }
            Err(error) => return Err(error.into()),
        };
        ensure!(
            descendants.metadata()?.is_file(),
            "invalid publication descendant lock"
        );
        descendants.lock()?;
        Ok(Self::new(path, owner, descendants))
    }

    pub fn wait_for_descendants(&mut self) -> Result<()> {
        if !self.inherited.load(Ordering::Relaxed) {
            return Ok(());
        }
        let current = self
            .descendants
            .as_ref()
            .context("closed build descendant lock")?;
        let next = open_descendants(&self.path, false)?;
        let current_metadata = current.metadata()?;
        let next_metadata = next.metadata()?;
        ensure!(
            (current_metadata.dev(), current_metadata.ino())
                == (next_metadata.dev(), next_metadata.ino()),
            "build descendant lock changed"
        );
        // The separate owner lock prevents a reaper from winning between
        // the last descendant's exit and our reacquisition. No base lock
        // is held while waiting, so unrelated builds remain independent.
        drop(self.descendants.take());
        next.lock()?;
        self.descendants = Some(next);
        self.inherited.store(false, Ordering::Relaxed);
        Ok(())
    }

    /// Consume the command while the inherited descriptor is live. A
    /// configured command cannot escape or be reused after this borrow.
    pub fn spawn(&self, mut command: Command) -> Result<Child> {
        let fd = self
            .descendants
            .as_ref()
            .context("closed build scratch lease")?
            .as_raw_fd();
        // SAFETY: command is owned by this invocation and is destroyed
        // before the borrow of self ends. Its child hook runs during spawn
        // on the live descendant descriptor; fcntl is async-signal-safe.
        unsafe {
            command.pre_exec(move || {
                let flags = libc::fcntl(fd, libc::F_GETFD);
                if flags == -1 || libc::fcntl(fd, libc::F_SETFD, flags & !libc::FD_CLOEXEC) == -1 {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let child =
            sccache_build::process_spawn::spawn(command).context("spawn leased build action")?;
        self.inherited.store(true, Ordering::Relaxed);
        Ok(child)
    }

    fn release(&mut self) {
        if let Some(lock) = self.descendants.take() {
            if self.inherited.load(Ordering::Relaxed) {
                // Inherited locks last until the last build descendant
                // closes the file description, not until the parent drops.
                drop(lock);
            } else {
                drop(PrivateLock(lock));
            }
        }
        drop(self.owner.take());
    }
}

impl Drop for ProcessLease {
    fn drop(&mut self) {
        self.release();
    }
}

impl Drop for ScratchLease {
    fn drop(&mut self) {
        self.process.release();
        if let Err(error) = reap(&self.process.path) {
            log::warn!(
                "could not reclaim build scratch {}: {error:#}",
                self.process.path.display()
            );
        }
    }
}

#[cfg(feature = "dist-client")]
struct MountedIntermediates {
    // Drop the registry before its shared runtime, then the retention connection.
    registry: Option<crate::build_runtime::intermediate_fs::RegistryMount>,
    filesystem: crate::build_runtime::intermediate_fs::IntermediateMount,
    _connection: crate::client::ServerConnection,
    content: std::sync::Arc<crate::dist::native::intermediate::Content>,
}

#[cfg(feature = "dist-client")]
impl MountedIntermediates {
    fn open(root: &Path, mount: &Path) -> Result<Self> {
        // Each active FUSE inode has a backing descriptor. Match the
        // inherited hard limit, rather than the shell's small soft limit.
        // SAFETY: rlimit is initialized by getrlimit before being read.
        unsafe {
            let mut limit = std::mem::zeroed::<libc::rlimit>();
            if libc::getrlimit(libc::RLIMIT_NOFILE, &raw mut limit) == -1 {
                return Err(std::io::Error::last_os_error()).context("query descriptor limit");
            }
            limit.rlim_cur = limit.rlim_max;
            if libc::setrlimit(libc::RLIMIT_NOFILE, &raw const limit) == -1 {
                return Err(std::io::Error::last_os_error()).context("raise descriptor limit");
            }
        }
        let backing = root.join("namespace");
        let spool = root.join("spool");
        for path in [mount, &backing, &spool] {
            fs::create_dir(path)?;
        }
        let (token, connection) = crate::dist::native::intermediate::open()?;
        let content = crate::dist::native::intermediate::content(token);
        let filesystem = crate::build_runtime::intermediate_fs::mount_intermediates(
            mount,
            &backing,
            &spool,
            token,
            content.clone(),
        )
        .context("mount leased build intermediates")?;
        Ok(Self {
            registry: None,
            filesystem,
            _connection: connection,
            content,
        })
    }
}

/// One build-scoped namespace. Logical planning and local/Git source
/// resolution need only private scratch; the first retained registry tree
/// or executable build action requires the authenticated FUSE namespace.
#[cfg(feature = "dist-client")]
pub struct BuildNamespace {
    // Drop mount and connection before reclaiming the scratch lease.
    mounted: std::sync::Mutex<Option<MountedIntermediates>>,
    scratch: ScratchLease,
    intermediate: PathBuf,
}

#[cfg(feature = "dist-client")]
impl BuildNamespace {
    fn new(scratch: ScratchLease) -> Self {
        let intermediate = scratch.process.path.join("intermediates");
        Self {
            mounted: std::sync::Mutex::new(None),
            scratch,
            intermediate,
        }
    }

    pub const fn lease(&self) -> &ScratchLease {
        &self.scratch
    }

    pub fn intermediate(&self) -> &Path {
        &self.intermediate
    }

    /// Initialize once under the ownership lock, then let independent
    /// package projections use the shared content provider concurrently.
    pub fn content(&self) -> Result<std::sync::Arc<crate::dist::native::intermediate::Content>> {
        let mut mounted = self
            .mounted
            .lock()
            .map_err(|_| anyhow::anyhow!("build namespace lock poisoned"))?;
        if mounted.is_none() {
            *mounted = Some(MountedIntermediates::open(
                &self.scratch.process.path,
                &self.intermediate,
            )?);
        }
        Ok(mounted
            .as_ref()
            .context("missing intermediate mount")?
            .content
            .clone())
    }
    /// Lazily create a read-only registry view on the same content lease.
    pub fn registry(
        &self,
    ) -> Result<(
        std::sync::Arc<crate::dist::native::intermediate::Content>,
        crate::build_runtime::intermediate_fs::RegistryPublisher,
    )> {
        let content = self.content()?;
        let mut guard = self
            .mounted
            .lock()
            .map_err(|_| anyhow::anyhow!("build namespace lock poisoned"))?;
        let mounted = guard.as_mut().context("missing intermediate mount")?;
        if mounted.registry.is_none() {
            let root = self.scratch.process.path.join("registry-sources");
            fs::create_dir(&root)?;
            mounted.registry = Some(mounted.filesystem.mount_registry(&root)?);
        }
        let publisher = mounted
            .registry
            .as_ref()
            .context("missing registry mount")?
            .publisher();
        drop(guard);
        Ok((content, publisher))
    }
}

/// Hold scratch and any lazily acquired filesystem/retention lease until
/// all build descendants have exited.
#[cfg(feature = "dist-client")]
pub fn with_build_namespace<T>(
    layout: ScratchLayout,
    execute: impl FnOnce(&BuildNamespace) -> Result<T>,
) -> Result<T> {
    let mut namespace = BuildNamespace::new(ScratchLease::create(&scratch_base(layout)?, layout)?);
    let result = execute(&namespace);
    namespace.scratch.wait_for_descendants()?;
    drop(namespace);
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::OsStr;

    #[test]
    fn scratch_roots_are_unique_and_reclaimed() -> Result<()> {
        let base = tempfile::tempdir()?;
        let first = ScratchLease::create(base.path(), ScratchLayout::Unique)?;
        let path = first.process.path.clone();
        let second = ScratchLease::create(base.path(), ScratchLayout::Unique)?;
        assert_ne!(path, second.process.path);
        assert!(!reap(&path)?);
        drop(first);
        assert!(!path.exists());
        let path = second.process.path.clone();
        drop(second);
        assert!(!path.exists());
        Ok(())
    }

    #[test]
    fn primary_scratch_is_stable_and_exclusive_in_each_runtime() -> Result<()> {
        let first = tempfile::tempdir()?;
        let second = tempfile::tempdir()?;
        let a = ScratchLease::create(first.path(), ScratchLayout::RuntimePrimary)?;
        let b = ScratchLease::create(second.path(), ScratchLayout::RuntimePrimary)?;
        assert_eq!(a.process.path.file_name(), b.process.path.file_name());
        assert_eq!(a.process.path.file_name(), Some(OsStr::new(PRIMARY_LEASE)));
        assert!(ScratchLease::create(first.path(), ScratchLayout::RuntimePrimary).is_err());
        let nested = ScratchLease::create(first.path(), ScratchLayout::Unique)?;
        assert_ne!(a.process.path, nested.process.path);
        // No child was actually started, so the lease descriptor is closed
        // and the fixed slot is reclaimed just like an ordinary invocation.
        let path = a.process.path.clone();
        drop(a);
        assert!(!path.exists());
        let next = ScratchLease::create(first.path(), ScratchLayout::RuntimePrimary)?;
        assert_eq!(next.process.path, path);
        Ok(())
    }

    #[test]
    fn unrelated_fork_descriptor_does_not_prevent_private_reclamation() -> Result<()> {
        let base = tempfile::tempdir()?;
        let scratch = ScratchLease::create(base.path(), ScratchLayout::Unique)?;
        let path = scratch.process.path.clone();
        // dup reproduces the open-file-description lifetime of a transient
        // CLOEXEC copy in an unrelated concurrent fork without a timing race.
        let unrelated = scratch
            .process
            .descendants
            .as_ref()
            .context("missing scratch lock")?
            .try_clone()?;
        drop(scratch);
        assert!(!path.exists());
        drop(unrelated);
        Ok(())
    }

    #[test]
    fn inherited_lease_prevents_reaping_after_parent_drops() -> Result<()> {
        let base = tempfile::tempdir()?;
        let scratch = ScratchLease::create(base.path(), ScratchLayout::Unique)?;
        let path = scratch.process.path.clone();
        let mut command = Command::new("/bin/sh");
        command.args(["-c", "read value"]);
        command.stdin(std::process::Stdio::piped());
        let mut child = scratch.spawn(command)?;
        drop(scratch);
        assert!(path.exists());
        assert!(!reap(&path)?);
        drop(child.stdin.take());
        child.wait()?;
        assert!(reap(&path)?);
        assert!(!path.exists());
        Ok(())
    }

    #[test]
    fn primary_creation_recovers_every_unpublished_initialization_boundary() -> Result<()> {
        let base = tempfile::tempdir()?;
        let path = base.path().join(PRIMARY_LEASE);
        for boundary in 0..4 {
            // Simulate process death at mkdir, owner lock, and descendant
            // lock creation. Unlike TempDir's normal unwind, the abandoned
            // directory deliberately remains on disk.
            {
                let root = ScratchRoot::lock(base.path())?;
                fs::create_dir(&path)?;
                let owner = (boundary >= 1)
                    .then(|| PrivateLock::acquire(open_directory(&path)?))
                    .transpose()?;
                let descendants = (boundary >= 2)
                    .then(|| -> Result<File> {
                        let file = open_descendants(&path, true)?;
                        if boundary >= 3 {
                            file.lock()?;
                        }
                        Ok(file)
                    })
                    .transpose()?;
                drop(descendants);
                drop(owner);
                drop(root);
            }
            let scratch = ScratchLease::create(base.path(), ScratchLayout::RuntimePrimary)?;
            assert_eq!(scratch.process.path, path);
            assert!(!reap(&path)?);
            drop(scratch);
            assert!(!path.exists());
        }
        Ok(())
    }

    #[test]
    fn competing_primary_initializers_cannot_share_a_live_root() -> Result<()> {
        let base = tempfile::tempdir()?;
        let barrier = std::sync::Barrier::new(2);
        let acquired = std::thread::scope(|scope| -> Result<usize> {
            let attempt = || {
                let result = ScratchLease::create(base.path(), ScratchLayout::RuntimePrimary);
                barrier.wait();
                result
            };
            let first = scope.spawn(attempt);
            let second = scope.spawn(attempt);
            let first = first
                .join()
                .map_err(|_| anyhow::anyhow!("first creator panicked"))?;
            let second = second
                .join()
                .map_err(|_| anyhow::anyhow!("second creator panicked"))?;
            Ok(usize::from(first.is_ok()) + usize::from(second.is_ok()))
        })?;
        assert_eq!(acquired, 1);
        assert!(!base.path().join(PRIMARY_LEASE).exists());
        Ok(())
    }

    #[test]
    fn launcher_owner_protects_root_during_descendant_lock_handoff() -> Result<()> {
        let base = tempfile::tempdir()?;
        let mut scratch = ScratchLease::create(base.path(), ScratchLayout::Unique)?;
        let path = scratch.process.path.clone();
        let next = open_descendants(&path, false)?;
        // Last descendant has exited and parent has released its old
        // descriptor, but has not yet acquired the new one.
        drop(scratch.process.descendants.take());
        assert!(!reap(&path)?);
        let unrelated = ScratchLease::create(base.path(), ScratchLayout::Unique)?;
        assert!(path.exists());
        next.lock()?;
        scratch.process.descendants = Some(next);
        drop(unrelated);
        drop(scratch);
        assert!(!path.exists());
        Ok(())
    }

    #[cfg(feature = "dist-client")]
    #[test]
    fn wait_for_descendants_reacquires_exclusive_lock_without_losing_root() -> Result<()> {
        let base = tempfile::tempdir()?;
        let mut scratch = ScratchLease::create(base.path(), ScratchLayout::Unique)?;
        let path = scratch.process.path.clone();
        let mut command = Command::new("/bin/sh");
        command
            .args(["-c", "read value"])
            .stdin(std::process::Stdio::piped());
        let mut child = scratch.spawn(command)?;
        std::thread::scope(|scope| -> Result<()> {
            let wait = scope.spawn(|| scratch.wait_for_descendants());
            // An independent build must not wait on this lease's descendants.
            let other = ScratchLease::create(base.path(), ScratchLayout::Unique)?;
            assert!(path.exists());
            assert!(!reap(&path)?);
            drop(other);
            drop(child.stdin.take());
            child.wait()?;
            wait.join()
                .map_err(|_| anyhow::anyhow!("descendant waiter panicked"))??;
            Ok(())
        })?;
        assert!(!scratch.process.inherited.load(Ordering::Relaxed));
        assert!(!reap(&path)?);
        drop(scratch);
        assert!(!path.exists());
        Ok(())
    }

    #[test]
    fn failed_spawn_does_not_leave_an_inherited_lock() -> Result<()> {
        let base = tempfile::tempdir()?;
        let scratch = ScratchLease::create(base.path(), ScratchLayout::Unique)?;
        let path = scratch.process.path.clone();
        let unrelated = scratch
            .process
            .descendants
            .as_ref()
            .context("missing lock")?
            .try_clone()?;
        assert!(
            scratch
                .spawn(Command::new(path.join("nonexistent")))
                .is_err()
        );
        assert!(!scratch.process.inherited.load(Ordering::Relaxed));
        drop(scratch);
        assert!(!path.exists());
        drop(unrelated);
        Ok(())
    }

    #[test]
    fn independently_spawned_children_keep_the_same_lease_alive() -> Result<()> {
        let base = tempfile::tempdir()?;
        let scratch = ScratchLease::create(base.path(), ScratchLayout::Unique)?;
        let path = scratch.process.path.clone();
        let spawn = || {
            let mut command = Command::new("/bin/sh");
            command
                .args(["-c", "read value"])
                .stdin(std::process::Stdio::piped());
            scratch.spawn(command)
        };
        let mut first = spawn()?;
        let mut second = spawn()?;
        drop(scratch);
        drop(first.stdin.take());
        first.wait()?;
        assert!(!reap(&path)?);
        drop(second.stdin.take());
        second.wait()?;
        assert!(reap(&path)?);
        Ok(())
    }
}
