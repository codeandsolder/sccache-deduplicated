//! Site Cargo lifecycle policy using the unmodified rustup-selected Cargo.
//! Compiler artifacts remain ordinary Cargo inputs until the command exits;
//! the distributed action cache is their durable backing store.

use anyhow::{Context, Result, ensure};
use std::{
    env,
    ffi::{OsStr, OsString},
    fs::{self, File, OpenOptions, TryLockError},
    io::{self, Write},
    os::{
        fd::AsRawFd,
        unix::{
            ffi::{OsStrExt, OsStringExt},
            fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
            process::{CommandExt, ExitStatusExt},
        },
    },
    path::{Path, PathBuf},
    process::{Child, Command, ExitStatus},
    sync::atomic::{AtomicBool, Ordering},
};

pub mod runtime_profile;

const PREFIX: &str = "lease-";
const DESCENDANTS: &str = ".descendants";
const PRIMARY_BASE: &str = "/tmp/sccache-cargo";
const PRIMARY_LEASE: &str = "lease-primary";
#[cfg(feature = "dist-client")]
const PRIMARY_CONFIG: &str = "/.cargo/config.toml";
#[cfg(feature = "dist-client")]
const PRIMARY_MARKER: &str = "/run/sccache-runtime-primary-cargo";

/// An exclusive runtime owns its private /tmp for one top-level Cargo
/// invocation. Other callers can share a host or a shell runtime and need
/// independently allocated scratch paths.
#[derive(Clone, Copy)]
pub enum ScratchLayout {
    Unique,
    RuntimePrimary,
}

fn primary_runtime_config() -> String {
    let nested = Path::new(PRIMARY_BASE)
        .join(PRIMARY_LEASE)
        .join("intermediates/nested/{workspace-path-hash}");
    format!(
        "[env]\nCARGO_BUILD_BUILD_DIR = {{ value = \"{}\", force = true }}\n",
        nested.display()
    )
}

#[cfg(feature = "dist-client")]
fn cargo_scratch_layout() -> Result<ScratchLayout> {
    let config = match fs::read_to_string(PRIMARY_MARKER) {
        Ok(config) => config,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            return Ok(ScratchLayout::Unique);
        }
        Err(error) => return Err(error.into()),
    };
    ensure!(
        Path::new("/run/sccache-runtime-session").is_file()
            && config == primary_runtime_config()
            && fs::read_to_string(PRIMARY_CONFIG)? == config
            && !Path::new("/.cargo/config").exists(),
        "exclusive Cargo runtime is missing its nested build-directory policy"
    );
    Ok(ScratchLayout::RuntimePrimary)
}

pub struct ScratchLease {
    path: PathBuf,
    layout: ScratchLayout,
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
            log::warn!("could not unlock private Cargo scratch lock: {error}");
        }
    }
}

fn scratch_base(layout: ScratchLayout) -> Result<PathBuf> {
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
        "Cargo scratch root must be a private directory owned by the caller"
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
                ensure!(file.metadata()?.is_file(), "invalid Cargo descendant lock");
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
            "Cargo scratch directory changed during reclamation"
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
                "could not detach expired Cargo mount"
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
                    "could not reclaim Cargo scratch {}: {error:#}",
                    entry.path().display()
                );
            }
        }
        Ok(())
    }
}

fn reap(path: &Path) -> Result<bool> {
    ScratchRoot::lock(path.parent().context("missing Cargo scratch parent")?)?.reap(path)
}

impl ScratchLease {
    fn create(base: &Path, layout: ScratchLayout) -> Result<Self> {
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
            path: directory.keep(),
            layout,
            owner: Some(owner),
            descendants: Some(descendants),
            inherited: AtomicBool::new(false),
        };
        drop(root);
        Ok(result)
    }

    #[cfg(feature = "dist-client")]
    fn wait_for_descendants(&mut self) -> Result<()> {
        if !self.inherited.load(Ordering::Relaxed) {
            return Ok(());
        }
        let current = self
            .descendants
            .as_ref()
            .context("closed Cargo descendant lock")?;
        let next = open_descendants(&self.path, false)?;
        let current_metadata = current.metadata()?;
        let next_metadata = next.metadata()?;
        ensure!(
            (current_metadata.dev(), current_metadata.ino())
                == (next_metadata.dev(), next_metadata.ino()),
            "Cargo descendant lock changed"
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

    #[cfg(feature = "dist-client")]
    pub(crate) fn root(&self) -> &Path {
        &self.path
    }

    /// Consume the command while the inherited descriptor is live. A
    /// configured command cannot escape or be reused after this borrow.
    pub(crate) fn spawn(&self, mut command: Command) -> Result<Child> {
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
        let child = command.spawn().context("spawn leased build action")?;
        self.inherited.store(true, Ordering::Relaxed);
        Ok(child)
    }

    fn configure_build_directory(&self, command: &mut Command) {
        command.env(
            "CARGO_BUILD_BUILD_DIR",
            self.path.join("intermediates").join(match self.layout {
                ScratchLayout::Unique => "{workspace-path-hash}",
                ScratchLayout::RuntimePrimary => "primary",
            }),
        );
    }
}

impl Drop for ScratchLease {
    fn drop(&mut self) {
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
        if let Err(error) = reap(&self.path) {
            log::warn!(
                "could not reclaim Cargo scratch {}: {error:#}",
                self.path.display()
            );
        }
    }
}

fn rustup_output(args: &[&OsStr]) -> Result<Vec<u8>> {
    let output = Command::new("rustup").args(args).output()?;
    ensure!(
        output.status.success(),
        "rustup {} failed: {}",
        args.first()
            .copied()
            .unwrap_or_else(|| OsStr::new(""))
            .to_string_lossy(),
        String::from_utf8_lossy(&output.stderr).trim()
    );
    Ok(output.stdout)
}

fn toolchain(args: &mut Vec<OsString>) -> Result<OsString> {
    if let Some(first) = args.first()
        && let Some(name) = first.as_bytes().strip_prefix(b"+")
    {
        ensure!(!name.is_empty(), "empty Rust toolchain selection");
        let name = OsString::from_vec(name.to_vec());
        args.remove(0);
        return Ok(name);
    }
    let output = rustup_output(&[OsStr::new("show"), OsStr::new("active-toolchain")])?;
    let name = output
        .split(u8::is_ascii_whitespace)
        .next()
        .filter(|name| !name.is_empty())
        .context("rustup did not report an active toolchain")?;
    Ok(OsString::from_vec(name.to_vec()))
}

fn cargo_command(mut args: Vec<OsString>) -> Result<Command> {
    let toolchain = toolchain(&mut args)?;
    let path = rustup_output(&[
        OsStr::new("which"),
        OsStr::new("--toolchain"),
        &toolchain,
        OsStr::new("cargo"),
    ])?;
    let path = PathBuf::from(OsString::from_vec(
        path.strip_suffix(b"\n").unwrap_or(&path).to_vec(),
    ));
    ensure!(
        path.is_absolute(),
        "rustup returned a nonabsolute Cargo path"
    );
    // The site rustup launcher intercepts only the literal "cargo" command.
    // Passing rustup's resolved binary path both avoids recursion and lets
    // rustup establish the correct toolchain for rustc and nested commands.
    let mut command = Command::new("rustup");
    command.arg("run").arg(toolchain).arg(path).args(args);
    // Incremental rustc output is not a distributed cache artifact.
    if env::var_os("CARGO_INCREMENTAL").is_none() {
        command.env("CARGO_INCREMENTAL", "0");
    }
    Ok(command)
}

fn exit_code(status: ExitStatus) -> Result<i32> {
    status
        .code()
        .or_else(|| status.signal().map(|signal| 128 + signal))
        .context("Cargo returned an unknown exit status")
}

fn run(final_only: bool, args: Vec<OsString>) -> Result<i32> {
    let mut command = cargo_command(args)?;
    if !final_only {
        return Err(command.exec()).context("execute upstream Cargo");
    }
    #[cfg(feature = "dist-client")]
    {
        // The leased filesystem is the default intermediate lifetime, not
        // an override of a deliberately selected upstream Cargo build-dir.
        // In particular a multi-command validation transaction owns and
        // cleans its build directory, and nested Cargo must keep its lease.
        // Remote compiler routing remains unchanged in either mode.
        if env::var_os("CARGO_BUILD_BUILD_DIR").is_some() {
            return Err(command.exec())
                .context("execute Cargo with explicit intermediate directory");
        }
        with_build_intermediates(cargo_scratch_layout()?, |scratch, _, _| {
            scratch.configure_build_directory(&mut command);
            exit_code(
                scratch
                    .spawn(command)?
                    .wait()
                    .context("wait for upstream Cargo")?,
            )
        })
    }
    #[cfg(not(feature = "dist-client"))]
    anyhow::bail!("Cargo final-only mode requires native distributed compilation")
}

/// Own the connection, filesystem and scratch lease across one native build.
#[cfg(feature = "dist-client")]
pub fn with_build_intermediates<T>(
    layout: ScratchLayout,
    execute: impl FnOnce(&ScratchLease, &Path, &crate::dist::native::intermediate::Content) -> Result<T>,
) -> Result<T> {
    // The launcher owns the mount and one connection-owned retention
    // lease. It is not a compiler or another cache daemon.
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
    let mut scratch = ScratchLease::create(&scratch_base(layout)?, layout)?;
    let mount = scratch.path.join("intermediates");
    let backing = scratch.path.join("namespace");
    let spool = scratch.path.join("spool");
    for path in [&mount, &backing, &spool] {
        fs::create_dir(path)?;
    }
    let (token, connection) = crate::dist::native::intermediate::open()?;
    let content = crate::dist::native::intermediate::content(token);
    let filesystem = crate::build_runtime::intermediate_fs::mount_intermediates(
        &mount,
        &backing,
        &spool,
        token,
        content.clone(),
    )
    .context("mount leased Cargo intermediates")?;
    let result = execute(&scratch, &mount, &content);
    scratch.wait_for_descendants()?;
    drop(filesystem);
    drop(connection);
    drop(scratch);
    result
}

/// The launcher is selected explicitly, before compiler argument parsing.
/// The remainder is opaque Cargo syntax, not a second partial Cargo parser.
pub fn run_if_requested() -> Option<Result<i32>> {
    let mut args = env::args_os().skip(1);
    let flag = args.next()?;
    if flag == "--cargo-runtime-config" {
        return Some((|| {
            ensure!(
                args.next().is_none(),
                "usage: sccache --cargo-runtime-config"
            );
            io::stdout()
                .lock()
                .write_all(primary_runtime_config().as_bytes())?;
            Ok(0)
        })());
    }
    if flag == "--cargo-project-directory" {
        if args.next().as_deref() != Some(OsStr::new("--")) {
            return Some(Err(anyhow::anyhow!(
                "usage: sccache --cargo-project-directory -- [Cargo arguments]"
            )));
        }
        return Some(runtime_profile::project_directory(
            &args.collect::<Vec<_>>(),
        ));
    }
    if flag == "--cargo-runtime-packages" {
        if args.next().as_deref() != Some(OsStr::new("--")) {
            return Some(Err(anyhow::anyhow!(
                "usage: sccache --cargo-runtime-packages -- [Cargo arguments]"
            )));
        }
        return Some(runtime_profile::run(&args.collect::<Vec<_>>()));
    }
    let final_only = match flag.to_str()? {
        "--cargo-final" => true,
        "--cargo-all" => false,
        _ => return None,
    };
    if args.next().as_deref() != Some(OsStr::new("--")) {
        return Some(Err(anyhow::anyhow!(
            "usage: sccache {} -- [Cargo arguments]",
            flag.to_string_lossy()
        )));
    }
    Some(run(final_only, args.collect()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scratch_roots_are_unique_and_reclaimed() -> Result<()> {
        let base = tempfile::tempdir()?;
        let first = ScratchLease::create(base.path(), ScratchLayout::Unique)?;
        let path = first.path.clone();
        let second = ScratchLease::create(base.path(), ScratchLayout::Unique)?;
        assert_ne!(path, second.path);
        assert!(!reap(&path)?);
        drop(first);
        assert!(!path.exists());
        let path = second.path.clone();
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
        assert_eq!(a.path.file_name(), b.path.file_name());
        assert_eq!(a.path.file_name(), Some(OsStr::new(PRIMARY_LEASE)));
        assert!(ScratchLease::create(first.path(), ScratchLayout::RuntimePrimary).is_err());
        let mut command = Command::new("cargo");
        a.configure_build_directory(&mut command);
        assert_eq!(
            command.get_envs().find_map(|(name, value)| {
                (name == "CARGO_BUILD_BUILD_DIR").then_some(value).flatten()
            }),
            Some(a.path.join("intermediates/primary").as_os_str())
        );
        let config: toml::Value = toml::from_str(&primary_runtime_config())?;
        let nested = Path::new(PRIMARY_BASE)
            .join(PRIMARY_LEASE)
            .join("intermediates/nested/{workspace-path-hash}");
        assert_eq!(
            config["env"]["CARGO_BUILD_BUILD_DIR"]["value"].as_str(),
            nested.to_str()
        );
        assert_eq!(
            config["env"]["CARGO_BUILD_BUILD_DIR"]["force"].as_bool(),
            Some(true)
        );
        // No child was actually started, so the lease descriptor is closed
        // and the fixed slot is reclaimed just like an ordinary invocation.
        let path = a.path.clone();
        drop(a);
        assert!(!path.exists());
        let next = ScratchLease::create(first.path(), ScratchLayout::RuntimePrimary)?;
        assert_eq!(next.path, path);
        Ok(())
    }

    #[test]
    fn unrelated_fork_descriptor_does_not_prevent_private_reclamation() -> Result<()> {
        let base = tempfile::tempdir()?;
        let scratch = ScratchLease::create(base.path(), ScratchLayout::Unique)?;
        let path = scratch.path.clone();
        // dup reproduces the open-file-description lifetime of a transient
        // CLOEXEC copy in an unrelated concurrent fork without a timing race.
        let unrelated = scratch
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
        let path = scratch.path.clone();
        let mut command = Command::new("/bin/sh");
        command.args(["-c", "read value"]);
        command.stdin(std::process::Stdio::piped());
        scratch.configure_build_directory(&mut command);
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
            assert_eq!(scratch.path, path);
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
        let path = scratch.path.clone();
        let next = open_descendants(&path, false)?;
        // Last descendant has exited and parent has released its old
        // descriptor, but has not yet acquired the new one.
        drop(scratch.descendants.take());
        assert!(!reap(&path)?);
        let unrelated = ScratchLease::create(base.path(), ScratchLayout::Unique)?;
        assert!(path.exists());
        next.lock()?;
        scratch.descendants = Some(next);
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
        let path = scratch.path.clone();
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
        assert!(!scratch.inherited.load(Ordering::Relaxed));
        assert!(!reap(&path)?);
        drop(scratch);
        assert!(!path.exists());
        Ok(())
    }

    #[test]
    fn failed_spawn_does_not_leave_an_inherited_lock() -> Result<()> {
        let base = tempfile::tempdir()?;
        let scratch = ScratchLease::create(base.path(), ScratchLayout::Unique)?;
        let path = scratch.path.clone();
        let unrelated = scratch
            .descendants
            .as_ref()
            .context("missing lock")?
            .try_clone()?;
        assert!(
            scratch
                .spawn(Command::new(path.join("nonexistent")))
                .is_err()
        );
        assert!(!scratch.inherited.load(Ordering::Relaxed));
        drop(scratch);
        assert!(!path.exists());
        drop(unrelated);
        Ok(())
    }

    #[test]
    fn independently_spawned_children_keep_the_same_lease_alive() -> Result<()> {
        let base = tempfile::tempdir()?;
        let scratch = ScratchLease::create(base.path(), ScratchLayout::Unique)?;
        let path = scratch.path.clone();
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
