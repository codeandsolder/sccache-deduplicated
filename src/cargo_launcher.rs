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
    process::{Command, ExitStatus},
    sync::atomic::{AtomicBool, Ordering},
};

pub mod runtime_profile;

const PREFIX: &str = "lease-";
const READY: &str = ".ready";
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
pub(crate) enum ScratchLayout {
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
    lock: Option<File>,
    inherited: AtomicBool,
}

fn open_directory(path: &Path) -> std::io::Result<File> {
    OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(path)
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

/// Reclaim only a published root with no live process holding its lease.
/// A lock on the directory itself also excludes other reapers.
fn reap(path: &Path) -> Result<bool> {
    let file = match open_directory(path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(error) => return Err(error.into()),
    };
    match file.try_lock() {
        Ok(()) => {}
        Err(TryLockError::WouldBlock) => return Ok(false),
        Err(TryLockError::Error(error)) => return Err(error.into()),
    }
    if !path.join(READY).is_file() {
        return Ok(false);
    }
    let opened = file.metadata()?;
    let named = fs::symlink_metadata(path)?;
    ensure!(
        named.is_dir() && (named.dev(), named.ino()) == (opened.dev(), opened.ino()),
        "Cargo scratch directory changed during reclamation"
    );
    // A killed launcher closes the FUSE connection but may leave a dead
    // mountpoint. Only reclaim it after the inherited build lease is gone.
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

impl ScratchLease {
    fn create(base: &Path, layout: ScratchLayout) -> Result<Self> {
        for entry in fs::read_dir(base)? {
            let entry = entry?;
            if entry.file_type()?.is_dir()
                && entry.file_name().as_bytes().starts_with(PREFIX.as_bytes())
                && let Err(error) = reap(&entry.path())
            {
                log::warn!(
                    "could not reclaim Cargo scratch {}: {error:#}",
                    entry.path().display()
                );
            }
        }
        let mut builder = tempfile::Builder::new();
        match layout {
            ScratchLayout::Unique => builder.prefix(PREFIX),
            // Atomic create, never share a live primary lease. Every
            // independently launched runtime has a different private /tmp.
            ScratchLayout::RuntimePrimary => builder.prefix(PRIMARY_LEASE).rand_bytes(0),
        };
        let directory = builder.tempdir_in(base)?;
        let lock = open_directory(directory.path())?;
        lock.lock()?;
        // Publish only after taking the lock. A killed creator before this
        // point cannot have started Cargo or written any build intermediates.
        File::create_new(directory.path().join(READY))?;
        Ok(Self {
            path: directory.keep(),
            layout,
            lock: Some(lock),
            inherited: AtomicBool::new(false),
        })
    }

    #[cfg(feature = "dist-client")]
    fn wait_for_descendants(&mut self) -> Result<()> {
        drop(self.lock.take());
        let file = open_directory(&self.path)?;
        file.lock()?;
        self.lock = Some(file);
        self.inherited.store(false, Ordering::Relaxed);
        Ok(())
    }

    #[cfg(feature = "dist-client")]
    pub(crate) fn root(&self) -> &Path {
        &self.path
    }

    pub(crate) fn inherit(&self, command: &mut Command) -> Result<()> {
        let fd = self
            .lock
            .as_ref()
            .context("closed build scratch lease")?
            .as_raw_fd();
        self.inherited.store(true, Ordering::Relaxed);
        // SAFETY: the child hook performs only an async-signal-safe fcntl
        // on a live descriptor inherited from the parent; no allocations.
        unsafe {
            command.pre_exec(move || {
                if libc::fcntl(fd, libc::F_SETFD, 0) == -1 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        Ok(())
    }

    fn configure(&self, command: &mut Command) -> Result<()> {
        command.env(
            "CARGO_BUILD_BUILD_DIR",
            self.path.join("intermediates").join(match self.layout {
                ScratchLayout::Unique => "{workspace-path-hash}",
                ScratchLayout::RuntimePrimary => "primary",
            }),
        );
        self.inherit(command)
    }
}

impl Drop for ScratchLease {
    fn drop(&mut self) {
        if let Some(lock) = self.lock.take() {
            // An intentionally inherited lease must remain locked until
            // the last build descendant exits. For a private lease (or a
            // reacquired exclusive lock), explicitly unlock before close
            // so an unrelated fork cannot delay directory reclamation.
            if !self.inherited.load(Ordering::Relaxed)
                && let Err(error) = lock.unlock()
            {
                log::warn!("could not unlock private Cargo scratch lease: {error}");
            }
            drop(lock);
        }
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
            scratch.configure(&mut command)?;
            exit_code(command.status().context("execute upstream Cargo")?)
        })
    }
    #[cfg(not(feature = "dist-client"))]
    anyhow::bail!("Cargo final-only mode requires native distributed compilation")
}

/// Own the connection, filesystem and scratch lease across one native build.
#[cfg(feature = "dist-client")]
pub(crate) fn with_build_intermediates<T>(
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
        a.configure(&mut command)?;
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
            .lock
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
        scratch.configure(&mut command)?;
        let mut child = command.spawn()?;
        drop(scratch);
        assert!(path.exists());
        assert!(!reap(&path)?);
        drop(child.stdin.take());
        child.wait()?;
        assert!(reap(&path)?);
        assert!(!path.exists());
        Ok(())
    }
}
