//! Site Cargo lifecycle policy using the unmodified rustup-selected Cargo.
//! Compiler artifacts remain ordinary Cargo inputs until the command exits;
//! the distributed action cache is their durable backing store.

use anyhow::{Context, Result, ensure};
use std::{
    env,
    ffi::{OsStr, OsString},
    fs::{self, File, OpenOptions, TryLockError},
    io,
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

mod fix;
mod publication;
mod retained;

mod destination;
pub mod runtime_profile;

const PREFIX: &str = "lease-";
const DESCENDANTS: &str = ".descendants";
const PRIMARY_BASE: &str = "/tmp/sccache-cargo";
const PRIMARY_LEASE: &str = "lease-primary";

/// An exclusive runtime owns its private /tmp for one top-level Cargo
/// invocation. Other callers can share a host or a shell runtime and need
/// independently allocated scratch paths.
#[derive(Clone, Copy)]
pub enum ScratchLayout {
    Unique,
    RuntimePrimary,
}

pub struct ScratchLease {
    process: ProcessLease,
    layout: ScratchLayout,
}

/// Own the path and its descendant lifetime independently of the storage
/// policy. Scratch is reclaimed; publication generations remain available.
struct ProcessLease {
    path: PathBuf,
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
            process: ProcessLease::new(directory.keep(), owner, descendants),
            layout,
        };
        drop(root);
        Ok(result)
    }

    fn wait_for_descendants(&mut self) -> Result<()> {
        self.process.wait_for_descendants()
    }

    #[cfg(feature = "dist-client")]
    pub(crate) fn root(&self) -> &Path {
        &self.process.path
    }

    pub(crate) fn spawn(&self, command: Command) -> Result<Child> {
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
    fn open_publication(path: PathBuf) -> Result<Self> {
        fs::create_dir_all(&path)?;
        let owner = PrivateLock::acquire(open_directory(&path)?)?;
        let opened = owner.0.metadata()?;
        let named = fs::symlink_metadata(&path)?;
        ensure!(
            named.is_dir() && (named.dev(), named.ino()) == (opened.dev(), opened.ino()),
            "Cargo publication scope changed while acquiring ownership"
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

    /// Consume the command while the inherited descriptor is live. A
    /// configured command cannot escape or be reused after this borrow.
    fn spawn(&self, mut command: Command) -> Result<Child> {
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

impl ScratchLease {
    #[cfg(any(feature = "dist-client", test))]
    fn configure_build_directory(
        &self,
        command: &mut Command,
        args: &mut Vec<OsString>,
    ) -> Result<()> {
        let intermediates = self.process.path.join("intermediates");
        match self.layout {
            ScratchLayout::Unique => {
                command.env(
                    "CARGO_BUILD_BUILD_DIR",
                    intermediates.join("{workspace-path-hash}"),
                );
            }
            ScratchLayout::RuntimePrimary => {
                // Cargo's CLI config wins over its environment for this
                // invocation only. Stock recursive Cargo and external Cargo
                // subcommands inherit the workspace-partitioned template.
                // No ancestor-directory config is installed in the runtime.
                command.env(
                    "CARGO_BUILD_BUILD_DIR",
                    primary_nested_directory(&intermediates),
                );
                let primary = primary_build_directory(&intermediates);
                let primary = primary
                    .to_str()
                    .context("non-Unicode primary Cargo directory")?;
                let end = runtime_profile::config_argument_end(args)?;
                runtime_profile::insert_config(
                    args,
                    end,
                    format!("build.build-dir={}", toml::Value::String(primary.into())).into(),
                    runtime_profile::ConfigPriority::Default,
                );
            }
        }
        Ok(())
    }
}

impl Drop for ScratchLease {
    fn drop(&mut self) {
        self.process.release();
        if let Err(error) = reap(&self.process.path) {
            log::warn!(
                "could not reclaim Cargo scratch {}: {error:#}",
                self.process.path.display()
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

fn cargo_command(mut args: Vec<OsString>, scratch: Option<&ScratchLease>) -> Result<Command> {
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
    command.arg("run").arg(toolchain).arg(path);
    #[cfg(any(feature = "dist-client", test))]
    if let Some(scratch) = scratch {
        scratch.configure_build_directory(&mut command, &mut args)?;
    }
    #[cfg(not(any(feature = "dist-client", test)))]
    let _ = scratch;
    command.args(args);
    Ok(command)
}

/// Locate a command after Cargo's global options (including their operands).
fn command_index(args: &[OsString]) -> Option<usize> {
    command_index_with_directory(args, |_| {})
}

/// Share the global-option scan with callers that need Cargo's effective cwd.
fn command_index_with_directory(
    args: &[OsString],
    mut directory: impl FnMut(&OsStr),
) -> Option<usize> {
    let mut index = usize::from(
        args.first()
            .and_then(|a| a.to_str())
            .is_some_and(|a| a.starts_with('+')),
    );
    while let Some(value) = args.get(index)?.to_str() {
        if value == "--" {
            return None;
        }
        if !value.starts_with('-') {
            return Some(index);
        }
        if matches!(value, "--config" | "--color") {
            index += 1;
        } else if let Some(shorts) = value.strip_prefix('-').filter(|s| !s.starts_with('-')) {
            // In a short-option cluster, -C/-Z consume the remainder or the
            // next argv element; a value must not be mistaken for a command.
            if let Some((offset, flag)) =
                shorts.char_indices().find(|(_, c)| matches!(c, 'C' | 'Z'))
            {
                let inline = &shorts[offset + flag.len_utf8()..];
                let operand = if inline.is_empty() {
                    index += 1;
                    args.get(index)?.as_os_str()
                } else {
                    OsStr::new(inline)
                };
                if flag == 'C' {
                    directory(operand);
                }
            }
        }
        index += 1;
    }
    None
}

/// Final outputs and mutable compiler state belong to the same execution
/// transaction. A unique physical target must never leave a retained scope
/// that can only be reused by an invocation that has already exited.
struct ExecutionRoots {
    target: PathBuf,
    build: PathBuf,
    nested: PathBuf,
}

fn primary_build_directory(intermediates: &Path) -> PathBuf {
    intermediates.join("primary")
}

fn primary_nested_directory(intermediates: &Path) -> PathBuf {
    intermediates.join("nested/{workspace-path-hash}")
}

impl ScratchLease {
    fn execution_roots(&self) -> ExecutionRoots {
        let intermediates = self.process.path.join("intermediates");
        let (build, nested) = match self.layout {
            // The complete lease and its private /tmp already belong to this
            // invocation. A workspace hash would change literal OUT_DIR and
            // generated source identities on relocation, and a separate build
            // root would prevent reuse between build and run/test/bench.
            ScratchLayout::RuntimePrimary => (
                primary_build_directory(&intermediates),
                primary_nested_directory(&intermediates),
            ),
            ScratchLayout::Unique => {
                let execution = intermediates.join("execution");
                (
                    execution.join("{workspace-path-hash}"),
                    execution.join("nested/{workspace-path-hash}"),
                )
            }
        };
        ExecutionRoots {
            target: intermediates.join("final"),
            build,
            nested,
        }
    }
}

struct PreparedCommand {
    command: Command,
    publication: Option<publication::Operation>,
}

impl PreparedCommand {
    fn execute(mut self, scratch: Option<&ScratchLease>) -> Result<i32> {
        if let Some(operation) = self.publication {
            return operation.execute(self.command);
        }
        if let Some(scratch) = scratch {
            return execute_leased(scratch, self.command);
        }
        Err(self.command.exec()).context("execute upstream Cargo")
    }
}

fn execution_command(
    mut args: Vec<OsString>,
    scratch: Option<&ScratchLease>,
    execution: Option<&ExecutionRoots>,
) -> Result<PreparedCommand> {
    let inherited = env::var_os("CARGO_BUILD_BUILD_DIR");
    let directory = retained::prepare(
        &mut args,
        scratch.is_some(),
        inherited.as_deref(),
        execution,
    )?;
    if let Some(roots) = execution {
        runtime_profile::ExecutionTarget::select(&args)?
            .context("lost Cargo execution target selection")?
            .rewrite(&mut args, &roots.target);
    }
    let mut command = if let Some(fix) = fix::FixInvocation::parse(&args)? {
        let mut command = cargo_command(fix.cargo.clone(), scratch)?;
        fix.configure(&mut command)?;
        command
    } else {
        cargo_command(args, scratch)?
    };
    directory.configure(&mut command);
    if execution.is_some() {
        // --target-dir owns the current invocation. An inherited environment
        // selector is not authoritative and must not expose the shared final
        // alias to the program or bind a nested Cargo to our private target.
        command.env_remove("CARGO_TARGET_DIR");
        command.env_remove("SCCACHE_CANONICAL_TARGET_ROOT");
    }
    Ok(PreparedCommand {
        command,
        publication: directory.publication,
    })
}

fn exit_code(status: ExitStatus) -> Result<i32> {
    status
        .code()
        .or_else(|| status.signal().map(|signal| 128 + signal))
        .context("Cargo returned an unknown exit status")
}

/// Retained compile state does not imply shared execution-time final names.
/// Keep an ordinary private filesystem target alive until the runner and all
/// descendants exit, without mounting an intermediate filesystem for callers
/// that deliberately retain their compiler outputs.
fn run_retained(args: Vec<OsString>, executing: bool, layout: ScratchLayout) -> Result<i32> {
    if !executing {
        return execution_command(args, None, None)?.execute(None);
    }
    let mut scratch = ScratchLease::create(&scratch_base(layout)?, layout)?;
    let roots = scratch.execution_roots();
    let result = execution_command(args, None, Some(&roots))?.execute(Some(&scratch));
    scratch.wait_for_descendants()?;
    result
}

fn execute_leased(scratch: &ScratchLease, command: Command) -> Result<i32> {
    exit_code(
        scratch
            .spawn(command)?
            .wait()
            .context("wait for upstream Cargo")?,
    )
}

fn run(layout: Option<ScratchLayout>, args: Vec<OsString>) -> Result<i32> {
    let executing = runtime_profile::ExecutionTarget::select(&args)?.is_some();
    let Some(layout) = layout else {
        return run_retained(args, executing, ScratchLayout::Unique);
    };
    #[cfg(feature = "dist-client")]
    {
        if matches!(layout, ScratchLayout::RuntimePrimary) {
            ensure!(
                Path::new("/run/sccache-runtime-session").is_file(),
                "primary Cargo launcher requires an exclusive managed runtime"
            );
        }
        if env::var_os("CARGO_BUILD_BUILD_DIR").is_some()
            || runtime_profile::uses_persistent_paths(&args)
        {
            // Caller-owned retention and exported inventories use durable
            // publication scopes. Execution always owns its complete lease.
            return run_retained(args, executing, layout);
        }
        with_build_namespace(layout, |namespace| {
            namespace.content()?;
            let scratch = namespace.lease();
            let roots = executing.then(|| scratch.execution_roots());
            execution_command(args, Some(scratch), roots.as_ref())?.execute(Some(scratch))
        })
    }
    #[cfg(not(feature = "dist-client"))]
    {
        let _ = (layout, args);
        anyhow::bail!("Cargo final-only mode requires native distributed compilation")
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
        .context("mount leased Cargo intermediates")?;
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

    pub(crate) const fn lease(&self) -> &ScratchLease {
        &self.scratch
    }

    pub(crate) fn intermediate(&self) -> &Path {
        &self.intermediate
    }

    /// Initialize once under the ownership lock, then let independent
    /// package projections use the shared content provider concurrently.
    pub(crate) fn content(
        &self,
    ) -> Result<std::sync::Arc<crate::dist::native::intermediate::Content>> {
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
    pub(crate) fn registry(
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

/// The launcher is selected explicitly, before compiler argument parsing.
/// The remainder is opaque Cargo syntax, not a second partial Cargo parser.
pub fn run_if_requested() -> Option<Result<i32>> {
    let mut args = env::args_os().skip(1);
    let flag = args.next()?;
    if matches!(
        flag.to_str(),
        Some(
            "--cargo-destination-record" | "--cargo-destination-list" | "--cargo-destination-exec"
        )
    ) {
        return destination::dispatch(&flag, &args.collect::<Vec<_>>());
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
    let layout = match flag.to_str()? {
        "--cargo-final" => Some(ScratchLayout::Unique),
        "--cargo-primary" => Some(ScratchLayout::RuntimePrimary),
        "--cargo-all" => None,
        _ => return None,
    };
    if args.next().as_deref() != Some(OsStr::new("--")) {
        return Some(Err(anyhow::anyhow!(
            "usage: sccache {} -- [Cargo arguments]",
            flag.to_string_lossy()
        )));
    }
    Some(run(layout, args.collect()))
}

#[cfg(test)]
mod tests {
    use super::*;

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
        let mut command = Command::new("cargo");
        let mut args = Vec::new();
        a.configure_build_directory(&mut command, &mut args)?;
        assert_eq!(
            command.get_envs().find_map(|(name, value)| {
                (name == "CARGO_BUILD_BUILD_DIR").then_some(value).flatten()
            }),
            Some(
                a.process
                    .path
                    .join("intermediates/nested/{workspace-path-hash}")
                    .as_os_str()
            )
        );
        let config = format!(
            "build.build-dir={}",
            toml::Value::String(
                a.process
                    .path
                    .join("intermediates/primary")
                    .to_str()
                    .context("primary path")?
                    .into()
            )
        );
        assert_eq!(args, [OsString::from("--config"), OsString::from(config)]);
        // An independent launcher remains unique even while the primary
        // lease is live. It must not inherit the primary CLI override.
        let nested = ScratchLease::create(first.path(), ScratchLayout::Unique)?;
        let mut command = Command::new("cargo");
        let mut args = Vec::new();
        nested.configure_build_directory(&mut command, &mut args)?;
        assert_eq!(args, [] as [OsString; 0]);
        assert_eq!(
            command.get_envs().find_map(|(name, value)| {
                (name == "CARGO_BUILD_BUILD_DIR").then_some(value).flatten()
            }),
            Some(
                nested
                    .process
                    .path
                    .join("intermediates/{workspace-path-hash}")
                    .as_os_str()
            )
        );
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

    fn query_build_directory(
        workspace: &Path,
        scratch: Option<&ScratchLease>,
        inherited: Option<&Path>,
        extra: &[OsString],
    ) -> Result<PathBuf> {
        let mut args = vec![
            "metadata".into(),
            "--offline".into(),
            "--no-deps".into(),
            "--format-version".into(),
            "1".into(),
        ];
        args.extend_from_slice(extra);
        let mut command = cargo_command(args, scratch)?;
        command.current_dir(workspace);
        if let Some(inherited) = inherited {
            command.env("CARGO_BUILD_BUILD_DIR", inherited);
        }
        let output = command.output()?;
        ensure!(
            output.status.success(),
            "stock Cargo metadata: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let metadata: serde_json::Value = serde_json::from_slice(&output.stdout)?;
        Ok(PathBuf::from(
            metadata["build_directory"]
                .as_str()
                .context("missing Cargo build directory")?,
        ))
    }

    #[test]
    #[ignore = "requires the pinned stock Cargo and Rustup installation"]
    fn primary_cargo_configuration_is_invocation_scoped() -> Result<()> {
        use std::os::unix::fs::PermissionsExt;
        let root = tempfile::tempdir()?;
        let primary = ScratchLease::create(root.path(), ScratchLayout::RuntimePrimary)?;
        let independent = ScratchLease::create(root.path(), ScratchLayout::Unique)?;
        let template = primary
            .process
            .path
            .join("intermediates/nested/{workspace-path-hash}");
        let mut directories = Vec::new();
        for name in ["first", "relocated"] {
            let workspace = root.path().join(name);
            fs::create_dir_all(workspace.join("src"))?;
            fs::write(
                workspace.join("Cargo.toml"),
                "[package]\nname = \"lease-oracle\"\nversion = \"0.1.0\"\nedition = \"2024\"\n[workspace]\n",
            )?;
            fs::write(workspace.join("src/lib.rs"), "pub fn example() {}")?;
            directories.push(workspace);
        }
        let mut nested_dirs = Vec::new();
        for workspace in &directories {
            assert_eq!(
                query_build_directory(workspace, Some(&primary), None, &[])?,
                primary.process.path.join("intermediates/primary")
            );
            let nested = query_build_directory(workspace, None, Some(&template), &[])?;
            assert!(nested.starts_with(primary.process.path.join("intermediates/nested")));
            nested_dirs.push(nested);
            assert!(
                query_build_directory(workspace, Some(&independent), None, &[])?
                    .starts_with(independent.process.path.join("intermediates"))
            );
            let explicit = root.path().join("caller-owned");
            let config = format!(
                "build.build-dir={}",
                toml::Value::String(explicit.to_str().context("explicit path")?.into())
            );
            assert_eq!(
                query_build_directory(
                    workspace,
                    Some(&primary),
                    None,
                    &["--config".into(), config.into()]
                )?,
                explicit
            );
        }
        assert_ne!(nested_dirs[0], nested_dirs[1]);

        // Cargo's external-command path does not propagate its own CLI
        // config. The inherited template must still select this lease.
        let bin = root.path().join("bin");
        fs::create_dir(&bin)?;
        let probe = bin.join("cargo-lease-probe");
        fs::write(
            &probe,
            b"#!/bin/sh\nprintf '%s' \"$CARGO_BUILD_BUILD_DIR\"\n",
        )?;
        fs::set_permissions(probe, fs::Permissions::from_mode(0o755))?;
        let paths = env::join_paths(
            std::iter::once(bin).chain(env::split_paths(&env::var_os("PATH").unwrap_or_default())),
        )?;
        let output = cargo_command(vec!["lease-probe".into()], Some(&primary))?
            .env("PATH", paths)
            .current_dir(&directories[0])
            .output()?;
        ensure!(
            output.status.success(),
            "external Cargo subcommand: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(output.stdout, template.as_os_str().as_bytes());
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
        scratch.configure_build_directory(&mut command, &mut Vec::new())?;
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
