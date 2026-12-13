//! Linux execution policy shared by local build orchestration and workers.
//!
//! Host paths are materialization details. The command's component digests
//! and the logical mount layout can be included in an action fingerprint;
//! content identities of mounted trees must be supplied separately.

use std::{
    collections::BTreeMap,
    ffi::{OsStr, OsString},
    fs::{self, File},
    io::{Read, Seek},
    os::{fd::AsRawFd, unix::ffi::OsStrExt},
    path::{Component, Path, PathBuf},
    process::{Command, ExitStatus, Output},
};

use anyhow::{Context, Result, ensure};
use serde::Serialize;

use crate::{
    AddressSpaceLayout, BuildPath, CommandSpec, ContentId, QueryControl,
    identity::typed_digest,
    spec::{validate_arguments, validate_environment_entry, validate_umask},
};

#[cfg(all(
    target_endian = "little",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
mod namespace_filter;

/// Canonical absolute path in the isolated mount namespace.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct SandboxPath(PathBuf);

impl SandboxPath {
    /// Reject ambiguous or escaping paths before constructing a mount.
    ///
    /// # Errors
    /// Returns an error for a relative path, parent traversal or a NUL byte.
    pub fn new(path: &Path) -> Result<Self> {
        ensure!(path.is_absolute(), "sandbox path must be absolute");
        ensure!(
            !path.as_os_str().as_bytes().contains(&0)
                && path.components().all(|component| matches!(
                    component,
                    Component::RootDir | Component::Normal(_)
                )),
            "invalid sandbox path: {}",
            path.display()
        );
        Ok(Self(path.components().collect()))
    }

    #[must_use = "the path identifies the sandbox location"]
    pub fn as_path(&self) -> &Path {
        &self.0
    }
}

/// Write permissions of a mount in the sandbox.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum MountAccess {
    ReadOnly,
    Writable,
}

impl MountAccess {
    const fn argument(self) -> &'static str {
        match self {
            Self::ReadOnly => "--ro-bind",
            Self::Writable => "--bind",
        }
    }
}

#[derive(Debug)]
enum Mount {
    Bind {
        source: PathBuf,
        access: MountAccess,
    },
    Tmpfs,
}

#[derive(Serialize)]
enum MountKind {
    Bind(MountAccess),
    Tmpfs,
}

impl Mount {
    const fn kind(&self) -> MountKind {
        match self {
            Self::Bind { access, .. } => MountKind::Bind(*access),
            Self::Tmpfs => MountKind::Tmpfs,
        }
    }

    fn append(&self, command: &mut Command, destination: &SandboxPath) {
        match self {
            Self::Bind { source, access } => {
                command
                    .arg(access.argument())
                    .arg(source)
                    .arg(destination.as_path());
            }
            Self::Tmpfs => {
                command.arg("--tmpfs").arg(destination.as_path());
            }
        }
    }
}

/// Materialized root and explicit bindings for a single isolated invocation.
///
/// The caller owns the lifetime of the materialized root and mounted files.
/// Use a separate writable output/scratch directory for immutable roots.
/// The ordinary worker overlay is a writable root over immutable toolchain
/// files; it does not need a separate execution-policy implementation.
#[derive(Debug)]
pub struct SandboxPlan {
    root: PathBuf,
    root_access: MountAccess,
    mounts: BTreeMap<SandboxPath, Mount>,
    projected_metadata: BTreeMap<(u64, u64), crate::TreeMetadata>,
}

impl SandboxPlan {
    /// Construct an isolated mount plan for an existing prepared root.
    ///
    /// # Errors
    /// Returns an error if the root is unavailable, not a directory, or is
    /// the host filesystem root.
    pub fn new(root: &Path, root_access: MountAccess) -> Result<Self> {
        let root = canonical_source(root)?;
        ensure!(root.is_dir(), "sandbox root must be a directory");
        Ok(Self {
            root,
            root_access,
            mounts: BTreeMap::new(),
            projected_metadata: BTreeMap::new(),
        })
    }

    /// Bind an additional materialized file or tree at a logical path.
    ///
    /// # Errors
    /// Returns an error for an invalid source or conflicting destination.
    pub fn bind(
        &mut self,
        source: &Path,
        destination: SandboxPath,
        access: MountAccess,
    ) -> Result<()> {
        self.insert_mount(
            destination,
            Mount::Bind {
                source: canonical_source(source)?,
                access,
            },
        )
    }

    /// Bind an immutable probe input with its admitted metadata.
    pub(crate) fn bind_probe_file(
        &mut self,
        source: &Path,
        destination: SandboxPath,
        metadata: crate::TreeMetadata,
    ) -> Result<()> {
        use std::os::unix::fs::MetadataExt as _;
        let physical = fs::metadata(source)?;
        let key = (physical.dev(), physical.ino());
        if let Some(previous) = self.projected_metadata.insert(key, metadata) {
            ensure!(
                previous == metadata,
                "conflicting metadata for projected hardlink"
            );
        }
        self.bind(source, destination, MountAccess::ReadOnly)
    }

    /// Add private scratch storage at a logical path.
    ///
    /// # Errors
    /// Returns an error for conflicting or reserved destinations.
    pub fn tmpfs(&mut self, destination: SandboxPath) -> Result<()> {
        self.insert_mount(destination, Mount::Tmpfs)
    }

    fn insert_mount(&mut self, destination: SandboxPath, mount: Mount) -> Result<()> {
        let path = destination.as_path();
        ensure!(
            path != Path::new("/") && !path.starts_with("/proc") && !path.starts_with("/dev"),
            "sandbox mount destination is reserved: {}",
            path.display()
        );
        match self.mounts.entry(destination) {
            std::collections::btree_map::Entry::Vacant(entry) => {
                entry.insert(mount);
                Ok(())
            }
            std::collections::btree_map::Entry::Occupied(entry) => {
                anyhow::bail!(
                    "duplicate sandbox mount: {}",
                    entry.key().as_path().display()
                )
            }
        }
    }

    /// Hash mount destinations and permissions, but not host source paths.
    /// The caller must additionally identify all bound content and initial
    /// writable state before using a cache key.
    ///
    /// # Errors
    /// Returns an error if encoding the layout fails.
    pub fn layout_fingerprint(&self) -> Result<ContentId> {
        let mounts: Vec<_> = self
            .mounts
            .iter()
            .map(|(path, mount)| (path.as_path().as_os_str().as_bytes(), mount.kind()))
            .collect();
        Ok(ContentId(typed_digest(
            b"sccache-linux-sandbox-v1\0",
            &(self.root_access, mounts),
        )?))
    }

    /// Build an isolated Bubblewrap command from this plan.
    ///
    /// Both the launcher and the process inside the namespace start with an
    /// empty inherited environment. Network and nested user namespaces are
    /// disabled. Bind mounts are ordered so parents precede children.
    ///
    /// # Errors
    /// Returns an error if the Bubblewrap launcher is not an absolute path.
    pub fn command(
        &self,
        bubblewrap: &Path,
        invocation: &SandboxInvocation,
        status: File,
    ) -> Result<Command> {
        self.command_with_proc(bubblewrap, invocation, status, true, None)
    }

    /// Build a metadata discovery command without a procfs mount.
    /// Cargo metadata does not require process inspection. In a caller
    /// namespace with masked procfs submounts, Linux rejects a fresh
    /// procfs mount in a child user namespace; do not make that irrelevant
    /// resource a prerequisite for proving the relocated graph.
    ///
    /// The same isolated root, user/PID/network namespaces and capability
    /// restrictions apply. Block further namespace creation with seccomp
    /// instead of writing a sysctl through the caller's possibly read-only
    /// procfs. Compiler execution continues to use `command`.
    ///
    /// # Errors
    /// Returns an error if the Bubblewrap launcher is not an absolute path.
    fn discovery_command(
        &self,
        bubblewrap: &Path,
        invocation: &SandboxInvocation,
        status: File,
    ) -> Result<Command> {
        self.command_with_proc(bubblewrap, invocation, status, false, None)
    }

    /// Execute a discovery query and verify the actual child exit record.
    /// A launcher failure is not a successful compiler observation.
    ///
    /// # Errors
    /// Returns an error for sandbox setup, execution or status verification failure.
    pub fn discovery_output(
        &self,
        bubblewrap: &Path,
        invocation: &SandboxInvocation,
        control: &QueryControl<'_>,
    ) -> Result<Output> {
        let mut status = tempfile::tempfile()?;
        let output = if self.projected_metadata.is_empty() {
            let command = self.discovery_command(bubblewrap, invocation, status.try_clone()?)?;
            crate::process_capture::capture_command(command, None, control)?
        } else {
            #[cfg(all(
                feature = "normalized-discovery",
                target_env = "gnu",
                any(target_arch = "x86_64", target_arch = "aarch64")
            ))]
            {
                let filter = crate::discovery::projected_filter()?;
                let command = self.command_with_proc(
                    bubblewrap,
                    invocation,
                    status.try_clone()?,
                    false,
                    Some(filter),
                )?;
                crate::discovery::projected_query(
                    command,
                    &self.root,
                    &self.projected_metadata,
                    control,
                )?
            }
            #[cfg(not(all(
                feature = "normalized-discovery",
                target_env = "gnu",
                any(target_arch = "x86_64", target_arch = "aarch64")
            )))]
            anyhow::bail!("projected metadata tracing is unavailable");
        };
        status.rewind()?;
        verify_status(status, output.status).with_context(|| {
            format!(
                "invalid discovery sandbox status: {}",
                String::from_utf8_lossy(&output.stderr)
            )
        })?;
        ensure!(
            output.status.success(),
            "discovery sandbox child failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        Ok(output)
    }

    #[cfg(all(
        feature = "normalized-discovery",
        target_env = "gnu",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    pub(crate) fn observation_command(
        &self,
        bubblewrap: &Path,
        invocation: &SandboxInvocation,
        status: File,
        filter: File,
    ) -> Result<Command> {
        self.command_with_proc(bubblewrap, invocation, status, true, Some(filter))
    }

    fn command_with_proc(
        &self,
        bubblewrap: &Path,
        invocation: &SandboxInvocation,
        status: File,
        mount_proc: bool,
        observation_filter: Option<File>,
    ) -> Result<Command> {
        ensure!(
            bubblewrap.is_absolute(),
            "bubblewrap launcher must be absolute"
        );
        let mut command = Command::new(bubblewrap);
        let mask = rustix::fs::Mode::from_bits_truncate(invocation.umask);
        let address_space = invocation.address_space;
        let status_fd = status.as_raw_fd();
        command.arg("--json-status-fd").arg(status_fd.to_string());
        #[cfg(all(
            target_endian = "little",
            any(target_arch = "x86_64", target_arch = "aarch64")
        ))]
        let namespace_filter = if mount_proc {
            None
        } else {
            Some(namespace_filter::create().context("create discovery namespace filter")?)
        };
        #[cfg(not(all(
            target_endian = "little",
            any(target_arch = "x86_64", target_arch = "aarch64")
        )))]
        let namespace_filter: Option<File> = {
            ensure!(mount_proc, "unsupported discovery sandbox syscall ABI");
            None
        };
        let filter_option = if namespace_filter.is_some() && observation_filter.is_some() {
            "--add-seccomp-fd"
        } else {
            "--seccomp"
        };
        if let Some(filter) = &namespace_filter {
            command
                .arg(filter_option)
                .arg(filter.as_raw_fd().to_string());
        } else {
            command.arg("--disable-userns");
        }
        if let Some(filter) = &observation_filter {
            command
                .arg(filter_option)
                .arg(filter.as_raw_fd().to_string());
        }
        // SAFETY: the child changes its own creation mask and personality
        // using syscalls before exec, never changing the worker process.
        unsafe {
            std::os::unix::process::CommandExt::pre_exec(&mut command, move || {
                rustix::process::umask(mask);
                configure_address_space(address_space)?;
                // Only the child inherits this private status descriptor.
                rustix::io::fcntl_setfd(&status, rustix::io::FdFlags::empty())?;
                for filter in namespace_filter.iter().chain(&observation_filter) {
                    rustix::io::fcntl_setfd(filter, rustix::io::FdFlags::empty())?;
                }
                Ok(())
            });
        }
        command.env_clear();
        append_sandbox_arguments(
            &mut command,
            invocation,
            self.root_access,
            &self.root,
            mount_proc,
            |command| {
                for (destination, mount) in &self.mounts {
                    mount.append(command, destination);
                }
            },
        );
        ensure!(
            command.get_args().count() <= BUBBLEWRAP_MAX_ARGUMENTS,
            "sandbox arguments exceed Bubblewrap's {BUBBLEWRAP_MAX_ARGUMENTS}-argument limit"
        );
        Ok(command)
    }
}

/// The Linux personality flag is inherited across ordinary exec and fork.
/// Apply it only to the launched action, preserving all other flags.
fn configure_address_space(layout: AddressSpaceLayout) -> std::io::Result<()> {
    if layout == AddressSpaceLayout::Inherited {
        return Ok(());
    }
    // SAFETY: personality takes a scalar and returns the previous personality;
    // 0xffffffff is Linux's query operation. No pointers or shared state.
    let current = unsafe { libc::personality(0xffff_ffff) };
    if current == -1 {
        return Err(std::io::Error::last_os_error());
    }
    let desired = current | libc::ADDR_NO_RANDOMIZE;
    // SAFETY: the bitmask is derived from the calling process's personality
    // and the kernel-defined flag. This runs only in the action's child.
    if unsafe { libc::personality(libc::c_ulong::from(desired.cast_unsigned())) } == -1 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

/// Minimal host runtime for isolated capability and execution probes.
fn host_runtime_probe_plan(root: &Path) -> Result<SandboxPlan> {
    for directory in ["usr", "proc", "dev"] {
        fs::create_dir(root.join(directory))?;
    }
    let mut runtime = vec![PathBuf::from("/usr")];
    for name in ["bin", "lib", "lib64", "lib32", "libx32"] {
        let host = Path::new("/").join(name);
        let destination = root.join(name);
        match fs::symlink_metadata(&host) {
            Ok(metadata) if metadata.is_symlink() => {
                std::os::unix::fs::symlink(fs::read_link(&host)?, destination)?;
            }
            Ok(metadata) if metadata.is_dir() => {
                fs::create_dir(destination)?;
                runtime.push(host);
            }
            Ok(_) => anyhow::bail!("unexpected runtime directory: {}", host.display()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
    }
    let mut plan = SandboxPlan::new(root, MountAccess::ReadOnly)?;
    for dir in runtime {
        plan.bind(&dir, SandboxPath::new(&dir)?, MountAccess::ReadOnly)?;
    }
    Ok(plan)
}

/// Qualify the actual isolated execution path before advertising support.
///
/// A successful personality syscall alone is insufficient: a privileged
/// launcher could clear the flag during exec, or an outer filter deny it.
///
/// # Errors
/// Returns an error if a nonrandomized child cannot execute or observe the
/// requested personality in the worker's ordinary sandbox.
pub fn probe_nonrandomized_address_space(bubblewrap: &Path, scratch: &Path) -> Result<()> {
    let root = tempfile::tempdir_in(scratch)?;
    let plan = host_runtime_probe_plan(root.path())?;
    let invocation = SandboxInvocation::new(
        "/bin/sh".into(),
        vec![
            "-c".into(),
            "read flags < /proc/self/personality && test $((0x$flags & 0x40000)) -ne 0".into(),
        ],
        Path::new("/"),
        [],
        0o022,
    )?
    .with_address_space(AddressSpaceLayout::NonRandomized);
    let mut status = tempfile::tempfile_in(scratch)?;
    let control = QueryControl {
        deadline: std::time::Instant::now() + std::time::Duration::from_secs(5),
        output_limit: 64 * 1024,
        cancelled: &|| false,
    };
    let output = crate::process_capture::capture_command(
        plan.command(bubblewrap, &invocation, status.try_clone()?)?,
        None,
        &control,
    )?;
    status.rewind()?;
    verify_status(status, output.status)?;
    ensure!(
        output.status.success(),
        "sandbox does not preserve nonrandomized address layout: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    Ok(())
}

// Bubblewrap enforces this limit after expanding --args files as well.
const BUBBLEWRAP_MAX_ARGUMENTS: usize = 9000;

fn append_sandbox_arguments(
    command: &mut Command,
    invocation: &SandboxInvocation,
    root_access: MountAccess,
    root: &Path,
    mount_proc: bool,
    mounts: impl FnOnce(&mut Command),
) {
    command.args([
        "--die-with-parent",
        "--new-session",
        "--cap-drop",
        "ALL",
        "--unshare-user",
        "--unshare-cgroup",
        "--unshare-ipc",
        "--unshare-pid",
        "--unshare-net",
        "--unshare-uts",
        "--uid",
        "1000",
        "--gid",
        "1000",
        "--hostname",
        "sccache-build",
    ]);
    command.arg(root_access.argument()).arg(root).arg("/");
    mounts(command);
    // Mount after the root so the root cannot hide these namespaces.
    if mount_proc {
        command.args(["--proc", "/proc"]);
    }
    command
        .args(["--dev", "/dev"])
        .arg("--chdir")
        .arg(invocation.cwd.as_path())
        .arg("--clearenv");
    for (name, value) in &invocation.environment {
        command.arg("--setenv").arg(name).arg(value);
    }
    if let Some(argv0) = &invocation.argv0 {
        command.arg("--argv0").arg(argv0);
    }
    command
        .arg("--")
        .arg(&invocation.executable)
        .args(&invocation.arguments);
}

/// Number of optional bind mounts that fit alongside the actual invocation
/// and mandatory worker binds. Count launcher arguments using the same builder
/// used for execution; environment entries and child argv consume the limit.
#[cfg(feature = "store")]
pub(crate) fn overlay_binding_capacity(invocation: &SandboxInvocation, mandatory: usize) -> usize {
    const BIND_ARGUMENTS: usize = 3;
    let mut command = Command::new("bwrap");
    command.args(["--json-status-fd", "0", "--disable-userns"]);
    append_sandbox_arguments(
        &mut command,
        invocation,
        MountAccess::ReadOnly,
        Path::new("/"),
        true,
        |_| {},
    );
    BUBBLEWRAP_MAX_ARGUMENTS
        .saturating_sub(command.get_args().count())
        .saturating_sub(mandatory.saturating_mul(BIND_ARGUMENTS))
        / BIND_ARGUMENTS
}

/// Bubblewrap's exit status alone is not a compiler exit status. Its
/// bootstrap failures and failed execve return ordinary nonzero codes
/// without emitting the terminal JSON record. Require both records.
pub(crate) fn verify_status(reader: impl Read, status: ExitStatus) -> Result<()> {
    const LIMIT: u64 = 64 * 1024;
    let bytes = sccache_bounded_io::read(reader, LIMIT).context("read Bubblewrap status")?;
    let mut records = serde_json::Deserializer::from_slice(&bytes).into_iter::<serde_json::Value>();
    let started = records
        .next()
        .context("missing Bubblewrap start record")??;
    ensure!(
        started
            .get("child-pid")
            .and_then(serde_json::Value::as_u64)
            .is_some_and(|pid| pid != 0),
        "invalid Bubblewrap start record"
    );
    let ended = records
        .next()
        .context("missing Bubblewrap compiler exit record")??;
    let exit_code = ended
        .get("exit-code")
        .and_then(serde_json::Value::as_i64)
        .context("invalid Bubblewrap compiler exit record")?;
    ensure!(
        status.code().map(i64::from) == Some(exit_code),
        "Bubblewrap exit status mismatch"
    );
    ensure!(
        records.next().is_none(),
        "unexpected extra Bubblewrap status records"
    );
    Ok(())
}

fn canonical_source(source: &Path) -> Result<PathBuf> {
    ensure!(source.is_absolute(), "sandbox bind source must be absolute");
    let source = fs::canonicalize(source)
        .with_context(|| format!("resolve sandbox bind source {}", source.display()))?;
    ensure!(
        source != Path::new("/"),
        "refusing to expose the host filesystem root"
    );
    let metadata = fs::metadata(&source)?;
    ensure!(
        metadata.is_file() || metadata.is_dir(),
        "sandbox bind source must be a file or directory"
    );
    Ok(source)
}

/// Explicit process inputs. Unlike the old distributed string transport, this
/// retains names and values as native OS bytes, including non-UTF-8 data and
/// the distinction between absence and an empty value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SandboxInvocation {
    address_space: AddressSpaceLayout,
    umask: u32,
    executable: OsString,
    argv0: Option<OsString>,
    arguments: Vec<OsString>,
    cwd: SandboxPath,
    environment: BTreeMap<OsString, OsString>,
}

impl SandboxInvocation {
    /// Validate the command and construct its complete explicit environment.
    ///
    /// # Errors
    /// Returns an error for malformed process arguments, duplicate/invalid
    /// environment names, or an invalid working directory.
    pub fn new(
        executable: OsString,
        arguments: Vec<OsString>,
        cwd: &Path,
        environment: impl IntoIterator<Item = (OsString, OsString)>,
        umask: u32,
    ) -> Result<Self> {
        ensure!(
            !executable.is_empty() && !executable.as_bytes().contains(&0),
            "invalid sandbox executable"
        );
        validate_arguments(arguments.iter().map(|arg| arg.as_bytes()))?;
        validate_umask(umask)?;
        let mut explicit = BTreeMap::new();
        for (name, value) in environment {
            validate_environment_entry(name.as_bytes(), value.as_bytes())?;
            ensure!(
                explicit.insert(name, value).is_none(),
                "duplicate environment variable"
            );
        }
        Ok(Self {
            address_space: AddressSpaceLayout::Inherited,
            umask,
            executable,
            argv0: None,
            arguments,
            cwd: SandboxPath::new(cwd)?,
            environment: explicit,
        })
    }

    /// Set an explicit argv[0], including non-UTF-8 or empty names.
    ///
    /// # Errors
    /// Returns an error if the process name contains NUL.
    pub fn with_argv0(mut self, argv0: Option<OsString>) -> Result<Self> {
        validate_arguments(argv0.iter().map(|name| name.as_bytes()))?;
        self.argv0 = argv0;
        Ok(self)
    }

    /// Select the explicitly declared process address layout.
    #[must_use = "the returned invocation contains the requested layout"]
    pub const fn with_address_space(mut self, address_space: AddressSpaceLayout) -> Self {
        self.address_space = address_space;
        self
    }

    /// Construct the actual invocation from the portable action declaration.
    ///
    /// # Errors
    /// Returns an error if the declaration is invalid.
    pub fn from_spec(spec: &CommandSpec) -> Result<Self> {
        spec.validate()?;
        Ok(Self {
            address_space: spec.address_space,
            umask: spec.umask,
            executable: OsStr::from_bytes(spec.executable.as_bytes()).to_os_string(),
            argv0: spec
                .argv0
                .as_ref()
                .map(|name| OsStr::from_bytes(name).to_os_string()),
            arguments: spec
                .arguments
                .iter()
                .map(|arg| OsStr::from_bytes(arg).to_os_string())
                .collect(),
            cwd: SandboxPath::new(Path::new(OsStr::from_bytes(spec.cwd.as_bytes())))?,
            environment: spec
                .environment
                .iter()
                .map(|(key, value)| {
                    (
                        OsStr::from_bytes(key).to_os_string(),
                        OsStr::from_bytes(value).to_os_string(),
                    )
                })
                .collect(),
        })
    }

    /// Per-component digests for exact command and environment differences.
    ///
    /// # Errors
    /// Returns an error for invalid or unencodable process inputs.
    pub fn input_components(&self) -> Result<BTreeMap<String, ContentId>> {
        CommandSpec {
            address_space: self.address_space,
            argv0: self.argv0.as_ref().map(|name| name.as_bytes().to_vec()),
            umask: self.umask,
            stdin: None,
            executable: BuildPath::new(self.executable.as_bytes().to_vec())?,
            arguments: self
                .arguments
                .iter()
                .map(|arg| arg.as_bytes().to_vec())
                .collect(),
            cwd: BuildPath::new(self.cwd.as_path().as_os_str().as_bytes().to_vec())?,
            environment: self
                .environment
                .iter()
                .map(|(key, value)| (key.as_bytes().to_vec(), value.as_bytes().to_vec()))
                .collect(),
        }
        .input_components()
    }
}

#[cfg(test)]
mod tests;
