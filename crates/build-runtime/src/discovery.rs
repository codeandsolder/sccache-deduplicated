//! Normalize filesystem metadata observed by a dependency-discovery process.
//!
//! The tracee runs under the caller's existing credentials and namespace.
//! A seccomp filter stops only the filesystem syscalls that participate in
//! the discovery contract. No caller inode, compiler binary or environment
//! variable is modified. The same canonical timestamp and executable class
//! are used by the immutable worker snapshot.
#[cfg(feature = "mapping")]
use crate::logical_metadata::{LOGICAL_BLOCK_SIZE, LogicalAllocation};
use crate::{
    DiscoveryMode, QueryControl, TreeMetadata, TreeTimestamp,
    process_capture::{CaptureState, drain_output},
};
use anyhow::{Context, Result, ensure};
use nix::{
    errno::Errno,
    sys::{
        ptrace,
        signal::{Signal, kill},
        uio::{RemoteIoVec, process_vm_readv, process_vm_writev},
        wait::{WaitPidFlag, WaitStatus, waitpid},
    },
    unistd::Pid,
};
use rustix::{
    event::{EventfdFlags, eventfd},
    fs::{Mode, OFlags, open},
    process::{PidfdFlags, pidfd_open, pidfd_send_signal},
};
use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::OsString,
    fs,
    io::{self, IoSlice, IoSliceMut},
    mem::{offset_of, size_of},
    os::{
        fd::{AsRawFd, OwnedFd},
        unix::ffi::{OsStrExt, OsStringExt},
        unix::process::{CommandExt, ExitStatusExt},
    },
    path::{Path, PathBuf},
    process::{ChildStderr, ChildStdout, Command, Output, Stdio},
    sync::{
        Mutex,
        atomic::{AtomicBool, Ordering},
    },
};

#[cfg(test)]
use std::time::{Duration, Instant};

mod executable;
mod launcher;
#[cfg(feature = "mapping")]
pub mod runtime;
mod witness;
pub use witness::ProbeWitness;

/// Successful observations of immutable filesystem objects during a query.
#[derive(Default, Debug)]
pub struct DiscoveryPaths {
    pub files: BTreeSet<PathBuf>,
    pub opened_files: BTreeSet<PathBuf>,
    pub directories: BTreeSet<PathBuf>,
    /// Both the invoked spelling and the image actually installed by exec.
    /// The kernel does not open these files through a traced userspace syscall.
    pub executed_files: BTreeSet<PathBuf>,
    /// ELF interpreters selected by the kernel, including their lexical aliases.
    pub interpreter_files: BTreeSet<PathBuf>,
    /// First successful exec after the initial command, captured before
    /// any userspace instruction of the installed image runs.
    pub exec_boundary: Option<ExecBoundary>,
    /// Optional physical lookup evidence, populated only in witness mode.
    pub probe_witness: Option<ProbeWitness>,
    /// Successful ordinary truncating opens of declared outputs. Source
    /// proof consumers must capture and replay these effects, not omit them.
    pub output_writes: BTreeMap<PathBuf, Vec<u8>>,
}

/// The kernel-installed invocation at a successful exec event.
///
/// For a shebang executable, argv describes the installed interpreter, not the
/// pre-exec script arguments. Both the invoked name and image are retained.
///
/// The launcher may have performed work before this boundary. Capturing it
/// does not establish that the launcher is safe to elide.
pub struct ExecBoundary {
    pub invoked: PathBuf,
    pub image: PathBuf,
    pub cwd: PathBuf,
    pub argv: Vec<OsString>,
    pub environment: Vec<OsString>,
    /// Identity of the installed executable, obtained while the guarded
    /// launcher is stopped at exec. Ordinary selection does not hash it.
    pub guarded_image: Option<GuardedImage>,
}

/// The executable bytes and inode version actually installed by the kernel.
#[derive(Clone, Debug)]
pub struct GuardedImage {
    pub digest: crate::ContentId,
    pub version: crate::FileVersion,
}

impl std::fmt::Debug for ExecBoundary {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ExecBoundary")
            .field("invoked", &self.invoked)
            .field("image", &self.image)
            .field("cwd", &self.cwd)
            // Installed arguments and environment can contain credentials.
            .finish_non_exhaustive()
    }
}

impl ExecBoundary {
    fn capture(pid: Pid, invoked: PathBuf, image: PathBuf, cwd: PathBuf) -> Result<Self> {
        // Linux bounds execve's total argument and environment storage.
        // Also bound the procfs reads independently of the tracee's limits.
        const MAX_BYTES: u64 = 8 * 1024 * 1024;
        fn entries(bytes: &[u8]) -> Result<Vec<OsString>> {
            if bytes.is_empty() {
                return Ok(Vec::new());
            }
            ensure!(bytes.last() == Some(&0), "unterminated exec vector");
            Ok(bytes[..bytes.len() - 1]
                .split(|byte| *byte == 0)
                .map(|entry| OsString::from_vec(entry.to_vec()))
                .collect())
        }
        let proc = PathBuf::from(format!("/proc/{pid}"));
        let argv = sccache_bounded_io::read(fs::File::open(proc.join("cmdline"))?, MAX_BYTES)?;
        let remaining = MAX_BYTES - argv.len() as u64;
        let environment =
            sccache_bounded_io::read(fs::File::open(proc.join("environ"))?, remaining)?;
        let argv = entries(&argv)?;
        ensure!(!argv.is_empty(), "missing installed exec argv");
        Ok(Self {
            invoked,
            image,
            cwd,
            argv,
            environment: entries(&environment)?,
            guarded_image: None,
        })
    }
}

/// Objects supplied by the execution environment, not the immutable inputs.
fn virtual_path(path: &Path) -> bool {
    ["/proc", "/sys", "/dev"]
        .iter()
        .any(|root| path.starts_with(root))
        || path == Path::new("/etc/ld.so.cache")
}

// Linux audit ABI identifiers, not compiler target triples. A cross compiler
// executes as a native host process; an actual compat process needs its own
// stat ABI decoder and must not silently use the native structure layout.
#[cfg(target_arch = "x86_64")]
const AUDIT_ARCH: u32 = 0xc000_003e;
#[cfg(target_arch = "aarch64")]
const AUDIT_ARCH: u32 = 0xc000_00b7;

#[derive(Clone, Copy)]
enum Metadata {
    Stat(usize),
    Statx(usize),
}

#[derive(Clone, Copy)]
enum PathArgument {
    Name { dir: i32, address: usize },
    Descriptor(i32),
}

#[derive(Clone, Copy)]
enum Operation {
    Open {
        path: PathArgument,
        flags: u64,
    },
    OpenAt2 {
        path: PathArgument,
        how: usize,
    },
    Readlink {
        path: PathArgument,
        buffer: usize,
        capacity: u64,
    },
    Access {
        path: PathArgument,
        mode: u64,
        flags: u64,
    },
    Execute(PathArgument),
    #[cfg(feature = "mapping")]
    RuntimeOnly(PathArgument),
    Metadata {
        path: PathArgument,
        result: Metadata,
    },
}

struct SyscallArguments([u64; 6]);

impl SyscallArguments {
    const fn address(&self, n: usize) -> usize {
        usize::from_ne_bytes(self.0[n].to_ne_bytes())
    }

    const fn descriptor(&self, n: usize) -> i32 {
        let bytes = self.0[n].to_le_bytes();
        i32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])
    }

    const fn at(&self, dir: usize, name: usize) -> PathArgument {
        PathArgument::Name {
            dir: self.descriptor(dir),
            address: self.address(name),
        }
    }

    const fn named(&self, name: usize) -> PathArgument {
        PathArgument::Name {
            dir: libc::AT_FDCWD,
            address: self.address(name),
        }
    }

    #[cfg(feature = "mapping")]
    const fn fd(&self, n: usize) -> PathArgument {
        PathArgument::Descriptor(self.descriptor(n))
    }
}

impl Operation {
    fn decode(number: u64, args: [u64; 6]) -> Option<Self> {
        // Only native 64-bit Linux ABIs reach this decoder. Kernel syscall
        // descriptors are signed 32-bit values in the low word of a register.
        let args = SyscallArguments(args);
        let number = libc::c_long::try_from(number).ok()?;
        #[cfg(target_arch = "x86_64")]
        match number {
            libc::SYS_open => {
                return Some(Self::Open {
                    path: args.named(0),
                    flags: args.0[1],
                });
            }
            libc::SYS_creat => {
                return Some(Self::Open {
                    path: args.named(0),
                    flags: (libc::O_CREAT | libc::O_WRONLY | libc::O_TRUNC) as u64,
                });
            }
            libc::SYS_stat | libc::SYS_lstat => {
                return Some(Self::Metadata {
                    path: args.named(0),
                    result: Metadata::Stat(args.address(1)),
                });
            }
            libc::SYS_access => {
                return Some(Self::Access {
                    path: args.named(0),
                    mode: args.0[1],
                    flags: 0,
                });
            }
            libc::SYS_readlink => {
                return Some(Self::Readlink {
                    path: args.named(0),
                    buffer: args.address(1),
                    capacity: args.0[2],
                });
            }
            _ => {}
        }
        Some(match number {
            libc::SYS_execve => Self::Execute(args.named(0)),
            libc::SYS_execveat => Self::Execute(args.at(0, 1)),
            libc::SYS_openat => Self::Open {
                path: args.at(0, 1),
                flags: args.0[2],
            },
            libc::SYS_openat2 => Self::OpenAt2 {
                path: args.at(0, 1),
                how: args.address(2),
            },
            libc::SYS_newfstatat => Self::Metadata {
                path: args.at(0, 1),
                result: Metadata::Stat(args.address(2)),
            },
            libc::SYS_fstat => Self::Metadata {
                path: PathArgument::Descriptor(args.descriptor(0)),
                result: Metadata::Stat(args.address(1)),
            },
            libc::SYS_statx => Self::Metadata {
                path: args.at(0, 1),
                result: Metadata::Statx(args.address(4)),
            },
            libc::SYS_faccessat => Self::Access {
                path: args.at(0, 1),
                mode: args.0[2],
                flags: 0,
            },
            libc::SYS_faccessat2 => Self::Access {
                path: args.at(0, 1),
                mode: args.0[2],
                flags: args.0[3],
            },
            libc::SYS_readlinkat => Self::Readlink {
                path: args.at(0, 1),
                buffer: args.address(2),
                capacity: args.0[3],
            },
            _ => return None,
        })
    }

    const fn path(self) -> PathArgument {
        match self {
            Self::Open { path, .. }
            | Self::OpenAt2 { path, .. }
            | Self::Metadata { path, .. }
            | Self::Readlink { path, .. }
            | Self::Access { path, .. }
            | Self::Execute(path) => path,
            #[cfg(feature = "mapping")]
            Self::RuntimeOnly(path) => path,
        }
    }

    fn open_flags(self, pid: Pid) -> Result<Option<u64>> {
        match self {
            Self::Open { flags, .. } => Ok(Some(flags)),
            Self::OpenAt2 { how, .. } => Ok(Some(u64::from_ne_bytes(read_bytes(pid, how)?))),
            _ => Ok(None),
        }
    }
}

fn read_bytes<const N: usize>(pid: Pid, address: usize) -> Result<[u8; N]> {
    let mut bytes = [0; N];
    let actual = process_vm_readv(
        pid,
        &mut [IoSliceMut::new(&mut bytes)],
        &[RemoteIoVec {
            base: address,
            len: N,
        }],
    )?;
    ensure!(actual == N, "truncated discovery tracee memory read");
    Ok(bytes)
}

fn write_bytes(pid: Pid, address: usize, bytes: &[u8]) -> Result<()> {
    let actual = process_vm_writev(
        pid,
        &[IoSlice::new(bytes)],
        &[RemoteIoVec {
            base: address,
            len: bytes.len(),
        }],
    )?;
    ensure!(
        actual == bytes.len(),
        "truncated discovery tracee memory write"
    );
    Ok(())
}

fn read_path(pid: Pid, address: usize) -> Result<PathBuf> {
    // Split at page boundaries: process_vm_readv can return a partial
    // transfer when the terminating NUL precedes an unmapped next page.
    let mut path = Vec::new();
    let mut block = [0; 256];
    while path.len() < libc::PATH_MAX as usize {
        let next = address
            .checked_add(path.len())
            .context("tracee path overflow")?;
        // SAFETY: AT_PAGESZ is a constant auxiliary-vector query.
        let page_size = usize::try_from(unsafe { libc::getauxval(libc::AT_PAGESZ) })?;
        ensure!(page_size.is_power_of_two(), "invalid native page size");
        let length = block
            .len()
            .min(page_size - (next % page_size))
            .min(libc::PATH_MAX as usize - path.len());
        let n = process_vm_readv(
            pid,
            &mut [IoSliceMut::new(&mut block[..length])],
            &[RemoteIoVec {
                base: next,
                len: length,
            }],
        )?;
        ensure!(n != 0, "empty tracee path read");
        if let Some(end) = block[..n].iter().position(|byte| *byte == 0) {
            path.extend_from_slice(&block[..end]);
            ensure!(
                path.len() < libc::PATH_MAX as usize,
                "tracee path exceeds PATH_MAX"
            );
            return Ok(PathBuf::from(OsString::from_vec(path)));
        }
        path.extend_from_slice(&block[..n]);
    }
    anyhow::bail!("unterminated tracee path")
}

fn descriptor_path(pid: Pid, fd: i32) -> Result<Option<PathBuf>> {
    let base = PathBuf::from(format!("/proc/{pid}"));
    let path = if fd == libc::AT_FDCWD {
        base.join("cwd")
    } else {
        base.join("fd").join(fd.to_string())
    };
    let path = match fs::read_link(path) {
        Ok(path) => path,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    Ok(path.is_absolute().then_some(path))
}

impl PathArgument {
    fn resolve(self, pid: Pid) -> Result<Option<PathBuf>> {
        self.resolve_with_origin(pid).map(|(path, _)| path)
    }

    fn resolve_with_origin(self, pid: Pid) -> Result<(Option<PathBuf>, Option<i32>)> {
        match self {
            Self::Descriptor(fd) => Ok((descriptor_path(pid, fd)?, Some(fd))),
            Self::Name { dir, address } => {
                let name = if address == 0 {
                    PathBuf::new()
                } else {
                    read_path(pid, address)?
                };
                if name.is_absolute() {
                    return Ok((Some(name), None));
                }
                let path = descriptor_path(pid, dir)?.map(|base| {
                    if name.as_os_str().is_empty() {
                        base
                    } else {
                        base.join(name)
                    }
                });
                Ok((path, Some(dir)))
            }
        }
    }
}

// Only decoded filesystem operations and directory-independent kernel
// interfaces establish cross-directory scope. Other operations (including
// getcwd, namespace changes and unmodeled path syscalls) retain the existing
// directory-scoped memo contract. This is separate from witness validity.
fn independent_probe_syscall(number: u64) -> bool {
    let Ok(number) = libc::c_long::try_from(number) else {
        return false;
    };
    #[cfg(target_arch = "x86_64")]
    if matches!(
        number,
        libc::SYS_arch_prctl | libc::SYS_poll | libc::SYS_select | libc::SYS_dup2 | libc::SYS_pipe
    ) {
        return true;
    }
    matches!(
        number,
        libc::SYS_read
            | libc::SYS_write
            | libc::SYS_readv
            | libc::SYS_writev
            | libc::SYS_pread64
            | libc::SYS_pwrite64
            | libc::SYS_close
            | libc::SYS_lseek
            | libc::SYS_mmap
            | libc::SYS_mprotect
            | libc::SYS_munmap
            | libc::SYS_mremap
            | libc::SYS_madvise
            | libc::SYS_brk
            | libc::SYS_rt_sigaction
            | libc::SYS_rt_sigprocmask
            | libc::SYS_rt_sigreturn
            | libc::SYS_sigaltstack
            | libc::SYS_futex
            | libc::SYS_set_tid_address
            | libc::SYS_set_robust_list
            | libc::SYS_rseq
            | libc::SYS_getrandom
            | libc::SYS_getpid
            | libc::SYS_getppid
            | libc::SYS_gettid
            | libc::SYS_getuid
            | libc::SYS_geteuid
            | libc::SYS_getgid
            | libc::SYS_getegid
            | libc::SYS_getresuid
            | libc::SYS_getresgid
            | libc::SYS_prlimit64
            | libc::SYS_sched_getaffinity
            | libc::SYS_clock_gettime
            | libc::SYS_clock_getres
            | libc::SYS_exit
            | libc::SYS_exit_group
            | libc::SYS_uname
            | libc::SYS_fcntl
            | libc::SYS_ioctl
            | libc::SYS_dup
            | libc::SYS_dup3
            | libc::SYS_pipe2
            | libc::SYS_getdents64
            | libc::SYS_fstatfs
            | libc::SYS_ppoll
            | libc::SYS_pselect6
            | libc::SYS_wait4
            | libc::SYS_waitid
    )
}

/// At the successful exec stop the kernel has populated the new auxiliary
/// vector, but userspace has not yet changed cwd or overwritten `AT_EXECFN`.
fn exec_filename(pid: Pid) -> Result<PathBuf> {
    let auxv = fs::read(format!("/proc/{pid}/auxv"))?;
    let (entries, remainder) = auxv.as_chunks::<16>();
    ensure!(remainder.is_empty(), "invalid native exec auxiliary vector");
    let address = entries
        .iter()
        .find_map(|entry| {
            let (kind, value) = entry.split_at(8);
            let kind = u64::from_ne_bytes(kind.try_into().ok()?);
            if kind == libc::AT_EXECFN {
                Some(usize::from_ne_bytes(value.try_into().ok()?))
            } else {
                None
            }
        })
        .context("missing AT_EXECFN at successful exec")?;
    let name = read_path(pid, address)?;
    if name.is_absolute() {
        Ok(name)
    } else {
        Ok(descriptor_path(pid, libc::AT_FDCWD)?
            .context("missing exec cwd")?
            .join(name))
    }
}

const fn canonical_mode(mode: u32) -> Option<u32> {
    let permissions = match mode & libc::S_IFMT {
        libc::S_IFREG => TreeMetadata::compiler_file(mode).mode,
        libc::S_IFDIR => TreeMetadata::COMPILER_DIRECTORY.mode,
        libc::S_IFLNK => 0o777,
        _ => return None,
    };
    Some((mode & libc::S_IFMT) | permissions)
}

// Copy only the normalized fields into the exact native ABI buffer.
// The untouched bytes include the kernel's reported size, inode, device,
// ownership and validity flags. Never reconstruct a stat from a subset.
fn put<const N: usize>(buffer: &mut [u8], offset: usize, value: [u8; N]) {
    buffer[offset..offset + N].copy_from_slice(&value);
}

fn get<const N: usize>(buffer: &[u8], offset: usize) -> [u8; N] {
    let mut value = [0; N];
    value.copy_from_slice(&buffer[offset..offset + N]);
    value
}

fn normalize_stat(buffer: &mut [u8; size_of::<libc::stat>()]) {
    let Some(mode) = canonical_mode(u32::from_ne_bytes(get(
        buffer,
        offset_of!(libc::stat, st_mode),
    ))) else {
        return;
    };
    rewrite_stat_metadata(buffer, mode, TreeTimestamp::COMPILER);
}

fn rewrite_stat_metadata(
    buffer: &mut [u8; size_of::<libc::stat>()],
    mode: u32,
    stamp: TreeTimestamp,
) {
    put(buffer, offset_of!(libc::stat, st_mode), mode.to_ne_bytes());
    for field in [
        offset_of!(libc::stat, st_atime),
        offset_of!(libc::stat, st_mtime),
    ] {
        put(buffer, field, stamp.seconds.to_ne_bytes());
    }
    for field in [
        offset_of!(libc::stat, st_atime_nsec),
        offset_of!(libc::stat, st_mtime_nsec),
    ] {
        put(buffer, field, i64::from(stamp.nanoseconds).to_ne_bytes());
    }
}

fn normalize_statx(buffer: &mut [u8; size_of::<libc::statx>()]) -> Result<()> {
    let mask = u32::from_ne_bytes(get(buffer, offset_of!(libc::statx, stx_mask)));
    if mask & libc::STATX_TYPE == 0 {
        return Ok(());
    }
    let Some(mode) = canonical_mode(u32::from(u16::from_ne_bytes(get(
        buffer,
        offset_of!(libc::statx, stx_mode),
    )))) else {
        return Ok(());
    };
    rewrite_statx_metadata(buffer, mask, mode, TreeTimestamp::COMPILER)
}

fn rewrite_statx_metadata(
    buffer: &mut [u8; size_of::<libc::statx>()],
    mask: u32,
    mode: u32,
    stamp: TreeTimestamp,
) -> Result<()> {
    if mask & libc::STATX_MODE != 0 {
        put(
            buffer,
            offset_of!(libc::statx, stx_mode),
            u16::try_from(mode)?.to_ne_bytes(),
        );
    }
    for (bit, field) in [
        (libc::STATX_ATIME, offset_of!(libc::statx, stx_atime)),
        (libc::STATX_MTIME, offset_of!(libc::statx, stx_mtime)),
    ] {
        if mask & bit != 0 {
            put(
                buffer,
                field + offset_of!(libc::statx_timestamp, tv_sec),
                stamp.seconds.to_ne_bytes(),
            );
            put(
                buffer,
                field + offset_of!(libc::statx_timestamp, tv_nsec),
                stamp.nanoseconds.to_ne_bytes(),
            );
        }
    }
    Ok(())
}

// The read-only bind pins the inode throughout the query. Use kernel-returned
// identity, not a path re-resolved in the host namespace or a guessed suffix.
pub(crate) type ProjectedMetadata = BTreeMap<(u64, u64), TreeMetadata>;

impl StatBuffer {
    fn project_metadata(self, pid: Pid, projected: &ProjectedMetadata) -> Result<()> {
        match self {
            Self::Stat(base, mut bytes) => {
                let key = (
                    u64::from_ne_bytes(get(&bytes, offset_of!(libc::stat, st_dev))),
                    u64::from_ne_bytes(get(&bytes, offset_of!(libc::stat, st_ino))),
                );
                if let Some(metadata) = projected.get(&key) {
                    let mode = u32::from_ne_bytes(get(&bytes, offset_of!(libc::stat, st_mode)));
                    rewrite_stat_metadata(
                        &mut bytes,
                        (mode & libc::S_IFMT) | metadata.mode,
                        metadata.modified,
                    );
                    write_bytes(pid, base, &bytes)?;
                }
            }
            Self::Statx(base, mut bytes) => {
                let mask = u32::from_ne_bytes(get(&bytes, offset_of!(libc::statx, stx_mask)));
                if mask & (libc::STATX_MODE | libc::STATX_ATIME | libc::STATX_MTIME) == 0 {
                    return Ok(());
                }
                ensure!(
                    mask & libc::STATX_INO != 0,
                    "projected metadata lacks kernel inode identity"
                );
                let key = (
                    libc::makedev(
                        u32::from_ne_bytes(get(&bytes, offset_of!(libc::statx, stx_dev_major))),
                        u32::from_ne_bytes(get(&bytes, offset_of!(libc::statx, stx_dev_minor))),
                    ),
                    u64::from_ne_bytes(get(&bytes, offset_of!(libc::statx, stx_ino))),
                );
                if let Some(metadata) = projected.get(&key) {
                    let mode = u32::from(u16::from_ne_bytes(get(
                        &bytes,
                        offset_of!(libc::statx, stx_mode),
                    )));
                    rewrite_statx_metadata(
                        &mut bytes,
                        mask,
                        (mode & libc::S_IFMT) | metadata.mode,
                        metadata.modified,
                    )?;
                    write_bytes(pid, base, &bytes)?;
                }
            }
        }
        Ok(())
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ObservedKind {
    File,
    Directory,
    Other,
}

impl ObservedKind {
    const fn from_mode(mode: u32) -> Option<Self> {
        match mode & libc::S_IFMT {
            libc::S_IFREG => Some(Self::File),
            libc::S_IFDIR => Some(Self::Directory),
            // A no-follow stat describes the symlink, but input discovery
            // classifies its resolved target. Missing type masks are similar.
            libc::S_IFLNK | 0 => None,
            _ => Some(Self::Other),
        }
    }

    fn from_metadata(metadata: &fs::Metadata) -> Self {
        if metadata.is_file() {
            Self::File
        } else if metadata.is_dir() {
            Self::Directory
        } else {
            Self::Other
        }
    }
}

/// Only absence is recoverable: inability to inspect a surviving path must
/// not be converted into a missing dependency.
fn surviving_metadata(
    path: &Path,
    metadata: io::Result<fs::Metadata>,
) -> Result<Option<fs::Metadata>> {
    match metadata {
        Ok(metadata) => Ok(Some(metadata)),
        Err(error)
            if matches!(
                error.kind(),
                io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
            ) =>
        {
            Ok(None)
        }
        Err(error) => {
            Err(error).with_context(|| format!("inspect discovery operand {}", path.display()))
        }
    }
}

fn retain_surviving(
    paths: &mut BTreeSet<PathBuf>,
    kind: ObservedKind,
    mut include: impl FnMut(&Path) -> bool,
) -> Result<()> {
    let mut failure = None;
    paths.retain(|path| {
        if failure.is_some() || !include(path) {
            return false;
        }
        match surviving_metadata(path, fs::metadata(path)) {
            Ok(metadata) => {
                metadata.is_some_and(|metadata| ObservedKind::from_metadata(&metadata) == kind)
            }
            Err(error) => {
                failure = Some(error);
                false
            }
        }
    });
    failure.map_or(Ok(()), Err)
}

enum StatBuffer {
    Stat(usize, [u8; size_of::<libc::stat>()]),
    Statx(usize, [u8; size_of::<libc::statx>()]),
}

impl Metadata {
    fn read(self, pid: Pid) -> Result<StatBuffer> {
        Ok(match self {
            Self::Stat(base) => StatBuffer::Stat(base, read_bytes(pid, base)?),
            Self::Statx(base) => StatBuffer::Statx(base, read_bytes(pid, base)?),
        })
    }
}

impl StatBuffer {
    fn kind(&self) -> Option<ObservedKind> {
        let mode = match self {
            Self::Stat(_, bytes) => u32::from_ne_bytes(get(bytes, offset_of!(libc::stat, st_mode))),
            Self::Statx(_, bytes) => {
                let mask = u32::from_ne_bytes(get(bytes, offset_of!(libc::statx, stx_mask)));
                if mask & libc::STATX_TYPE == 0 {
                    return None;
                }
                u32::from(u16::from_ne_bytes(get(
                    bytes,
                    offset_of!(libc::statx, stx_mode),
                )))
            }
        };
        ObservedKind::from_mode(mode)
    }

    fn version(&self) -> Option<crate::file_version::FileVersion> {
        use crate::file_version::FileVersion;
        match self {
            Self::Stat(_, bytes) => {
                // SAFETY: the kernel filled an exact native stat buffer;
                // all fields are integers or padding, and alignment is not required.
                let stat = unsafe { std::ptr::read_unaligned(bytes.as_ptr().cast::<libc::stat>()) };
                Some(FileVersion::from_native(&stat))
            }
            Self::Statx(_, bytes) => {
                // SAFETY: same native ABI and integer-only buffer contract.
                let stat =
                    unsafe { std::ptr::read_unaligned(bytes.as_ptr().cast::<libc::statx>()) };
                FileVersion::from_statx(&stat)
            }
        }
    }

    #[cfg(feature = "mapping")]
    fn mount_number(&self) -> Option<(u64, bool)> {
        let Self::Statx(_, bytes) = self else {
            return None;
        };
        let mask = u32::from_ne_bytes(get(bytes, offset_of!(libc::statx, stx_mask)));
        (mask & (libc::STATX_MNT_ID | libc::STATX_MNT_ID_UNIQUE) != 0).then(|| {
            (
                u64::from_ne_bytes(get(bytes, offset_of!(libc::statx, stx_mnt_id))),
                mask & libc::STATX_MNT_ID_UNIQUE != 0,
            )
        })
    }

    #[cfg(feature = "mapping")]
    fn logical_identity(
        self,
        pid: Pid,
        identity: crate::runtime_receipt::overlay::LogicalIdentity,
        mount_number: Option<u64>,
    ) -> Result<()> {
        match self {
            Self::Stat(base, mut bytes) => {
                put(
                    &mut bytes,
                    offset_of!(libc::stat, st_dev),
                    identity.device.to_ne_bytes(),
                );
                put(
                    &mut bytes,
                    offset_of!(libc::stat, st_ino),
                    identity.inode.to_ne_bytes(),
                );
                normalize_logical_stat(&mut bytes, identity.directory)?;
                write_bytes(pid, base, &bytes)
            }
            Self::Statx(base, mut bytes) => {
                let mask = u32::from_ne_bytes(get(&bytes, offset_of!(libc::statx, stx_mask)));
                put(
                    &mut bytes,
                    offset_of!(libc::statx, stx_dev_major),
                    libc::major(identity.device).to_ne_bytes(),
                );
                put(
                    &mut bytes,
                    offset_of!(libc::statx, stx_dev_minor),
                    libc::minor(identity.device).to_ne_bytes(),
                );
                if let Some(mount) = mount_number {
                    put(
                        &mut bytes,
                        offset_of!(libc::statx, stx_mnt_id),
                        mount.to_ne_bytes(),
                    );
                }
                if mask & libc::STATX_INO != 0 {
                    put(
                        &mut bytes,
                        offset_of!(libc::statx, stx_ino),
                        identity.inode.to_ne_bytes(),
                    );
                }
                normalize_logical_statx(&mut bytes, mask, identity.directory);
                write_bytes(pid, base, &bytes)
            }
        }
    }

    fn normalize(self, pid: Pid) -> Result<()> {
        match self {
            Self::Stat(base, original) => {
                let mut normalized = original;
                normalize_stat(&mut normalized);
                if normalized != original {
                    write_bytes(pid, base, &normalized)?;
                }
            }
            Self::Statx(base, original) => {
                let mut normalized = original;
                normalize_statx(&mut normalized)?;
                if normalized != original {
                    write_bytes(pid, base, &normalized)?;
                }
            }
        }
        Ok(())
    }
}

// A native execution sees logical allocation, not host compression,
// sparse extent accounting, or physical directory record storage. File
// lengths, modes, link counts and actual mutation outcomes are untouched.
#[cfg(feature = "mapping")]
fn normalize_logical_stat(
    bytes: &mut [u8; size_of::<libc::stat>()],
    directory: bool,
) -> Result<()> {
    // The manifest carries modification time, not the physical backing
    // inode's change time. Keep actual atime/mtime and mutation results.
    let stamp = TreeTimestamp::COMPILER;
    put(
        bytes,
        offset_of!(libc::stat, st_ctime),
        stamp.seconds.to_ne_bytes(),
    );
    put(
        bytes,
        offset_of!(libc::stat, st_ctime_nsec),
        i64::from(stamp.nanoseconds).to_ne_bytes(),
    );
    let size_offset = offset_of!(libc::stat, st_size);
    let allocation = if directory {
        LogicalAllocation::directory()
    } else {
        LogicalAllocation::file(u64::try_from(i64::from_ne_bytes(get(bytes, size_offset)))?)
    };
    put(
        bytes,
        size_offset,
        i64::try_from(allocation.size)?.to_ne_bytes(),
    );
    put(
        bytes,
        offset_of!(libc::stat, st_blocks),
        i64::try_from(allocation.blocks)?.to_ne_bytes(),
    );
    let block_size = libc::blksize_t::from(LOGICAL_BLOCK_SIZE);
    put(
        bytes,
        offset_of!(libc::stat, st_blksize),
        block_size.to_ne_bytes(),
    );
    Ok(())
}

#[cfg(feature = "mapping")]
fn normalize_logical_statx(bytes: &mut [u8; size_of::<libc::statx>()], mask: u32, directory: bool) {
    // The logical filesystem supports basic metadata and mount identity.
    // Birth time, DIO alignment, subvolume/atomic-write capabilities and
    // backing filesystem attributes are not admitted manifest properties.
    let supported = libc::STATX_BASIC_STATS | libc::STATX_MNT_ID | libc::STATX_MNT_ID_UNIQUE;
    let mask = mask & supported;
    put(bytes, offset_of!(libc::statx, stx_mask), mask.to_ne_bytes());
    let mount_root = u64::from(libc::STATX_ATTR_MOUNT_ROOT.cast_unsigned());
    let attributes = u64::from_ne_bytes(get(bytes, offset_of!(libc::statx, stx_attributes)));
    put(
        bytes,
        offset_of!(libc::statx, stx_attributes),
        (attributes & mount_root).to_ne_bytes(),
    );
    put(
        bytes,
        offset_of!(libc::statx, stx_attributes_mask),
        mount_root.to_ne_bytes(),
    );
    let birth = offset_of!(libc::statx, stx_btime);
    bytes[birth..birth + size_of::<libc::statx_timestamp>()].fill(0);
    bytes[offset_of!(libc::statx, stx_dio_mem_align)..].fill(0);
    if mask & libc::STATX_CTIME != 0 {
        let stamp = TreeTimestamp::COMPILER;
        let change = offset_of!(libc::statx, stx_ctime);
        put(
            bytes,
            change + offset_of!(libc::statx_timestamp, tv_sec),
            stamp.seconds.to_ne_bytes(),
        );
        put(
            bytes,
            change + offset_of!(libc::statx_timestamp, tv_nsec),
            stamp.nanoseconds.to_ne_bytes(),
        );
    }
    let size_offset = offset_of!(libc::statx, stx_size);
    let allocation = if directory {
        Some(LogicalAllocation::directory())
    } else if mask & libc::STATX_SIZE != 0 {
        Some(LogicalAllocation::file(u64::from_ne_bytes(get(
            bytes,
            size_offset,
        ))))
    } else {
        None
    };
    if let Some(allocation) = allocation {
        if mask & libc::STATX_SIZE != 0 {
            put(bytes, size_offset, allocation.size.to_ne_bytes());
        }
        if mask & libc::STATX_BLOCKS != 0 {
            put(
                bytes,
                offset_of!(libc::statx, stx_blocks),
                allocation.blocks.to_ne_bytes(),
            );
        }
    }
    put(
        bytes,
        offset_of!(libc::statx, stx_blksize),
        LOGICAL_BLOCK_SIZE.to_ne_bytes(),
    );
}

impl DiscoveryMode {
    const fn selects(self) -> bool {
        matches!(self, Self::SelectExecutable | Self::GuardedSelectExecutable)
    }

    const fn traces_syscalls(self) -> bool {
        self.witnesses() || matches!(self, Self::GuardedSelectExecutable)
    }

    const fn witnesses(self) -> bool {
        matches!(self, Self::Witness | Self::NormalizeAndWitness)
    }

    const fn observes(self) -> bool {
        matches!(
            self,
            Self::Observe | Self::NormalizeAndObserve | Self::Witness | Self::NormalizeAndWitness
        )
    }

    const fn normalizes(self) -> bool {
        matches!(
            self,
            Self::NormalizeAndObserve | Self::NormalizeAndWitness | Self::NormalizeOnly
        )
    }
}

const fn writable_open(flags: u64) -> bool {
    flags & (libc::O_ACCMODE | libc::O_CREAT | libc::O_TRUNC) as u64 != 0
        || flags & libc::O_TMPFILE as u64 == libc::O_TMPFILE as u64
}

const fn ordinary_output_flags(flags: u64) -> bool {
    let required = (libc::O_WRONLY | libc::O_CREAT | libc::O_TRUNC) as u64;
    let optional = (libc::O_CLOEXEC | libc::O_NOCTTY | libc::O_LARGEFILE) as u64;
    flags & !optional == required
}

fn ordinary_output_open(number: u64, arguments: [u64; 6], flags: u64) -> bool {
    if !ordinary_output_flags(flags) {
        return false;
    }
    let Ok(number) = libc::c_long::try_from(number) else {
        return false;
    };
    #[cfg(target_arch = "x86_64")]
    if number == libc::SYS_open || number == libc::SYS_creat {
        let mode = if number == libc::SYS_creat {
            arguments[1]
        } else {
            arguments[2]
        };
        return mode == 0o666;
    }
    number == libc::SYS_openat && arguments[3] == 0o666
}

#[expect(
    clippy::too_many_lines,
    reason = "one auditable syscall filter defines both discovery modes"
)]
fn filter(mode: DiscoveryMode, runtime: bool) -> Result<Vec<libc::sock_filter>> {
    let statement = |code, k| libc::sock_filter {
        code,
        jt: 0,
        jf: 0,
        k,
    };
    let equal_code = u16::try_from(libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K)?;
    let equal = |k| libc::sock_filter {
        code: equal_code,
        jt: 0,
        jf: 1,
        k,
    };
    let load = u16::try_from(libc::BPF_LD | libc::BPF_W | libc::BPF_ABS)?;
    let ret = u16::try_from(libc::BPF_RET | libc::BPF_K)?;
    // struct seccomp_data begins with a 32-bit syscall number and audit arch.
    let mut arch = equal(AUDIT_ARCH);
    arch.jt = 1;
    arch.jf = 0;
    let mut rules = vec![
        statement(load, 4),
        arch,
        statement(ret, libc::SECCOMP_RET_KILL_PROCESS),
        statement(load, 0),
    ];
    #[cfg(target_arch = "x86_64")]
    {
        rules.push(libc::sock_filter {
            code: u16::try_from(libc::BPF_JMP | libc::BPF_JSET | libc::BPF_K)?,
            jt: 0,
            jf: 1,
            k: 0x4000_0000,
        });
        rules.push(statement(ret, libc::SECCOMP_RET_KILL_PROCESS));
    }
    if mode == DiscoveryMode::GuardedSelectExecutable {
        let mut opens = vec![libc::SYS_openat, libc::SYS_openat2];
        #[cfg(target_arch = "x86_64")]
        opens.push(libc::SYS_open);
        for call in opens {
            rules.push(equal(u32::try_from(call)?));
            rules.push(statement(ret, libc::SECCOMP_RET_USER_NOTIF));
        }
        rules.push(statement(ret, libc::SECCOMP_RET_ALLOW));
        return Ok(rules);
    }
    // Linker selection only needs the successful exec event (and the
    // execveat operand before its descriptor disappears).
    if matches!(
        mode,
        DiscoveryMode::SelectExecutable
            | DiscoveryMode::CaptureOnly
            | DiscoveryMode::Witness
            | DiscoveryMode::NormalizeAndWitness
    ) {
        if mode == DiscoveryMode::SelectExecutable {
            rules.push(equal(u32::try_from(libc::SYS_execveat)?));
            rules.push(statement(ret, libc::SECCOMP_RET_TRACE));
        }
        rules.push(statement(ret, libc::SECCOMP_RET_ALLOW));
        return Ok(rules);
    }
    // In normalization-only mode a read-only open has no effect on
    // metadata exclusions. Inspect the syscall's scalar flags directly
    // so the common read-only path does not stop the tracee at all.
    // openat2's flags live in userspace and still require an entry stop.
    let mut calls = vec![
        libc::SYS_openat2,
        libc::SYS_newfstatat,
        libc::SYS_fstat,
        libc::SYS_statx,
    ];
    #[cfg(target_arch = "x86_64")]
    calls.extend([libc::SYS_creat, libc::SYS_stat, libc::SYS_lstat]);
    for (call, argument) in [
        (libc::SYS_openat, 2),
        #[cfg(target_arch = "x86_64")]
        (libc::SYS_open, 1),
    ] {
        if mode.observes() {
            calls.push(call);
        } else {
            let mut select = equal(u32::try_from(call)?);
            select.jf = 4;
            rules.push(select);
            // seccomp_data.args starts at offset 16; native supported
            // ABIs are little-endian, and all open flags fit the low word.
            rules.push(statement(load, 16 + 8 * argument));
            rules.push(libc::sock_filter {
                code: u16::try_from(libc::BPF_JMP | libc::BPF_JSET | libc::BPF_K)?,
                jt: 0,
                jf: 1,
                k: u32::try_from(
                    libc::O_ACCMODE
                        | libc::O_CREAT
                        | libc::O_TRUNC
                        | (libc::O_TMPFILE & !libc::O_DIRECTORY),
                )?,
            });
            rules.push(statement(ret, libc::SECCOMP_RET_TRACE));
            rules.push(statement(ret, libc::SECCOMP_RET_ALLOW));
        }
    }
    if mode.observes() {
        // execveat operands may disappear after successful execution.
        calls.extend([
            libc::SYS_execveat,
            libc::SYS_faccessat,
            libc::SYS_faccessat2,
            libc::SYS_readlinkat,
        ]);
        #[cfg(target_arch = "x86_64")]
        calls.extend([libc::SYS_access, libc::SYS_readlink]);
    }
    #[cfg(feature = "mapping")]
    if runtime {
        let mut select = equal(u32::try_from(libc::SYS_prctl)?);
        select.jf = 4;
        rules.push(select);
        rules.push(statement(load, 16));
        rules.push(equal(crate::runtime_receipt::source_protocol::SOURCE_PRCTL));
        rules.push(statement(ret, libc::SECCOMP_RET_TRACE));
        rules.push(statement(load, 0));
        calls.extend(runtime::additional_syscalls());
    }
    #[cfg(not(feature = "mapping"))]
    let _ = runtime;
    for call in calls {
        rules.push(equal(u32::try_from(call)?));
        rules.push(statement(ret, libc::SECCOMP_RET_TRACE));
    }
    rules.push(statement(ret, libc::SECCOMP_RET_ALLOW));
    Ok(rules)
}

fn next_wait() -> nix::Result<WaitStatus> {
    loop {
        match waitpid(None, Some(WaitPidFlag::__WALL | WaitPidFlag::__WNOTHREAD)) {
            Err(Errno::EINTR) => {}
            result => return result,
        }
    }
}

struct Pending {
    #[cfg(feature = "mapping")]
    runtime: Option<runtime::Call>,
    operation: Operation,
    path: Result<Option<PathBuf>>,
    flags: Result<Option<u64>>,
}

/// The reader monitors cancellation even if both output pipes are closed.
/// Exact pidfds prevent signalling a reused numeric PID. The tracer still
/// owns and reaps every tracee; the reader never consumes a ptrace event.
struct QueryMonitor {
    live: Mutex<BTreeMap<Pid, OwnedFd>>,
    stopped: AtomicBool,
    finished: AtomicBool,
    failed: AtomicBool,
    complete: OwnedFd,
}

impl QueryMonitor {
    fn new() -> Result<Self> {
        Ok(Self {
            live: Mutex::default(),
            stopped: AtomicBool::new(false),
            finished: AtomicBool::new(false),
            failed: AtomicBool::new(false),
            complete: eventfd(0, EventfdFlags::CLOEXEC | EventfdFlags::NONBLOCK)?,
        })
    }

    fn register(&self, pid: Pid) -> Result<bool> {
        // SIGKILL is process-wide. The ptrace-stopped thread pins its
        // thread group while we open a process handle, even if its group
        // leader has already exited. No thread-pidfd ABI is required.
        let status = match fs::read(format!("/proc/{pid}/status")) {
            Ok(status) => status,
            Err(error)
                if error.kind() == io::ErrorKind::NotFound
                    && ptrace::getevent(pid) == Err(Errno::ESRCH) =>
            {
                return Ok(false);
            }
            Err(error) => {
                return Err(error).with_context(|| format!("register tracee {pid}: read status"));
            }
        };
        let tgid = status
            .split(|&byte| byte == b'\n')
            .find_map(|line| line.strip_prefix(b"Tgid:"))
            .context("missing tracee thread group")?;
        let tgid: i32 = std::str::from_utf8(tgid)?.trim().parse()?;
        let fd = match pidfd_open(
            rustix::process::Pid::from_raw(tgid).context("invalid tracee thread group")?,
            PidfdFlags::empty(),
        ) {
            Ok(fd) => fd,
            Err(rustix::io::Errno::SRCH) if ptrace::getevent(pid) == Err(Errno::ESRCH) => {
                return Ok(false);
            }
            Err(error) => {
                return Err(error)
                    .with_context(|| format!("register tracee {pid}: open group pidfd {tgid}"));
            }
        };
        let mut live = self
            .live
            .lock()
            .map_err(|_| anyhow::anyhow!("discovery monitor poisoned"))?;
        if self.stopped.load(Ordering::Acquire) {
            let _ = pidfd_send_signal(&fd, rustix::process::Signal::KILL);
        }
        live.insert(pid, fd);
        drop(live);
        Ok(true)
    }

    fn remove(&self, pid: Pid) {
        self.live
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&pid);
    }

    fn stop(&self) {
        self.stopped.store(true, Ordering::Release);
        for fd in self
            .live
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .values()
        {
            let _ = pidfd_send_signal(fd, rustix::process::Signal::KILL);
        }
    }

    fn finish(&self, success: bool) {
        self.failed.store(!success, Ordering::Relaxed);
        self.finished.store(true, Ordering::Release);
        // The atomic state is authoritative even if the wakeup is interrupted.
        let _ = rustix::io::write(&self.complete, &1_u64.to_ne_bytes());
    }

    fn check(&self) -> Result<()> {
        ensure!(
            !self.stopped.load(Ordering::Acquire),
            "compiler discovery stopped"
        );
        Ok(())
    }
}

#[cfg(feature = "mapping")]
#[derive(Default)]
struct RuntimeQueue {
    active: Option<(Pid, runtime::PathPermit)>,
    deferred: std::collections::VecDeque<(Pid, u64, [u64; 6])>,
}

#[cfg(feature = "mapping")]
impl RuntimeQueue {
    fn take(&mut self, pid: Pid) -> Option<runtime::PathPermit> {
        if self.active.as_ref().is_some_and(|(owner, _)| *owner == pid) {
            self.active.take().map(|(_, permit)| permit)
        } else {
            None
        }
    }

    fn remove(&mut self, pid: Pid) {
        drop(self.take(pid));
        self.deferred.retain(|(task, _, _)| *task != pid);
    }
}

struct Tracees<'a> {
    monitor: &'a QueryMonitor,
    live: BTreeSet<Pid>,
    // A tracee can be killed by a sibling or exit_group even while stopped.
    // ESRCH from resume is not a terminal wait event or permission to forget it.
    awaiting_exit: BTreeSet<Pid>,
    pending: BTreeMap<Pid, Pending>,
    #[cfg(feature = "mapping")]
    runtime_queue: RuntimeQueue,
    completed: bool,
}

impl<'a> Tracees<'a> {
    const fn new(monitor: &'a QueryMonitor) -> Self {
        Self {
            monitor,
            live: BTreeSet::new(),
            awaiting_exit: BTreeSet::new(),
            pending: BTreeMap::new(),
            #[cfg(feature = "mapping")]
            runtime_queue: RuntimeQueue {
                active: None,
                deferred: std::collections::VecDeque::new(),
            },
            completed: false,
        }
    }

    fn insert(&mut self, pid: Pid) -> Result<bool> {
        if self.live.insert(pid) {
            if !self.monitor.register(pid)? {
                self.awaiting_exit.insert(pid);
            }
            Ok(true)
        } else {
            Ok(false)
        }
    }

    fn remove(&mut self, pid: Pid) {
        self.live.remove(&pid);
        self.monitor.remove(pid);
        self.pending.remove(&pid);
        self.awaiting_exit.remove(&pid);
        #[cfg(feature = "mapping")]
        self.runtime_queue.remove(pid);
    }

    fn stopped_operation<T>(
        &mut self,
        pid: Pid,
        result: nix::Result<T>,
        operation: &'static str,
    ) -> Result<Option<T>> {
        match result {
            Ok(value) => Ok(Some(value)),
            Err(Errno::ESRCH) => {
                // A stopped tracee can be killed before its event is read or
                // its execution resumed. Keep ownership until the terminal
                // wait or a nonleader exec replaces its PID.
                self.awaiting_exit.insert(pid);
                Ok(None)
            }
            Err(error) => Err(error).with_context(|| format!("{operation} for tracee {pid}")),
        }
    }

    fn resume(&mut self, pid: Pid, signal: Option<Signal>, syscall: bool) -> Result<()> {
        let result = if syscall {
            ptrace::syscall(pid, signal)
        } else {
            ptrace::cont(pid, signal)
        };
        self.stopped_operation(pid, result, "resume")?;
        Ok(())
    }

    fn event(&mut self, pid: Pid) -> Result<Option<Pid>> {
        self.stopped_operation(pid, ptrace::getevent(pid), "read ptrace event")?
            .map(|event| Ok(Pid::from_raw(i32::try_from(event)?)))
            .transpose()
    }

    fn resume_mode(&mut self, pid: Pid, signal: Option<Signal>, mode: DiscoveryMode) -> Result<()> {
        self.resume(pid, signal, mode.traces_syscalls())
    }

    fn validate_wait(&self, status: WaitStatus) -> Result<()> {
        // A failed resume cannot legitimately produce another ordinary stop.
        // Exec is the exception: a different thread can take over the leader's
        // PID, which executed() reconciles using the kernel's former TID.
        if let Some(pid) = status.pid()
            && self.awaiting_exit.contains(&pid)
        {
            ensure!(
                matches!(
                    status,
                    WaitStatus::Exited(..)
                        | WaitStatus::Signaled(..)
                        | WaitStatus::PtraceEvent(_, _, libc::PTRACE_EVENT_EXEC)
                ),
                "tracee {pid} reported a nonterminal stop after a failed resume: {status:?}"
            );
        }
        Ok(())
    }

    fn enter_syscall(&mut self, pid: Pid, observations: &Observations<'_>) -> Result<()> {
        let Some(info) =
            self.stopped_operation(pid, ptrace::syscall_info(pid), "read seccomp entry")?
        else {
            // The syscall was still stopped before entry. The task cannot
            // execute it after disappearing, so no return was observed.
            return Ok(());
        };
        ensure!(
            info.arch == AUDIT_ARCH && info.op == libc::PTRACE_SYSCALL_INFO_SECCOMP,
            "unexpected discovery syscall ABI"
        );
        // SAFETY: the kernel discriminant above identifies this union member.
        let event = unsafe { info.u.seccomp };
        #[cfg(feature = "mapping")]
        if let Some(receipt) = &observations.runtime {
            if event.nr == libc::SYS_prctl.cast_unsigned() {
                receipt.source_marker(pid, info.instruction_pointer, event.args)?;
                return self.resume(pid, None, false);
            }
            if event.nr == libc::SYS_lseek.cast_unsigned()
                && !fs::metadata(format!(
                    "/proc/{pid}/fd/{}",
                    SyscallArguments(event.args).descriptor(0)
                ))
                .is_ok_and(|metadata| metadata.is_dir())
            {
                return self.resume(pid, None, false);
            }
            if self.runtime_queue.active.is_some() {
                self.runtime_queue
                    .deferred
                    .push_back((pid, event.nr, event.args));
                return Ok(());
            }
            return self.enter_runtime(pid, event.nr, event.args, receipt);
        }
        let operation = Operation::decode(event.nr, event.args)
            .context("unhandled discovery syscall filter event")?;
        if observations.projected_metadata.is_some() {
            if matches!(operation, Operation::Metadata { .. }) {
                self.pending.insert(
                    pid,
                    Pending {
                        #[cfg(feature = "mapping")]
                        runtime: None,
                        operation,
                        path: Ok(None),
                        flags: Ok(None),
                    },
                );
                return self.resume(pid, None, true);
            }
            return self.resume(pid, None, false);
        }
        let flags = operation.open_flags(pid);
        if !observations.mode.observes()
            && matches!(flags, Ok(Some(flags)) if !writable_open(flags))
        {
            // Read-only opens cannot change the normalization exclusions.
            // No path resolution or syscall-exit stop is needed.
            self.resume(pid, None, false)?;
            return Ok(());
        }
        let path = operation.path().resolve(pid);
        if !matches!(operation, Operation::Execute(_))
            && flags.is_ok()
            && path.as_ref().is_ok_and(|path| {
                path.as_deref()
                    .is_none_or(|path| observations.excludes_path(path))
            })
        {
            // Neither successful nor failed calls on lexically excluded
            // paths (or descriptors without a filesystem path) can affect
            // observations. Exec operands and unresolved errors still need
            // their normal event handling.
            self.resume(pid, None, false)?;
            return Ok(());
        }
        // Invalid user pointers are a normal failing syscall. Defer
        // propagating errors until the kernel reports success.
        self.pending.insert(
            pid,
            Pending {
                #[cfg(feature = "mapping")]
                runtime: None,
                operation,
                path,
                flags,
            },
        );
        self.resume(pid, None, true)?;
        Ok(())
    }

    #[cfg(feature = "mapping")]
    fn enter_runtime(
        &mut self,
        pid: Pid,
        number: u64,
        args: [u64; 6],
        receipt: &runtime::Receipt,
    ) -> Result<()> {
        self.monitor.check()?;
        let permit = receipt.path_permit()?;
        if number == libc::SYS_exit_group.cast_unsigned() {
            // A group exit never returns to userspace. Keep the same permit
            // as pathname syscalls until the initiating task is reaped, so
            // a sibling cannot lose an already executed syscall's exit stop.
            self.runtime_queue.active = Some((pid, permit));
            return self.resume_runtime_entry(pid, false);
        }
        let prepared = runtime::pending(receipt, pid, number, args).and_then(|mut pending| {
            let blocking = receipt.release_for_blocking_open(pid, &mut pending)?;
            Ok((pending, blocking))
        });
        let (pending, blocking) = match prepared {
            Ok(prepared) => prepared,
            Err(_) if ptrace::getevent(pid) == Err(Errno::ESRCH) => {
                // The task died while still held at the entry stop, possibly
                // while waiting for the pathname gate. There is no syscall
                // outcome to observe: seccomp skips execution on fatal signal.
                self.awaiting_exit.insert(pid);
                return Ok(());
            }
            Err(error) => return Err(error),
        };
        if blocking {
            drop(permit);
        } else {
            self.runtime_queue.active = Some((pid, permit));
        }
        self.pending.insert(pid, pending);
        self.resume_runtime_entry(pid, true)
    }

    #[cfg(feature = "mapping")]
    fn resume_runtime_entry(&mut self, pid: Pid, syscall: bool) -> Result<()> {
        self.resume(pid, None, syscall)?;
        if self.awaiting_exit.contains(&pid) {
            // ESRCH at the initial seccomp resume is different from losing
            // a syscall-exit stop. No tracee has executed this entry.
            self.pending.remove(&pid);
            self.runtime_queue.remove(pid);
        }
        Ok(())
    }

    #[cfg(feature = "mapping")]
    fn drain_runtime_queue(&mut self, receipt: &runtime::Receipt) -> Result<()> {
        while self.runtime_queue.active.is_none() {
            let Some((pid, number, args)) = self.runtime_queue.deferred.pop_front() else {
                break;
            };
            self.enter_runtime(pid, number, args, receipt)?;
        }
        Ok(())
    }

    // Witness queries need failed execve lookups as well as successful
    // exec events. Seccomp cannot intercept the initial exec before
    // Command::spawn returns and PTRACE_O_TRACESECCOMP is installed.
    // Instead start syscall tracing at the initial successful exec stop.
    fn witness_syscall(&mut self, pid: Pid, observations: &mut Observations<'_>) -> Result<()> {
        if !observations.resume_mode().witnesses() {
            self.pending.clear();
            self.resume(pid, None, false)?;
            return Ok(());
        }
        let Some(info) =
            self.stopped_operation(pid, ptrace::syscall_info(pid), "read witness syscall")?
        else {
            observations.invalidate_witness();
            return Ok(());
        };
        ensure!(info.arch == AUDIT_ARCH, "unexpected witness syscall ABI");
        match info.op {
            libc::PTRACE_SYSCALL_INFO_ENTRY => {
                // SAFETY: kernel discriminant identifies the entry member.
                let event = unsafe { info.u.entry };
                self.witness_entry(pid, observations, event.nr, event.args);
            }
            libc::PTRACE_SYSCALL_INFO_EXIT => {
                // SAFETY: kernel discriminant identifies the exit member.
                let exit = unsafe { info.u.exit };
                observations.output_syscall_exit(pid, exit.sval, exit.is_error != 0);
                if let Some(pending) = self.pending.remove(&pid) {
                    observations.witness_pending(
                        pid,
                        pending.operation,
                        &pending.path,
                        &pending.flags,
                    );
                    observations.verify_witness_exit(pid, &pending, exit.sval, exit.is_error != 0);
                    // Verify the actual kernel metadata before replacing it with
                    // the worker's logical metadata. An invalid witness must not
                    // stop normalized source discovery or change compiler output.
                    if observations.mode.normalizes() {
                        observations.syscall(pid, pending, exit.sval, exit.is_error != 0)?;
                    }
                }
            }
            _ => anyhow::bail!("unexpected witness syscall stop"),
        }
        if !observations.resume_mode().witnesses() {
            self.pending.clear();
        }
        self.resume_mode(pid, None, observations.resume_mode())?;
        Ok(())
    }

    fn witness_entry(
        &mut self,
        pid: Pid,
        observations: &mut Observations<'_>,
        number: u64,
        arguments: [u64; 6],
    ) {
        observations.descriptor_origins.syscall(number, arguments);
        if observations.mode == DiscoveryMode::NormalizeAndWitness
            && observations
                .paths
                .probe_witness
                .as_ref()
                .is_some_and(ProbeWitness::viable)
        {
            observations.output_syscall_entry(pid, number, arguments);
        }
        if let Some(operation) = Operation::decode(number, arguments) {
            let path = operation
                .path()
                .resolve_with_origin(pid)
                .map(|(path, origin)| {
                    if origin.is_some_and(|fd| {
                        fd == libc::AT_FDCWD
                            || (path.is_some()
                                && !observations.descriptor_origins.opened.contains_key(&fd))
                    }) {
                        observations.observe_cwd();
                    }
                    path
                });
            let flags = operation.open_flags(pid);
            // openat2 can interpret an absolute name relative to a
            // directory descriptor; the ordinary path witness cannot.
            if let Operation::OpenAt2 { how, .. } = operation
                && how
                    .checked_add(16)
                    .and_then(|address| read_bytes::<8>(pid, address).ok())
                    .is_none_or(|bytes| u64::from_ne_bytes(bytes) & libc::RESOLVE_IN_ROOT != 0)
            {
                observations.invalidate_witness();
            }
            if observations.mode == DiscoveryMode::NormalizeAndWitness
                && let Ok(Some(path)) = &path
                && observations.excluded.contains(path)
                && let Ok(Some(flags)) = &flags
                && writable_open(*flags)
                && !ordinary_output_open(number, arguments, *flags)
            {
                observations.invalidate_witness();
            }
            observations.witness_pending(pid, operation, &path, &flags);
            self.pending.insert(
                pid,
                Pending {
                    #[cfg(feature = "mapping")]
                    runtime: None,
                    operation,
                    path,
                    flags,
                },
            );
        } else if matches!(
            libc::c_long::try_from(number).ok(),
            Some(
                libc::SYS_connect
                    | libc::SYS_recvfrom
                    | libc::SYS_recvmsg
                    | libc::SYS_io_uring_enter
            )
        ) {
            // External communication is not a filesystem witness.
            observations.invalidate_witness();
        } else if !independent_probe_syscall(number) {
            observations.observe_cwd();
            if observations.mode == DiscoveryMode::NormalizeAndWitness
                && !matches!(
                    libc::c_long::try_from(number).ok(),
                    Some(libc::SYS_clone | libc::SYS_clone3 | libc::SYS_getcwd | libc::SYS_sysinfo)
                )
            {
                #[cfg(target_arch = "x86_64")]
                let allowed = matches!(
                    libc::c_long::try_from(number).ok(),
                    Some(libc::SYS_fork | libc::SYS_vfork)
                );
                #[cfg(not(target_arch = "x86_64"))]
                let allowed = false;
                if !allowed {
                    observations.invalidate_witness();
                }
            }
        }
    }

    fn guarded_syscall(&mut self, pid: Pid, observations: &Observations<'_>) -> Result<()> {
        let info = self
            .stopped_operation(
                pid,
                ptrace::syscall_info(pid),
                "read guarded launcher syscall",
            )?
            .context("guarded launcher disappeared at syscall stop")?;
        ensure!(
            info.arch == AUDIT_ARCH,
            "unexpected guarded launcher syscall ABI"
        );
        match info.op {
            libc::PTRACE_SYSCALL_INFO_ENTRY => {
                // SAFETY: the kernel discriminant identifies the entry member.
                let event = unsafe { info.u.entry };
                ensure!(
                    launcher::permit_syscall(
                        observations
                            .launcher_state
                            .as_ref()
                            .context("missing initial launcher state")?,
                        pid,
                        event.nr,
                        event.args,
                    )?,
                    "unmodeled launcher syscall {} in {pid}: {:#x?}",
                    event.nr,
                    event.args
                );
                if let Some(operation @ Operation::Execute(_)) =
                    Operation::decode(event.nr, event.args)
                {
                    self.pending.insert(
                        pid,
                        Pending {
                            operation,
                            path: operation.path().resolve(pid),
                            flags: Ok(None),
                            #[cfg(feature = "mapping")]
                            runtime: None,
                        },
                    );
                }
            }
            libc::PTRACE_SYSCALL_INFO_EXIT => {
                self.pending.remove(&pid);
            }
            _ => anyhow::bail!("unexpected guarded launcher syscall stop"),
        }
        self.resume_mode(pid, None, observations.resume_mode())
    }

    fn executed(&mut self, root: Pid, pid: Pid, observations: &mut Observations<'_>) -> Result<()> {
        // A killed task cannot execute userspace after an exec stop. If
        // the kernel no longer exposes the former TID, drain through
        // ECHILD rather than guessing which thread disappeared.
        let Some(old) = self.event(pid)? else {
            return Ok(());
        };
        #[cfg(feature = "mapping")]
        let permit = self.runtime_queue.take(old);
        #[cfg(feature = "mapping")]
        if let Some(receipt) = &observations.runtime {
            receipt.source_task_ended(old)?;
            if old != pid {
                receipt.source_task_ended(pid)?;
            }
        }
        let pending = self.pending.remove(&old);
        ensure!(
            pending
                .as_ref()
                .is_none_or(|pending| matches!(pending.operation, Operation::Execute(_))),
            "exec replaced an unrelated pending syscall"
        );
        ensure!(
            old != pid || !self.awaiting_exit.contains(&pid),
            "tracee {pid} reported exec after a failed resume"
        );
        if old != pid {
            // The former leader may still own an admitted blocking open.
            // Replacing its TID does not establish that syscall's outcome.
            #[cfg(feature = "mapping")]
            if observations.runtime.is_some()
                && let Some(displaced) = self.pending.remove(&pid)
            {
                observations.interrupted(displaced);
            }
            self.remove(old);
            self.remove(pid);
        }
        self.insert(pid)?;
        if self.awaiting_exit.contains(&pid) {
            // No instruction of the installed image ran, but an exec whose
            // receipt cannot be reconstructed must not be reported complete.
            ensure!(
                pending.is_none(),
                "tracee disappeared during executable observation"
            );
            return Ok(());
        }
        if observations.mode == DiscoveryMode::GuardedSelectExecutable {
            if pid != root {
                // A subprocess is a read-only helper, not the selected
                // compiler. Its entire execution remains under the guard.
                return self.resume_mode(pid, None, observations.resume_mode());
            }
            ensure!(
                self.live.len() == 1
                    && fs::read_to_string(format!("/proc/{pid}/task/{pid}/children"))?
                        .trim()
                        .is_empty(),
                "launcher reached exec with outstanding child processes"
            );
        }
        if observations.resume_mode().observes() || observations.mode.selects() {
            observations.executed(pid, pending)?;
        }
        #[cfg(feature = "mapping")]
        drop(permit);
        if observations.paths.exec_boundary.is_some() {
            // PTRACE_EVENT_EXEC precedes the first instruction of the
            // installed image. Never resume a selected boundary.
            return Ok(());
        }
        self.resume_mode(pid, None, observations.resume_mode())?;
        Ok(())
    }

    fn leave_syscall(&mut self, pid: Pid, observations: &mut Observations<'_>) -> Result<()> {
        let Some(info) =
            self.stopped_operation(pid, ptrace::syscall_info(pid), "read seccomp exit")?
        else {
            // At an exit stop the syscall may already have taken effect.
            // Preserve a possible input rather than pretending it failed.
            let pending = self
                .pending
                .remove(&pid)
                .context("missing interrupted discovery syscall")?;
            observations.interrupted(pending);
            return Ok(());
        };
        if info.op == libc::PTRACE_SYSCALL_INFO_EXIT {
            let pending = self
                .pending
                .remove(&pid)
                .context("missing discovery syscall entry")?;
            // SAFETY: the kernel reports an exit event.
            let exit = unsafe { info.u.exit };
            observations.syscall(pid, pending, exit.sval, exit.is_error != 0)?;
            #[cfg(feature = "mapping")]
            drop(self.runtime_queue.take(pid));
            self.resume(pid, None, false)?;
        } else {
            self.resume(pid, None, true)?;
        }
        Ok(())
    }
}

impl Tracees<'_> {
    /// Stop every tracer-owned process and reap all events. This same
    /// cleanup is used for cancellation and for a successful exec boundary.
    fn terminate(&mut self, root: Option<Pid>) -> Result<Option<std::process::ExitStatus>> {
        self.monitor.stop();
        {
            let registered = self
                .monitor
                .live
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            for pid in &self.live {
                if !registered.contains_key(pid) && ptrace::getevent(*pid).is_ok() {
                    // Registration failed while handling an actual stop. Do
                    // not signal a stale numeric identity after ptrace loses it.
                    let _ = kill(*pid, Signal::SIGKILL);
                }
            }
        }
        let mut root_status = None;
        // A fork stop can be pending before its parent event was processed.
        // Drain through ECHILD, not merely until the known set is empty.
        loop {
            match next_wait() {
                Ok(WaitStatus::Exited(pid, code)) => {
                    self.remove(pid);
                    if root == Some(pid) {
                        root_status = Some(std::process::ExitStatus::from_raw(code << 8));
                    }
                }
                Ok(WaitStatus::Signaled(pid, signal, core)) => {
                    self.remove(pid);
                    if root == Some(pid) {
                        root_status = Some(std::process::ExitStatus::from_raw(
                            signal as i32 | if core { 128 } else { 0 },
                        ));
                    }
                }
                Ok(status) => {
                    // A fork event's child PID may already have been reaped.
                    // The auto-attached child has its own wait event; never
                    // signal an unverified numeric PID from the parent event.
                    if let Some(pid) = status.pid() {
                        // Stop is set, so a newly registered group handle is
                        // signalled immediately, even for an unannounced child.
                        // On genuine registration failure only signal a task
                        // whose stopped ptrace ownership is still confirmed.
                        if self.monitor.register(pid).is_err() && ptrace::getevent(pid).is_ok() {
                            let _ = kill(pid, Signal::SIGKILL);
                        }
                        let _ = ptrace::cont(pid, Some(Signal::SIGKILL));
                    }
                }
                Err(Errno::ECHILD) => return Ok(root_status),
                Err(error) => return Err(error).context("reap terminated discovery tracees"),
            }
        }
    }
}

impl Drop for Tracees<'_> {
    fn drop(&mut self) {
        if !self.completed {
            let _ = self.terminate(None);
        }
        self.monitor.finish(self.completed);
    }
}

/// Resolve an observed name in one kernel pathname walk. An `O_PATH` file
/// does not open its contents (including retained files on FUSE), and its
/// descriptor supplies metadata without a second pathname traversal.
struct ResolvedPath {
    path: PathBuf,
    descriptor: Option<fs::File>,
}

impl ResolvedPath {
    fn pinned(path: &Path) -> Option<Self> {
        let file = fs::File::from(open(path, OFlags::PATH | OFlags::CLOEXEC, Mode::empty()).ok()?);
        let resolved = fs::read_link(format!("/proc/self/fd/{}", file.as_raw_fd())).ok()?;
        // Procfs can report unlinked or anonymous descriptors. The lexical
        // fallback also covers genuine filenames ending in the deletion suffix.
        if !resolved.is_absolute() || resolved.as_os_str().as_bytes().ends_with(b" (deleted)") {
            return None;
        }
        Some(Self {
            path: resolved,
            descriptor: Some(file),
        })
    }

    fn new(path: &Path) -> Self {
        Self::pinned(path).unwrap_or_else(|| Self {
            path: path.canonicalize().unwrap_or_else(|_| path.to_owned()),
            descriptor: None,
        })
    }

    fn metadata(&self) -> io::Result<fs::Metadata> {
        self.descriptor
            .as_ref()
            .map_or_else(|| fs::metadata(&self.path), fs::File::metadata)
    }
}

// Compare the actual kernel readlink output, including truncation. A
// renamed/replaced link must not establish a witness for an old result.
fn readlink_bytes_match(
    pid: Pid,
    target: &Path,
    address: usize,
    capacity: u64,
    result: i64,
) -> bool {
    let (Ok(length), Ok(capacity)) = (usize::try_from(result), usize::try_from(capacity)) else {
        return false;
    };
    let bytes = target.as_os_str().as_bytes();
    if length != bytes.len().min(capacity) || length > libc::PATH_MAX as usize {
        return false;
    }
    let mut observed = vec![0; length];
    process_vm_readv(
        pid,
        &mut [IoSliceMut::new(&mut observed)],
        &[RemoteIoVec {
            base: address,
            len: length,
        }],
    )
    .is_ok_and(|count| count == length && observed == bytes[..length])
}

fn readlink_result_matches(
    pid: Pid,
    path: &Path,
    address: usize,
    capacity: u64,
    result: i64,
    failed: bool,
) -> bool {
    match fs::read_link(path) {
        Err(error) => {
            failed
                && error
                    .raw_os_error()
                    .is_some_and(|errno| -i64::from(errno) == result)
        }
        Ok(target) if !failed => readlink_bytes_match(pid, &target, address, capacity, result),
        Ok(_) => false,
    }
}

// A procfs descriptor name is not an immutable input. It can be projected
// onto an already witnessed open only while the descriptor's origin is known.
// Track the initial single-task descriptor table; sharing or inheriting a
// table across traced children disables this optional optimization.
struct DescriptorOrigins {
    enabled: bool,
    opened: BTreeMap<i32, PathBuf>,
}

impl Default for DescriptorOrigins {
    fn default() -> Self {
        Self {
            enabled: true,
            opened: BTreeMap::new(),
        }
    }
}

impl DescriptorOrigins {
    fn disable(&mut self) {
        self.enabled = false;
        self.opened.clear();
    }

    fn syscall(&mut self, number: u64, arguments: [u64; 6]) {
        match libc::c_long::try_from(number).ok() {
            Some(libc::SYS_close) => {
                if let Ok(fd) = i32::try_from(arguments[0]) {
                    self.opened.remove(&fd);
                }
            }
            // These operations can replace or duplicate descriptor origins.
            // Do not infer the origin of a new descriptor from its number.
            Some(
                libc::SYS_close_range
                | libc::SYS_dup
                | libc::SYS_dup2
                | libc::SYS_dup3
                | libc::SYS_fcntl
                | libc::SYS_ioctl
                | libc::SYS_unshare,
            ) => self.opened.clear(),
            _ => {}
        }
    }

    fn opened(&mut self, result: i64, path: PathBuf) {
        const MAX_ORIGINS: usize = 2048;
        if !self.enabled {
            return;
        }
        if let Ok(fd) = i32::try_from(result) {
            if self.opened.len() >= MAX_ORIGINS && !self.opened.contains_key(&fd) {
                self.disable();
            } else {
                self.opened.insert(fd, path);
            }
        }
    }

    fn origin(&self, path: &Path) -> Option<(i32, &Path)> {
        let suffix = path
            .strip_prefix("/proc/self/fd")
            .or_else(|_| path.strip_prefix("/proc/thread-self/fd"))
            .ok()?;
        let fd: i32 = suffix.to_str()?.parse().ok()?;
        self.opened.get(&fd).map(|path| (fd, path.as_path()))
    }
}

struct Observations<'a> {
    projected_metadata: Option<&'a ProjectedMetadata>,
    #[cfg(feature = "mapping")]
    runtime: Option<runtime::Receipt>,
    private: &'a Path,
    excluded: BTreeSet<PathBuf>,
    writable: BTreeSet<PathBuf>,
    // Physical observation retains independent read opens but removes
    // metadata-only aliases of files written by the query.
    physical_metadata: BTreeMap<PathBuf, PathBuf>,
    descriptor_origins: DescriptorOrigins,
    output_descriptors: BTreeMap<(Pid, i32), PathBuf>,
    output_pending: BTreeMap<Pid, (PathBuf, Vec<u8>)>,
    paths: DiscoveryPaths,
    incomplete: Option<anyhow::Error>,
    mode: DiscoveryMode,
    launcher_state: Option<launcher::ProcessState>,
    initial_launcher: Option<launcher::InitialLauncher>,
}

impl Observations<'_> {
    fn finalize(
        mut self,
        status: std::process::ExitStatus,
        control: &QueryControl<'_>,
    ) -> Result<DiscoveryPaths> {
        if status.success()
            && let Some(error) = self.incomplete.take()
        {
            return Err(error).context("incomplete filesystem observation after tracee exit");
        }
        // Physical queries can create transient objects (for example Cargo's
        // scratch manifests). Only surviving input paths are reconstructible.
        if self.mode == DiscoveryMode::Observe {
            control.check()?;
            retain_surviving(&mut self.paths.files, ObservedKind::File, |path| {
                self.paths.opened_files.contains(path)
                    || !self
                        .physical_metadata
                        .get(path)
                        .is_some_and(|resolved| self.writable.contains(resolved))
            })?;
            self.paths
                .opened_files
                .retain(|path| self.paths.files.contains(path));
            retain_surviving(&mut self.paths.directories, ObservedKind::Directory, |_| {
                true
            })?;
            control.check()?;
        }
        Ok(self.paths)
    }

    fn excludes_path(&self, path: &Path) -> bool {
        path.starts_with(self.private)
            || (self.mode != DiscoveryMode::Witness && virtual_path(path))
            || self.excluded.iter().any(|root| path.starts_with(root))
    }

    fn excludes_witness_path(&self, path: &Path) -> bool {
        path.starts_with(self.private) || self.excluded.iter().any(|root| path.starts_with(root))
    }

    fn resume_mode(&self) -> DiscoveryMode {
        if self.mode == DiscoveryMode::Witness
            && self
                .paths
                .probe_witness
                .as_ref()
                .is_some_and(|witness| !witness.viable())
        {
            DiscoveryMode::CaptureOnly
        } else {
            self.mode
        }
    }

    const fn observe_cwd(&mut self) {
        if let Some(witness) = &mut self.paths.probe_witness {
            witness.observe_cwd();
        }
    }

    fn invalidate_witness(&mut self) {
        if let Some(witness) = &mut self.paths.probe_witness {
            witness.invalidate();
        }
    }

    fn output_syscall_entry(&mut self, pid: Pid, number: u64, arguments: [u64; 6]) {
        let Ok(number) = libc::c_long::try_from(number) else {
            return;
        };
        let fd = SyscallArguments(arguments).descriptor(0);
        let path = self.output_descriptors.get(&(pid, fd)).cloned();
        if number == libc::SYS_close {
            self.output_descriptors.remove(&(pid, fd));
            return;
        }
        if matches!(
            number,
            libc::SYS_clone
                | libc::SYS_clone3
                | libc::SYS_execve
                | libc::SYS_execveat
                | libc::SYS_close_range
        ) && !self.output_descriptors.is_empty()
        {
            self.invalidate_witness();
        }
        // A file-backed mapping of a dependency output could read its
        // physical metadata/content or alter it without a captured write.
        if number == libc::SYS_mmap
            && arguments[3] & libc::MAP_ANONYMOUS as u64 == 0
            && self
                .output_descriptors
                .contains_key(&(pid, SyscallArguments(arguments).descriptor(4)))
        {
            self.invalidate_witness();
        }
        // A dup into an output descriptor can replace the stream even if
        // its source is not an output. It cannot be replayed as one truncation.
        #[cfg(target_arch = "x86_64")]
        let dup_to = number == libc::SYS_dup2 || number == libc::SYS_dup3;
        #[cfg(not(target_arch = "x86_64"))]
        let dup_to = number == libc::SYS_dup3;
        if dup_to
            && self
                .output_descriptors
                .contains_key(&(pid, SyscallArguments(arguments).descriptor(1)))
        {
            self.invalidate_witness();
        }
        // Unrelated address, PID and flags arguments can happen to have
        // the same numeric value as an open descriptor.
        if !matches!(
            number,
            libc::SYS_write
                | libc::SYS_writev
                | libc::SYS_pwrite64
                | libc::SYS_read
                | libc::SYS_readv
                | libc::SYS_pread64
                | libc::SYS_lseek
                | libc::SYS_ftruncate
                | libc::SYS_fchmod
                | libc::SYS_fchown
                | libc::SYS_fcntl
                | libc::SYS_ioctl
                | libc::SYS_dup
                | libc::SYS_dup3
                | libc::SYS_fstat
                | libc::SYS_newfstatat
                | libc::SYS_statx
                | libc::SYS_fsync
                | libc::SYS_fdatasync
        ) && !dup_to
        {
            return;
        }
        let Some(path) = path else { return };
        if number == libc::SYS_write {
            let count = usize::try_from(arguments[2]).ok();
            let size = self.paths.output_writes.get(&path).map_or(0, Vec::len);
            let Some(count) = count.filter(|count| {
                size.saturating_add(*count) as u64 <= sccache_binary_codec::MAX_METADATA_BYTES
            }) else {
                self.invalidate_witness();
                return;
            };
            let mut bytes = vec![0; count];
            if count != 0
                && !process_vm_readv(
                    pid,
                    &mut [IoSliceMut::new(&mut bytes)],
                    &[RemoteIoVec {
                        base: SyscallArguments(arguments).address(1),
                        len: count,
                    }],
                )
                .is_ok_and(|read| read == count)
            {
                self.invalidate_witness();
                return;
            }
            self.output_pending.insert(pid, (path, bytes));
        } else if number == libc::SYS_lseek
            && arguments[1] == 0
            && arguments[2] == libc::SEEK_CUR as u64
        {
            // Clang's output stream asks for its current position.
        } else if !matches!(
            number,
            libc::SYS_fstat | libc::SYS_newfstatat | libc::SYS_statx | libc::SYS_ioctl
        ) {
            self.invalidate_witness();
        }
    }

    fn output_syscall_exit(&mut self, pid: Pid, result: i64, failed: bool) {
        let Some((path, bytes)) = self.output_pending.remove(&pid) else {
            return;
        };
        let count = usize::try_from(result).ok();
        if failed || count.is_none_or(|count| count > bytes.len()) {
            self.invalidate_witness();
            return;
        }
        if let Some(output) = self.paths.output_writes.get_mut(&path) {
            output.extend_from_slice(&bytes[..count.unwrap_or(0)]);
        }
    }

    fn witness_pending(
        &mut self,
        pid: Pid,
        operation: Operation,
        path: &Result<Option<PathBuf>>,
        flags: &Result<Option<u64>>,
    ) {
        if self.mode == DiscoveryMode::NormalizeAndWitness
            && let Ok(Some(path)) = path
            && self.excluded.iter().any(|root| path.starts_with(root))
        {
            let allowed = self.excluded.contains(path)
                && match (operation, flags) {
                    (Operation::Open { .. }, Ok(Some(flags))) => ordinary_output_flags(*flags),
                    (Operation::Metadata { .. }, Ok(None))
                        if self.paths.output_writes.contains_key(path) =>
                    {
                        match operation.path() {
                            PathArgument::Descriptor(fd) => {
                                self.output_descriptors.get(&(pid, fd)) == Some(path)
                            }
                            PathArgument::Name { dir, address } => {
                                self.output_descriptors.get(&(pid, dir)) == Some(path)
                                    && (address == 0
                                        || read_path(pid, address)
                                            .is_ok_and(|name| name.as_os_str().is_empty()))
                            }
                        }
                    }
                    _ => false,
                };
            if !allowed {
                self.invalidate_witness();
            }
            return;
        }
        // Clang checks that procfs descriptor aliases are available before
        // using individually verified descriptor readlinks.
        if self.mode == DiscoveryMode::NormalizeAndWitness
            && matches!(operation, Operation::Access { .. })
            && let Ok(Some(path)) = path
            && path == Path::new("/proc/self/fd")
        {
            return;
        }
        match (path, flags) {
            (Ok(Some(path)), Ok(_))
                if matches!(operation, Operation::Readlink { .. })
                    && self.descriptor_origins.origin(path).is_some() => {}
            (Ok(path), Ok(flags)) => self.witness_lookup(pid, path.as_deref(), *flags),
            _ => self.invalidate_witness(),
        }
    }

    fn verify_witness_exit(&mut self, pid: Pid, pending: &Pending, result: i64, failed: bool) {
        let Ok(Some(path)) = &pending.path else {
            return;
        };
        if self.mode == DiscoveryMode::NormalizeAndWitness
            && path == Path::new("/proc/self/fd")
            && let Operation::Access { mode, flags, .. } = pending.operation
        {
            if let Some(witness) = &mut self.paths.probe_witness {
                witness.verify_proc_descriptor_access(mode, flags, result);
            }
            return;
        }
        if let Operation::Readlink {
            buffer, capacity, ..
        } = pending.operation
            && let Some((fd, original)) = self.descriptor_origins.origin(path)
        {
            let descriptor = PathBuf::from(format!("/proc/{pid}/fd/{fd}"));
            if let Some(witness) = &mut self.paths.probe_witness {
                if !failed
                    && let Ok(name) = fs::read_link(&descriptor)
                    && readlink_bytes_match(pid, &name, buffer, capacity, result)
                {
                    witness.verify_descriptor_name(original, &descriptor, name);
                } else {
                    witness.invalidate();
                }
            }
            return;
        }
        if self.mode == DiscoveryMode::NormalizeAndWitness
            && self.excluded.contains(path)
            && matches!(&pending.flags, Ok(Some(flags)) if ordinary_output_flags(*flags))
        {
            use std::os::unix::fs::MetadataExt as _;
            let descriptor = PathBuf::from(format!("/proc/{pid}/fd/{result}"));
            let valid = !failed
                && fs::symlink_metadata(path).is_ok_and(|metadata| {
                    metadata.is_file()
                        && metadata.nlink() == 1
                        && fs::metadata(&descriptor).is_ok_and(|actual| {
                            actual.dev() == metadata.dev() && actual.ino() == metadata.ino()
                        })
                });
            if !valid || self.paths.output_writes.contains_key(path) {
                self.invalidate_witness();
            } else if let Ok(fd) = i32::try_from(result) {
                self.paths.output_writes.insert(path.clone(), Vec::new());
                self.output_descriptors.insert((pid, fd), path.clone());
            } else {
                self.invalidate_witness();
            }
            return;
        }
        if self.excludes_witness_path(path)
            || (virtual_path(path) && path != Path::new("/etc/ld.so.cache"))
        {
            return;
        }
        let Some(witness) = &mut self.paths.probe_witness else {
            return;
        };
        match pending.operation {
            Operation::Access { mode, flags, .. } => {
                witness.verify_access(path, mode, flags, result);
            }
            Operation::Readlink {
                buffer, capacity, ..
            } => {
                if !readlink_result_matches(pid, path, buffer, capacity, result, failed) {
                    witness.invalidate();
                }
            }
            _ if failed => witness.verify_failure(path, result),
            Operation::Metadata { result, .. } => {
                witness.verify_version(
                    path,
                    result.read(pid).ok().and_then(|buffer| buffer.version()),
                );
            }
            Operation::Open { .. } | Operation::OpenAt2 { .. } => {
                witness.verify_open(path, &PathBuf::from(format!("/proc/{pid}/fd/{result}")));
                if witness.viable() {
                    self.descriptor_origins.opened(result, path.clone());
                }
            }
            Operation::Execute(_) => {}
            #[cfg(feature = "mapping")]
            Operation::RuntimeOnly(_) => witness.invalidate(),
        }
    }

    fn witness_lookup(&mut self, pid: Pid, path: Option<&Path>, flags: Option<u64>) {
        let Some(path) = path else { return };
        if self.mode == DiscoveryMode::NormalizeAndWitness
            && self.excluded.iter().any(|root| path.starts_with(root))
        {
            self.invalidate_witness();
            return;
        }
        if self.excludes_witness_path(path) {
            return;
        }
        let Some(witness) = &mut self.paths.probe_witness else {
            return;
        };
        if flags.is_some_and(writable_open) {
            witness.invalidate();
            return;
        }
        // The exec stop separately records the actual process image and
        // interpreter. These links only expose that already captured image.
        if path == Path::new("/proc/self/exe")
            || path == Path::new("/proc/thread-self/exe")
            || path == Path::new(&format!("/proc/{pid}/exe"))
        {
            return;
        }
        if virtual_path(path) && path != Path::new("/etc/ld.so.cache") {
            witness.invalidate();
            return;
        }
        witness.observe(path);
    }

    fn executed(&mut self, pid: Pid, pending: Option<Pending>) -> Result<()> {
        #[cfg(feature = "mapping")]
        if let Some(receipt) = &mut self.runtime {
            return receipt.executed(pid, pending);
        }
        let operand = pending
            .map(|pending| {
                pending
                    .path?
                    .context("executed descriptor has no reconstructible file path")
            })
            .transpose()?;
        if self.mode.selects() && self.paths.exec_boundary.is_some() {
            return Ok(());
        }
        let image = fs::read_link(format!("/proc/{pid}/exe"))?;
        let invoked = match operand {
            Some(path) => path,
            None => exec_filename(pid)?,
        };
        let cwd = descriptor_path(pid, libc::AT_FDCWD)?.context("missing executed cwd")?;
        // A procfs filename denotes the tracee's descriptor namespace. The
        // actual installed image remains available via /proc/pid/exe.
        let invoked = if virtual_path(&invoked) {
            image.clone()
        } else {
            invoked
        };
        if self.mode.selects() {
            let mut boundary = ExecBoundary::capture(pid, invoked, image, cwd)?;
            if self.mode == DiscoveryMode::GuardedSelectExecutable {
                if launcher::script_transition(pid, &boundary)? {
                    return Ok(());
                }
                let initial = self
                    .launcher_state
                    .as_ref()
                    .context("missing initial launcher state")?;
                ensure!(
                    *initial == launcher::ProcessState::capture(pid)?,
                    "launcher changed inherited process state"
                );
                boundary.guarded_image = Some(launcher::installed_image(pid)?);
            }
            self.paths.exec_boundary = Some(boundary);
            return Ok(());
        }
        let mut chain = crate::executable::interpreter_chain(&invoked, &cwd, Some(&image))?
            .into_iter()
            .collect::<BTreeSet<_>>();
        chain.insert(image.clone());
        for path in chain {
            if !virtual_path(&path) && !path.starts_with(self.private) {
                if let Some(witness) = &mut self.paths.probe_witness {
                    witness.observe(&path);
                }
                self.paths.executed_files.insert(path);
            }
        }
        if let Some(witness) = &mut self.paths.probe_witness {
            witness.verify_open(&image, &PathBuf::from(format!("/proc/{pid}/exe")));
        }
        if let Some(loader) = executable::elf_interpreter(pid)? {
            let path = cwd.join(loader);
            if !virtual_path(&path) && !path.starts_with(self.private) {
                ensure!(
                    path.is_file(),
                    "executed ELF interpreter is unavailable: {}",
                    path.display()
                );
                if let Some(witness) = &mut self.paths.probe_witness {
                    witness.observe(&path);
                }
                self.paths.interpreter_files.insert(path);
            }
        }
        Ok(())
    }

    fn record(&mut self, path: PathBuf, resolved: PathBuf, opened: bool, kind: ObservedKind) {
        match kind {
            ObservedKind::File => {
                if opened {
                    self.paths.opened_files.insert(path.clone());
                } else if !self.mode.normalizes() {
                    self.physical_metadata.insert(path.clone(), resolved);
                }
                self.paths.files.insert(path);
            }
            ObservedKind::Directory => {
                self.paths.directories.insert(path);
            }
            ObservedKind::Other => {}
        }
    }

    /// A vanished exit stop has no return value, but its entry operand is
    /// already known. Include surviving possible inputs without declaring a
    /// write successful. A dead task cannot consume its returned stat buffer.
    fn interrupted(&mut self, pending: Pending) {
        #[cfg(feature = "mapping")]
        if let Some(receipt) = &mut self.runtime {
            receipt.interrupted(&pending);
            return;
        }
        self.invalidate_witness();
        if let Err(error) = self.retain_interrupted(pending) {
            self.incomplete.get_or_insert(error);
        }
    }

    fn retain_interrupted(&mut self, pending: Pending) -> Result<()> {
        if !self.mode.observes() && !self.mode.normalizes() {
            return Ok(());
        }
        let Some(path) = pending.path? else {
            return Ok(());
        };
        let flags = pending.flags?;
        if self.excludes_path(&path) {
            return Ok(());
        }
        let resolved = ResolvedPath::new(&path);
        if self.excludes_path(&resolved.path) {
            return Ok(());
        }
        // If a write might have occurred, later metadata normalization can
        // depend on its success. Never guess a writable exclusion.
        ensure!(
            !self.mode.normalizes()
                || !flags.is_some_and(writable_open)
                || self.writable.contains(&resolved.path),
            "lost outcome of writable discovery open {}",
            path.display()
        );
        if self.writable.contains(&resolved.path)
            && (self.mode.normalizes() || flags.is_none() || flags.is_some_and(writable_open))
        {
            return Ok(());
        }
        if self.mode.observes()
            && let Some(metadata) = surviving_metadata(&path, resolved.metadata())?
        {
            self.record(
                path,
                resolved.path,
                flags.is_some(),
                ObservedKind::from_metadata(&metadata),
            );
        }
        Ok(())
    }

    fn syscall(&mut self, pid: Pid, pending: Pending, result: i64, failed: bool) -> Result<()> {
        #[cfg(feature = "mapping")]
        if let Some(receipt) = &mut self.runtime {
            return receipt.syscall(pid, pending, result, failed);
        }
        let _ = result;
        if !failed {
            if let Some(projected) = self.projected_metadata {
                if let Operation::Metadata { result, .. } = pending.operation {
                    result.read(pid)?.project_metadata(pid, projected)?;
                }
            } else {
                self.successful(pid, pending.operation, pending.path?, pending.flags?)?;
            }
        }
        Ok(())
    }

    fn successful(
        &mut self,
        pid: Pid,
        operation: Operation,
        path: Option<PathBuf>,
        flags: Option<u64>,
    ) -> Result<()> {
        let Some(path) = path else { return Ok(()) };
        if self.excludes_path(&path) {
            return Ok(());
        }
        let resolved = ResolvedPath::new(&path);
        if resolved.path != path && self.excludes_path(&resolved.path) {
            return Ok(());
        }
        if flags.is_some_and(writable_open) {
            self.writable.insert(resolved.path);
            return Ok(());
        }
        if self.writable.contains(&resolved.path) && (self.mode.normalizes() || flags.is_none()) {
            return Ok(());
        }
        let stat = if self.mode.normalizes()
            && let Operation::Metadata { result, .. } = operation
        {
            Some(result)
        } else {
            None
        };
        // If a successful stat already supplies the type of the pinned
        // object, do not issue another stat merely to classify the input.
        let buffer = if resolved.descriptor.is_some() {
            stat.map(|result| result.read(pid)).transpose()?
        } else {
            None
        };
        let kind = if let Some(kind) = buffer.as_ref().and_then(StatBuffer::kind) {
            kind
        } else {
            let Some(metadata) = surviving_metadata(&path, resolved.metadata())? else {
                return Ok(());
            };
            ObservedKind::from_metadata(&metadata)
        };
        if self.mode.observes() {
            self.record(path, resolved.path, flags.is_some(), kind);
        }
        if let Some(buffer) = buffer {
            buffer.normalize(pid)?;
        } else if let Some(result) = stat {
            result.read(pid)?.normalize(pid)?;
        }
        Ok(())
    }
}

fn start_trace(
    root: Pid,
    observations: &mut Observations<'_>,
    tracees: &mut Tracees<'_>,
) -> Result<()> {
    let initial = next_wait()?;
    if let WaitStatus::Exited(pid, _) | WaitStatus::Signaled(pid, _, _) = initial {
        tracees.remove(pid);
    }
    ensure!(
        initial == WaitStatus::Stopped(root, Signal::SIGTRAP),
        "missing discovery initial exec stop"
    );
    tracees.insert(root)?;
    ensure!(
        !tracees.awaiting_exit.contains(&root),
        "discovery root exited before registration"
    );
    ptrace::setoptions(
        root,
        ptrace::Options::PTRACE_O_EXITKILL
            | ptrace::Options::PTRACE_O_TRACESECCOMP
            | ptrace::Options::PTRACE_O_TRACESYSGOOD
            | ptrace::Options::PTRACE_O_TRACECLONE
            | ptrace::Options::PTRACE_O_TRACEFORK
            | ptrace::Options::PTRACE_O_TRACEVFORK
            | ptrace::Options::PTRACE_O_TRACEEXEC,
    )?;
    if let Some(witness) = &mut observations.paths.probe_witness {
        witness.verify_launch(
            &PathBuf::from(format!("/proc/{root}/exe")),
            &PathBuf::from(format!("/proc/{root}/cwd")),
        );
    }
    if observations.mode == DiscoveryMode::NormalizeAndWitness {
        // Unlike the explicitly captured stdin and diagnostic streams, an
        // inherited open description may contain bytes or offsets unrelated
        // to any observed pathname. Do not retain such a query. Preserve
        // the ordinary compiler execution and do not close caller FDs.
        let stdio_only = fs::read_dir(format!("/proc/{root}/fd")).is_ok_and(|mut descriptors| {
            descriptors.all(|entry| {
                entry.is_ok_and(|entry| {
                    entry
                        .file_name()
                        .to_str()
                        .and_then(|name| name.parse::<u32>().ok())
                        .is_some_and(|fd| fd <= 2)
                })
            })
        });
        if !stdio_only {
            observations.invalidate_witness();
        }
    }
    if observations.mode == DiscoveryMode::GuardedSelectExecutable {
        observations
            .initial_launcher
            .as_ref()
            .context("missing initial launcher identity")?
            .verify(root)?;
        let state = launcher::ProcessState::capture(root)?;
        ensure!(
            state.inherited_stdio_only(),
            "launcher inherited non-stdio descriptors"
        );
        observations.launcher_state = Some(state);
        #[cfg(feature = "mapping")]
        log::debug!("Guarded launcher initial state captured for {root}");
    }
    if observations.resume_mode().observes() {
        observations.executed(root, None)?;
    }
    tracees.resume_mode(root, None, observations.resume_mode())?;
    if !tracees.awaiting_exit.is_empty() {
        observations.invalidate_witness();
    }
    Ok(())
}

fn tracee_exited(
    pid: Pid,
    observations: &mut Observations<'_>,
    tracees: &mut Tracees<'_>,
) -> Result<()> {
    #[cfg(feature = "mapping")]
    if let Some(receipt) = &observations.runtime {
        receipt.source_task_ended(pid)?;
    }
    #[cfg(feature = "mapping")]
    if observations.runtime.is_some()
        && let Some(pending) = tracees.pending.remove(&pid)
    {
        observations.interrupted(pending);
    }
    if observations.mode == DiscoveryMode::NormalizeAndWitness {
        if let Some(pending) = tracees.pending.remove(&pid) {
            observations.interrupted(pending);
        }
        if observations.output_pending.remove(&pid).is_some() {
            observations.invalidate_witness();
        }
        observations
            .output_descriptors
            .retain(|(owner, _), _| *owner != pid);
    }
    tracees.remove(pid);
    Ok(())
}

fn tracee_forked(
    pid: Pid,
    observations: &mut Observations<'_>,
    tracees: &mut Tracees<'_>,
) -> Result<()> {
    observations.descriptor_origins.disable();
    // Auto-attached children report their own SIGSTOP (or terminal wait).
    // The parent event may arrive after the child has already been reaped;
    // its reported numeric PID is not evidence of live ptrace ownership.
    tracees.resume_mode(pid, None, observations.resume_mode())?;
    Ok(())
}

fn tracee_stopped(
    pid: Pid,
    signal: Signal,
    observations: &mut Observations<'_>,
    tracees: &mut Tracees<'_>,
) -> Result<()> {
    let newborn = tracees.insert(pid)?;
    if newborn {
        // Child wait delivery need not follow its parent's fork notification.
        observations.descriptor_origins.disable();
    }
    if tracees.awaiting_exit.contains(&pid) {
        return Ok(());
    }
    if observations.mode == DiscoveryMode::GuardedSelectExecutable {
        ensure!(
            tracees.live.len() <= 256,
            "guarded launcher process limit exceeded"
        );
        ensure!(
            (newborn && signal == Signal::SIGSTOP)
                || (signal == Signal::SIGCHLD && ptrace::getsiginfo(pid)?.si_code > 0),
            "guarded launcher received signal {signal}"
        );
    }
    let deliver = if newborn && signal == Signal::SIGSTOP {
        None
    } else {
        Some(signal)
    };
    if tracees.pending.contains_key(&pid) {
        tracees.resume(pid, deliver, true)
    } else {
        tracees.resume_mode(pid, deliver, observations.resume_mode())
    }
}

fn trace(
    root: Pid,
    observations: &mut Observations<'_>,
    tracees: &mut Tracees<'_>,
) -> Result<std::process::ExitStatus> {
    start_trace(root, observations, tracees)?;
    let mut root_status = None;
    loop {
        tracees.monitor.check()?;
        let status = match next_wait() {
            Ok(status) => status,
            Err(Errno::ECHILD) => break,
            Err(error) => return Err(error).context("wait for discovery tracees"),
        };
        tracees.validate_wait(status)?;
        match status {
            WaitStatus::Exited(pid, code) => {
                tracee_exited(pid, observations, tracees)?;
                if pid == root {
                    root_status = Some(std::process::ExitStatus::from_raw(code << 8));
                }
            }
            WaitStatus::Signaled(pid, signal, core) => {
                tracee_exited(pid, observations, tracees)?;
                if pid == root {
                    root_status = Some(std::process::ExitStatus::from_raw(
                        signal as i32 | if core { 128 } else { 0 },
                    ));
                }
            }
            WaitStatus::PtraceEvent(
                pid,
                _,
                libc::PTRACE_EVENT_CLONE | libc::PTRACE_EVENT_FORK | libc::PTRACE_EVENT_VFORK,
            ) => {
                tracee_forked(pid, observations, tracees)?;
            }
            WaitStatus::PtraceEvent(pid, _, libc::PTRACE_EVENT_EXEC) => {
                observations.descriptor_origins.opened.clear();
                tracees.executed(root, pid, observations)?;
                if observations.paths.exec_boundary.is_some() {
                    let terminated = tracees.terminate(Some(root))?;
                    let status = root_status
                        .or(terminated)
                        .context("missing terminated launcher exit")?;
                    tracees.completed = true;
                    return Ok(status);
                }
            }
            WaitStatus::PtraceEvent(pid, _, libc::PTRACE_EVENT_SECCOMP) => {
                tracees.enter_syscall(pid, observations)?;
            }
            WaitStatus::PtraceSyscall(pid) => {
                if observations.mode == DiscoveryMode::GuardedSelectExecutable {
                    tracees.guarded_syscall(pid, observations)?;
                } else if observations.mode.witnesses() {
                    tracees.witness_syscall(pid, observations)?;
                } else {
                    tracees.leave_syscall(pid, observations)?;
                }
            }
            WaitStatus::Stopped(pid, signal) => {
                tracee_stopped(pid, signal, observations, tracees)?;
            }
            status => anyhow::bail!("unexpected discovery wait status: {status:?}"),
        }
        if !tracees.awaiting_exit.is_empty() {
            observations.invalidate_witness();
        }
        #[cfg(feature = "mapping")]
        if let Some(receipt) = &observations.runtime {
            tracees.drain_runtime_queue(receipt)?;
        }
    }
    tracees.monitor.check()?;
    let status = root_status.context("missing discovery process exit")?;
    // ECHILD proves that all tracer-owned children have been reaped. A
    // lost nonleader-exec event may leave a formerly valid numeric TID
    // in the map; it is no longer a live process or cancellation target.
    for pid in std::mem::take(&mut tracees.live) {
        tracee_exited(pid, observations, tracees)?;
    }
    tracees.completed = true;
    Ok(status)
}

/// Run a source-level query, optionally with canonical snapshot metadata.
///
/// The child inherits a filtered trace policy, not a second mount or a privileged view.
/// Explicit output paths and private scratch retain physical metadata.
///
/// # Errors
/// Returns an error if the process, tracing policy, memory transfer or
/// subprocess collection fails.
pub fn query(
    command: Command,
    private: &Path,
    excluded: &BTreeSet<PathBuf>,
    stdin: Option<&[u8]>,
    mode: DiscoveryMode,
    control: &QueryControl<'_>,
) -> Result<(Output, DiscoveryPaths)> {
    control.check()?;
    std::thread::scope(|scope| {
        std::thread::Builder::new()
            .name("compiler-discovery".into())
            .spawn_scoped(scope, move || {
                query_on_tracer(command, private, excluded, stdin, mode, control, None)
            })?
            .join()
            .map_err(|_| anyhow::anyhow!("compiler discovery tracer panicked"))?
    })
}

/// Trace a projected sandbox after its launcher installs the metadata filter.
#[cfg(feature = "mapping")]
pub(crate) fn projected_query(
    command: Command,
    private: &Path,
    metadata: &ProjectedMetadata,
    control: &QueryControl<'_>,
) -> Result<Output> {
    control.check()?;
    std::thread::scope(|scope| {
        std::thread::Builder::new()
            .name("projected-discovery".into())
            .spawn_scoped(scope, move || {
                query_on_tracer(
                    command,
                    private,
                    &BTreeSet::new(),
                    None,
                    DiscoveryMode::NormalizeOnly,
                    control,
                    Some(metadata),
                )
                .map(|(output, _)| output)
            })?
            .join()
            .map_err(|_| anyhow::anyhow!("projected discovery tracer panicked"))?
    })
}

#[cfg(feature = "mapping")]
pub(crate) fn projected_filter() -> Result<fs::File> {
    use std::io::{Seek as _, Write as _};
    let mut file = tempfile::tempfile()?;
    for rule in filter(DiscoveryMode::NormalizeOnly, false)? {
        file.write_all(&rule.code.to_ne_bytes())?;
        file.write_all(&[rule.jt, rule.jf])?;
        file.write_all(&rule.k.to_ne_bytes())?;
    }
    file.rewind()?;
    Ok(file)
}

/// Close inherited non-stdio descriptors at exec for declared queries.
///
/// A declared source query receives only explicit stdin and captured
/// diagnostic streams, like the managed worker action. Mark descriptors
/// close-on-exec without closing the spawn error pipe or changing the
/// parent’s descriptor flags.
pub fn close_inherited_on_exec(command: &mut Command) {
    // SAFETY: close_range with CLOEXEC only marks descriptor flags in
    // the forked child, and requires no allocations or userspace pointers.
    unsafe {
        command.pre_exec(|| {
            if libc::syscall(
                libc::SYS_close_range,
                3_u32,
                u32::MAX,
                libc::CLOSE_RANGE_CLOEXEC,
            ) < 0
            {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
}

fn configure_tracer(
    command: &mut Command,
    mode: DiscoveryMode,
) -> Result<Option<std::os::unix::net::UnixDatagram>> {
    let (receiver, sender) = if mode == DiscoveryMode::GuardedSelectExecutable {
        let (receiver, sender) = std::os::unix::net::UnixDatagram::pair()?;
        (Some(receiver), Some(sender))
    } else {
        (None, None)
    };
    if sender.is_some() {
        close_inherited_on_exec(command);
    }
    let rules = filter(mode, false)?;
    let count = u16::try_from(rules.len())?;
    // SAFETY: the pre-exec closure only invokes kernel syscalls; the filter
    // storage is inherited by fork and remains live through installation.
    unsafe {
        command.pre_exec(move || {
            let program = libc::sock_fprog {
                len: count,
                filter: rules.as_ptr().cast_mut(),
            };
            ptrace::traceme().map_err(io::Error::from)?;
            if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
                return Err(io::Error::last_os_error());
            }
            if let Some(sender) = &sender {
                launcher::install_listener(&program, sender)?;
            } else if libc::prctl(
                libc::PR_SET_SECCOMP,
                libc::SECCOMP_MODE_FILTER,
                &raw const program,
            ) != 0
            {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
    Ok(receiver)
}

fn capture_query_output(
    stdout: ChildStdout,
    stderr: ChildStderr,
    monitor: &QueryMonitor,
    control: &QueryControl<'_>,
) -> Result<(Vec<u8>, Vec<u8>)> {
    // A panic or error in the reader must also wake the blocked tracer.
    struct StopOnDrop<'a>(&'a QueryMonitor, bool);
    impl Drop for StopOnDrop<'_> {
        fn drop(&mut self) {
            if self.1 {
                self.0.stop();
            }
        }
    }
    let mut stop = StopOnDrop(monitor, true);
    let result = drain_output(
        stdout,
        stderr,
        &monitor.complete,
        || {
            Ok(if monitor.finished.load(Ordering::Acquire) {
                if monitor.failed.load(Ordering::Relaxed) {
                    CaptureState::Failed
                } else {
                    CaptureState::Complete
                }
            } else {
                CaptureState::Running
            })
        },
        control,
    );
    stop.1 = result.is_err();
    result
}

fn query_observations<'a>(
    command: &Command,
    private: &'a Path,
    excluded: &BTreeSet<PathBuf>,
    mode: DiscoveryMode,
) -> Result<Observations<'a>> {
    let probe_witness = mode.witnesses().then(|| {
        let mut witness = ProbeWitness::default();
        if let Some(cwd) = command.get_current_dir() {
            witness.bind_launch(Path::new(command.get_program()), cwd);
            if mode == DiscoveryMode::NormalizeAndWitness {
                witness.observe_cwd();
            }
        } else {
            witness.invalidate();
        }
        witness
    });
    let initial_launcher = if mode == DiscoveryMode::GuardedSelectExecutable {
        Some(launcher::InitialLauncher::capture(command)?)
    } else {
        None
    };
    let excluded = excluded
        .iter()
        .map(|path| path.canonicalize().unwrap_or_else(|_| path.clone()))
        .collect();
    Ok(Observations {
        projected_metadata: None,
        #[cfg(feature = "mapping")]
        runtime: None,
        private,
        excluded,
        writable: BTreeSet::new(),
        physical_metadata: BTreeMap::new(),
        descriptor_origins: DescriptorOrigins::default(),
        output_descriptors: BTreeMap::new(),
        output_pending: BTreeMap::new(),
        paths: DiscoveryPaths {
            probe_witness,
            ..DiscoveryPaths::default()
        },
        incomplete: None,
        mode,
        launcher_state: None,
        initial_launcher,
    })
}

fn query_on_tracer(
    mut command: Command,
    private: &Path,
    excluded: &BTreeSet<PathBuf>,
    stdin: Option<&[u8]>,
    mode: DiscoveryMode,
    control: &QueryControl<'_>,
    projected_metadata: Option<&ProjectedMetadata>,
) -> Result<(Output, DiscoveryPaths)> {
    control.check()?;
    let monitor = QueryMonitor::new()?;
    crate::process_capture::prepare_stdin(&mut command, stdin, Some(private), mode.normalizes())?;
    let private = private.canonicalize()?;
    let mut observations = query_observations(&command, &private, excluded, mode)?;
    observations.projected_metadata = projected_metadata;
    #[cfg(feature = "mapping")]
    if mode.selects() {
        log::debug!(
            "Executable selection: launching {}",
            command.get_program().to_string_lossy()
        );
    }
    control.check()?;
    command.stdout(Stdio::piped()).stderr(Stdio::piped());
    let (mut child, listener_transport) = crate::process_spawn::launch(|guard| -> Result<_> {
        guard.prepare(&mut command);
        let listener = if projected_metadata.is_some() {
            // SAFETY: only ptrace setup occurs before exec. Bubblewrap
            // installs both sandbox and observation filters inside the namespace.
            unsafe {
                command.pre_exec(|| ptrace::traceme().map_err(io::Error::from));
            }
            None
        } else {
            configure_tracer(&mut command, mode)?
        };
        Ok((command.spawn()?, listener))
    })?;
    let root = Pid::from_raw(i32::try_from(child.id())?);
    #[cfg(feature = "mapping")]
    if mode.selects() {
        log::debug!("Executable selection: spawned {root}");
    }
    let mut tracees = Tracees::new(&monitor);
    let listener = listener_transport
        .as_ref()
        .map(launcher::receive_listener)
        .transpose()?;
    #[cfg(feature = "mapping")]
    if mode.selects() {
        log::debug!("Executable selection: tracer transport ready for {root}");
    }
    drop(child.stdin.take());
    let stdout = child.stdout.take().context("missing discovery stdout")?;
    let stderr = child.stderr.take().context("missing discovery stderr")?;
    let output = std::thread::scope(|scope| -> Result<Output> {
        let broker = listener
            .map(|listener| {
                let monitor = &monitor;
                std::thread::Builder::new()
                    .name("launcher-read-open".into())
                    .spawn_scoped(scope, move || {
                        let result = launcher::broker(&listener, monitor);
                        if result.is_err() {
                            monitor.stop();
                        }
                        result
                    })
            })
            .transpose()?;
        let reader = std::thread::Builder::new()
            .name("discovery-output".into())
            .spawn_scoped(scope, || {
                capture_query_output(stdout, stderr, &monitor, control)
            })
            .inspect_err(|_| monitor.stop())?;
        let status = trace(root, &mut observations, &mut tracees);
        #[cfg(feature = "mapping")]
        if mode.selects() {
            log::debug!("Executable selection: trace completed for {root}: {status:?}");
        }
        drop(tracees);
        if let Some(broker) = broker {
            broker
                .join()
                .map_err(|_| anyhow::anyhow!("launcher read-open broker panicked"))??;
        }
        let (stdout, stderr) = reader
            .join()
            .map_err(|_| anyhow::anyhow!("discovery output reader panicked"))??;
        Ok(Output {
            status: status?,
            stdout,
            stderr,
        })
    })?;
    let paths = observations.finalize(output.status, control)?;
    Ok((output, paths))
}

#[cfg(test)]
fn test_query(
    command: Command,
    private: &Path,
    excluded: &BTreeSet<PathBuf>,
    stdin: Option<&[u8]>,
    mode: DiscoveryMode,
) -> Result<(Output, DiscoveryPaths)> {
    query(
        command,
        private,
        excluded,
        stdin,
        mode,
        &QueryControl {
            deadline: Instant::now() + Duration::from_secs(60),
            output_limit: 1 << 30,
            cancelled: &|| false,
        },
    )
}

#[test]
#[ignore = "requires Linux ptrace and seccomp support"]
fn capture_only_preserves_eof_output_and_status_without_observations() -> Result<()> {
    let private = tempfile::tempdir()?;
    let mut command = Command::new("/bin/sh");
    command.current_dir(private.path()).args([
        "-c",
        "read unexpected && exit 99; printf stdout; printf stderr >&2; exit 17",
    ]);
    let (output, observed) = test_query(
        command,
        private.path(),
        &BTreeSet::new(),
        None,
        DiscoveryMode::CaptureOnly,
    )?;
    assert_eq!(output.status.code(), Some(17));
    assert_eq!(output.stdout, b"stdout");
    assert_eq!(output.stderr, b"stderr");
    assert!(observed.files.is_empty());
    assert!(observed.opened_files.is_empty());
    assert!(observed.directories.is_empty());
    assert!(observed.executed_files.is_empty());
    assert!(observed.interpreter_files.is_empty());
    assert!(observed.exec_boundary.is_none());
    Ok(())
}

#[test]
#[ignore = "requires Linux ptrace and seccomp support"]
fn cancelled_discovery_does_not_launch_a_process() -> Result<()> {
    for mode in [DiscoveryMode::Observe, DiscoveryMode::CaptureOnly] {
        let directory = tempfile::tempdir()?;
        let mut command = Command::new("/bin/sh");
        command
            .current_dir(directory.path())
            .args(["-c", "touch launched"]);
        let result = query(
            command,
            directory.path(),
            &BTreeSet::new(),
            None,
            mode,
            &QueryControl {
                deadline: Instant::now() + Duration::from_secs(5),
                output_limit: 1024,
                cancelled: &|| true,
            },
        );
        let error = result.err().context("cancelled query succeeded")?;
        assert!(error.to_string().contains("cancelled"), "{error:#}");
        assert!(!directory.path().join("launched").exists());
    }
    Ok(())
}

#[test]
#[ignore = "requires Linux ptrace, seccomp and pidfd support"]
fn cancellation_stops_detached_descendants_after_pipes_close() -> Result<()> {
    for mode in [DiscoveryMode::Observe, DiscoveryMode::CaptureOnly] {
        let directory = tempfile::tempdir()?;
        let marker = directory.path().join("child.pid");
        let start = Instant::now();
        let mut command = Command::new("/bin/sh");
        command.current_dir(directory.path()).args([
        "-c",
        "exec >/dev/null 2>&1; /usr/bin/setsid /bin/sh -c 'echo $$ > child.pid; exec /usr/bin/sleep 60' & wait",
    ]);
        // Cancel only after the actual descendant has started. Its session is
        // independent of the compiler's process group and both pipes are closed.
        let result = query(
            command,
            directory.path(),
            &BTreeSet::new(),
            None,
            mode,
            &QueryControl {
                deadline: start + Duration::from_secs(5),
                output_limit: 1024,
                cancelled: &|| {
                    fs::read_to_string(&marker).is_ok_and(|text| text.trim().parse::<i32>().is_ok())
                },
            },
        );
        let error = result
            .err()
            .context("cancelled descendant query succeeded")?;
        assert!(error.to_string().contains("cancelled"), "{error:#}");
        let pid: i32 = fs::read_to_string(marker)?.trim().parse()?;
        let status = fs::read_to_string(format!("/proc/{pid}/stat"));
        // A descendant reparented to init may briefly remain a zombie, but it
        // cannot still be running or stopped under the tracer's ownership.
        assert!(
            status.is_err()
                || status
                    .as_ref()
                    .is_ok_and(
                        |text| text.rsplit_once(") ").is_some_and(|(_, fields)| fields
                            .starts_with("Z ")
                            || fields.starts_with("X "))
                    ),
            "{status:?}"
        );
        assert!(start.elapsed() < Duration::from_secs(5));
    }
    Ok(())
}

#[test]
#[ignore = "requires Linux ptrace, seccomp and pidfd support"]
fn discovery_deadline_and_combined_capture_budget() -> Result<()> {
    for mode in [DiscoveryMode::Observe, DiscoveryMode::CaptureOnly] {
        let directory = tempfile::tempdir()?;
        let mut command = Command::new("/bin/sh");
        command
            .current_dir(directory.path())
            .args(["-c", "exec >/dev/null 2>&1; exec /usr/bin/sleep 60"]);
        let start = Instant::now();
        let result = query(
            command,
            directory.path(),
            &BTreeSet::new(),
            None,
            mode,
            &QueryControl {
                deadline: start + Duration::from_millis(200),
                output_limit: 1024,
                cancelled: &|| false,
            },
        );
        let error = result.err().context("timed out query succeeded")?;
        assert!(error.to_string().contains("timed out"), "{error:#}");
        assert!(start.elapsed() < Duration::from_secs(5));

        let mut command = Command::new("/bin/sh");
        command.current_dir(directory.path()).args([
            "-c",
            "printf 12345 >&2; exec 2>&-; printf 67890; exec /usr/bin/sleep 60",
        ]);
        let start = Instant::now();
        let result = query(
            command,
            directory.path(),
            &BTreeSet::new(),
            None,
            mode,
            &QueryControl {
                deadline: start + Duration::from_secs(5),
                output_limit: 9,
                cancelled: &|| false,
            },
        );
        let error = result.err().context("over-budget query succeeded")?;
        assert!(error.to_string().contains("output exceeded"), "{error:#}");
        assert!(start.elapsed() < Duration::from_secs(5));
    }
    Ok(())
}

#[test]
fn pinned_path_resolution_preserves_aliases_types_and_fallbacks() -> Result<()> {
    use std::{ffi::OsStr, os::unix::fs::symlink};

    // The production ZFS dataset can enforce UTF-8 filenames. Use a
    // Linux tmpfs for the byte-preserving path oracle.
    let temp = tempfile::tempdir_in("/dev/shm")?;
    let root = temp.path().canonicalize()?;
    fs::create_dir(root.join("directory"))?;
    let file = root.join(OsStr::from_bytes(b"non-utf8-\xff"));
    let suffix = root.join("name (deleted)");
    for path in [&file, &suffix] {
        fs::write(path, b"input")?;
    }
    symlink("directory", root.join("dir-alias"))?;
    symlink(&file, root.join("file-alias"))?;
    symlink("missing", root.join("dangling"))?;
    for path in [
        root.join("dir-alias"),
        root.join("dir-alias/../file-alias"),
        file,
        suffix,
    ] {
        let resolved = ResolvedPath::new(&path);
        assert_eq!(resolved.path, path.canonicalize()?);
        assert_eq!(
            resolved.metadata()?.file_type(),
            fs::metadata(path)?.file_type()
        );
    }
    let dangling = root.join("dangling");
    let resolved = ResolvedPath::new(&dangling);
    assert_eq!(resolved.path, dangling);
    assert!(resolved.metadata().is_err());
    Ok(())
}

#[test]
#[ignore = "requires Linux ptrace and seccomp support"]
fn stat_observations_classify_resolved_symlink_targets() -> Result<()> {
    use std::{
        os::unix::fs::symlink,
        time::{Duration, UNIX_EPOCH},
    };
    let temp = tempfile::tempdir()?;
    let root = temp.path().canonicalize()?;
    let private = root.join("private");
    let source = root.join("source");
    let dir = root.join("directory");
    let file_alias = root.join("file-alias");
    let dir_alias = root.join("dir-alias");
    fs::create_dir(&private)?;
    fs::create_dir(&dir)?;
    fs::write(&source, b"input")?;
    fs::File::open(&source)?
        .set_times(fs::FileTimes::new().set_modified(UNIX_EPOCH + Duration::from_secs(456)))?;
    symlink(&source, &file_alias)?;
    symlink(&dir, &dir_alias)?;
    for follow in [false, true] {
        let mut command = Command::new("/usr/bin/stat");
        command.current_dir(&root);
        if follow {
            command.arg("-L");
        }
        command.args(["-c", "%Y", "file-alias", "dir-alias"]);
        let (output, paths) = test_query(
            command,
            &private,
            &BTreeSet::new(),
            None,
            DiscoveryMode::NormalizeAndObserve,
        )?;
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(
            String::from_utf8(output.stdout)?,
            format!(
                "{}\n{}\n",
                TreeTimestamp::COMPILER.seconds,
                TreeTimestamp::COMPILER.seconds
            )
        );
        assert!(paths.files.contains(&file_alias));
        assert!(paths.directories.contains(&dir_alias));
    }
    Ok(())
}

#[test]
#[ignore = "requires Linux ptrace and seccomp support"]
fn discovery_drains_both_pipes_and_preserves_exit_status() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let private = temp.path();
    // Alternate writes substantially larger than a pipe, then close one
    // stream and continue writing to the other. Preserve arbitrary bytes,
    // the two stream identities, and the original nonzero child status.
    for close in ["1", "2"] {
        let mut command = Command::new("/bin/sh");
        command.args(["-c", &format!(
            "for i in 1 2 3; do head -c 131072 /dev/zero; head -c 131072 /dev/zero | tr '\\000' E >&2; done; exec {close}>&-; {} ; exit 17",
            if close == "1" { "printf tail >&2" } else { "printf tail" },
        )]);
        let (output, _) = test_query(
            command,
            private,
            &BTreeSet::new(),
            None,
            DiscoveryMode::NormalizeOnly,
        )?;
        assert_eq!(output.status.code(), Some(17));
        let mut stdout = vec![0; 3 * 131_072];
        let mut stderr = vec![b'E'; 3 * 131_072];
        if close == "1" {
            stderr.extend_from_slice(b"tail");
        } else {
            stdout.extend_from_slice(b"tail");
        }
        assert_eq!(output.stdout, stdout);
        assert_eq!(output.stderr, stderr);
    }
    Ok(())
}

#[test]
fn syscall_descriptor_decoding_accepts_either_register_extension() -> Result<()> {
    let syscall = u64::try_from(libc::SYS_openat)?;
    let fd = u32::from_ne_bytes(libc::AT_FDCWD.to_ne_bytes());
    for register in [
        u64::from(fd),
        u64::from_ne_bytes(i64::from(libc::AT_FDCWD).to_ne_bytes()),
    ] {
        let operation =
            Operation::decode(syscall, [register, 0x1234, 0, 0, 0, 0]).context("decode openat")?;
        assert!(matches!(
            operation.path(),
            PathArgument::Name {
                dir: libc::AT_FDCWD,
                address: 0x1234
            }
        ));
    }
    assert!(Operation::decode(u64::MAX, [0; 6]).is_none());
    Ok(())
}

#[test]
fn normalization_preserves_unrelated_native_stat_fields() {
    // Fill the native structure with distinct bytes, then change only
    // declared normalized fields. Check all remaining bytes verbatim.
    let mut raw = [0x5a; size_of::<libc::stat>()];
    put(
        &mut raw,
        offset_of!(libc::stat, st_mode),
        (libc::S_IFREG | 0o600).to_ne_bytes(),
    );
    let original = raw;
    normalize_stat(&mut raw);
    assert_eq!(
        u32::from_ne_bytes(get(&raw, offset_of!(libc::stat, st_mode))),
        libc::S_IFREG | 0o644
    );
    assert_eq!(
        i64::from_ne_bytes(get(&raw, offset_of!(libc::stat, st_mtime))),
        TreeTimestamp::COMPILER.seconds
    );
    let normalized = raw;
    normalize_stat(&mut raw);
    assert_eq!(normalized, raw);
    for (offset, length) in [
        (offset_of!(libc::stat, st_mode), 4),
        (offset_of!(libc::stat, st_atime), 8),
        (offset_of!(libc::stat, st_mtime), 8),
        (offset_of!(libc::stat, st_atime_nsec), 8),
        (offset_of!(libc::stat, st_mtime_nsec), 8),
    ] {
        raw[offset..offset + length].copy_from_slice(&original[offset..offset + length]);
    }
    assert_eq!(raw, original);
}

#[cfg(feature = "mapping")]
#[test]
fn logical_metadata_agrees_across_stat_abis() -> Result<()> {
    for (directory, physical, expected_size, expected_blocks) in [
        (false, 0_i64, 0_u64, 0_u64),
        (false, 1, 1, 1),
        (false, 512, 512, 1),
        (false, 513, 513, 2),
        (true, 8192, 0, 0),
    ] {
        let mut stat = [0x5a; size_of::<libc::stat>()];
        let mut statx = [0x5a; size_of::<libc::statx>()];
        put(
            &mut stat,
            offset_of!(libc::stat, st_size),
            physical.to_ne_bytes(),
        );
        put(
            &mut statx,
            offset_of!(libc::statx, stx_size),
            u64::try_from(physical)?.to_ne_bytes(),
        );
        normalize_logical_stat(&mut stat, directory)?;
        normalize_logical_statx(
            &mut statx,
            libc::STATX_BASIC_STATS | libc::STATX_BTIME,
            directory,
        );
        assert_eq!(
            i64::from_ne_bytes(get(&stat, offset_of!(libc::stat, st_size))),
            i64::try_from(expected_size)?
        );
        assert_eq!(
            u64::from_ne_bytes(get(&statx, offset_of!(libc::statx, stx_size))),
            expected_size
        );
        assert_eq!(
            i64::from_ne_bytes(get(&stat, offset_of!(libc::stat, st_blocks))),
            i64::try_from(expected_blocks)?
        );
        assert_eq!(
            u64::from_ne_bytes(get(&statx, offset_of!(libc::statx, stx_blocks))),
            expected_blocks
        );
        assert_eq!(
            i64::from_ne_bytes(get(&stat, offset_of!(libc::stat, st_blksize))),
            4096
        );
        assert_eq!(
            u32::from_ne_bytes(get(&statx, offset_of!(libc::statx, stx_blksize))),
            4096
        );
        assert_eq!(
            i64::from_ne_bytes(get(&stat, offset_of!(libc::stat, st_ctime))),
            TreeTimestamp::COMPILER.seconds
        );
        assert_eq!(
            i64::from_ne_bytes(get(&statx, offset_of!(libc::statx, stx_ctime))),
            TreeTimestamp::COMPILER.seconds
        );
        assert_eq!(
            u32::from_ne_bytes(get(&statx, offset_of!(libc::statx, stx_mask))),
            libc::STATX_BASIC_STATS
        );
    }
    Ok(())
}

#[cfg(feature = "mapping")]
#[test]
fn logical_statx_respects_missing_size_and_blocks() {
    let mut raw = [0x5a; size_of::<libc::statx>()];
    let size = offset_of!(libc::statx, stx_size);
    let blocks = offset_of!(libc::statx, stx_blocks);
    let original = raw;
    normalize_logical_statx(&mut raw, libc::STATX_BLOCKS, false);
    assert_eq!(get::<8>(&raw, size), get::<8>(&original, size));
    assert_eq!(get::<8>(&raw, blocks), get::<8>(&original, blocks));
    normalize_logical_statx(&mut raw, libc::STATX_BLOCKS, true);
    assert_eq!(get::<8>(&raw, size), get::<8>(&original, size));
    assert_eq!(u64::from_ne_bytes(get(&raw, blocks)), 0);
    raw = original;
    normalize_logical_statx(&mut raw, libc::STATX_SIZE, true);
    assert_eq!(u64::from_ne_bytes(get(&raw, size)), 0);
    assert_eq!(get::<8>(&raw, blocks), get::<8>(&original, blocks));
}

#[test]
fn normalization_respects_statx_requested_field_mask() -> Result<()> {
    let mut raw = [0x3c; size_of::<libc::statx>()];
    put(
        &mut raw,
        offset_of!(libc::statx, stx_mask),
        (libc::STATX_TYPE | libc::STATX_MTIME).to_ne_bytes(),
    );
    put(
        &mut raw,
        offset_of!(libc::statx, stx_mode),
        u16::try_from(libc::S_IFREG | 0o600)?.to_ne_bytes(),
    );
    let mut expected = raw;
    let base = offset_of!(libc::statx, stx_mtime);
    put(
        &mut expected,
        base + offset_of!(libc::statx_timestamp, tv_sec),
        TreeTimestamp::COMPILER.seconds.to_ne_bytes(),
    );
    put(
        &mut expected,
        base + offset_of!(libc::statx_timestamp, tv_nsec),
        TreeTimestamp::COMPILER.nanoseconds.to_ne_bytes(),
    );
    normalize_statx(&mut raw)?;
    assert_eq!(raw, expected);
    Ok(())
}

#[test]
#[ignore = "requires Linux ptrace and seccomp support"]
fn normalized_metadata_is_observed_by_gcc_and_child_processes() -> Result<()> {
    use std::{
        os::unix::fs::PermissionsExt,
        time::{Duration, UNIX_EPOCH},
    };
    let temp = tempfile::tempdir()?;
    let source = temp.path().join("source.c");
    let header = temp.path().join("header.h");
    let private = temp.path().join("private");
    fs::create_dir(&private)?;
    fs::write(
        &source,
        b"#include \"header.h\"\nconst char *stamp=__TIMESTAMP__;\n",
    )?;
    fs::write(&header, b"const char *header_stamp=__TIMESTAMP__;\n")?;
    let run = |mtime, mode| -> Result<_> {
        for path in [&source, &header] {
            fs::File::open(path)?.set_times(
                fs::FileTimes::new().set_modified(UNIX_EPOCH + Duration::from_secs(mtime)),
            )?;
            fs::set_permissions(path, fs::Permissions::from_mode(mode))?;
        }
        let mut command = Command::new("/usr/bin/gcc");
        command
            .current_dir(temp.path())
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("LC_ALL", "C")
            .env("TZ", "UTC")
            .env("SOURCE_DATE_EPOCH", "0")
            .args(["-E", "-P", "source.c"]);
        let (output, observed) = test_query(
            command,
            &private,
            &BTreeSet::new(),
            None,
            DiscoveryMode::NormalizeAndObserve,
        )?;
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(observed.files.contains(&source));
        assert!(observed.files.contains(&header));
        assert_eq!(
            fs::metadata(&source)?.modified()?,
            UNIX_EPOCH + Duration::from_secs(mtime)
        );
        assert_eq!(fs::metadata(&source)?.permissions().mode() & 0o777, mode);
        Ok(output.stdout)
    };
    let first = run(1_234_567_890, 0o600)?;
    assert_eq!(first, run(456, 0o644)?);
    let stamp = Command::new("/usr/bin/date")
        .env("LC_ALL", "C")
        .env("TZ", "UTC")
        .args([
            "-d",
            &format!("@{}", TreeTimestamp::COMPILER.seconds),
            "+%a %b %e %T %Y",
        ])
        .output()?;
    assert!(stamp.status.success());
    assert!(String::from_utf8(first)?.contains(String::from_utf8(stamp.stdout)?.trim()));
    let mut command = Command::new("/usr/bin/stat");
    command
        .current_dir(temp.path())
        .args(["-c", "%Y %a", "source.c"]);
    let (output, _) = test_query(
        command,
        &private,
        &BTreeSet::new(),
        None,
        DiscoveryMode::NormalizeAndObserve,
    )?;
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        String::from_utf8(output.stdout)?,
        format!("{} 644\n", TreeTimestamp::COMPILER.seconds)
    );
    let mut command = Command::new("/usr/bin/stat");
    command
        .current_dir(temp.path())
        .args(["-c", "%Y", "source.c"]);
    let (output, observed) = test_query(
        command,
        &private,
        &BTreeSet::from([source.clone()]),
        None,
        DiscoveryMode::NormalizeAndObserve,
    )?;
    assert_eq!(output.stdout, b"456\n");
    assert!(!observed.files.contains(&source));
    Ok(())
}

#[test]
#[ignore = "requires GCC, Clang and Linux ptrace"]
fn normalized_stdin_clock_uses_immutable_source_timestamp() -> Result<()> {
    let private = tempfile::tempdir()?;
    let stdin = b"__DATE__ __TIME__ __TIMESTAMP__\n";
    for (compiler, stamp) in [
        ("/usr/bin/gcc", "Mon Jul 24 01:21:28 2006"),
        ("/usr/bin/clang", "Thu Jan  1 00:00:00 1970"),
    ] {
        if !Path::new(compiler).is_file() {
            continue;
        }
        let mut command = Command::new(compiler);
        command
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("LC_ALL", "C")
            .env("TZ", "UTC")
            .env("SOURCE_DATE_EPOCH", "0")
            .args(["-E", "-P", "-Werror", "-x", "c", "-"]);
        let (output, _) = test_query(
            command,
            private.path(),
            &BTreeSet::new(),
            Some(stdin),
            DiscoveryMode::NormalizeAndObserve,
        )?;
        assert!(output.status.success(), "{output:?}");
        let result = String::from_utf8(output.stdout)?;
        assert!(result.contains("Jan  1 1970"), "{result}");
        assert!(result.contains("00:00:00"), "{result}");
        // Clang's ctime formatting uses a single blank before Jan's day
        // on some versions. Compare the actual fields instead of spacing.
        assert!(
            result
                .split_whitespace()
                .collect::<Vec<_>>()
                .join(" ")
                .contains(&stamp.split_whitespace().collect::<Vec<_>>().join(" ")),
            "{result}"
        );
    }
    Ok(())
}

#[test]
#[ignore = "requires Linux ptrace and seccomp support"]
fn normalization_only_preserves_writable_and_excluded_metadata() -> Result<()> {
    use std::{
        os::unix::fs::PermissionsExt,
        time::{Duration, UNIX_EPOCH},
    };
    let temp = tempfile::tempdir()?;
    let root = temp.path().canonicalize()?;
    let private = root.join("private");
    fs::create_dir(&private)?;
    for path in ["source", "writable", "excluded", "private/scratch"] {
        let path = root.join(path);
        fs::write(&path, b"input")?;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
        fs::File::open(&path)?
            .set_times(fs::FileTimes::new().set_modified(UNIX_EPOCH + Duration::from_secs(456)))?;
    }
    std::os::unix::fs::symlink("source", root.join("alias"))?;
    std::os::unix::fs::symlink("writable", root.join("write-alias"))?;
    let excluded = BTreeSet::from([root.join("excluded")]);
    let run = |mode| {
        let mut command = Command::new("/bin/sh");
        command.current_dir(&root).args([
            "-c",
            "test -r alias && readlink alias && exec 3<alias 4<>write-alias && exec /usr/bin/stat -Lc '%Y %a' source alias writable write-alias excluded private/scratch",
        ]);
        test_query(command, &private, &excluded, None, mode)
    };
    let (observed, paths) = run(DiscoveryMode::NormalizeAndObserve)?;
    let (combined, witnessed) = run(DiscoveryMode::NormalizeAndWitness)?;
    assert_eq!(combined.status, observed.status);
    assert_eq!(combined.stdout, observed.stdout);
    assert_eq!(combined.stderr, observed.stderr);
    assert_eq!(witnessed.files, paths.files);
    assert_eq!(witnessed.opened_files, paths.opened_files);
    assert_eq!(witnessed.directories, paths.directories);
    assert_eq!(witnessed.executed_files, paths.executed_files);
    assert_eq!(witnessed.interpreter_files, paths.interpreter_files);
    assert!(!witnessed.probe_witness.context("missing witness")?.viable());
    let (only, omitted) = run(DiscoveryMode::NormalizeOnly)?;
    assert!(
        observed.status.success(),
        "{}",
        String::from_utf8_lossy(&observed.stderr)
    );
    assert!(
        only.status.success(),
        "{}",
        String::from_utf8_lossy(&only.stderr)
    );
    assert_eq!(observed.stdout, only.stdout);
    let canonical = format!("{} 644", TreeTimestamp::COMPILER.seconds);
    assert_eq!(
        String::from_utf8(only.stdout)?,
        format!("source\n{canonical}\n{canonical}\n456 600\n456 600\n456 600\n456 600\n")
    );
    assert!(paths.files.contains(&root.join("source")));
    assert!(!paths.files.contains(&root.join("writable")));
    assert!(omitted.files.is_empty() && omitted.opened_files.is_empty());
    assert!(omitted.directories.is_empty() && omitted.executed_files.is_empty());
    assert!(omitted.interpreter_files.is_empty());
    Ok(())
}

#[test]
#[ignore = "requires Linux ptrace and seccomp support"]
fn excluded_syscalls_preserve_physical_metadata_and_resolved_aliases() -> Result<()> {
    use std::time::{Duration, UNIX_EPOCH};

    let temp = tempfile::tempdir()?;
    let root = temp.path().canonicalize()?;
    let private = root.join("private");
    let excluded = root.join("excluded");
    let source = root.join("source");
    let alias = root.join("excluded-alias");
    fs::create_dir(&private)?;
    fs::create_dir(&excluded)?;
    for path in [&source, &private.join("scratch"), &excluded.join("output")] {
        fs::write(path, b"input")?;
        fs::File::open(path)?
            .set_times(fs::FileTimes::new().set_modified(UNIX_EPOCH + Duration::from_secs(456)))?;
    }
    std::os::unix::fs::symlink(excluded.join("output"), &alias)?;
    std::os::unix::fs::symlink(&source, private.join("source-alias"))?;

    let mut command = Command::new("/usr/bin/stat");
    command.current_dir(&root).args([
        "-Lc",
        "%Y",
        "private/scratch",
        "excluded/output",
        "excluded-alias",
        "private/source-alias",
        "source",
    ]);
    let (output, observed) = test_query(
        command,
        &private,
        &BTreeSet::from([excluded.clone()]),
        None,
        DiscoveryMode::NormalizeAndObserve,
    )?;
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        String::from_utf8(output.stdout)?,
        format!("456\n456\n456\n456\n{}\n", TreeTimestamp::COMPILER.seconds)
    );
    assert!(observed.files.contains(&source));
    assert!(
        observed.files.iter().all(|path| !path.starts_with(&private)
            && !path.starts_with(&excluded)
            && path != &alias)
    );
    Ok(())
}

#[test]
#[ignore = "requires Linux ptrace and seccomp support"]
fn physical_discovery_distinguishes_removed_paths_from_lookup_errors() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let root = temp.path().canonicalize()?;
    let private = root.join("private");
    fs::create_dir(&private)?;
    let input = root.join("input");
    let alias = root.join("alias");
    fs::write(&input, b"input")?;
    for replacement in ["", "; ln -s alias alias"] {
        std::os::unix::fs::symlink("input", &alias)?;
        let mut command = Command::new("/bin/sh");
        command.current_dir(&root).args([
            "-ec",
            &format!("cat alias; cat input; rm alias{replacement}"),
        ]);
        let result = test_query(
            command,
            &private,
            &BTreeSet::new(),
            None,
            DiscoveryMode::Observe,
        );
        if replacement.is_empty() {
            let (output, observed) = result?;
            assert!(output.status.success());
            assert!(observed.files.contains(&input));
            assert!(!observed.files.contains(&alias));
        } else {
            let error = result
                .err()
                .context("symlink loop silently discarded an observed dependency")?;
            assert_eq!(
                error
                    .downcast_ref::<io::Error>()
                    .and_then(io::Error::raw_os_error),
                Some(libc::ELOOP)
            );
            assert!(format!("{error:#}").contains(&alias.display().to_string()));
        }
    }
    Ok(())
}

#[test]
#[ignore = "requires Linux ptrace and seccomp support"]
fn successful_exec_observations_retain_aliases_and_actual_images() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let root = temp.path().canonicalize()?;
    let private = root.join("private");
    let nested = root.join("nested");
    fs::create_dir(&private)?;
    fs::create_dir(&nested)?;
    let alias = nested.join("tool");
    std::os::unix::fs::symlink("/usr/bin/true", &alias)?;
    let mut command = Command::new("/bin/sh");
    command
        .current_dir(&root)
        .args(["-c", "cd nested; ./tool; exec ./tool"]);
    let (output, observed) = test_query(
        command,
        &private,
        &BTreeSet::new(),
        None,
        DiscoveryMode::Observe,
    )?;
    assert!(output.status.success());
    assert!(observed.executed_files.contains(&alias), "{observed:?}");
    assert!(observed.executed_files.contains(&alias.canonicalize()?));
    assert!(observed.executed_files.contains(Path::new("/bin/sh")));
    assert!(
        observed
            .executed_files
            .contains(&Path::new("/bin/sh").canonicalize()?)
    );
    Ok(())
}

#[test]
#[ignore = "requires Linux ptrace and seccomp support"]
fn successful_exec_retains_intermediate_shebang_aliases() -> Result<()> {
    use std::os::unix::fs::{PermissionsExt, symlink};
    let temp = tempfile::tempdir()?;
    let root = temp.path().canonicalize()?;
    let private = root.join("private");
    fs::create_dir(&private)?;
    let inner = root.join("inner");
    let alias = root.join("interpreter-alias");
    let outer = root.join("outer");
    fs::write(&inner, b"#!/bin/sh\nexit 0\n")?;
    fs::set_permissions(&inner, fs::Permissions::from_mode(0o755))?;
    symlink(&inner, &alias)?;
    fs::write(&outer, format!("#!{}\n", alias.display()))?;
    fs::set_permissions(&outer, fs::Permissions::from_mode(0o755))?;
    let (output, observed) = test_query(
        Command::new(&outer),
        &private,
        &BTreeSet::new(),
        None,
        DiscoveryMode::Observe,
    )?;
    assert!(output.status.success());
    for path in [outer.as_path(), alias.as_path(), Path::new("/bin/sh")] {
        assert!(observed.executed_files.contains(path), "{observed:?}");
    }
    assert!(
        observed
            .executed_files
            .contains(&Path::new("/bin/sh").canonicalize()?)
    );
    assert!(!observed.interpreter_files.is_empty(), "{observed:?}");
    assert!(observed.interpreter_files.iter().all(|path| path.is_file()));
    Ok(())
}

#[test]
#[ignore = "requires Linux ptrace and seccomp support"]
fn selected_exec_captures_installed_arguments_without_executing_target() -> Result<()> {
    use std::os::unix::fs::symlink;

    let temp = tempfile::tempdir()?;
    let root = temp.path().canonicalize()?;
    let private = root.join("private");
    let cwd = root.join("nested");
    fs::create_dir(&private)?;
    fs::create_dir(&cwd)?;
    let alias = cwd.join("shell alias");
    symlink("/bin/sh", &alias)?;
    let marker = cwd.join("target-executed");
    let post = cwd.join("launcher-continued");
    let raw = OsString::from_vec(vec![b'x', 0xff, b' ', b'y']);
    let target_command = "printf executed > target-executed";
    let args = [
        OsString::from("./shell alias"),
        "-c".into(),
        target_command.into(),
        "".into(),
        raw.clone(),
    ];

    for launcher in [
        r#"cd nested; export CHOSEN=selected; exec "$@" "#,
        r#"cd nested; export CHOSEN=selected; "$@"; printf continued > launcher-continued"#,
    ] {
        let mut command = Command::new("/bin/sh");
        command
            .current_dir(&root)
            .env_clear()
            .env("WRAPPER_BYTES", &raw)
            .args(["-c", launcher, "launcher"])
            .args(&args);
        let (output, observed) = test_query(
            command,
            &private,
            &BTreeSet::new(),
            None,
            DiscoveryMode::SelectExecutable,
        )?;
        let boundary = observed
            .exec_boundary
            .context("missing installed invocation")?;
        assert_eq!(output.status.signal(), Some(libc::SIGKILL));
        assert_eq!(boundary.invoked, alias);
        assert_eq!(boundary.image, alias.canonicalize()?);
        assert_eq!(boundary.cwd, cwd);
        assert_eq!(boundary.argv, args);
        assert!(
            boundary
                .environment
                .contains(&OsString::from("CHOSEN=selected"))
        );
        let mut raw_environment = OsString::from("WRAPPER_BYTES=");
        raw_environment.push(&raw);
        assert!(boundary.environment.contains(&raw_environment));
        assert!(!marker.exists(), "selected target executed userspace code");
        assert!(!post.exists(), "launcher resumed after selected exec");
    }

    // A failed exec is not an installed image, and a launcher that exits
    // without replacing itself or launching a child yields no boundary.
    let mut command = Command::new("/bin/sh");
    command.current_dir(root).args(["-c", "exec ./missing"]);
    let (output, observed) = test_query(
        command,
        &private,
        &BTreeSet::new(),
        None,
        DiscoveryMode::SelectExecutable,
    )?;
    assert!(!output.status.success());
    assert!(observed.exec_boundary.is_none());
    Ok(())
}

#[test]
#[ignore = "requires Linux ptrace and seccomp user notification"]
fn guarded_launcher_preserves_terminal_invocation_and_blocks_effects() -> Result<()> {
    use std::os::unix::fs::PermissionsExt as _;
    let temp = tempfile::tempdir()?;
    let root = temp.path().canonicalize()?;
    let private = root.join("private");
    let nested = root.join("nested");
    fs::create_dir(&private)?;
    fs::create_dir(&nested)?;
    let launcher = root.join("launcher");
    let input = root.join("input");
    let marker = root.join("marker");
    fs::write(&input, b"private input")?;
    let run = |body: &str, args: &[&str]| -> Result<(Output, DiscoveryPaths)> {
        fs::write(&launcher, format!("#!/bin/sh\n{body}\n"))?;
        fs::set_permissions(&launcher, fs::Permissions::from_mode(0o755))?;
        let mut command = Command::new(&launcher);
        command
            .current_dir(&root)
            .env_clear()
            .env("SELECTED", "environment value")
            .env("MARKER", &marker)
            .args(args);
        test_query(
            command,
            &private,
            &BTreeSet::new(),
            None,
            DiscoveryMode::GuardedSelectExecutable,
        )
    };
    let body = r#"
for arg in "$@"; do
    case "$arg" in
      -o*) export FLAG="$arg" ;;
    esac
done
cd nested
exec /bin/sh -c 'printf executed > "$MARKER"' selected "$SELECTED" "$FLAG" "$@"
"#;
    let (output, observed) = run(body, &["-oresult", "source"])?;
    let selected = observed
        .exec_boundary
        .context("missing guarded selection")?;
    assert_eq!(output.status.signal(), Some(libc::SIGKILL));
    assert_eq!(selected.cwd, nested);
    assert_eq!(selected.invoked, Path::new("/bin/sh"));
    assert_eq!(
        selected.argv[4..],
        ["environment value", "-oresult", "-oresult", "source"].map(OsString::from)
    );
    assert!(
        selected
            .environment
            .contains(&OsString::from("FLAG=-oresult"))
    );
    assert!(!marker.exists(), "selected image executed");

    for body in [
        "printf diagnostic >&2; exec /usr/bin/true",
        "exec 9>&2; printf diagnostic >&9; exec 9>&-; exec /usr/bin/true",
        "/bin/sh -c 'printf diagnostic >&2'; exec /usr/bin/true",
    ] {
        let (output, observed) = run(body, &[])?;
        assert_eq!(output.status.signal(), Some(libc::SIGKILL));
        assert_eq!(output.stderr, b"diagnostic");
        assert!(observed.exec_boundary.is_some());
    }

    for body in [
        r#"printf modified > "$MARKER"; exec /usr/bin/true"#,
        r#"/usr/bin/true; printf continued > "$MARKER""#,
        "exec 3<input; exec /usr/bin/true",
        "trap '' INT; exec /usr/bin/true",
        "umask 077; exec /usr/bin/true",
        "read value; exec /usr/bin/true",
        "exec 9>&2; printf leak >&9; exec /usr/bin/true",
        "exec 9<&0; read value <&9; exec /usr/bin/true",
        r#"/bin/sh -c 'printf modified > "$MARKER"'; exec /usr/bin/true"#,
    ] {
        assert!(run(body, &[]).is_err(), "guard admitted {body}");
        assert!(!marker.exists(), "rejected launcher performed a write");
        assert_eq!(fs::read(&input)?, b"private input");
    }
    Ok(())
}

#[test]
#[ignore = "requires Linux ptrace and seccomp user notification"]
fn guarded_launcher_follows_scripts_and_private_helper_pipelines() -> Result<()> {
    use std::os::unix::fs::PermissionsExt as _;
    let temp = tempfile::tempdir()?;
    let root = temp.path().canonicalize()?;
    let private = root.join("private");
    fs::create_dir(&private)?;
    let outer = root.join("outer");
    let inner = root.join("inner");
    fs::write(&outer, "#!/bin/sh\nexec \"$NESTED\" \"$@\"\n")?;
    fs::write(
        &inner,
        r#"#!/bin/sh
IFS= read -r filesystems < /proc/filesystems
IFS= read -r maps < /proc/self/maps
[ -n "$filesystems" ] && [ -n "$maps" ] || exit 1
resolved=$(readlink -f "$0")
base=$(basename "$resolved")
dir=$(dirname "$resolved")
IFS=- read -r first second <<EOF
private-pipe
EOF
exec /usr/bin/true "$base" "$dir" "$first" "$second" "$@"
"#,
    )?;
    for path in [&outer, &inner] {
        fs::set_permissions(path, fs::Permissions::from_mode(0o755))?;
    }
    let mut command = Command::new(&outer);
    command
        .current_dir(&root)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("NESTED", &inner)
        .arg("payload");
    let (output, observed) = test_query(
        command,
        &private,
        &BTreeSet::new(),
        None,
        DiscoveryMode::GuardedSelectExecutable,
    )?;
    assert_eq!(output.status.signal(), Some(libc::SIGKILL));
    assert!(output.stdout.is_empty() && output.stderr.is_empty());
    let terminal = observed.exec_boundary.context("missing terminal ELF")?;
    assert_eq!(terminal.invoked, Path::new("/usr/bin/true"));
    assert_eq!(
        terminal.argv,
        vec![
            OsString::from("/usr/bin/true"),
            "inner".into(),
            root.into_os_string(),
            "private".into(),
            "pipe".into(),
            "payload".into()
        ]
    );
    Ok(())
}

#[test]
#[ignore = "requires Linux ptrace, seccomp and GCC"]
fn successful_execveat_retains_pre_exec_descriptor_path() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let root = temp.path().canonicalize()?;
    let private = root.join("private");
    let directory = root.join("directory");
    fs::create_dir(&private)?;
    fs::create_dir(&directory)?;
    let alias = directory.join("target");
    std::os::unix::fs::symlink("/usr/bin/true", &alias)?;
    let source = root.join("helper.c");
    let helper = root.join("helper");
    fs::write(
        &source,
        br#"
#define _GNU_SOURCE
#include <fcntl.h>
#include <unistd.h>
#include <sys/syscall.h>
extern char **environ;
int main(int argc, char **argv) {
    char *args[] = {"true", 0};
    int fd = open(argv[1], O_PATH | O_CLOEXEC);
    if (fd < 0) return 1;
    if (argc == 3) {
        syscall(SYS_execveat, fd, "missing", args, environ, 0);
        syscall(SYS_execveat, fd, argv[2], args, environ, 0);
    } else {
        syscall(SYS_execveat, fd, "", args, environ, AT_EMPTY_PATH);
    }
    return 2;
}
"#,
    )?;
    let build = Command::new("/usr/bin/gcc")
        .arg(&source)
        .arg("-o")
        .arg(&helper)
        .output()?;
    assert!(
        build.status.success(),
        "{}",
        String::from_utf8_lossy(&build.stderr)
    );
    for (path, relative) in [(&directory, Some("target")), (&alias, None)] {
        let mut command = Command::new(&helper);
        command.arg(path).args(relative);
        let (output, observed) = test_query(
            command,
            &private,
            &BTreeSet::new(),
            None,
            DiscoveryMode::Observe,
        )?;
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(observed.executed_files.contains(&alias.canonicalize()?));
        if relative.is_some() {
            assert!(observed.executed_files.contains(&alias), "{observed:?}");
            assert!(!observed.executed_files.contains(&directory.join("missing")));
        } else {
            // The descriptor refers to the canonical target; its lexical alias
            // was captured when the descriptor was opened.
            assert!(observed.files.contains(&alias), "{observed:?}");
        }
        let mut command = Command::new(&helper);
        command.arg(path).args(relative);
        let (selected_output, selected) = test_query(
            command,
            &private,
            &BTreeSet::new(),
            None,
            DiscoveryMode::SelectExecutable,
        )?;
        assert_eq!(selected_output.status.signal(), Some(libc::SIGKILL));
        let expected = if relative.is_some() {
            alias.clone()
        } else {
            alias.canonicalize()?
        };
        let boundary = selected
            .exec_boundary
            .context("missing execveat boundary")?;
        assert_eq!(boundary.invoked, expected);
        assert_eq!(boundary.image, alias.canonicalize()?);
        assert_eq!(boundary.argv, [OsString::from("true")]);
        assert!(selected.files.is_empty());
        assert!(selected.opened_files.is_empty());
        assert!(selected.directories.is_empty());
        assert!(selected.executed_files.is_empty());
        assert!(selected.interpreter_files.is_empty());
    }
    Ok(())
}

#[cfg(test)]
fn concurrent_probe_stress(
    workers: usize,
    repetitions: usize,
    probe: impl Fn() -> Result<()> + Sync,
) -> Result<()> {
    let start = Instant::now();
    let failed = std::thread::scope(|scope| -> Result<Vec<String>> {
        let probe = &probe;
        let handles = (0..workers)
            .map(|_| {
                scope.spawn(move || {
                    (0..repetitions)
                        .filter_map(|_| probe().err().map(|error| format!("{error:#}")))
                        .collect::<Vec<_>>()
                })
            })
            .collect::<Vec<_>>();
        let mut failed = Vec::new();
        for handle in handles {
            failed.extend(
                handle
                    .join()
                    .map_err(|_| anyhow::anyhow!("probe stress thread panicked"))?,
            );
        }
        Ok(failed)
    })?;
    eprintln!(
        "{} probes in {:?}, {} errors: {failed:?}",
        workers * repetitions,
        start.elapsed(),
        failed.len()
    );
    ensure!(failed.is_empty(), "concurrent probe errors");
    Ok(())
}

#[test]
#[ignore = "requires installed Rust compiler and Linux ptrace"]
fn concurrent_rustc_version_probe_stress() -> Result<()> {
    let compiler = Command::new("rustup").args(["which", "rustc"]).output()?;
    ensure!(compiler.status.success(), "rustup could not locate rustc");
    let compiler = PathBuf::from(String::from_utf8(compiler.stdout)?.trim());
    let cwd = std::env::current_dir()?;
    let expected = Command::new(&compiler).arg("-vV").output()?;
    ensure!(expected.status.success(), "reference rustc -vV failed");
    concurrent_probe_stress(8, 64, || {
        let private = tempfile::tempdir()?;
        let mut command = Command::new(&compiler);
        command.current_dir(&cwd).arg("-vV");
        let (output, _) = test_query(
            command,
            private.path(),
            &BTreeSet::new(),
            None,
            DiscoveryMode::Witness,
        )?;
        ensure!(
            output.status == expected.status
                && output.stdout == expected.stdout
                && output.stderr == expected.stderr,
            "compiler output changed"
        );
        Ok(())
    })
}

#[test]
#[ignore = "requires Linux ptrace and concurrent descendant execution"]
fn concurrent_child_exit_probe_stress() -> Result<()> {
    let cwd = std::env::current_dir()?;
    for mode in [DiscoveryMode::CaptureOnly, DiscoveryMode::Witness] {
        concurrent_probe_stress(8, 16, || {
            let private = tempfile::tempdir()?;
            let mut command = Command::new("/bin/sh");
            // A parent is allowed to kill a child before or during a ptrace
            // stop. The original process must still produce its exact result.
            command.current_dir(&cwd).args([
                "-c",
                concat!(
                    "i=0; while [ \"$i\" -lt 64 ]; do ",
                    "/bin/true & p=$!; kill -KILL \"$p\" 2>/dev/null || :; ",
                    "wait \"$p\" 2>/dev/null || :; i=$((i+1)); done; printf done",
                ),
            ]);
            let (output, _) = test_query(command, private.path(), &BTreeSet::new(), None, mode)?;
            ensure!(
                output.status.success() && output.stdout == b"done",
                "child-exit output changed"
            );
            Ok(())
        })?;
    }
    Ok(())
}

#[test]
fn interrupted_exit_retains_inputs_without_inventing_writes() -> Result<()> {
    let root = tempfile::tempdir()?;
    let private = root.path().join("private");
    fs::create_dir(&private)?;
    let input = root.path().join("input");
    fs::write(&input, b"input")?;
    let pending = |flags| Pending {
        #[cfg(feature = "mapping")]
        runtime: None,
        operation: Operation::Open {
            path: PathArgument::Descriptor(0),
            flags,
        },
        path: Ok(Some(input.clone())),
        flags: Ok(Some(flags)),
    };
    let mut observations = Observations {
        projected_metadata: None,
        #[cfg(feature = "mapping")]
        runtime: None,
        private: &private,
        excluded: BTreeSet::new(),
        writable: BTreeSet::new(),
        physical_metadata: BTreeMap::new(),
        descriptor_origins: DescriptorOrigins::default(),
        output_descriptors: BTreeMap::new(),
        output_pending: BTreeMap::new(),
        paths: DiscoveryPaths::default(),
        incomplete: None,
        mode: DiscoveryMode::Observe,
        launcher_state: None,
        initial_launcher: None,
    };
    observations.interrupted(pending(libc::O_RDONLY as u64));
    assert!(observations.paths.opened_files.contains(&input));
    observations.interrupted(pending(libc::O_WRONLY as u64));
    assert!(observations.paths.opened_files.contains(&input));
    assert!(observations.writable.is_empty());
    assert!(observations.incomplete.is_none());
    observations.mode = DiscoveryMode::NormalizeAndObserve;
    observations.interrupted(pending(libc::O_WRONLY as u64));
    assert!(
        observations.incomplete.is_some(),
        "ambiguous write cannot establish normalized observations"
    );
    observations.incomplete = None;
    observations.writable.insert(input.clone());
    observations.interrupted(pending(libc::O_WRONLY as u64));
    assert!(
        observations.incomplete.is_none(),
        "confirmed writable path has no new ambiguity"
    );
    Ok(())
}

#[test]
#[ignore = "requires Linux ptrace and seccomp support"]
fn concurrent_thread_group_exit_preserves_discovery() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let source = temp.path().join("race.c");
    let executable = temp.path().join("race");
    fs::write(
        &source,
        r#"
#include <pthread.h>
#include <stdatomic.h>
#include <fcntl.h>
#include <unistd.h>
#include <sched.h>
static atomic_int ready, creating;
static void *worker(void *arg) {
    int fd = open("/etc/hostname", O_RDONLY);
    if (fd < 0) _exit(22);
    close(fd);
    atomic_fetch_add(&ready, 1);
    if (arg) {
        while (!atomic_load(&creating)) sched_yield();
        _exit(0);
    }
    for (;;) {
        int fd = open("/etc/hostname", O_RDONLY);
        if (fd >= 0) close(fd);
    }
}
int main(int argc, char **argv) {
    (void)argv;
    pthread_t threads[8];
    if (argc > 1) {
        // Force exit_group to overlap fresh clone notifications rather than
        // merely ending already registered threads at syscall stops.
        if (pthread_create(&threads[0], 0, worker, (void *)1)) return 21;
        while (!atomic_load(&ready)) sched_yield();
        atomic_store(&creating, 1);
        for (int i=1; i<8; ++i) if (pthread_create(&threads[i], 0, worker, 0)) return 21;
        for (;;) sched_yield();
    }
    for (int i=0; i<8; ++i) if(pthread_create(&threads[i], 0, worker, 0)) return 21;
    while (atomic_load(&ready) != 8) sched_yield();
    _exit(0);
}
"#,
    )?;
    let compiled = Command::new("/usr/bin/gcc")
        .args(["-O2", "-pthread"])
        .arg(&source)
        .arg("-o")
        .arg(&executable)
        .output()?;
    ensure!(
        compiled.status.success(),
        "fixture compilation failed: {}",
        String::from_utf8_lossy(&compiled.stderr)
    );
    for mode in [
        DiscoveryMode::Observe,
        DiscoveryMode::NormalizeOnly,
        DiscoveryMode::NormalizeAndObserve,
        DiscoveryMode::Witness,
        DiscoveryMode::CaptureOnly,
    ] {
        for iteration in 0..256 {
            let mut command = Command::new(&executable);
            command.current_dir(temp.path());
            if iteration % 2 == 0 {
                command.arg("exit-during-clone");
            }
            let (output, paths) = test_query(command, temp.path(), &BTreeSet::new(), None, mode)
                .with_context(|| format!("group exit iteration {iteration}, mode {mode:?}"))?;
            assert_eq!(
                output.status.code(),
                Some(0),
                "iteration {iteration} mode {mode:?}"
            );
            if matches!(
                mode,
                DiscoveryMode::Observe | DiscoveryMode::NormalizeAndObserve
            ) {
                assert!(paths.opened_files.contains(Path::new("/etc/hostname")));
            }
        }
    }
    Ok(())
}

#[test]
#[ignore = "requires installed GCC and Linux ptrace"]
fn normalized_witness_preserves_preprocessing_and_rejects_header_shadowing() -> Result<()> {
    verify_normalized_source_witness("/usr/bin/gcc")
}

#[test]
#[ignore = "requires installed Clang and Linux ptrace"]
fn normalized_witness_preserves_clang_preprocessing() -> Result<()> {
    verify_normalized_source_witness("/usr/bin/clang")
}

#[cfg(test)]
fn verify_normalized_source_witness(compiler: &str) -> Result<()> {
    let root = tempfile::tempdir()?;
    let cwd = root.path().canonicalize()?;
    let private = cwd.join("private");
    let first = cwd.join("first");
    let second = cwd.join("second");
    for path in [&private, &first, &second] {
        fs::create_dir(path)?;
    }
    fs::write(
        cwd.join("source.c"),
        b"#include <value.h>\nVALUE __TIMESTAMP__\n",
    )?;
    fs::write(second.join("value.h"), b"#define VALUE 123\n")?;
    // The existing filesystem witness deliberately declines recently written
    // inputs. Age the fixture across the same timestamp race window.
    let depfile = cwd.join("source.d");
    fs::write(&depfile, b"old dependency output")?;
    let excluded = BTreeSet::from([depfile.clone()]);
    std::thread::sleep(Duration::from_secs(4));
    let run = |mode, inherited: Option<&fs::File>| {
        use std::os::{fd::AsRawFd as _, unix::process::CommandExt as _};
        let mut command = Command::new(compiler);
        command
            .current_dir(&cwd)
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("LC_ALL", "C")
            .env("TZ", "UTC")
            .env("SOURCE_DATE_EPOCH", "0")
            .args([
                "-E",
                "-P",
                "-nostdinc",
                "-Ifirst",
                "-Isecond",
                "-MD",
                "-MF",
                "source.d",
                "-MT",
                "source.o",
                "source.c",
            ]);
        close_inherited_on_exec(&mut command);
        if let Some(inherited) = inherited {
            let fd = inherited.as_raw_fd();
            // SAFETY: the source remains open through spawn; fcntl is
            // async-signal-safe and creates a child-only inherited copy.
            unsafe {
                command.pre_exec(move || {
                    if libc::fcntl(fd, libc::F_DUPFD, 100) < 0 {
                        return Err(io::Error::last_os_error());
                    }
                    Ok(())
                });
            }
        }
        test_query(command, &private, &excluded, None, mode)
    };
    let (ordinary, paths) = run(DiscoveryMode::NormalizeAndObserve, None)?;
    let expected_depfile = fs::read(&depfile)?;
    let (combined, witnessed) = run(DiscoveryMode::NormalizeAndWitness, None)?;
    assert_eq!(
        witnessed.output_writes.get(&depfile),
        Some(&expected_depfile)
    );
    assert_eq!(fs::read(&depfile)?, expected_depfile);
    assert!(ordinary.status.success(), "{ordinary:?}");
    assert_eq!(combined.status, ordinary.status);
    assert_eq!(combined.stdout, ordinary.stdout);
    assert_eq!(combined.stderr, ordinary.stderr);
    assert_eq!(witnessed.files, paths.files);
    assert_eq!(witnessed.opened_files, paths.opened_files);
    assert_eq!(witnessed.directories, paths.directories);
    assert_eq!(witnessed.executed_files, paths.executed_files);
    assert_eq!(witnessed.interpreter_files, paths.interpreter_files);
    let witness = witnessed.probe_witness.context("missing source witness")?;
    let control = QueryControl {
        deadline: Instant::now() + Duration::from_secs(60),
        output_limit: 1 << 30,
        cancelled: &|| false,
    };
    assert!(
        witness.validate_in(&cwd, &control)?,
        "unchanged source witness rejected: {witness:?}"
    );
    let inherited = fs::File::open(cwd.join("source.c"))?;
    let (extra_fd, unproven) = run(DiscoveryMode::NormalizeAndWitness, Some(&inherited))?;
    assert_eq!(extra_fd.status, ordinary.status);
    assert_eq!(extra_fd.stdout, ordinary.stdout);
    assert_eq!(extra_fd.stderr, ordinary.stderr);
    assert!(
        !unproven
            .probe_witness
            .context("missing inherited-FD witness")?
            .viable()
    );
    fs::write(first.join("value.h"), b"#define VALUE 456\n")?;
    assert!(!witness.validate_in(&cwd, &control)?);
    let (shadowed, _) = run(DiscoveryMode::NormalizeAndWitness, None)?;
    assert!(shadowed.status.success(), "{shadowed:?}");
    assert_ne!(shadowed.stdout, ordinary.stdout);
    Ok(())
}
