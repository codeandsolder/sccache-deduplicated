//! Observation of actual worker execution, using the existing discovery
//! tracer, process ownership and cancellation.
//!
//! The filter starts inside Bubblewrap, after namespace construction, not
//! before the launcher's exec.

mod directory;
mod exec;
mod filesystem;
mod mounts;
mod source;

use super::{
    DiscoveryMode, Observations, Operation, PathArgument, Pending, QueryMonitor, SyscallArguments,
    Tracees, descriptor_path, filter, read_bytes, trace,
};
use crate::{
    BuildPath, Checkpoint,
    runtime_receipt::{
        DirectoryCursor, DirectoryEntry, LookupKind, LookupOutcome, MutationKind, ObservedPath,
        RuntimeObservation, RuntimeReceipt,
        namespace::ManifestNamespace,
        overlay::{LogicalIdentity, PathKind},
        validation::LiveReplay,
    },
};
use anyhow::{Context, Result, ensure};

use nix::{sys::ptrace, unistd::Pid};
use rustix::fs::{Mode, OFlags, ResolveFlags, open, openat2 as kernel_openat2};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File},
    io::{Seek, Write},
    os::unix::{ffi::OsStrExt, fs::MetadataExt, process::CommandExt},
    path::{Path, PathBuf},
    process::{Command, ExitStatus},
    sync::{
        Arc, Condvar, Mutex,
        mpsc::{self, RecvTimeoutError},
    },
    time::Duration,
};

// RESOLVE_IN_ROOT may return EAGAIN if concurrent namespace changes
// prevent the kernel from proving confinement. Retry the observer's
// lookup, never substitute absence or change the tracee's syscall result.
fn openat2(
    root: &impl std::os::fd::AsFd,
    path: &Path,
    flags: OFlags,
    mode: Mode,
    resolve: ResolveFlags,
) -> rustix::io::Result<std::os::fd::OwnedFd> {
    let deadline = std::time::Instant::now() + Duration::from_millis(250);
    let mut delay = Duration::from_micros(50);
    loop {
        match kernel_openat2(root, path, flags, mode, resolve) {
            Err(rustix::io::Errno::AGAIN) if std::time::Instant::now() < deadline => {
                // A rename seqlock is global to the kernel, not to this
                // isolated compiler. Yield-only retries can all happen
                // during the same unrelated rename operation.
                std::thread::sleep(delay);
                delay = (delay * 2).min(Duration::from_millis(5));
            }
            result => return result,
        }
    }
}

pub(super) fn additional_syscalls() -> Vec<libc::c_long> {
    let mut calls = vec![
        libc::SYS_execve,
        // Group exit can kill another thread at its syscall-exit stop.
        libc::SYS_exit_group,
        libc::SYS_getdents64,
        libc::SYS_lseek,
        libc::SYS_memfd_create,
        libc::SYS_memfd_secret,
        libc::SYS_chdir,
        libc::SYS_fchdir,
        libc::SYS_statfs,
        libc::SYS_fstatfs,
        libc::SYS_mkdirat,
        libc::SYS_unlinkat,
        libc::SYS_renameat,
        libc::SYS_renameat2,
        libc::SYS_linkat,
        libc::SYS_symlinkat,
        libc::SYS_truncate,
        libc::SYS_ftruncate,
        libc::SYS_fchmod,
        libc::SYS_fchmodat,
        libc::SYS_fchmodat2,
        libc::SYS_fchown,
        libc::SYS_fchownat,
        libc::SYS_utimensat,
        // These interfaces can perform filesystem work without the pathname
        // and descriptor evidence collected by this tracer.
        libc::SYS_io_uring_setup,
        libc::SYS_io_uring_enter,
        libc::SYS_io_uring_register,
        libc::SYS_open_by_handle_at,
        libc::SYS_name_to_handle_at,
        libc::SYS_mknodat,
        libc::SYS_mount,
        libc::SYS_move_mount,
        libc::SYS_open_tree,
        libc::SYS_chroot,
        libc::SYS_pivot_root,
        libc::SYS_setns,
        libc::SYS_unshare,
    ];
    #[cfg(target_arch = "x86_64")]
    calls.extend([
        libc::SYS_getdents,
        libc::SYS_mknod,
        libc::SYS_mkdir,
        libc::SYS_rmdir,
        libc::SYS_unlink,
        libc::SYS_rename,
        libc::SYS_link,
        libc::SYS_symlink,
        libc::SYS_chmod,
        libc::SYS_chown,
        libc::SYS_lchown,
        libc::SYS_utime,
        libc::SYS_utimes,
    ]);
    calls
}

#[derive(Clone, Copy)]
enum DirectoryFormat {
    Native64,
    #[cfg(target_arch = "x86_64")]
    Legacy,
}

enum CallKind {
    AnonymousFile,
    DirectorySeek(Option<directory::SeekEnd>),
    Lookup(LookupKind),
    Directory(DirectoryCall),
    Mutation {
        kind: MutationKind,
        target: Result<Option<PathBuf>>,
    },
    Symlink {
        target: Result<Vec<u8>>,
    },
    Unsupported(u64),
}

struct DirectoryCall {
    buffer: usize,
    format: DirectoryFormat,
    descriptor: i32,
    start: Result<i64>,
    count: u64,
    canonical: Option<directory::Read>,
}

impl DirectoryCall {
    fn new(pid: Pid, args: &SyscallArguments, format: DirectoryFormat) -> Self {
        let descriptor = args.descriptor(0);
        Self {
            buffer: args.address(1),
            format,
            descriptor,
            start: directory_position(pid, descriptor),
            count: args.0[2],
            canonical: None,
        }
    }

    fn prepare(&mut self, receipt: &Receipt, pid: Pid, path: &Path) -> Result<()> {
        let path = BuildPath::new(path.as_os_str().as_bytes().to_vec())?;
        let mut data = receipt
            .shared
            .lock()
            .map_err(|_| anyhow::anyhow!("runtime receipt lock poisoned"))?;
        if !crate::runtime_receipt::kernel::mounted(&path)
            && data
                .physical_directories
                .as_ref()
                .is_none_or(|roots| roots.iter().any(|root| path.within(root.as_bytes())))
        {
            let limit = data.remaining;
            self.canonical = directory::Read::prepare(
                pid,
                self.descriptor,
                self.count,
                &mut data.directory_snapshot,
                limit,
            )?;
        }
        drop(data);
        Ok(())
    }

    fn observe(
        self,
        receipt: &Receipt,
        pid: Pid,
        path: ObservedPath,
        result: i64,
        kernel_entries: BTreeMap<BuildPath, PathKind>,
    ) -> Result<()> {
        let (start, result, mut bytes) = if let Some(read) = self.canonical {
            read.complete(pid, self.buffer, self.format)?
        } else if result < 0 {
            (0, result, Vec::new())
        } else {
            (
                self.start?,
                result,
                receipt.read_tracee(pid, self.buffer, usize::try_from(result)?)?,
            )
        };
        let observation = if result < 0 {
            RuntimeObservation::Lookup {
                source_access: None,
                path,
                kind: LookupKind::Enumerate,
                outcome: LookupOutcome::Error(i32::try_from(-result)?),
                kernel_entries,
            }
        } else {
            let (entries, next) = directory_entries(&bytes, self.format, start)?;
            if !bytes.is_empty() {
                receipt.normalize_directory(
                    pid,
                    self.buffer,
                    &path,
                    &entries,
                    &kernel_entries,
                    &mut bytes,
                )?;
            }
            RuntimeObservation::Directory {
                path,
                entries,
                end: bytes.is_empty(),
                cursor: DirectoryCursor {
                    task: pid.as_raw(),
                    descriptor: self.descriptor,
                    start,
                    next,
                },
                kernel_entries,
            }
        };
        receipt.record(observation)
    }
}

pub(super) struct Call {
    number: libc::c_long,
    kind: CallKind,
    kernel_entries: Result<BTreeMap<BuildPath, PathKind>>,
    descriptor_only: bool,
    filesystem_buffer: Option<usize>,
    blocking: Option<BlockedOpen>,
    exec: Option<Result<exec::Selection>>,
    source_access: Option<crate::runtime_receipt::source_protocol::SourceAccess>,
}

fn path_bytes(path: &Path) -> Result<ObservedPath> {
    ObservedPath::new(path.as_os_str().as_bytes().to_vec())
}

fn directory_descriptor(pid: Pid, fd: i32) -> Result<PathBuf> {
    descriptor_path(pid, fd)?.context("missing runtime directory descriptor")
}

/// openat2 with `IN_ROOT` reinterprets even an absolute name under dirfd.
/// Preserve the original scalar resolve flags, not the userspace pointer.
fn openat2_path(
    pid: Pid,
    path: PathArgument,
    resolve: u64,
) -> Result<(Option<PathBuf>, Option<BuildPath>, bool)> {
    if resolve & (libc::RESOLVE_IN_ROOT | libc::RESOLVE_BENEATH | libc::RESOLVE_NO_XDEV) == 0 {
        return Ok((path.resolve(pid)?, None, false));
    }
    let PathArgument::Name { dir, address } = path else {
        anyhow::bail!("openat2 requires a pathname");
    };
    let name = super::read_path(pid, address)?;
    let absolute_operand = name.is_absolute();
    if absolute_operand && resolve & (libc::RESOLVE_IN_ROOT | libc::RESOLVE_BENEATH) == 0 {
        return Ok((Some(name), None, true));
    }
    let base = directory_descriptor(pid, dir)?;
    let boundary = BuildPath::new(base.as_os_str().as_bytes().to_vec())?;
    let path = if resolve & libc::RESOLVE_IN_ROOT != 0 && name.is_absolute() {
        let bytes = name.as_os_str().as_bytes();
        let start = bytes
            .iter()
            .position(|byte| *byte != b'/')
            .unwrap_or(bytes.len());
        base.join(std::ffi::OsStr::from_bytes(&bytes[start..]))
    } else {
        base.join(name)
    };
    Ok((Some(path), Some(boundary), absolute_operand))
}

fn lookup_kind(
    operation: Operation,
    number: libc::c_long,
    args: &SyscallArguments,
    resolve: u64,
    flags: Option<u64>,
    boundary: Option<BuildPath>,
    absolute_operand: bool,
) -> LookupKind {
    match operation {
        Operation::Open { .. } | Operation::OpenAt2 { .. } => LookupKind::Open {
            flags: flags.unwrap_or_default(),
            resolve,
            boundary,
            absolute_operand,
        },
        Operation::Readlink { capacity, .. } => LookupKind::Readlink { capacity },
        Operation::Access { mode, flags, .. } => LookupKind::Access { mode, flags },
        Operation::Execute(_) => LookupKind::Execute {
            flags: if number == libc::SYS_execveat {
                args.0[4]
            } else {
                0
            },
            by_descriptor: false,
            missing_interpreters: Vec::new(),
            inaccessible_script: false,
        },
        Operation::Metadata { .. } => {
            #[cfg(target_arch = "x86_64")]
            if number == libc::SYS_lstat {
                return LookupKind::Metadata {
                    flags: libc::AT_SYMLINK_NOFOLLOW as u64,
                    mask: u64::MAX,
                };
            }
            let (flags, mask) = match number {
                libc::SYS_newfstatat => (args.0[3], u64::MAX),
                libc::SYS_statx => (args.0[2], args.0[3]),
                _ => (0, u64::MAX),
            };
            LookupKind::Metadata { flags, mask }
        }
        Operation::RuntimeOnly(_) => LookupKind::Filesystem,
    }
}

fn mutation(
    pid: Pid,
    kind: MutationKind,
    path: PathArgument,
    target: Option<PathArgument>,
) -> (PathArgument, CallKind) {
    (
        path,
        CallKind::Mutation {
            kind,
            target: target
                .map(|target| target.resolve(pid))
                .transpose()
                .map(Option::flatten),
        },
    )
}

fn directory_position(pid: Pid, fd: i32) -> Result<i64> {
    let info = fs::read_to_string(format!("/proc/{pid}/fdinfo/{fd}"))?;
    Ok(info
        .lines()
        .find_map(|line| line.strip_prefix("pos:"))
        .context("missing directory descriptor position")?
        .trim()
        .parse()?)
}

fn extra_call(pid: Pid, number: libc::c_long, args: &SyscallArguments) -> (PathArgument, CallKind) {
    use MutationKind as M;
    let lookup = |path, kind| (path, CallKind::Lookup(kind));
    let single = |path, kind| mutation(pid, kind, path, None);
    let pair = |path, target, kind| mutation(pid, kind, path, Some(target));
    let symlink = |path| {
        (
            path,
            CallKind::Symlink {
                target: super::read_path(pid, args.address(0))
                    .map(|target| target.as_os_str().as_bytes().to_vec()),
            },
        )
    };
    let metadata = |path, follow_final| single(path, M::Metadata { follow_final });
    #[cfg(target_arch = "x86_64")]
    match number {
        libc::SYS_getdents => {
            return (
                args.fd(0),
                CallKind::Directory(DirectoryCall::new(pid, args, DirectoryFormat::Legacy)),
            );
        }
        libc::SYS_mkdir => return single(args.named(0), M::CreateDirectory),
        libc::SYS_mknod => {
            return single(
                args.named(0),
                M::CreateNode {
                    mode: args.descriptor(1).cast_unsigned(),
                },
            );
        }
        libc::SYS_rmdir | libc::SYS_unlink => return single(args.named(0), M::Remove),
        libc::SYS_rename => return pair(args.named(0), args.named(1), M::Rename { flags: 0 }),
        libc::SYS_link => return pair(args.named(0), args.named(1), M::Hardlink { flags: 0 }),
        libc::SYS_symlink => return symlink(args.named(1)),
        libc::SYS_chmod | libc::SYS_chown | libc::SYS_utime | libc::SYS_utimes => {
            return metadata(args.named(0), true);
        }
        libc::SYS_lchown => return metadata(args.named(0), false),
        _ => {}
    }
    match number {
        libc::SYS_memfd_create | libc::SYS_memfd_secret => {
            (PathArgument::Descriptor(-1), CallKind::AnonymousFile)
        }
        libc::SYS_getdents64 => (
            args.fd(0),
            CallKind::Directory(DirectoryCall::new(pid, args, DirectoryFormat::Native64)),
        ),
        libc::SYS_lseek => (args.fd(0), CallKind::DirectorySeek(None)),
        libc::SYS_chdir => lookup(args.named(0), LookupKind::ChangeDirectory),
        libc::SYS_fchdir => lookup(args.fd(0), LookupKind::ChangeDirectory),
        libc::SYS_statfs => lookup(args.named(0), LookupKind::Filesystem),
        libc::SYS_fstatfs => lookup(args.fd(0), LookupKind::Filesystem),
        libc::SYS_mkdirat => single(args.at(0, 1), M::CreateDirectory),
        libc::SYS_mknodat => single(
            args.at(0, 1),
            M::CreateNode {
                mode: args.descriptor(2).cast_unsigned(),
            },
        ),
        libc::SYS_unlinkat => single(args.at(0, 1), M::Remove),
        libc::SYS_renameat => pair(args.at(0, 1), args.at(2, 3), M::Rename { flags: 0 }),
        libc::SYS_renameat2 => pair(args.at(0, 1), args.at(2, 3), M::Rename { flags: args.0[4] }),
        libc::SYS_linkat => pair(
            args.at(0, 1),
            args.at(2, 3),
            M::Hardlink { flags: args.0[4] },
        ),
        libc::SYS_symlinkat => symlink(args.at(1, 2)),
        libc::SYS_truncate => single(args.named(0), M::Truncate),
        libc::SYS_ftruncate => single(args.fd(0), M::Truncate),
        libc::SYS_fchmod | libc::SYS_fchown => metadata(args.fd(0), true),
        libc::SYS_fchmodat => metadata(args.at(0, 1), true),
        libc::SYS_fchmodat2 | libc::SYS_utimensat => metadata(
            args.at(0, 1),
            args.0[3] & libc::AT_SYMLINK_NOFOLLOW as u64 == 0,
        ),
        libc::SYS_fchownat => metadata(
            args.at(0, 1),
            args.0[4] & libc::AT_SYMLINK_NOFOLLOW as u64 == 0,
        ),
        _ => (
            PathArgument::Descriptor(-1),
            CallKind::Unsupported(number.cast_unsigned()),
        ),
    }
}

// The observer is outside the sandbox PID namespace. Resolve magic
// links using the stopped tracee's proc entry, not our own /proc/self.
// Ordinary paths need no additional witness. A kernel probe that refuses
// symlinks cheaply establishes that no indirect alias could be traversed.
// Otherwise walk the actual namespace with the same component resolver
// used by the origin. This also handles caller/generated symlinks into procfs.
fn may_traverse_kernel_links(
    root: &impl std::os::fd::AsFd,
    path: &Path,
    policy: crate::runtime_receipt::namespace::ResolutionPolicy<'_>,
) -> Result<bool> {
    let bytes = path.as_os_str().as_bytes();
    let kernel_component = bytes
        .split(|byte| *byte == b'/')
        .any(|name| matches!(name, b"proc" | b"dev"));
    if !kernel_component {
        let flags = OFlags::PATH
            | OFlags::CLOEXEC
            | if policy.follow_final {
                OFlags::empty()
            } else {
                OFlags::NOFOLLOW
            };
        let probe = openat2(
            root,
            path,
            flags,
            Mode::empty(),
            ResolveFlags::IN_ROOT | ResolveFlags::NO_SYMLINKS,
        );
        match probe {
            // The fast path is only a proof that no kernel alias could
            // have been traversed. A scoped lookup can return EAGAIN
            // during an unrelated rename in the host mount namespace.
            // In that case inspect each actual path component below.
            Err(rustix::io::Errno::LOOP | rustix::io::Errno::AGAIN) => {}
            _ => return Ok(false),
        }
        // Common ordinary symlinks (e.g. /lib -> /usr/lib) are still
        // handled entirely by origin replay if the kernel can reach
        // the name without traversing a magic link.
        if let Ok(fd) = openat2(
            root,
            path,
            flags,
            Mode::empty(),
            ResolveFlags::IN_ROOT | ResolveFlags::NO_MAGICLINKS,
        ) && rustix::fs::fstatfs(&fd)?.f_type != rustix::fs::PROC_SUPER_MAGIC
        {
            return Ok(false);
        }
    }

    Ok(true)
}

// Use the IDs visible in the mounted PID namespace, not the observer's
// identity. The kernel's self links are ordinary relative symlinks.
fn process_aliases(pid: Pid) -> Result<(Vec<u8>, Vec<u8>)> {
    let status = fs::read_to_string(format!("/proc/{pid}/status"))?;
    let id = |label: &str| -> Result<&str> {
        status
            .lines()
            .find_map(|line| line.strip_prefix(label))
            .and_then(|ids| ids.split_ascii_whitespace().last())
            .context("missing tracee namespace identifier")
    };
    let group = id("NStgid:")?;
    let thread = id("NSpid:")?;
    Ok((
        group.as_bytes().to_vec(),
        format!("{group}/task/{thread}").into_bytes(),
    ))
}

/// Distinguish an inherited regular-file descriptor from a pathname in
/// the admitted root. Procfs readlink text for stdin can name a host CAS
/// blob that is not mounted in the execution namespace. Never resolve that
/// text as an ordinary sandbox path, even if an unrelated file has that name.
fn external_file_link(
    root: &impl std::os::fd::AsFd,
    logical: &BuildPath,
    target: &[u8],
) -> Result<bool> {
    if !crate::runtime_receipt::kernel::descriptor_link_name(logical) || !target.starts_with(b"/") {
        return Ok(false);
    }
    let operand = Path::new(std::ffi::OsStr::from_bytes(&logical.as_bytes()[1..]));
    let stat = match rustix::fs::statat(root, operand, rustix::fs::AtFlags::empty()) {
        Ok(stat) => stat,
        Err(rustix::io::Errno::NOENT | rustix::io::Errno::ACCESS) => return Ok(false),
        Err(error) => return Err(error.into()),
    };
    if rustix::fs::FileType::from_raw_mode(stat.st_mode) != rustix::fs::FileType::RegularFile {
        return Ok(false);
    }
    let target = Path::new(std::ffi::OsStr::from_bytes(target));
    match openat2(
        root,
        target,
        OFlags::PATH | OFlags::CLOEXEC,
        Mode::empty(),
        ResolveFlags::IN_ROOT | ResolveFlags::NO_MAGICLINKS,
    ) {
        Ok(fd) => {
            let named = rustix::fs::fstat(&fd)?;
            Ok((named.st_dev, named.st_ino) != (stat.st_dev, stat.st_ino))
        }
        Err(
            rustix::io::Errno::NOENT
            | rustix::io::Errno::NOTDIR
            | rustix::io::Errno::LOOP
            | rustix::io::Errno::ACCESS,
        ) => Ok(true),
        Err(error) => Err(error.into()),
    }
}

fn topology_entry(
    receipt: &Receipt,
    root: &impl std::os::fd::AsFd,
    logical: &BuildPath,
) -> Result<Option<PathKind>> {
    use std::os::unix::fs::FileTypeExt as _;
    let name = Path::new(std::ffi::OsStr::from_bytes(logical.as_bytes()));
    let fd = match openat2(
        root,
        name,
        OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
        ResolveFlags::IN_ROOT | ResolveFlags::NO_MAGICLINKS,
    ) {
        Ok(fd) => fd,
        Err(
            rustix::io::Errno::NOENT
            | rustix::io::Errno::NOTDIR
            | rustix::io::Errno::ACCESS
            | rustix::io::Errno::LOOP,
        ) => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    let file = File::from(fd);
    let kind = file.metadata()?.file_type();
    Ok(if kind.is_dir() {
        Some(PathKind::Directory)
    } else if kind.is_file() {
        Some(PathKind::File)
    } else if kind.is_symlink() {
        let target = rustix::fs::readlinkat(&file, "", Vec::new())?.into_bytes();
        if crate::runtime_receipt::kernel::process_link_name(logical) {
            // The namespace root is relative to the tracee, not the tracer.
            let target = if logical.as_bytes().ends_with(b"/root") {
                b"/".to_vec()
            } else {
                target
            };
            if (crate::runtime_receipt::kernel::descriptor_link_name(logical)
                || crate::runtime_receipt::kernel::executable_link_name(logical))
                && let Some(opened) = receipt.descriptor_at(root, logical)?
            {
                Some(PathKind::DescriptorLink { target, opened })
            } else if external_file_link(root, logical, &target)? {
                Some(PathKind::ExternalFileLink(target))
            } else if target.starts_with(b"/") {
                Some(PathKind::MagicLink(target))
            } else {
                PathKind::anonymous_link(target)
            }
        } else {
            Some(PathKind::Symlink(target))
        }
    } else if kind.is_char_device() {
        Some(PathKind::CharacterDevice)
    } else if kind.is_fifo() {
        Some(PathKind::Fifo)
    } else if kind.is_socket() {
        Some(PathKind::Socket)
    } else {
        None
    })
}

fn kernel_entries(
    receipt: &Receipt,
    pid: Pid,
    path: &Path,
    kind: &LookupKind,
) -> Result<BTreeMap<BuildPath, PathKind>> {
    use crate::runtime_receipt::{
        kernel,
        namespace::{ResolutionPolicy, resolve_path},
        validation::lookup_policy,
    };
    let root = open(
        format!("/proc/{pid}/root"),
        OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )?;
    let policy = lookup_policy(kind).unwrap_or_else(|_| ResolutionPolicy::ordinary(true));
    if !may_traverse_kernel_links(&root, path, policy)? {
        return Ok(BTreeMap::new());
    }

    let mut entries = BTreeMap::new();
    let mut aliases = None;
    resolve_path(&path_bytes(path)?, policy, |logical| {
        if !kernel::mounted(logical) {
            return topology_entry(receipt, &root, logical);
        }
        if let Some(fixed) = kernel::fixed_entry(logical) {
            return Ok(Some(fixed));
        }
        let entry = if matches!(logical.as_bytes(), b"/proc/self" | b"/proc/thread-self") {
            if aliases.is_none() {
                aliases = Some(process_aliases(pid)?);
            }
            let (group, thread) = aliases.as_ref().context("missing process aliases")?;
            Some(PathKind::Symlink(if logical.as_bytes() == b"/proc/self" {
                group.clone()
            } else {
                thread.clone()
            }))
        } else {
            topology_entry(receipt, &root, logical)?
        };
        if let Some(entry) = &entry {
            entries.insert(logical.clone(), entry.clone());
        }
        Ok(entry)
    })?;
    Ok(entries)
}

fn mutation_kernel_entries(
    receipt: &Receipt,
    pid: Pid,
    path: &Path,
    follow: bool,
    target: Option<&Path>,
) -> Result<BTreeMap<BuildPath, PathKind>> {
    let metadata = |follow| LookupKind::Metadata {
        flags: if follow {
            0
        } else {
            libc::AT_SYMLINK_NOFOLLOW as u64
        },
        mask: 0,
    };
    let mut entries = kernel_entries(receipt, pid, path, &metadata(follow))?;
    if let Some(target) = target {
        for (path, entry) in kernel_entries(receipt, pid, target, &metadata(false))? {
            if let Some(previous) = entries.insert(path, entry.clone()) {
                ensure!(
                    previous == entry,
                    "mutation operands saw different kernel aliases"
                );
            }
        }
    }
    Ok(entries)
}

fn descriptor_link_operand(
    pid: Pid,
    number: libc::c_long,
    args: &SyscallArguments,
    kind: &mut CallKind,
) -> Option<PathBuf> {
    // AT_EMPTY_PATH binds the descriptor inode, not its current pathname.
    // Normalize this operand to the tracee's procfs descriptor link, which
    // is resolved using the recorded open identity below.
    if number == libc::SYS_linkat
        && args.0[4] & libc::AT_EMPTY_PATH as u64 != 0
        && read_bytes::<1>(pid, args.address(1)).is_ok_and(|byte| byte == [0])
    {
        let fd = args.descriptor(0);
        let path = if fd == libc::AT_FDCWD {
            PathBuf::from("/proc/thread-self/cwd")
        } else {
            PathBuf::from(format!("/proc/thread-self/fd/{fd}"))
        };
        if let CallKind::Mutation {
            kind: MutationKind::Hardlink { flags },
            ..
        } = kind
        {
            *flags |= libc::AT_SYMLINK_FOLLOW as u64;
        }
        Some(path)
    } else {
        None
    }
}

fn prepare_directory_call(
    receipt: &Receipt,
    pid: Pid,
    args: &SyscallArguments,
    path: &Result<Option<PathBuf>>,
    kind: &mut CallKind,
) -> Result<()> {
    if let (Ok(Some(path)), CallKind::Directory(call)) = (path, &mut *kind) {
        call.prepare(receipt, pid, path)?;
    }
    if let (Ok(Some(path)), CallKind::DirectorySeek(seek)) = (path, &mut *kind)
        && args.descriptor(2) == libc::SEEK_END
        && !crate::runtime_receipt::kernel::mounted(&BuildPath::new(
            path.as_os_str().as_bytes().to_vec(),
        )?)
    {
        let mut data = receipt
            .shared
            .lock()
            .map_err(|_| anyhow::anyhow!("runtime receipt lock poisoned"))?;
        let limit = data.remaining;
        *seek = directory::SeekEnd::prepare(
            pid,
            args.descriptor(0),
            args.0[1],
            &mut data.directory_snapshot,
            limit,
        )?;
        drop(data);
    }
    Ok(())
}

fn descriptor_only(pid: Pid, operation: Operation, kind: &CallKind) -> bool {
    // Descriptor-only metadata and permission operations do not select
    // names: the original open (or the command's declared stdin/stdout
    // contract) already owns the dependency. In particular a deleted
    // inode's procfs spelling must never be treated as a caller pathname.
    matches!(
        kind,
        CallKind::Lookup(
            LookupKind::Metadata { .. }
                | LookupKind::Access { .. }
                | LookupKind::Readlink { .. }
                | LookupKind::Filesystem
                | LookupKind::ChangeDirectory
        ) | CallKind::Mutation {
            kind: MutationKind::Metadata { .. } | MutationKind::Truncate,
            ..
        }
    ) && match operation.path() {
        PathArgument::Descriptor(_) => true,
        PathArgument::Name { address, .. } => {
            address == 0 || read_bytes::<1>(pid, address).is_ok_and(|byte| byte == [0])
        }
    }
}

fn decode_call(
    pid: Pid,
    number: libc::c_long,
    args: &SyscallArguments,
) -> (
    Operation,
    Result<Option<PathBuf>>,
    Result<Option<u64>>,
    CallKind,
) {
    Operation::decode(number.cast_unsigned(), args.0).map_or_else(
        || {
            let (operand, kind) = extra_call(pid, number, args);
            (
                Operation::RuntimeOnly(operand),
                operand.resolve(pid),
                Ok(None),
                kind,
            )
        },
        |operation| {
            let flags = operation.open_flags(pid);
            let resolve = match operation {
                Operation::OpenAt2 { how, .. } => how
                    .checked_add(16)
                    .context("openat2 argument overflow")
                    .and_then(|address| read_bytes::<8>(pid, address).map(u64::from_ne_bytes)),
                _ => Ok(0),
            };
            let (path, boundary, absolute_operand) = match resolve
                .as_ref()
                .map_err(|error| anyhow::anyhow!("{error:#}"))
                .and_then(|resolve| openat2_path(pid, operation.path(), *resolve))
            {
                Ok((path, boundary, absolute_operand)) => (Ok(path), boundary, absolute_operand),
                Err(error) => (Err(error), None, false),
            };
            let kind = lookup_kind(
                operation,
                number,
                args,
                resolve.unwrap_or_default(),
                flags.as_ref().ok().copied().flatten(),
                boundary,
                absolute_operand,
            );
            (operation, path, flags, CallKind::Lookup(kind))
        },
    )
}

pub(super) fn pending(receipt: &Receipt, pid: Pid, number: u64, raw: [u64; 6]) -> Result<Pending> {
    let args = SyscallArguments(raw);
    let number = libc::c_long::try_from(number)?;
    let (operation, mut path, flags, mut kind) = decode_call(pid, number, &args);
    if let Some(descriptor) = descriptor_link_operand(pid, number, &args, &mut kind) {
        path = Ok(Some(descriptor));
    }
    let exec_operand = exec::normalize_operand(pid, number, &args, &mut path, &mut kind)?;
    let descriptor_only = exec_operand.is_empty() || descriptor_only(pid, operation, &kind);
    prepare_directory_call(receipt, pid, &args, &path, &mut kind)?;
    let kernel_entries = match (&path, &kind) {
        (Ok(Some(path)), CallKind::Lookup(kind)) if !descriptor_only => {
            kernel_entries(receipt, pid, path, kind)
        }
        (Ok(Some(path)), CallKind::Directory(_) | CallKind::DirectorySeek(Some(_))) => {
            kernel_entries(receipt, pid, path, &LookupKind::Enumerate)
        }
        (Ok(Some(path)), CallKind::Mutation { kind, target }) if !descriptor_only => {
            mutation_kernel_entries(
                receipt,
                pid,
                path,
                crate::runtime_receipt::validation::mutation_follows(kind),
                target.as_ref().ok().and_then(Option::as_deref),
            )
        }
        (Ok(Some(path)), CallKind::Symlink { .. }) => {
            mutation_kernel_entries(receipt, pid, path, false, None)
        }
        _ => Ok(BTreeMap::new()),
    };
    let exec = if !descriptor_only
        && let (Ok(Some(path)), CallKind::Lookup(kind @ LookupKind::Execute { .. })) =
            (&path, &kind)
    {
        Some(exec::Selection::capture(
            receipt,
            pid,
            path,
            kind,
            &kernel_entries,
            exec_operand,
        ))
    } else {
        None
    };
    let source_access = if let (Ok(Some(path)), CallKind::Lookup(kind)) = (&path, &kind) {
        receipt.source_access(pid, path, kind)?.filter(|role| {
            !descriptor_only
                || *role != crate::runtime_receipt::source_protocol::SourceAccess::Startup
        })
    } else {
        None
    };
    Ok(Pending {
        runtime: Some(Call {
            number,
            kind,
            kernel_entries,
            descriptor_only,
            filesystem_buffer: matches!(number, libc::SYS_statfs | libc::SYS_fstatfs)
                .then(|| args.address(1)),
            blocking: None,
            exec,
            source_access,
        }),
        operation,
        path,
        flags,
    })
}

// A ptrace exit stop is not a kernel linearization point: waitpid can
// deliver stops from different tasks out of order. Serialize short path
// operations, not reads/writes or the compiler's computation. The permit
// also spans the independently traced live-linker subprocess.
#[derive(Default)]
struct PathGate {
    held: Mutex<bool>,
    ready: Condvar,
}

pub(crate) struct PathPermit(Arc<PathGate>);

impl PathGate {
    fn acquire(self: &Arc<Self>) -> Result<PathPermit> {
        let held = self
            .held
            .lock()
            .map_err(|_| anyhow::anyhow!("runtime path gate poisoned"))?;
        let mut held = self
            .ready
            .wait_while(held, |held| *held)
            .map_err(|_| anyhow::anyhow!("runtime path gate poisoned"))?;
        *held = true;
        drop(held);
        Ok(PathPermit(Arc::clone(self)))
    }
}

impl Drop for PathPermit {
    fn drop(&mut self) {
        *self
            .0
            .held
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = false;
        self.0.ready.notify_one();
    }
}

// A blocking open may overlap renaming or unlinking its endpoint. Pin
// the inode at entry and reserve an observation position. If the eventual
// descriptor names that inode, linearize the lookup at the reserved
// position even when its visible name has changed before the exit stop.
struct BlockedOpen {
    slot: usize,
    file: File,
    path: ObservedPath,
}

impl BlockedOpen {
    fn complete(self, pid: Pid, result: i64, outcome: &mut LookupOutcome) -> Result<Option<usize>> {
        let LookupOutcome::Success { resolved, .. } = outcome else {
            return Ok(None);
        };
        let observed = fs::metadata(format!("/proc/{pid}/fd/{result}"))?;
        let expected = self.file.metadata()?;
        if (observed.dev(), observed.ino()) != (expected.dev(), expected.ino()) {
            return Ok(None);
        }
        *resolved = Some(self.path);
        Ok(Some(self.slot))
    }
}

enum OpenBlocking {
    No,
    Unknown,
    Named(File, ObservedPath),
}

fn blocking_type(file: &File, flags: u64) -> Result<bool> {
    use std::os::unix::fs::FileTypeExt as _;
    let kind = file.metadata()?.file_type();
    Ok(
        (kind.is_fifo() && flags & libc::O_ACCMODE as u64 != libc::O_RDWR as u64)
            || kind.is_char_device()
            || kind.is_block_device(),
    )
}

fn blocking_path(
    receipt: &Receipt,
    root: &impl std::os::fd::AsFd,
    path: &Path,
    call: &Call,
) -> Result<Option<BuildPath>> {
    use crate::runtime_receipt::{
        kernel,
        namespace::{NamespaceLookup, resolve_path},
        validation::lookup_policy,
    };
    let CallKind::Lookup(kind) = &call.kind else {
        return Ok(None);
    };
    let entries = call
        .kernel_entries
        .as_ref()
        .map_err(|error| anyhow::anyhow!("{error:#}"))?;
    let lookup = resolve_path(&path_bytes(path)?, lookup_policy(kind)?, |logical| {
        if let Some(entry) = entries.get(logical) {
            return Ok(Some(entry.clone()));
        }
        if let Some(entry) = kernel::fixed_entry(logical) {
            return Ok(Some(entry));
        }
        topology_entry(receipt, root, logical)
    })?;
    match lookup {
        NamespaceLookup::Present { path, .. } => Ok(Some(path)),
        NamespaceLookup::Failed { .. } => Ok(None),
    }
}

/// A potentially blocking IPC open must not prevent a sibling from
/// opening its other end. Ordinary named file operations remain ordered.
fn blocking_open(receipt: &Receipt, pid: Pid, pending: &Pending) -> Result<OpenBlocking> {
    let Some(flags) = pending.flags.as_ref().ok().copied().flatten() else {
        return Ok(OpenBlocking::No);
    };
    if flags & (libc::O_NONBLOCK | libc::O_PATH) as u64 != 0
        || flags & (libc::O_CREAT | libc::O_EXCL) as u64 == (libc::O_CREAT | libc::O_EXCL) as u64
        || flags & libc::O_TMPFILE as u64 == libc::O_TMPFILE as u64
    {
        return Ok(OpenBlocking::No);
    }
    let Ok(Some(path)) = &pending.path else {
        return Ok(OpenBlocking::No);
    };
    let root = open(
        format!("/proc/{pid}/root"),
        OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )?;
    let call = pending.runtime.as_ref().context("missing runtime open")?;
    // A /proc/self link is interpreted in the calling task's PID
    // namespace. The observer cannot classify it by opening the same
    // lexical name from its own process. Resolve the captured aliases.
    let kernel_alias = call
        .kernel_entries
        .as_ref()
        .is_ok_and(|entries| !entries.is_empty());
    let canonical = if kernel_alias {
        let Some(path) = blocking_path(receipt, &root, path, call)? else {
            return Ok(OpenBlocking::Unknown);
        };
        Some(path)
    } else {
        None
    };
    let probe_path = canonical.as_ref().map_or(path.as_path(), |path| {
        Path::new(std::ffi::OsStr::from_bytes(path.as_bytes()))
    });
    let probe = openat2(
        &root,
        probe_path,
        OFlags::PATH
            | OFlags::CLOEXEC
            | if flags & libc::O_NOFOLLOW as u64 != 0 {
                OFlags::NOFOLLOW
            } else {
                OFlags::empty()
            },
        Mode::empty(),
        ResolveFlags::IN_ROOT,
    );
    let pinned = match probe {
        Ok(fd) => {
            let file = File::from(fd);
            if !blocking_type(&file, flags)? {
                return Ok(OpenBlocking::No);
            }
            Some(file)
        }
        // A missing component cannot block while the topology is pinned.
        Err(
            rustix::io::Errno::NOENT
            | rustix::io::Errno::NOTDIR
            | rustix::io::Errno::ACCESS
            | rustix::io::Errno::NAMETOOLONG,
        ) => return Ok(OpenBlocking::No),
        // A magic link may denote a named or anonymous IPC endpoint.
        // EAGAIN also requires component resolution, not an assumption
        // about the endpoint type or a failed compiler operation.
        Err(rustix::io::Errno::LOOP | rustix::io::Errno::XDEV | rustix::io::Errno::AGAIN) => None,
        Err(error) => {
            return Err(error).with_context(|| {
                format!(
                    "inspect potentially blocking open of {}",
                    probe_path.display()
                )
            });
        }
    };
    let canonical = if let Some(path) = canonical {
        path
    } else {
        let Some(path) = blocking_path(receipt, &root, path, call)? else {
            return Ok(OpenBlocking::Unknown);
        };
        path
    };
    let file = if let Some(file) = pinned {
        file
    } else {
        let name = Path::new(std::ffi::OsStr::from_bytes(canonical.as_bytes()));
        match openat2(
            &root,
            name,
            OFlags::PATH | OFlags::CLOEXEC | OFlags::NOFOLLOW,
            Mode::empty(),
            ResolveFlags::IN_ROOT | ResolveFlags::NO_MAGICLINKS,
        ) {
            Ok(fd) => File::from(fd),
            Err(_) => return Ok(OpenBlocking::Unknown),
        }
    };
    if !blocking_type(&file, flags)? {
        return Ok(OpenBlocking::No);
    }
    Ok(OpenBlocking::Named(
        file,
        ObservedPath::new(canonical.as_bytes().to_vec())?,
    ))
}

/// Shared attempt evidence, including separately launched linker processes.
/// The lock orders observations from all tracer threads and owns their one
/// aggregate metadata budget.
pub struct ObservationSession {
    shared: Arc<Mutex<ReceiptData>>,
    gate: Arc<PathGate>,
}

struct ReceiptData {
    retain_receipt: bool,
    observations: Vec<Option<RuntimeObservation>>,
    source: source::SourceScopes,
    private_mounts: BTreeMap<BuildPath, crate::TreeManifest>,
    live: Option<LiveReplay>,
    directory_identities: BTreeMap<(u64, u64), LogicalIdentity>,
    mount_numbers: mounts::MountNumbers,
    remaining: u64,
    descriptors: BTreeMap<(u64, u64), u64>,
    next_descriptor: u64,
    physical_directories: Option<BTreeSet<BuildPath>>,
    directory_snapshot: directory::Snapshot,
}

impl ObservationSession {
    /// Start one bounded execution attempt.
    ///
    /// # Errors
    /// The budget cannot contain even the receipt vector length.
    pub fn new(limit: u64) -> Result<Self> {
        Self::with_private_mounts(limit, BTreeMap::new(), None, None)
    }

    /// Start a bounded receipt with the worker's initial private topology.
    ///
    /// # Errors
    /// The mount metadata does not fit within the receipt budget.
    pub fn with_private_mounts(
        limit: u64,
        private_mounts: BTreeMap<BuildPath, crate::TreeManifest>,
        mut physical_directories: Option<BTreeSet<BuildPath>>,
        namespace: Option<&ManifestNamespace<'_>>,
    ) -> Result<Self> {
        if let Some(physical) = &mut physical_directories {
            physical.extend(private_mounts.keys().cloned());
        }
        let header = sccache_binary_codec::encoding().encoded_size(&private_mounts)?;
        Ok(Self {
            gate: Arc::default(),
            shared: Arc::new(Mutex::new(ReceiptData {
                retain_receipt: true,
                observations: Vec::new(),
                source: source::SourceScopes::default(),
                live: namespace
                    .map(|namespace| LiveReplay::new(namespace, &private_mounts))
                    .transpose()?,
                private_mounts,
                directory_identities: BTreeMap::new(),
                mount_numbers: mounts::MountNumbers::default(),
                descriptors: BTreeMap::new(),
                next_descriptor: 0,
                physical_directories,
                directory_snapshot: directory::Snapshot::default(),
                remaining: limit
                    .checked_sub(header)
                    .and_then(|remaining| remaining.checked_sub(8))
                    .context("runtime receipt limit too small")?,
            })),
        })
    }

    pub(crate) fn authorize_source_driver(&self, path: BuildPath) -> Result<()> {
        self.shared
            .lock()
            .map_err(|_| anyhow::anyhow!("runtime observation lock poisoned"))?
            .source
            .authorize(path)
    }

    /// Static execution requires the same logical filesystem, but does
    /// not need to retain or encode the complete dependency history.
    pub(crate) fn metadata_only(
        private_mounts: BTreeMap<BuildPath, crate::TreeManifest>,
        physical_directories: BTreeSet<BuildPath>,
        namespace: &ManifestNamespace<'_>,
    ) -> Result<Self> {
        let session = Self::with_private_mounts(
            u64::MAX,
            private_mounts,
            Some(physical_directories),
            Some(namespace),
        )?;
        let mut data = session
            .shared
            .lock()
            .map_err(|_| anyhow::anyhow!("runtime observation lock poisoned"))?;
        data.retain_receipt = false;
        // Bound each tracee buffer/snapshot, not the cumulative history.
        data.remaining = 64 << 20;
        drop(data);
        Ok(session)
    }

    /// Update the admitted topology under the same pathname permit as the
    /// late-input installation.
    pub(crate) fn extend_root(&self, next: &crate::TreeManifest) -> Result<()> {
        let mut data = self
            .shared
            .lock()
            .map_err(|_| anyhow::anyhow!("runtime observation lock poisoned"))?;
        if let Some(live) = &mut data.live {
            live.extend_root(next)?;
        }
        drop(data);
        Ok(())
    }

    pub(crate) fn path_permit(&self) -> Result<PathPermit> {
        self.gate.acquire()
    }

    /// The caller holds the pathname permit while inspecting and replaying
    /// the namespace. Reserved blocking opens have not completed yet and
    /// cannot change pathname topology.
    #[cfg(feature = "mapping")]
    pub(crate) fn shadowed_link_operands(
        &self,
        namespace: &crate::runtime_receipt::namespace::ManifestNamespace<'_>,
        missing: &BTreeSet<ObservedPath>,
    ) -> Result<BTreeSet<ObservedPath>> {
        let mut data = self
            .shared
            .lock()
            .map_err(|_| anyhow::anyhow!("runtime receipt lock poisoned"))?;
        if let Some(live) = &mut data.live {
            return live.shadowed_link_operands(missing);
        }
        crate::runtime_receipt::validation::shadowed_link_operands(
            namespace,
            &data.private_mounts,
            data.observations.iter().flatten(),
            missing,
        )
    }

    /// Record a successful worker-owned creation before releasing the
    /// waiting compiler. Such mutations are outside the traced process tree.
    pub(crate) fn created_node(&self, path: &BuildPath, mode: u32) -> Result<()> {
        Receipt::new(self).record(RuntimeObservation::Mutation {
            path: ObservedPath::new(path.as_bytes().to_vec())?,
            target: None,
            kind: MutationKind::CreateNode { mode },
            kernel_entries: BTreeMap::new(),
            outcome: LookupOutcome::Success {
                resolved: None,
                link: None,
                opened: None,
            },
        })
    }

    /// Snapshot completed path operations without ending the attempt.
    /// The pathname gate prevents a mutation from crossing the snapshot.
    /// Reserved blocking opens have not completed, so they cannot have
    /// contributed file data to the already emitted artifact.
    pub(crate) fn prefix(&self) -> Result<Option<RuntimeReceipt>> {
        let _permit = self.path_permit()?;
        let data = self
            .shared
            .lock()
            .map_err(|_| anyhow::anyhow!("runtime observation lock poisoned"))?;
        let receipt = RuntimeReceipt {
            incremental_guard: None,
            observations: data.observations.iter().flatten().cloned().collect(),
            private_mounts: data.private_mounts.clone(),
        };
        drop(data);
        // A live observer can still have reserved operations whose
        // completion is needed to validate the prefix. This is not a
        // reason to discard the compiler's eventual complete receipt.
        Ok(receipt.validate().is_ok().then_some(receipt))
    }

    /// Consume evidence only after every observed process has finished.
    ///
    /// # Errors
    /// An observer is still active, the lock was poisoned, or evidence is invalid.
    pub fn finish(self) -> Result<RuntimeReceipt> {
        let data = Arc::try_unwrap(self.shared)
            .map_err(|_| anyhow::anyhow!("runtime observers still active"))?
            .into_inner()
            .map_err(|_| anyhow::anyhow!("runtime receipt lock poisoned"))?;
        let receipt = RuntimeReceipt {
            incremental_guard: None,
            observations: data.observations.into_iter().flatten().collect(),
            private_mounts: data.private_mounts,
        };
        receipt.validate()?;
        Ok(receipt)
    }
}

pub(super) struct Receipt {
    shared: Arc<Mutex<ReceiptData>>,
    gate: Arc<PathGate>,
    compiler_exec: bool,
    interrupted: Option<String>,
}

impl Receipt {
    fn new(session: &ObservationSession) -> Self {
        Self {
            shared: Arc::clone(&session.shared),
            gate: Arc::clone(&session.gate),
            compiler_exec: false,
            interrupted: None,
        }
    }

    pub(super) fn path_permit(&self) -> Result<PathPermit> {
        self.gate.acquire()
    }

    pub(super) fn source_marker(&self, pid: Pid, ip: u64, args: [u64; 6]) -> Result<()> {
        // Do not touch tracee memory for an unqualified image.
        let data = self
            .shared
            .lock()
            .map_err(|_| anyhow::anyhow!("runtime observation lock poisoned"))?;
        if !data.source.qualified(pid, ip)? {
            return Ok(());
        }
        let length = usize::try_from(args[3])?;
        ensure!(length <= 4096, "oversized compiler source operand");
        drop(data);
        let path = self.read_tracee(pid, usize::try_from(args[2])?, length)?;
        let mut data = self
            .shared
            .lock()
            .map_err(|_| anyhow::anyhow!("runtime observation lock poisoned"))?;
        let observation = data.source.marker(pid, args[1], &path)?;
        drop(data);
        if let Some(observation) = observation {
            self.record(observation)?;
        }
        Ok(())
    }

    fn source_access(
        &self,
        pid: Pid,
        path: &Path,
        kind: &LookupKind,
    ) -> Result<Option<crate::runtime_receipt::source_protocol::SourceAccess>> {
        let data = self
            .shared
            .lock()
            .map_err(|_| anyhow::anyhow!("runtime observation lock poisoned"))?;
        Ok(data.source.access(pid, path, kind))
    }

    pub(super) fn source_task_ended(&self, pid: Pid) -> Result<()> {
        self.shared
            .lock()
            .map_err(|_| anyhow::anyhow!("runtime observation lock poisoned"))?
            .source
            .task_ended(pid)
    }

    pub(super) fn release_for_blocking_open(
        &self,
        pid: Pid,
        pending: &mut Pending,
    ) -> Result<bool> {
        match blocking_open(self, pid, pending)? {
            OpenBlocking::No => Ok(false),
            OpenBlocking::Unknown => Ok(true),
            OpenBlocking::Named(file, path) => {
                let mut data = self
                    .shared
                    .lock()
                    .map_err(|_| anyhow::anyhow!("runtime receipt lock poisoned"))?;
                let slot = data.observations.len();
                if data.retain_receipt {
                    data.observations.push(None);
                }
                pending
                    .runtime
                    .as_mut()
                    .context("missing runtime open")?
                    .blocking = Some(BlockedOpen { slot, file, path });
                drop(data);
                Ok(true)
            }
        }
    }

    fn record(&self, observation: RuntimeObservation) -> Result<()> {
        self.record_at(None, observation)
    }

    fn record_at(&self, slot: Option<usize>, observation: RuntimeObservation) -> Result<()> {
        let mut data = self
            .shared
            .lock()
            .map_err(|_| anyhow::anyhow!("runtime receipt lock poisoned"))?;
        if matches!(
            &observation,
            RuntimeObservation::Mutation {
                outcome: LookupOutcome::Success { .. },
                ..
            }
        ) || matches!(&observation, RuntimeObservation::Lookup { kind: LookupKind::Open { flags, .. }, outcome: LookupOutcome::Success { .. }, .. } if flags & u64::from(libc::O_CREAT.cast_unsigned()) != 0)
        {
            data.directory_snapshot.invalidate();
        }
        if slot.is_none()
            && let Some(live) = &mut data.live
        {
            live.record(&observation)?;
        }
        if !data.retain_receipt {
            return Ok(());
        }
        let size = sccache_binary_codec::encoding().encoded_size(&observation)?;
        data.remaining = data
            .remaining
            .checked_sub(size)
            .context("runtime dependency receipt exceeds budget")?;
        if let Some(slot) = slot {
            let entry = data
                .observations
                .get_mut(slot)
                .context("missing reserved runtime observation")?;
            ensure!(
                entry.is_none(),
                "runtime observation slot was already filled"
            );
            *entry = Some(observation);
        } else {
            data.observations.push(Some(observation));
        }
        drop(data);
        Ok(())
    }

    pub(super) fn interrupted(&mut self, pending: &Pending) {
        if let Some(call) = &pending.runtime {
            self.interrupted.get_or_insert_with(|| {
                format!(
                    "syscall {} ({:?})",
                    call.number,
                    pending.path.as_ref().ok().and_then(Option::as_deref)
                )
            });
        }
    }

    fn finish(self) -> Result<()> {
        ensure!(
            self.compiler_exec,
            "runtime observation did not reach compiler exec"
        );
        if let Some(interruption) = self.interrupted {
            anyhow::bail!("runtime observation lost syscall outcome: {interruption}");
        }
        Ok(())
    }

    fn read_tracee(&self, pid: Pid, address: usize, size: usize) -> Result<Vec<u8>> {
        ensure!(
            u64::try_from(size)?
                <= self
                    .shared
                    .lock()
                    .map_err(|_| anyhow::anyhow!("runtime receipt lock poisoned"))?
                    .remaining,
            "runtime observation exceeds receipt budget"
        );
        let mut bytes = vec![0; size];
        if size != 0 {
            use nix::sys::uio::{RemoteIoVec, process_vm_readv};
            let actual = process_vm_readv(
                pid,
                &mut [std::io::IoSliceMut::new(&mut bytes)],
                &[RemoteIoVec {
                    base: address,
                    len: size,
                }],
            )?;
            ensure!(actual == size, "truncated runtime tracee buffer");
        }
        Ok(bytes)
    }

    // The kernel identity is only an attempt-local routing index. Each
    // successful open gets a fresh token, so recycling a closed inode's
    // device/inode number cannot refer to an older generation in the receipt.
    fn register_descriptor(&self, pid: Pid, fd: i64) -> Result<Option<u64>> {
        let metadata = match fs::metadata(format!("/proc/{pid}/fd/{fd}")) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error.into()),
        };
        if metadata.is_dir() {
            if let Some(path) = descriptor_path(pid, i32::try_from(fd)?)?
                && !crate::runtime_receipt::kernel::mounted(&BuildPath::new(
                    path.as_os_str().as_bytes().to_vec(),
                )?)
            {
                let mut data = self
                    .shared
                    .lock()
                    .map_err(|_| anyhow::anyhow!("runtime receipt lock poisoned"))?;
                if let Some(live) = &mut data.live
                    && let Some(identity) = live.lookup_identity(
                        &path_bytes(&path)?,
                        &LookupKind::Metadata {
                            flags: 0,
                            mask: u64::MAX,
                        },
                        &BTreeMap::new(),
                    )?
                {
                    data.directory_identities
                        .insert((metadata.dev(), metadata.ino()), identity);
                }
            }
            return Ok(None);
        }
        if !metadata.is_file() && !metadata.file_type().is_symlink() {
            return Ok(None);
        }
        self.register_inode(&metadata).map(Some)
    }

    fn register_inode(&self, metadata: &fs::Metadata) -> Result<u64> {
        let mut data = self
            .shared
            .lock()
            .map_err(|_| anyhow::anyhow!("runtime receipt lock poisoned"))?;
        let token = data.next_descriptor;
        data.next_descriptor = token
            .checked_add(1)
            .context("runtime descriptor identity overflow")?;
        data.descriptors
            .insert((metadata.dev(), metadata.ino()), token);
        drop(data);
        Ok(token)
    }

    fn descriptor_at(
        &self,
        root: &impl std::os::fd::AsFd,
        logical: &BuildPath,
    ) -> Result<Option<u64>> {
        let path = Path::new(std::ffi::OsStr::from_bytes(&logical.as_bytes()[1..]));
        // Unlike IN_ROOT, ordinary statat follows the kernel's descriptor
        // jump into the actual tracee inode. Never reopen the readlink text.
        let stat = match rustix::fs::statat(root, path, rustix::fs::AtFlags::empty()) {
            Ok(stat) => stat,
            Err(rustix::io::Errno::NOENT | rustix::io::Errno::ACCESS) => return Ok(None),
            Err(error) => return Err(error.into()),
        };
        Ok(self
            .shared
            .lock()
            .map_err(|_| anyhow::anyhow!("runtime receipt lock poisoned"))?
            .descriptors
            .get(&(stat.st_dev, stat.st_ino))
            .copied())
    }

    fn outcome(
        &self,
        pid: Pid,
        pending: &Pending,
        result: i64,
        failed: bool,
    ) -> Result<LookupOutcome> {
        if failed {
            return Ok(LookupOutcome::Error(i32::try_from(
                result.checked_neg().context("invalid runtime errno")?,
            )?));
        }
        // A successful open proves the flags were readable at syscall entry.
        pending
            .flags
            .as_ref()
            .map_err(|error| anyhow::anyhow!("{error:#}"))?;
        let anonymous = pending
            .flags
            .as_ref()
            .ok()
            .copied()
            .flatten()
            .is_some_and(|flags| flags & libc::O_TMPFILE as u64 == libc::O_TMPFILE as u64);
        let resolved = if !anonymous
            && matches!(
                pending.operation,
                Operation::Open { .. } | Operation::OpenAt2 { .. }
            ) {
            descriptor_path(pid, i32::try_from(result)?)?
                .as_deref()
                .map(path_bytes)
                .transpose()?
        } else {
            None
        };
        let link = if let Operation::Readlink {
            buffer, capacity, ..
        } = pending.operation
        {
            let size = usize::try_from(result)?;
            ensure!(u64::try_from(size)? <= capacity, "invalid readlink result");
            Some(self.read_tracee(pid, buffer, size)?)
        } else {
            None
        };
        let opened = if matches!(
            pending.operation,
            Operation::Open { .. } | Operation::OpenAt2 { .. }
        ) {
            self.register_descriptor(pid, result)?
        } else {
            None
        };
        Ok(LookupOutcome::Success {
            resolved,
            link,
            opened,
        })
    }

    fn syscall_operand(
        pending: &Pending,
        result: i64,
        failed: bool,
    ) -> Result<Option<ObservedPath>> {
        match &pending.path {
            Ok(Some(path)) => Ok(Some(path_bytes(path)?)),
            // Non-filesystem descriptors (pipes, sockets) are not inputs.
            Ok(None) if matches!(pending.operation.path(), PathArgument::Descriptor(_)) => Ok(None),
            // Invalid userspace pointers and invalid descriptors don't
            // perform a filesystem lookup. Never erase a real ENOENT.
            _ if failed
                && (result == -i64::from(libc::EFAULT) || result == -i64::from(libc::EBADF)) =>
            {
                Ok(None)
            }
            _ => anyhow::bail!(
                "runtime syscall has no reconstructible pathname: {:?}",
                pending.path
            ),
        }
    }

    fn anonymous_file(&self, pid: Pid, result: i64, failed: bool) -> Result<()> {
        if !failed && let Some(opened) = self.register_descriptor(pid, result)? {
            self.record(RuntimeObservation::AnonymousFile { opened })?;
        }
        Ok(())
    }

    fn unsupported_syscall(number: u64, failed: bool) -> Result<()> {
        ensure!(
            failed,
            "unmodeled runtime filesystem syscall succeeded: {number}"
        );
        Ok(())
    }

    fn lookup_identity(
        data: &mut ReceiptData,
        pid: Pid,
        pending: &Pending,
        call: &Call,
        kind: &LookupKind,
    ) -> Result<Option<LogicalIdentity>> {
        if data.live.is_none() {
            return Ok(None);
        }
        Ok(if call.descriptor_only {
            let fd = match pending.operation.path() {
                PathArgument::Descriptor(fd) => fd,
                PathArgument::Name { dir, .. } => dir,
            };
            let physical = if fd == libc::AT_FDCWD {
                format!("/proc/{pid}/cwd")
            } else {
                format!("/proc/{pid}/fd/{fd}")
            };
            let metadata = fs::metadata(physical)?;
            let key = (metadata.dev(), metadata.ino());
            if let Some(opened) = data.descriptors.get(&key).copied() {
                data.live
                    .as_ref()
                    .context("missing live namespace")?
                    .descriptor_identity(opened)?
            } else if let Some(identity) = data.directory_identities.get(&key) {
                Some(*identity)
            } else if fd == libc::AT_FDCWD {
                let operand = pending
                    .path
                    .as_ref()
                    .map_err(|error| anyhow::anyhow!("{error:#}"))?
                    .as_deref()
                    .context("missing runtime cwd")?;
                data.live
                    .as_mut()
                    .context("missing live namespace")?
                    .lookup_identity(&path_bytes(operand)?, kind, &BTreeMap::new())?
            } else {
                // Inherited descriptors are execution resources, not names
                // in the admitted input tree. Do not follow worker paths.
                None
            }
        } else {
            let operand = pending
                .path
                .as_ref()
                .map_err(|error| anyhow::anyhow!("{error:#}"))?
                .as_deref()
                .context("missing metadata operand")?;
            let aliases = call
                .kernel_entries
                .as_ref()
                .map_err(|error| anyhow::anyhow!("{error:#}"))?;
            data.live
                .as_mut()
                .context("missing live namespace")?
                .lookup_identity(&path_bytes(operand)?, kind, aliases)?
        })
    }

    fn record_descriptor_metadata(&self, pid: Pid, pending: &Pending, call: &Call) -> Result<()> {
        if !matches!(call.kind, CallKind::Lookup(LookupKind::Metadata { .. })) {
            return Ok(());
        }
        let data = self
            .shared
            .lock()
            .map_err(|_| anyhow::anyhow!("runtime receipt lock poisoned"))?;
        if !data.source.authorized() || !data.retain_receipt {
            return Ok(());
        }
        let fd = match pending.operation.path() {
            PathArgument::Descriptor(fd) => fd,
            PathArgument::Name { dir, .. } => dir,
        };
        if fd == libc::AT_FDCWD {
            return Ok(());
        }
        let metadata = fs::metadata(format!("/proc/{pid}/fd/{fd}"))?;
        let opened = data
            .descriptors
            .get(&(metadata.dev(), metadata.ino()))
            .copied();
        drop(data);
        if let Some(opened) = opened {
            self.record(RuntimeObservation::DescriptorMetadata {
                opened,
                source_access: call.source_access.filter(|role| {
                    *role != crate::runtime_receipt::source_protocol::SourceAccess::Startup
                }),
            })?;
        }
        Ok(())
    }

    fn normalize_metadata(&self, pid: Pid, pending: &Pending, call: &Call) -> Result<()> {
        let CallKind::Lookup(kind) = &call.kind else {
            return Ok(());
        };
        if !matches!(kind, LookupKind::Metadata { .. } | LookupKind::Filesystem) {
            return Ok(());
        }
        let mut data = self
            .shared
            .lock()
            .map_err(|_| anyhow::anyhow!("runtime receipt lock poisoned"))?;
        let Some(identity) = Self::lookup_identity(&mut data, pid, pending, call, kind)? else {
            return Ok(());
        };
        if let Some(address) = call.filesystem_buffer {
            drop(data);
            return filesystem::normalize(pid, address, identity);
        }
        let Operation::Metadata { result, .. } = pending.operation else {
            return Ok(());
        };
        let buffer = result.read(pid)?;
        let mount = if let Some((raw, unique)) = buffer.mount_number() {
            let ReceiptData {
                live,
                mount_numbers,
                ..
            } = &mut *data;
            let live = live.as_ref().context("missing live namespace")?;
            if identity.anonymous {
                Some(live.mount_number(None, unique)?)
            } else {
                let path = mount_numbers.resolve(pid, raw, unique)?;
                Some(live.mount_number(Some(path), unique)?)
            }
        } else {
            None
        };
        drop(data);
        buffer.logical_identity(pid, identity, mount)
    }

    fn normalize_directory(
        &self,
        pid: Pid,
        address: usize,
        path: &ObservedPath,
        entries: &[DirectoryEntry],
        aliases: &BTreeMap<BuildPath, PathKind>,
        bytes: &mut [u8],
    ) -> Result<()> {
        let mut data = self
            .shared
            .lock()
            .map_err(|_| anyhow::anyhow!("runtime receipt lock poisoned"))?;
        let Some(live) = &mut data.live else {
            return Ok(());
        };
        let identities = live.directory_identities(path, entries, aliases)?;
        drop(data);
        let mut remaining = &mut *bytes;
        for identity in identities {
            let length = usize::from(u16::from_ne_bytes(
                remaining
                    .get(16..18)
                    .context("truncated directory record")?
                    .try_into()?,
            ));
            ensure!(
                length >= 19 && length <= remaining.len(),
                "invalid directory record length"
            );
            if let Some(ino) = identity {
                remaining[..8].copy_from_slice(&ino.to_ne_bytes());
            }
            remaining = &mut remaining[length..];
        }
        ensure!(remaining.is_empty(), "directory identity count mismatch");
        // Both actual and synthesized directory records pass through this
        // one numeric identity rewrite before the tracee can consume them.
        super::write_bytes(pid, address, bytes)
    }

    pub(super) fn syscall(
        &self,
        pid: Pid,
        mut pending: Pending,
        result: i64,
        failed: bool,
    ) -> Result<()> {
        let call = pending
            .runtime
            .take()
            .context("missing runtime syscall entry")?;
        if !failed {
            self.normalize_metadata(pid, &pending, &call)?;
            if call.descriptor_only {
                self.record_descriptor_metadata(pid, &pending, &call)?;
            }
        }
        if call.descriptor_only || matches!(call.kind, CallKind::DirectorySeek(None)) {
            return Ok(());
        }
        match call.kind {
            CallKind::AnonymousFile => return self.anonymous_file(pid, result, failed),
            CallKind::Unsupported(number) => return Self::unsupported_syscall(number, failed),
            _ => {}
        }
        let Some(path) = Self::syscall_operand(&pending, result, failed)? else {
            return Ok(());
        };
        match call.kind {
            CallKind::Directory(directory) => {
                return directory.observe(self, pid, path, result, call.kernel_entries?);
            }
            CallKind::DirectorySeek(Some(seek)) => {
                let extent = seek.complete(pid, result)?;
                return self.record(RuntimeObservation::DirectoryExtent {
                    path,
                    extent,
                    kernel_entries: call.kernel_entries?,
                });
            }
            _ => {}
        }
        let mut outcome = self.outcome(pid, &pending, result, failed)?;
        let slot = call
            .blocking
            .map(|blocked| blocked.complete(pid, result, &mut outcome))
            .transpose()?
            .flatten();
        match call.kind {
            CallKind::Lookup(mut kind) => {
                let mut kernel_entries = call.kernel_entries?;
                if let LookupKind::Execute {
                    missing_interpreters,
                    inaccessible_script,
                    ..
                } = &mut kind
                    && outcome == LookupOutcome::Error(libc::ENOENT)
                {
                    let selection = call.exec.context("missing executable entry capture")??;
                    (kernel_entries, *missing_interpreters, *inaccessible_script) =
                        selection.missing()?;
                }
                self.record_at(
                    slot,
                    RuntimeObservation::Lookup {
                        source_access: call.source_access,
                        path,
                        kind,
                        outcome,
                        kernel_entries,
                    },
                )
            }
            CallKind::Mutation { kind, target } => {
                let target = target?.as_deref().map(path_bytes).transpose()?;
                self.record(RuntimeObservation::Mutation {
                    path,
                    target,
                    kind,
                    outcome,
                    kernel_entries: call.kernel_entries?,
                })
            }
            CallKind::Symlink { target } => {
                let target = match target {
                    Ok(target) => target,
                    Err(_) if failed && result == -i64::from(libc::EFAULT) => return Ok(()),
                    Err(error) => return Err(error),
                };
                self.record(RuntimeObservation::Mutation {
                    path,
                    target: None,
                    kind: MutationKind::Symlink { target },
                    outcome,
                    kernel_entries: call.kernel_entries?,
                })
            }
            CallKind::Directory(_)
            | CallKind::DirectorySeek(_)
            | CallKind::AnonymousFile
            | CallKind::Unsupported(_) => {
                anyhow::bail!("unreachable runtime syscall class")
            }
        }
    }

    pub(super) fn executed(&mut self, pid: Pid, pending: Option<Pending>) -> Result<()> {
        let Some(pending) = pending else {
            ensure!(
                !self.compiler_exec,
                "unobserved runtime executable transition"
            );
            return Ok(());
        };
        if !self.compiler_exec {
            self.shared
                .lock()
                .map_err(|_| anyhow::anyhow!("runtime observation lock poisoned"))?
                .source
                .bind_primary(pid);
        }
        self.compiler_exec = true;
        let selection = pending
            .runtime
            .context("missing runtime exec entry")?
            .exec
            .context("missing executable entry capture")??;
        self.record(selection.installed(self, pid)?)
    }
}

/// Parse the actual bytes returned by getdents, including order and EOF.
fn directory_entries(
    mut bytes: &[u8],
    format: DirectoryFormat,
    start: i64,
) -> Result<(Vec<DirectoryEntry>, i64)> {
    let mut entries = Vec::new();
    let mut next = start;
    while !bytes.is_empty() {
        let length = usize::from(u16::from_ne_bytes(
            bytes
                .get(16..18)
                .context("truncated directory record")?
                .try_into()?,
        ));
        let record = bytes
            .get(..length)
            .context("invalid directory record length")?;
        next = i64::from_ne_bytes(
            record
                .get(8..16)
                .context("missing directory cookie")?
                .try_into()?,
        );
        let (kind, name) = match format {
            DirectoryFormat::Native64 => (
                *record.get(18).context("missing directory entry type")?,
                record.get(19..).context("missing directory entry name")?,
            ),
            #[cfg(target_arch = "x86_64")]
            DirectoryFormat::Legacy => (
                *record.last().context("missing directory entry type")?,
                record
                    .get(18..length.saturating_sub(1))
                    .context("missing directory entry name")?,
            ),
        };
        let end = name
            .iter()
            .position(|byte| *byte == 0)
            .context("unterminated directory entry name")?;
        ensure!(
            end > 0 && !name[..end].contains(&b'/'),
            "invalid directory entry name"
        );
        entries.push(DirectoryEntry {
            name: name[..end].to_vec(),
            kind,
        });
        bytes = &bytes[length..];
    }
    Ok((entries, next))
}

/// Create the observation filter for installation after sandbox setup.
///
/// # Errors
/// Filter generation or private descriptor I/O failed.
pub fn filter_file(private: &Path) -> Result<File> {
    let mut file = tempfile::tempfile_in(private)?;
    for instruction in filter(DiscoveryMode::Observe, true)? {
        file.write_all(&instruction.code.to_ne_bytes())?;
        file.write_all(&[instruction.jt, instruction.jf])?;
        file.write_all(&instruction.k.to_ne_bytes())?;
    }
    file.rewind()?;
    Ok(file)
}

fn observe_on_tracer(
    mut command: Command,
    monitor: &QueryMonitor,
    session: &ObservationSession,
) -> Result<ExitStatus> {
    let receipt = Receipt::new(session);
    // SAFETY: only PTRACE_TRACEME is called before launcher exec. The
    // syscall filter is installed by Bubblewrap after namespace setup.
    unsafe {
        command.pre_exec(|| ptrace::traceme().map_err(std::io::Error::from));
    }
    let child = crate::process_spawn::spawn(command)?;
    let root = Pid::from_raw(i32::try_from(child.id())?);
    let mut tracees = Tracees::new(monitor);
    let mut observations = Observations {
        projected_metadata: None,
        runtime: Some(receipt),
        private: Path::new("/"),
        excluded: BTreeSet::new(),
        writable: BTreeSet::new(),
        physical_metadata: std::collections::BTreeMap::new(),
        descriptor_origins: super::DescriptorOrigins::default(),
        output_descriptors: BTreeMap::new(),
        output_pending: BTreeMap::new(),
        paths: super::DiscoveryPaths::default(),
        incomplete: None,
        mode: DiscoveryMode::Observe,
        launcher_state: None,
        initial_launcher: None,
    };
    let status = trace(root, &mut observations, &mut tracees)?;
    observations
        .runtime
        .take()
        .context("missing runtime receipt")?
        .finish()?;
    Ok(status)
}

/// Observe a command with an already installed sandbox observation filter.
///
/// The caller owns redirected diagnostics and the absolute execution
/// deadline. This function owns the tracee tree and joins it on all paths.
///
/// # Errors
/// Setup, tracing, incomplete receipt, cancellation, or receipt budget failure.
pub fn observe_command(
    command: Command,
    session: &ObservationSession,
    check: &mut Checkpoint<'_>,
) -> Result<ExitStatus> {
    check()?;
    let monitor = QueryMonitor::new()?;
    let (send, receive) = mpsc::sync_channel(1);
    std::thread::scope(|scope| {
        let monitor = &monitor;
        let tracer = std::thread::Builder::new()
            .name("runtime-observer".into())
            .spawn_scoped(scope, move || {
                let result = observe_on_tracer(command, monitor, session);
                let _ = send.send(result);
            })?;
        let result = loop {
            match receive.recv_timeout(Duration::from_millis(20)) {
                Ok(result) => break result,
                Err(RecvTimeoutError::Disconnected) => {
                    break Err(anyhow::anyhow!("runtime observation tracer terminated"));
                }
                Err(RecvTimeoutError::Timeout) => {
                    if let Err(error) = check() {
                        monitor.stop();
                        break Err(error);
                    }
                }
            }
        };
        tracer
            .join()
            .map_err(|_| anyhow::anyhow!("runtime observation tracer panicked"))?;
        check()?;
        result
    })
}
