//! Effect checks for a launcher that will be discarded at its next exec.
//! Pathname validation alone cannot authorize an open: a replacement between
//! validation and open could activate a device or consume a FIFO.
use anyhow::{Context, Result, ensure};
use nix::unistd::Pid;
use rustix::fs::{FileType, Mode, OFlags, ResolveFlags, fstat, fstatfs, open, openat2};
use std::{
    collections::BTreeMap,
    fs, io,
    os::{
        fd::{AsRawFd, OwnedFd},
        unix::fs::{FileTypeExt, MetadataExt},
    },
    path::{Path, PathBuf},
};

/// State surviving exec which cannot be expressed as compiler argv/env/cwd.
/// This is necessary evidence, not sufficient evidence of transparency:
/// a write followed by restoration of this state is still a side effect.
#[derive(PartialEq, Eq)]
pub(super) struct ProcessState {
    status: BTreeMap<String, String>,
    descriptors: BTreeMap<i32, DescriptorState>,
    limits: Vec<u8>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum DescriptorAccess {
    Read,
    PrivatePipe,
    Write,
}

#[derive(PartialEq, Eq)]
struct DescriptorState {
    link: PathBuf,
    info: Vec<u8>,
    identity: (u64, u64),
}

impl ProcessState {
    pub(super) fn capture(pid: Pid) -> Result<Self> {
        let proc = PathBuf::from(format!("/proc/{pid}"));
        let status_text = fs::read_to_string(proc.join("status"))?;
        let mut status = BTreeMap::new();
        // Caught dispositions reset during exec, but ignored dispositions
        // and the signal mask survive it. FDSize is allocation capacity, not
        // an inherited descriptor. Compare the actual descriptor table.
        for field in [
            "Umask",
            "Uid",
            "Gid",
            "Groups",
            "NSpgid",
            "NSsid",
            "SigBlk",
            "SigIgn",
            "CapInh",
            "CapPrm",
            "CapEff",
            "CapBnd",
            "CapAmb",
            "NoNewPrivs",
            "Seccomp",
            "Seccomp_filters",
            "Cpus_allowed",
            "Mems_allowed",
        ] {
            let value = status_text
                .lines()
                .find_map(|line| line.split_once(':').filter(|(key, _)| *key == field))
                .with_context(|| format!("missing launcher state field {field}"))?
                .1;
            status.insert(field.to_owned(), value.trim().to_owned());
        }
        let mut descriptors = BTreeMap::new();
        for entry in fs::read_dir(proc.join("fd"))? {
            let entry = entry?;
            let number: i32 = entry
                .file_name()
                .to_str()
                .context("non-numeric descriptor")?
                .parse()?;
            let link = fs::read_link(entry.path())?;
            let info = sccache_bounded_io::read(
                fs::File::open(proc.join("fdinfo").join(number.to_string()))?,
                64 * 1024,
            )?;
            let metadata = fs::metadata(entry.path())?;
            descriptors.insert(
                number,
                DescriptorState {
                    link,
                    info,
                    identity: (metadata.dev(), metadata.ino()),
                },
            );
            ensure!(
                descriptors.len() <= 1024,
                "launcher inherited too many descriptors"
            );
        }
        let limits = sccache_bounded_io::read(fs::File::open(proc.join("limits"))?, 64 * 1024)?;
        Ok(Self {
            status,
            descriptors,
            limits,
        })
    }

    pub(super) fn inherited_stdio_only(&self) -> bool {
        self.descriptors.keys().copied().eq(0..=2)
    }

    /// Forked processes have independent descriptor tables. The only
    /// initially inherited capabilities are stdio; opens are brokered
    /// read-only regular files/directories, and descriptor passing is not
    /// admitted. Thus an anonymous pipe not present at launch belongs
    /// entirely to this probe, even after dup or fork moves it onto stdio.
    fn descriptor_access(&self, pid: Pid, fd: i32, access: DescriptorAccess) -> Result<bool> {
        let path = PathBuf::from(format!("/proc/{pid}/fd/{fd}"));
        let metadata = match fs::metadata(&path) {
            Ok(metadata) => metadata,
            // No other thread shares this table. Allow the real EBADF.
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(true),
            Err(error) => return Err(error.into()),
        };
        let identity = (metadata.dev(), metadata.ino());
        let pipe = metadata.file_type().is_fifo()
            && fs::read_link(path)?
                .as_os_str()
                .as_encoded_bytes()
                .starts_with(b"pipe:[");
        if let Some((number, _)) = self
            .descriptors
            .iter()
            .find(|(_, entry)| entry.identity == identity)
        {
            // stdout/stderr are private capture pipes installed by the
            // tracer. Writing them has no caller filesystem effect.
            return Ok(access == DescriptorAccess::Write && pipe && matches!(number, 1 | 2));
        }
        Ok(pipe || (access == DescriptorAccess::Read && (metadata.is_file() || metadata.is_dir())))
    }
}

/// Read-only pathname resolution pins the object with `O_PATH` before its
/// contents can be opened. A procfd reopen refers to that exact inode even
/// when the original name is replaced. Never reopen a special file.
struct PinnedRead {
    inode: OwnedFd,
}

impl PinnedRead {
    fn resolve(
        directory: &OwnedFd,
        path: &Path,
        flags: OFlags,
        resolve: ResolveFlags,
    ) -> io::Result<Self> {
        let pin_flags =
            OFlags::PATH | OFlags::CLOEXEC | (flags & (OFlags::NOFOLLOW | OFlags::DIRECTORY));
        let inode = openat2(
            directory,
            path,
            pin_flags,
            Mode::empty(),
            resolve | ResolveFlags::NO_MAGICLINKS,
        )?;
        Ok(Self { inode })
    }

    fn reopen(self, flags: OFlags, proc_record: Option<&Path>) -> Result<OwnedFd> {
        ensure!(
            read_only_flags(flags),
            "launcher attempted a mutable file open"
        );
        let metadata = fstat(&self.inode)?;
        let kind = FileType::from_raw_mode(metadata.st_mode);
        ensure!(
            matches!(kind, FileType::RegularFile | FileType::Directory),
            "launcher attempted to open a non-regular filesystem object"
        );
        // procfs/sysfs and other kernel pseudo-files can implement arbitrary
        // behavior behind a regular-file mode. Admit ordinary storage and
        // only explicitly modeled procfs observation records.
        let fs_type = fstatfs(&self.inode)?.f_type;
        let procfd = PathBuf::from(format!("/proc/self/fd/{}", self.inode.as_raw_fd()));
        let admitted_proc = fs_type == 0x9fa0
            && proc_record.is_some_and(|expected| {
                fs::read_link(&procfd).is_ok_and(|actual| actual == expected)
            });
        ensure!(
            admitted_proc
                || matches!(
                    fs_type,
                    0xef53
                        | 0x9123_683e
                        | 0x2fc1_2fc1
                        | 0x0102_1994
                        | 0x794c_7630
                        | 0x5846_5342
                        | 0x0102_1997
                        | 0xf2f5_2010
                        | 0x3153_464a
                        | 0x5265_4973
                ),
            "launcher attempted to open an unmodeled filesystem type {fs_type:#x}"
        );
        if flags.contains(OFlags::PATH) {
            return Ok(self.inode);
        }
        // NOFOLLOW applied to the original name, not the deliberate procfd
        // magic link. A pinned symlink was already rejected above.
        let reopened = open(
            &procfd,
            (flags - OFlags::NOFOLLOW) | OFlags::CLOEXEC,
            Mode::empty(),
        )?;
        let actual = fstat(&reopened)?;
        ensure!(
            actual.st_dev == metadata.st_dev && actual.st_ino == metadata.st_ino,
            "launcher read-open identity changed"
        );
        Ok(reopened)
    }
}

/// The initial exec must install the script interpreter, not a compiler
/// which replaced the script between inspection and process creation.
pub(super) struct InitialLauncher {
    program: PathBuf,
    arguments: Vec<std::ffi::OsString>,
    interpreter: crate::FileVersion,
}

impl InitialLauncher {
    pub(super) fn capture(command: &std::process::Command) -> Result<Self> {
        let program = PathBuf::from(command.get_program());
        let interpreter = interpreter_identity(&program)?
            .context("guarded launcher does not install a script interpreter")?;
        Ok(Self {
            program,
            arguments: command.get_args().map(std::ffi::OsStr::to_owned).collect(),
            interpreter,
        })
    }

    pub(super) fn verify(&self, pid: Pid) -> Result<()> {
        let proc = PathBuf::from(format!("/proc/{pid}"));
        ensure!(
            crate::FileVersion::from(&fs::metadata(proc.join("exe"))?) == self.interpreter,
            "initial launcher interpreter changed"
        );
        let image = fs::read_link(proc.join("exe"))?;
        let boundary = super::ExecBoundary::capture(
            pid,
            self.program.clone(),
            image,
            fs::read_link(proc.join("cwd"))?,
        )?;
        let prefix = boundary
            .argv
            .strip_suffix(self.arguments.as_slice())
            .context("initial launcher arguments changed")?;
        ensure!(
            prefix.len() >= 2
                && prefix[1..]
                    .iter()
                    .any(|arg| arg == self.program.as_os_str()),
            "initial exec no longer installed the script invocation"
        );
        Ok(())
    }
}

/// Inspect the ordinary storage object through a pinned descriptor, not a
/// possibly replaced pathname. Return None for a terminal ELF executable.
fn interpreter_identity(program: &Path) -> Result<Option<crate::FileVersion>> {
    use std::io::Read as _;
    ensure!(program.is_absolute(), "guarded launcher path is relative");
    let root = open(
        "/",
        OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )?;
    let mut current = program.to_owned();
    for depth in 0..=4 {
        let pinned = PinnedRead::resolve(&root, &current, OFlags::RDONLY, ResolveFlags::empty())?;
        let mut file = fs::File::from(pinned.reopen(OFlags::RDONLY, None)?);
        let mut prefix = Vec::new();
        (&mut file).take(256).read_to_end(&mut prefix)?;
        if let Some(interpreter) = crate::executable::shebang_interpreter(&prefix)? {
            ensure!(
                interpreter.is_absolute() && depth < 4,
                "unmodeled launcher interpreter chain"
            );
            current = interpreter;
        } else {
            ensure!(
                prefix.starts_with(b"\x7fELF"),
                "unsupported launcher image format"
            );
            return if depth == 0 {
                Ok(None)
            } else {
                Ok(Some(crate::FileVersion::from(&file.metadata()?)))
            };
        }
    }
    anyhow::bail!("launcher interpreter chain too deep")
}

/// Continue a kernel-selected interpreter under the same syscall guard.
/// Never mistake the interpreter's argv for the terminal compiler argv.
pub(super) fn script_transition(pid: Pid, boundary: &super::ExecBoundary) -> Result<bool> {
    let Some(interpreter) = interpreter_identity(&boundary.invoked)? else {
        return Ok(false);
    };
    ensure!(
        crate::FileVersion::from(&fs::metadata(format!("/proc/{pid}/exe"))?) == interpreter
            && boundary
                .argv
                .iter()
                .skip(1)
                .any(|arg| boundary.cwd.join(arg) == boundary.invoked),
        "nested launcher interpreter or installed script invocation changed"
    );
    Ok(true)
}

pub(super) fn installed_image(pid: Pid) -> Result<super::GuardedImage> {
    use std::io::Read as _;
    const MAX_IMAGE: u64 = 256 * 1024 * 1024;
    let path = PathBuf::from(format!("/proc/{pid}/exe"));
    let file = fs::File::open(path)?;
    let metadata = file.metadata()?;
    // The kernel has installed the file and holds its executable write
    // exclusion. Bound the hash independently of the tracee's memory limits.
    ensure!(
        metadata.is_file() && metadata.len() <= MAX_IMAGE,
        "unmodeled selected executable size"
    );
    let version = crate::FileVersion::from(&metadata);
    let mut digest = blake3::Hasher::new();
    digest.update_reader((&file).take(MAX_IMAGE + 1))?;
    ensure!(
        crate::FileVersion::from(&file.metadata()?) == version,
        "selected executable changed during capture"
    );
    Ok(super::GuardedImage {
        digest: crate::ContentId(*digest.finalize().as_bytes()),
        version,
    })
}

fn read_only_flags(flags: OFlags) -> bool {
    let allowed = OFlags::CLOEXEC
        | OFlags::NOFOLLOW
        | OFlags::DIRECTORY
        | OFlags::NONBLOCK
        | OFlags::NOCTTY
        | OFlags::NOATIME
        | OFlags::PATH
        | OFlags::DIRECT
        | OFlags::SYNC
        | OFlags::DSYNC
        | OFlags::LARGEFILE;
    (flags - allowed).is_empty()
}

/// The seccomp listener is transferred before the initial exec. It is
/// close-on-exec and therefore is not visible to the launcher.
pub(super) fn install_listener(
    program: &libc::sock_fprog,
    transport: &std::os::unix::net::UnixDatagram,
) -> io::Result<()> {
    use rustix::net::{SendAncillaryBuffer, SendAncillaryMessage, SendFlags, sendmsg};
    use std::{
        io::IoSlice,
        mem::MaybeUninit,
        os::fd::{AsFd, FromRawFd},
    };
    // SAFETY: program points to the immutable filter for this syscall; the
    // kernel returns an owned descriptor on success.
    let fd = unsafe {
        libc::syscall(
            libc::SYS_seccomp,
            libc::SECCOMP_SET_MODE_FILTER,
            libc::SECCOMP_FILTER_FLAG_NEW_LISTENER,
            program,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let fd = i32::try_from(fd).map_err(io::Error::other)?;
    // SAFETY: the successful seccomp syscall returned a fresh descriptor.
    let listener = unsafe { OwnedFd::from_raw_fd(fd) };
    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
    let mut control = SendAncillaryBuffer::new(&mut space);
    let descriptors = [listener.as_fd()];
    if !control.push(SendAncillaryMessage::ScmRights(&descriptors)) {
        return Err(io::Error::other("seccomp listener transfer overflow"));
    }
    if sendmsg(
        transport,
        &[IoSlice::new(&[1])],
        &mut control,
        SendFlags::NOSIGNAL,
    )? != 1
    {
        return Err(io::Error::other("incomplete seccomp listener transfer"));
    }
    Ok(())
}

pub(super) fn receive_listener(transport: &std::os::unix::net::UnixDatagram) -> Result<OwnedFd> {
    use rustix::net::{RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, recvmsg};
    use std::{io::IoSliceMut, mem::MaybeUninit};
    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
    let mut control = RecvAncillaryBuffer::new(&mut space);
    let mut byte = [0];
    let received = recvmsg(
        transport,
        &mut [IoSliceMut::new(&mut byte)],
        &mut control,
        RecvFlags::CMSG_CLOEXEC | RecvFlags::DONTWAIT,
    )?;
    ensure!(
        received.bytes == 1 && byte == [1],
        "invalid seccomp listener transfer"
    );
    let mut listener = None;
    for message in control.drain() {
        let RecvAncillaryMessage::ScmRights(descriptors) = message else {
            anyhow::bail!("unexpected seccomp listener message");
        };
        for fd in descriptors {
            ensure!(listener.replace(fd).is_none(), "multiple seccomp listeners");
        }
    }
    listener.context("missing seccomp listener")
}

enum OpenOutcome {
    Descriptor(OwnedFd),
    Error(i32),
}

fn tracee_directory(pid: Pid, fd: i32) -> io::Result<OwnedFd> {
    let proc = PathBuf::from(format!("/proc/{pid}"));
    let path = if fd == libc::AT_FDCWD {
        proc.join("cwd")
    } else {
        proc.join("fd").join(fd.to_string())
    };
    open(
        path,
        OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(Into::into)
}

fn no_controlling_terminal(pid: Pid) -> Result<bool> {
    let stat = fs::read_to_string(format!("/proc/{pid}/stat"))?;
    let (_, fields) = stat.rsplit_once(')').context("invalid launcher stat")?;
    // Fields after comm start with state (3); tty_nr is field 7.
    Ok(fields.split_whitespace().nth(4).context("missing tty_nr")? == "0")
}

fn file_open(pid: Pid, call: &libc::seccomp_data) -> Result<(OpenOutcome, bool)> {
    let args = call.args;
    let number = libc::c_long::from(call.nr);
    let (directory, address, raw_flags, resolve) = if number == libc::SYS_openat2 {
        ensure!(args[3] == 24, "unmodeled openat2 structure size");
        let bytes = super::read_bytes::<24>(pid, usize::try_from(args[2])?)?;
        let flags = u64::from_ne_bytes(bytes[..8].try_into()?);
        let mode = u64::from_ne_bytes(bytes[8..16].try_into()?);
        let resolve = u64::from_ne_bytes(bytes[16..].try_into()?);
        ensure!(mode == 0, "launcher requested openat2 creation mode");
        (
            descriptor(args[0]),
            args[1],
            flags,
            ResolveFlags::from_bits_retain(resolve),
        )
    } else {
        #[cfg(target_arch = "x86_64")]
        if number == libc::SYS_open {
            return open_path(pid, libc::AT_FDCWD, args[0], args[1], ResolveFlags::empty());
        }
        ensure!(
            number == libc::SYS_openat,
            "unexpected launcher open notification"
        );
        (descriptor(args[0]), args[1], args[2], ResolveFlags::empty())
    };
    open_path(pid, directory, address, raw_flags, resolve)
}

/// These procfs seq-files are side-effect-free read-only observations used
/// by ordinary dynamically linked helpers (`SELinux` and systemd in
/// particular). Resolve self against the tracee, never the broker. Other
/// procfs files, magic links, and relative-root openat2 requests remain
/// outside this contract.
fn proc_observation(pid: Pid, path: &Path, resolve: ResolveFlags) -> Option<PathBuf> {
    if !resolve.is_empty() {
        return None;
    }
    if path == Path::new("/proc/filesystems") {
        return Some(path.to_owned());
    }
    let task = PathBuf::from(format!("/proc/{pid}"));
    if path == Path::new("/proc/mounts") {
        return Some(task.join("mounts"));
    }
    let thread = task.join("task").join(pid.to_string());
    for (prefix, target) in [
        (Path::new("/proc/self"), &task),
        (Path::new("/proc/thread-self"), &thread),
        (task.as_path(), &task),
        (thread.as_path(), &thread),
    ] {
        if let Ok(name) = path.strip_prefix(prefix)
            && matches!(name.to_str(), Some("maps" | "mounts" | "mountinfo"))
        {
            return Some(target.join(name));
        }
    }
    None
}

fn open_path(
    pid: Pid,
    directory: i32,
    address: u64,
    raw_flags: u64,
    resolve: ResolveFlags,
) -> Result<(OpenOutcome, bool)> {
    let path = super::read_path(pid, usize::try_from(address)?)?;
    let flags = OFlags::from_bits_retain(u32::try_from(raw_flags)?);
    let cloexec = flags.contains(OFlags::CLOEXEC);
    // An absolute path ignores dirfd except for openat2's explicit
    // relative-root policies.
    let dir = if path.is_absolute()
        && !resolve.intersects(ResolveFlags::IN_ROOT | ResolveFlags::BENEATH)
    {
        tracee_directory(pid, libc::AT_FDCWD)?
    } else {
        tracee_directory(pid, directory)?
    };
    let proc_record = proc_observation(pid, &path, resolve);
    let lookup = proc_record.as_deref().unwrap_or(&path);
    let pinned = match PinnedRead::resolve(&dir, lookup, flags, resolve) {
        Ok(pinned) => pinned,
        Err(error)
            if matches!(
                error.raw_os_error(),
                Some(libc::ENOENT | libc::ENOTDIR | libc::EACCES)
            ) =>
        {
            ensure!(
                read_only_flags(flags),
                "launcher attempted a mutable file open"
            );
            return Ok((
                OpenOutcome::Error(error.raw_os_error().context("missing open error")?),
                cloexec,
            ));
        }
        Err(error) => return Err(error).context("unmodeled launcher pathname lookup"),
    };
    // Noninteractive Bash attempts a controlling-terminal open before
    // interpreting a script. Without a controlling terminal the real
    // Linux tty driver returns ENXIO. Never actually open the device.
    let metadata = fstat(&pinned.inode)?;
    if FileType::from_raw_mode(metadata.st_mode) == FileType::CharacterDevice
        && metadata.st_rdev == rustix::fs::makedev(5, 0)
        && flags == (OFlags::RDWR | OFlags::NONBLOCK)
        && no_controlling_terminal(pid)?
    {
        return Ok((OpenOutcome::Error(libc::ENXIO), cloexec));
    }
    match pinned.reopen(flags, proc_record.as_deref()) {
        Ok(fd) => Ok((OpenOutcome::Descriptor(fd), cloexec)),
        Err(error) => {
            if let Some(errno) = error.downcast_ref::<rustix::io::Errno>() {
                return Ok((OpenOutcome::Error(errno.raw_os_error()), cloexec));
            }
            Err(error).with_context(|| format!("launcher read-open {}", path.display()))
        }
    }
}

const fn descriptor(value: u64) -> i32 {
    let bytes = value.to_le_bytes();
    i32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])
}

/// Admit fork-like processes, never threads, shared fd tables, untraced
/// children, namespace transitions or children reparented outside the probe.
/// vfork shares memory only while its sole sharing parent is suspended.
const fn private_clone(flags: u64) -> bool {
    let allowed = (libc::CLONE_CHILD_CLEARTID
        | libc::CLONE_CHILD_SETTID
        | libc::CLONE_PARENT_SETTID
        | libc::CLONE_VM
        | libc::CLONE_VFORK) as u64;
    flags & 0xff == libc::SIGCHLD as u64
        && flags & !(allowed | 0xff) == 0
        && (flags & libc::CLONE_VM as u64 == 0 || flags & libc::CLONE_VFORK as u64 != 0)
}

fn private_clone3(pid: Pid, address: u64, size: u64) -> Result<bool> {
    let address = usize::try_from(address)?;
    let bytes = super::read_bytes::<64>(pid, address)?;
    let word = |offset: usize| -> Result<u64> {
        Ok(u64::from_ne_bytes(bytes[offset..offset + 8].try_into()?))
    };
    let flags = word(0)?;
    let signal = word(32)?;
    // No set_tid array, cgroup placement or unknown future fields.
    let extra_clear = match size {
        64 => true,
        80 => super::read_bytes::<16>(
            pid,
            address.checked_add(64).context("clone3 pointer overflow")?,
        )?
        .iter()
        .all(|&b| b == 0),
        88 => super::read_bytes::<24>(
            pid,
            address.checked_add(64).context("clone3 pointer overflow")?,
        )?
        .iter()
        .all(|&b| b == 0),
        _ => false,
    };
    Ok(extra_clear
        && flags.trailing_zeros() >= 8
        && signal == libc::SIGCHLD as u64
        && private_clone(flags | signal))
}

/// Rust's standard-library startup checks the existence of stdio with a
/// zero-event poll. This consumes no bytes and has no external effect.
/// Readiness waits on probe-owned descriptors are also private observations.
fn private_poll(state: &ProcessState, pid: Pid, address: u64, count: u64) -> Result<bool> {
    if count > 1024 {
        return Ok(false);
    }
    let address = usize::try_from(address)?;
    for index in 0..usize::try_from(count)? {
        let at = address
            .checked_add(index * 8)
            .context("pollfd address overflow")?;
        let bytes = super::read_bytes::<8>(pid, at)?;
        let fd = i32::from_ne_bytes(bytes[..4].try_into()?);
        let events = i16::from_ne_bytes(bytes[4..6].try_into()?);
        if fd >= 0
            && !(events == 0 && (0..=2).contains(&fd))
            && !state.descriptor_access(pid, fd, DescriptorAccess::Read)?
        {
            return Ok(false);
        }
    }
    Ok(true)
}

/// Only private descriptor effects, captured output and read-only observations are admitted.
/// Unknown syscalls stop the probe before entry, rather than fabricating a
/// failed operation that could cause the launcher to choose a different path.
pub(super) fn permit_syscall(
    state: &ProcessState,
    pid: Pid,
    number: u64,
    args: [u64; 6],
) -> Result<bool> {
    let Ok(number) = libc::c_long::try_from(number) else {
        return Ok(false);
    };
    let fd = descriptor(args[0]);
    #[cfg(target_arch = "x86_64")]
    if number == libc::SYS_poll {
        return private_poll(state, pid, args[0], args[1]);
    }
    match number {
        libc::SYS_ppoll => private_poll(state, pid, args[0], args[1]),
        libc::SYS_sched_getaffinity => Ok(args[0] == 0 || descriptor(args[0]) == pid.as_raw()),
        libc::SYS_clone => Ok(private_clone(args[0])),
        libc::SYS_clone3 => private_clone3(pid, args[0], args[1]),
        libc::SYS_read
        | libc::SYS_readv
        | libc::SYS_pread64
        | libc::SYS_preadv
        | libc::SYS_getdents64
        | libc::SYS_lseek => state.descriptor_access(pid, fd, DescriptorAccess::Read),
        libc::SYS_write | libc::SYS_writev => {
            state.descriptor_access(pid, fd, DescriptorAccess::Write)
        }
        libc::SYS_fcntl => match descriptor(args[1]) {
            libc::F_GETFD
            | libc::F_GETFL
            | libc::F_DUPFD
            | libc::F_DUPFD_CLOEXEC
            | libc::F_SETFD => Ok(true),
            libc::F_GETPIPE_SZ | libc::F_SETPIPE_SZ => {
                state.descriptor_access(pid, fd, DescriptorAccess::PrivatePipe)
            }
            libc::F_SETFL => state.descriptor_access(pid, fd, DescriptorAccess::Read),
            _ => Ok(false),
        },
        libc::SYS_mmap => {
            let anonymous = args[3] & libc::MAP_ANONYMOUS as u64 != 0;
            let private = args[3] & libc::MAP_TYPE as u64 == libc::MAP_PRIVATE as u64;
            // An anonymous mapping is local to this process graph, even
            // when shared by its private children. File-backed shared
            // writable mappings could mutate an external inode.
            Ok(anonymous
                || (state.descriptor_access(pid, descriptor(args[4]), DescriptorAccess::Read)?
                    && (private || args[2] & libc::PROT_WRITE as u64 == 0)))
        }
        _ => Ok(ordinary_syscall(number, args)),
    }
}

/// Only private process state and read-only observations are admitted.
/// Unknown syscalls stop the probe before entry, rather than fabricating a
/// failed operation that could cause the launcher to choose a different path.
fn ordinary_syscall(number: libc::c_long, args: [u64; 6]) -> bool {
    #[cfg(target_arch = "x86_64")]
    match number {
        libc::SYS_open
        | libc::SYS_stat
        | libc::SYS_lstat
        | libc::SYS_access
        | libc::SYS_readlink
        | libc::SYS_arch_prctl
        | libc::SYS_getrlimit
        | libc::SYS_getpgrp
        | libc::SYS_pipe
        | libc::SYS_dup2
        | libc::SYS_fork
        | libc::SYS_vfork => return true,
        _ => {}
    }
    match number {
        libc::SYS_openat
        | libc::SYS_openat2
        | libc::SYS_newfstatat
        | libc::SYS_fstat
        | libc::SYS_statx
        | libc::SYS_faccessat
        | libc::SYS_faccessat2
        | libc::SYS_readlinkat
        | libc::SYS_getcwd
        | libc::SYS_chdir
        | libc::SYS_fchdir
        | libc::SYS_brk
        | libc::SYS_mprotect
        | libc::SYS_munmap
        | libc::SYS_mremap
        | libc::SYS_rt_sigaction
        | libc::SYS_rt_sigprocmask
        | libc::SYS_rt_sigreturn
        | libc::SYS_sigaltstack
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
        | libc::SYS_getgroups
        | libc::SYS_getpgid
        | libc::SYS_getsid
        | libc::SYS_uname
        | libc::SYS_clock_gettime
        | libc::SYS_gettimeofday
        | libc::SYS_getrusage
        | libc::SYS_execve
        | libc::SYS_execveat
        | libc::SYS_exit
        | libc::SYS_exit_group
        | libc::SYS_close
        | libc::SYS_dup
        | libc::SYS_dup3
        | libc::SYS_pipe2
        | libc::SYS_wait4
        | libc::SYS_waitid
        | libc::SYS_statfs
        | libc::SYS_fstatfs => true,
        libc::SYS_ioctl => [libc::TCGETS, libc::TCGETS2, libc::TIOCGPGRP].contains(&args[1]),
        libc::SYS_futex => args[1] & libc::FUTEX_PRIVATE_FLAG as u64 != 0,
        libc::SYS_prlimit64 => args[0] == 0 && args[2] == 0,
        _ => false,
    }
}

/// Service open syscalls only for registered single-threaded descendants.
/// ADDFD with SEND installs the pinned descriptor and completes the syscall
/// atomically. Never continue an unchecked pathname open.
pub(super) fn broker(listener: &OwnedFd, monitor: &super::QueryMonitor) -> Result<()> {
    use rustix::event::{PollFd, PollFlags, poll};
    let mut pollfds = [
        PollFd::new(listener, PollFlags::IN),
        PollFd::new(&monitor.complete, PollFlags::IN),
    ];
    while !monitor.stopped.load(std::sync::atomic::Ordering::Acquire)
        && !monitor.finished.load(std::sync::atomic::Ordering::Acquire)
    {
        match poll(
            &mut pollfds,
            Some(&rustix::event::Timespec {
                tv_sec: 0,
                tv_nsec: 50_000_000,
            }),
        ) {
            Ok(0) | Err(rustix::io::Errno::INTR) => continue,
            Ok(_) => {}
            Err(error) => return Err(error.into()),
        }
        if !pollfds[1].revents().is_empty() {
            return Ok(());
        }
        if !pollfds[0].revents().contains(PollFlags::IN) {
            continue;
        }
        // SAFETY: kernel ABI requires a zeroed request struct for RECV.
        let mut notification: libc::seccomp_notif = unsafe { std::mem::zeroed() };
        // SAFETY: listener is the owned kernel notification descriptor and
        // notification points to the kernel ABI's writable structure.
        if unsafe {
            libc::ioctl(
                listener.as_raw_fd(),
                libc::SECCOMP_IOCTL_NOTIF_RECV,
                &raw mut notification,
            )
        } < 0
        {
            let error = io::Error::last_os_error();
            if matches!(error.raw_os_error(), Some(libc::ENOENT | libc::EINTR)) {
                continue;
            }
            return Err(error.into());
        }
        let pid = Pid::from_raw(i32::try_from(notification.pid)?);
        ensure!(
            notification.data.arch == super::AUDIT_ARCH
                && monitor
                    .live
                    .lock()
                    .map_err(|_| anyhow::anyhow!("discovery monitor poisoned"))?
                    .contains_key(&pid),
            "unexpected launcher open notification identity"
        );
        let (outcome, cloexec) = file_open(pid, &notification.data)?;
        let result = match outcome {
            OpenOutcome::Descriptor(fd) => {
                let add = libc::seccomp_notif_addfd {
                    id: notification.id,
                    flags: u32::try_from(libc::SECCOMP_ADDFD_FLAG_SEND)?,
                    srcfd: u32::try_from(fd.as_raw_fd())?,
                    newfd: 0,
                    newfd_flags: if cloexec {
                        u32::try_from(libc::O_CLOEXEC)?
                    } else {
                        0
                    },
                };
                // SAFETY: add describes a live owned source descriptor; SEND
                // atomically resolves the matching notification.
                unsafe {
                    libc::ioctl(
                        listener.as_raw_fd(),
                        libc::SECCOMP_IOCTL_NOTIF_ADDFD,
                        &raw const add,
                    )
                }
            }
            OpenOutcome::Error(errno) => {
                let response = libc::seccomp_notif_resp {
                    id: notification.id,
                    val: 0,
                    error: -errno,
                    flags: 0,
                };
                // SAFETY: response is the kernel ABI's initialized structure.
                unsafe {
                    libc::ioctl(
                        listener.as_raw_fd(),
                        libc::SECCOMP_IOCTL_NOTIF_SEND,
                        &raw const response,
                    )
                }
            }
        };
        if result < 0 {
            let error = io::Error::last_os_error();
            if error.raw_os_error() != Some(libc::ENOENT) {
                return Err(error.into());
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{io::Read as _, os::unix::fs::symlink};

    #[test]
    fn read_open_remains_bound_to_validated_inode_after_replacement() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let file = temp.path().join("input");
        fs::write(&file, b"original")?;
        let dir = open(
            temp.path(),
            OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )?;
        let pinned = PinnedRead::resolve(
            &dir,
            Path::new("input"),
            OFlags::RDONLY,
            ResolveFlags::empty(),
        )?;
        fs::rename(&file, temp.path().join("previous"))?;
        symlink("/dev/zero", &file)?;
        let mut contents = Vec::new();
        fs::File::from(pinned.reopen(OFlags::RDONLY, None)?).read_to_end(&mut contents)?;
        assert_eq!(contents, b"original");
        let replacement = PinnedRead::resolve(
            &dir,
            Path::new("input"),
            OFlags::RDONLY,
            ResolveFlags::empty(),
        )?;
        assert!(replacement.reopen(OFlags::RDONLY, None).is_err());
        Ok(())
    }

    #[test]
    fn read_open_never_activates_special_files() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let dir = open(
            temp.path(),
            OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )?;
        symlink("/dev/tty", temp.path().join("tty"))?;
        symlink("/proc/self/status", temp.path().join("status"))?;
        rustix::fs::mknodat(&dir, "fifo", FileType::Fifo, Mode::RUSR, 0)?;
        for name in ["tty", "status", "fifo"] {
            let pinned =
                PinnedRead::resolve(&dir, Path::new(name), OFlags::RDONLY, ResolveFlags::empty())?;
            assert!(pinned.reopen(OFlags::RDONLY, None).is_err(), "{name}");
        }
        Ok(())
    }
}
