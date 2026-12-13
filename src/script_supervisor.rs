//! Own the complete local build-script process tree in a dedicated subreaper.
//! Unlike a ptrace observer, this does not conflict with a nested managed
//! compiler's own discovery tracer. The parent retains its existing jobserver
//! token and scratch lease until this supervisor reports completion.
use std::{
    fs::{self, File},
    io::{Seek, Write},
    os::{
        fd::{AsRawFd as _, FromRawFd as _},
        unix::process::CommandExt as _,
    },
    process::{Command, Stdio},
    time::{Duration, Instant},
};

use anyhow::{Context, Result, ensure};
use nix::{
    errno::Errno,
    sys::{
        prctl,
        signal::{SaFlags, SigAction, SigHandler, SigSet, SigmaskHow, Signal, kill, sigaction},
        signalfd::{SfdFlags, SignalFd},
        wait::{WaitPidFlag, WaitStatus, waitpid},
    },
    unistd::{Pid, getppid},
};
use rustix::{
    event::{PollFd, PollFlags, poll},
    fs::{MemfdFlags, SealFlags, fcntl_add_seals, fcntl_get_seals, memfd_create},
    time::Timespec,
};

const FLAG: &str = "--internal-supervise-build-script";

const COMMAND_SEALS: SealFlags = SealFlags::WRITE
    .union(SealFlags::GROW)
    .union(SealFlags::SHRINK)
    .union(SealFlags::SEAL);

pub fn command(spec: &sccache_build::CommandSpec, timeout_secs: u64) -> Result<Command> {
    spec.validate_plan()?;
    let mut payload = File::from(memfd_create(
        "sccache-script-command",
        MemfdFlags::CLOEXEC | MemfdFlags::ALLOW_SEALING,
    )?);
    payload.write_all(&crate::ipc::frame(spec)?)?;
    payload.rewind()?;
    fcntl_add_seals(&payload, COMMAND_SEALS)?;
    // Resolve the running executable, not an installed pathname that a fleet
    // deployment could replace. Do not load the helper under the script's
    // LD_PRELOAD, LD_LIBRARY_PATH, or arbitrary other environment settings.
    let mut command = Command::new("/proc/self/exe");
    command
        .arg(FLAG)
        .arg(std::process::id().to_string())
        .arg(timeout_secs.to_string())
        .arg(payload.as_raw_fd().to_string())
        .env_clear()
        .stdin(Stdio::null());
    // The helper is an instance of this instrumented executable. Preserve
    // the parent's coverage destination, never the script's environment.
    if let Some(profile) = std::env::var_os("LLVM_PROFILE_FILE") {
        command.env("LLVM_PROFILE_FILE", profile);
    }
    // SAFETY: the command owns the live descriptor through spawn. Only the
    // child changes its descriptor flags, using an async-signal-safe syscall.
    unsafe {
        command.pre_exec(move || {
            if libc::fcntl(payload.as_raw_fd(), libc::F_SETFD, 0) == -1 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    Ok(command)
}

fn read_command(fd: i32) -> Result<sccache_build::CommandSpec> {
    ensure!(fd > 2, "invalid command payload descriptor");
    // SAFETY: at this fresh executable entry, the private launcher transfers
    // the inherited descriptor. fcntl first validates it and prevents leaks.
    if unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) } == -1 {
        return Err(std::io::Error::last_os_error()).context("own script command descriptor");
    }
    // SAFETY: validated inherited descriptor, owned by this entry point.
    let mut payload = unsafe { File::from_raw_fd(fd) };
    ensure!(
        fcntl_get_seals(&payload)?.contains(COMMAND_SEALS),
        "unsealed script command payload"
    );
    let spec: sccache_build::CommandSpec = crate::ipc::read_sync(&mut payload)?;
    ensure!(
        payload.stream_position()? == payload.metadata()?.len(),
        "trailing script command payload bytes"
    );
    spec.validate_plan()?;
    Ok(spec)
}

/// The flag is handled at fresh executable entry, before logging, runtime,
/// configuration or any worker threads are created.
pub fn run_if_requested() -> Option<Result<i32>> {
    let mut args = std::env::args_os().skip(1);
    if args.next()? != FLAG {
        return None;
    }
    Some((|| {
        let parent: i32 = args
            .next()
            .context("missing supervisor parent")?
            .to_str()
            .context("invalid parent PID")?
            .parse()?;
        let timeout: u64 = args
            .next()
            .context("missing script deadline")?
            .to_str()
            .context("invalid script deadline")?
            .parse()?;
        let fd: i32 = args
            .next()
            .context("missing script command descriptor")?
            .to_str()
            .context("invalid script command descriptor")?
            .parse()?;
        ensure!(
            args.next().is_none() && parent > 0 && timeout > 0,
            "invalid script supervisor invocation"
        );
        let spec = read_command(fd)?;
        supervise(Pid::from_raw(parent), Duration::from_secs(timeout), &spec)
    })())
}

/// Reaping may encounter a continuously replenished queue of child exits.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Reap {
    Empty,
    Waiting,
    More,
}

#[derive(Default)]
struct Children {
    root_status: Option<i32>,
}

impl Children {
    /// ECHILD, not the root's exit or closure of inherited descriptors,
    /// is the completion barrier. Return to the control loop between
    /// bounded batches even when children continuously exit.
    fn reap(&mut self, root: Pid) -> Result<Reap> {
        for _ in 0..256 {
            match waitpid(None, Some(WaitPidFlag::WNOHANG | WaitPidFlag::__WALL)) {
                Ok(WaitStatus::Exited(pid, code)) if pid == root && self.root_status.is_none() => {
                    self.root_status = Some(code);
                }
                Ok(WaitStatus::Signaled(pid, signal, _))
                    if pid == root && self.root_status.is_none() =>
                {
                    self.root_status = Some(128 + signal as i32);
                }
                Ok(WaitStatus::StillAlive) => return Ok(Reap::Waiting),
                Err(Errno::ECHILD) => return Ok(Reap::Empty),
                Ok(_) | Err(Errno::EINTR) => {}
                Err(error) => return Err(error).context("reap build script children"),
            }
        }
        Ok(Reap::More)
    }

    fn terminate() -> Result<()> {
        // This fresh, single-threaded supervisor is the only waiter. A direct
        // child that exits between listing and signalling remains unreaped,
        // hence its PID cannot identify an unrelated process. Orphaned
        // grandchildren become our children and are handled on the next pass.
        let mut failure = None;
        for child in fs::read_to_string("/proc/thread-self/children")?.split_whitespace() {
            let pid = Pid::from_raw(child.parse()?);
            match kill(pid, Signal::SIGKILL) {
                Ok(()) | Err(Errno::ESRCH) => {}
                Err(error) => {
                    failure.get_or_insert_with(|| {
                        anyhow::Error::from(error)
                            .context(format!("terminate build script child {pid}"))
                    });
                }
            }
        }
        failure.map_or(Ok(()), Err)
    }
}

fn await_event(signals: &SignalFd, duration: Duration) -> Result<Option<Signal>> {
    let timeout = Timespec::try_from(duration)?;
    let mut fds = [PollFd::new(signals, PollFlags::IN)];
    match poll(&mut fds, Some(&timeout)) {
        Ok(_) | Err(rustix::io::Errno::INTR) => {}
        Err(error) => return Err(error).context("wait for script child event"),
    }
    // SIGCHLD is a wakeup, not an inventory. Consume at most one
    // notification before rechecking the process tree and deadline.
    signals.read_signal()?.map_or(Ok(None), |event| {
        let signal = Signal::try_from(i32::try_from(event.ssi_signo)?)?;
        Ok((signal != Signal::SIGCHLD).then_some(signal))
    })
}

fn wait_for_tree(root: Pid, signals: &SignalFd, deadline: Instant) -> Result<i32> {
    let mut children = Children::default();
    let mut failure = None;
    loop {
        let reaped = children.reap(root)?;
        if reaped == Reap::Empty {
            return failure
                .or(children.root_status)
                .context("missing build script root status");
        }
        if failure.is_none() {
            failure = children.root_status.filter(|code| *code != 0);
            if failure.is_none() && Instant::now() >= deadline {
                eprintln!("build script process tree exceeded execution deadline");
                failure = Some(124);
            }
        }
        let duration = if failure.is_some() {
            Children::terminate()?;
            // procfs can omit an exiting child while enumerating siblings;
            // periodically retry only during cancellation, never on success.
            Duration::from_millis(50)
        } else {
            deadline.saturating_duration_since(Instant::now())
        };
        // SIGCHLD coalesces: a full batch can leave reapable children
        // without another signal. Do not sleep until they are drained,
        // but still observe pending cancellation before the next batch.
        let duration = if reaped == Reap::More {
            Duration::ZERO
        } else {
            duration
        };
        if let Some(signal) = await_event(signals, duration)? {
            failure.get_or_insert(128 + signal as i32);
        }
    }
}

fn supervise(parent: Pid, timeout: Duration, spec: &sccache_build::CommandSpec) -> Result<i32> {
    let deadline = Instant::now()
        .checked_add(timeout)
        .context("build script deadline overflow")?;
    // Verify that the cancellation inventory is available before creating a
    // child. This is the same procfs required by managed Linux discovery.
    fs::read_to_string("/proc/thread-self/children")?;
    prctl::set_child_subreaper(true)?;
    let mut signals = SigSet::empty();
    for signal in [
        Signal::SIGCHLD,
        Signal::SIGTERM,
        Signal::SIGINT,
        Signal::SIGHUP,
    ] {
        signals.add(signal);
    }
    let previous = signals.thread_swap_mask(SigmaskHow::SIG_BLOCK)?;
    // SAFETY: this is a freshly exec'd single-threaded helper. We need
    // waitable children even if the launching shell ignored SIGCHLD.
    unsafe {
        sigaction(
            Signal::SIGCHLD,
            &SigAction::new(SigHandler::SigDfl, SaFlags::empty(), SigSet::empty()),
        )?;
    }
    prctl::set_pdeathsig(Signal::SIGTERM)?;
    ensure!(
        getppid() == parent,
        "build script launcher exited before supervision"
    );
    let events = SignalFd::with_flags(&signals, SfdFlags::SFD_CLOEXEC | SfdFlags::SFD_NONBLOCK)?;
    let mut command = crate::build_plan::local_command(spec, false);
    for name in sccache_build::JOBSERVER_ENV {
        if let Some(value) = std::env::var_os(name) {
            command.env(name, value);
        }
    }
    // SAFETY: restore the inherited signal mask in the child with an
    // async-signal-safe syscall, before executing the actual build script.
    unsafe {
        command.pre_exec(move || {
            if libc::sigprocmask(libc::SIG_SETMASK, previous.as_ref(), std::ptr::null_mut()) == -1 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let child =
        sccache_build::process_spawn::spawn(command).context("spawn supervised build script")?;
    let root = Pid::from_raw(i32::try_from(child.id())?);
    // The supervisor's waitpid loop owns every child event, including root.
    drop(child);
    wait_for_tree(root, &events, deadline)
}

#[cfg(test)]
mod tests {
    use super::*;
    use sccache_build::{BuildPath, CommandSpec};

    #[test]
    fn producer_seals_exact_command_without_helper_environment() -> Result<()> {
        let spec = CommandSpec {
            address_space: crate::build_runtime::AddressSpaceLayout::Inherited,
            argv0: None,
            umask: 0o027,
            executable: BuildPath::new(b"/bin/sh".to_vec())?,
            stdin: None,
            arguments: vec![vec![0xff]],
            cwd: BuildPath::new(b"/tmp".to_vec())?,
            environment: std::collections::BTreeMap::from([
                (b"LD_PRELOAD".to_vec(), b"fixture.so".to_vec()),
                (b"VALUE".to_vec(), vec![b'x', 0xff]),
            ]),
        };
        let helper = command(&spec, 10)?;
        assert_eq!(helper.get_program(), "/proc/self/exe");
        let profile = std::env::var_os("LLVM_PROFILE_FILE");
        assert_eq!(
            helper.get_envs().collect::<Vec<_>>(),
            profile
                .as_deref()
                .map(|value| (std::ffi::OsStr::new("LLVM_PROFILE_FILE"), Some(value)))
                .into_iter()
                .collect::<Vec<_>>()
        );
        let fd: i32 = helper
            .get_args()
            .nth(3)
            .context("missing payload fd")?
            .to_str()
            .context("invalid payload fd")?
            .parse()?;
        // SAFETY: the live helper Command owns this descriptor; duplicate it
        // for independent ownership by the real receiver. The fixture never
        // spawns the helper after consuming the shared read position.
        let copy = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 3) };
        ensure!(copy >= 0, "duplicate command payload");
        assert_eq!(read_command(copy)?, spec);
        Ok(())
    }
}
