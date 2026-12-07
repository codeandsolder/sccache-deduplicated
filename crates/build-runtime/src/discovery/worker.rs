//! Observe actual sandbox filesystem operations without running local codegen.
//!
//! The receipt describes operations, not a verified cache identity. It must
//! not authorize publication until a caller-side closure validator accounts
//! for the observations, mutable overlays and unsupported operation classes.
use super::{DirectoryFormat, Observer, Operation, Pending, filter, trace};
use crate::sandbox::{SandboxInvocation, SandboxPlan, verify_status};
use anyhow::{Context, Result, ensure};
use nix::{
    sys::{
        ptrace,
        uio::{RemoteIoVec, process_vm_readv},
    },
    unistd::Pid,
};
use rustix::process::{PidfdFlags, pidfd_open, pidfd_send_signal};
use std::{
    fs::{self, File},
    io::{IoSliceMut, Seek, Write},
    os::unix::{ffi::OsStrExt, process::CommandExt},
    path::{Path, PathBuf},
    process::{Command, ExitStatus, Stdio},
    sync::mpsc::{self, RecvTimeoutError},
    time::Duration,
};

/// An observed path operation's kernel outcome. Successful descriptor
/// numbers are intentionally not retained: they are process-local handles.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LookupOutcome {
    Success,
    Error(i32),
}

/// One entry returned by a directory enumeration, in the order observed.
/// Inode numbers and opaque directory cookies are not path identities.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirectoryEntry {
    pub name: Vec<u8>,
    pub kind: u8,
}

/// Native Linux ABI observations in the compiler's own logical namespace.
/// This is an evidence format, not a portable result-manifest schema.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExecutionObservation {
    Lookup {
        path: PathBuf,
        syscall: u64,
        open_flags: Option<u64>,
        outcome: LookupOutcome,
    },
    Directory {
        path: PathBuf,
        entries: Vec<DirectoryEntry>,
        end: bool,
    },
    Executed {
        path: PathBuf,
        image: PathBuf,
        interpreter: Option<PathBuf>,
    },
}

/// Explicit resource limits for an observation run.
pub struct ObservationLimits {
    pub timeout: Duration,
    pub max_receipt_bytes: usize,
}

/// The caller retains ownership of redirected diagnostics and input streams.
pub struct ObservationIo {
    pub stdin: Stdio,
    pub stdout: Stdio,
    pub stderr: Stdio,
}

/// The actual sandbox exit and ordered dependency observations.
pub struct ObservedExecution {
    pub status: ExitStatus,
    pub observations: Vec<ExecutionObservation>,
}

struct Receipt {
    observations: Vec<ExecutionObservation>,
    remaining: usize,
    compiler_exec: bool,
}

impl Receipt {
    fn record(&mut self, observation: ExecutionObservation) -> Result<()> {
        let path_size = |path: &Path| path.as_os_str().as_bytes().len();
        let size = match &observation {
            ExecutionObservation::Lookup { path, .. } => path_size(path),
            ExecutionObservation::Directory { path, entries, .. } => {
                entries.iter().try_fold(path_size(path), |size, entry| {
                    size.checked_add(entry.name.len())
                        .and_then(|n| n.checked_add(32))
                        .context("directory receipt size overflow")
                })?
            }
            ExecutionObservation::Executed {
                path,
                image,
                interpreter,
            } => path_size(path)
                .checked_add(path_size(image))
                .and_then(|n| n.checked_add(interpreter.as_deref().map_or(0, path_size)))
                .context("executable receipt size overflow")?,
        };
        self.remaining = self
            .remaining
            .checked_sub(size.checked_add(128).context("observation size overflow")?)
            .context("runtime dependency receipt exceeds its budget")?;
        self.observations.push(observation);
        Ok(())
    }

    fn directory(
        &mut self,
        pid: Pid,
        path: PathBuf,
        buffer: usize,
        format: DirectoryFormat,
        size: usize,
    ) -> Result<()> {
        ensure!(
            size <= self.remaining,
            "directory observation exceeds receipt budget"
        );
        let mut bytes = vec![0; size];
        if size != 0 {
            let actual = process_vm_readv(
                pid,
                &mut [IoSliceMut::new(&mut bytes)],
                &[RemoteIoVec {
                    base: buffer,
                    len: size,
                }],
            )?;
            ensure!(actual == size, "truncated observed directory enumeration");
        }
        let entries = directory_entries(&bytes, format)?;
        self.record(ExecutionObservation::Directory {
            path,
            entries,
            end: size == 0,
        })
    }
}

impl Observer for Receipt {
    fn executed(&mut self, pid: Pid, operand: Option<PathBuf>) -> Result<()> {
        let Some(path) = operand else {
            // The outer launcher is deliberately not traced by the compiler
            // seccomp filter. Once installed, every exec must have an entry.
            ensure!(
                !self.compiler_exec,
                "unobserved runtime executable transition"
            );
            return Ok(());
        };
        self.compiler_exec = true;
        let image = fs::read_link(format!("/proc/{pid}/exe"))?;
        ensure!(
            image.is_absolute(),
            "runtime executable has no logical pathname"
        );
        let interpreter = super::executable::elf_interpreter(pid)?;
        self.record(ExecutionObservation::Executed {
            path,
            image,
            interpreter,
        })
    }

    fn syscall(&mut self, pid: Pid, pending: Pending, result: i64, failed: bool) -> Result<()> {
        // Invalid pointers and descriptors can be ordinary failing operations.
        // No absolute lookup exists for such calls. Successful operations
        // with unreadable operands must never silently become evidence.
        let path = if failed {
            pending.path.ok().flatten()
        } else {
            pending.path?
        };
        let Some(path) = path else {
            return Ok(());
        };
        if let Operation::Enumerate { buffer, format, .. } = pending.operation
            && !failed
        {
            return self.directory(pid, path, buffer, format, usize::try_from(result)?);
        }
        let outcome = if failed {
            LookupOutcome::Error(i32::try_from(
                result.checked_neg().context("invalid syscall errno")?,
            )?)
        } else {
            LookupOutcome::Success
        };
        self.record(ExecutionObservation::Lookup {
            path,
            syscall: pending.number,
            open_flags: if failed {
                pending.flags.ok().flatten()
            } else {
                pending.flags?
            },
            outcome,
        })
    }
}

/// Parse the actual bytes returned by Linux getdents/getdents64. Do not
/// include alignment padding or arbitrary bytes beyond the terminating NUL.
fn directory_entries(mut bytes: &[u8], format: DirectoryFormat) -> Result<Vec<DirectoryEntry>> {
    let mut entries = Vec::new();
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
    Ok(entries)
}

fn filter_file(private: &Path) -> Result<File> {
    let mut file = tempfile::tempfile_in(private)?;
    for instruction in filter(true)? {
        file.write_all(&instruction.code.to_ne_bytes())?;
        file.write_all(&[instruction.jt, instruction.jf])?;
        file.write_all(&instruction.k.to_ne_bytes())?;
    }
    file.rewind()?;
    Ok(file)
}

fn trace_bounded(root: Pid, receipt: &mut Receipt, timeout: Duration) -> Result<ExitStatus> {
    // The pidfd prevents signaling a recycled numeric PID if completion
    // races the watchdog. Bubblewrap's parent-death and PID-namespace
    // teardown semantics terminate its contained processes on cancellation.
    let fd = pidfd_open(
        rustix::process::Pid::from_raw(root.as_raw()).context("invalid sandbox PID")?,
        PidfdFlags::empty(),
    )?;
    let (done, wait) = mpsc::sync_channel(1);
    std::thread::scope(|scope| {
        let watchdog = scope.spawn(move || -> Result<bool> {
            if wait.recv_timeout(timeout) == Err(RecvTimeoutError::Timeout) {
                match pidfd_send_signal(&fd, rustix::process::Signal::KILL) {
                    Ok(()) | Err(rustix::io::Errno::SRCH) => {}
                    Err(error) => return Err(error.into()),
                }
                Ok(true)
            } else {
                Ok(false)
            }
        });
        let result = trace(root, receipt);
        let _ = done.send(());
        ensure!(
            !watchdog
                .join()
                .map_err(|_| anyhow::anyhow!("runtime observation watchdog panicked"))??,
            "runtime observation timed out"
        );
        result
    })
}

fn observe_on_tracer(mut command: Command, limits: ObservationLimits) -> Result<ObservedExecution> {
    ensure!(
        !limits.timeout.is_zero() && limits.max_receipt_bytes > 0,
        "invalid observation limits"
    );
    // SAFETY: the pre-exec closure only issues PTRACE_TRACEME. The filter
    // itself is installed by Bubblewrap after the namespace is constructed,
    // so the launcher's exec-error pipe cannot deadlock on a seccomp stop.
    unsafe {
        command.pre_exec(|| ptrace::traceme().map_err(std::io::Error::from));
    }
    let child = command.spawn()?;
    let root = Pid::from_raw(i32::try_from(child.id())?);
    let mut receipt = Receipt {
        observations: Vec::new(),
        remaining: limits.max_receipt_bytes,
        compiler_exec: false,
    };
    let status = trace_bounded(root, &mut receipt, limits.timeout)?;
    ensure!(
        receipt.compiler_exec,
        "runtime observation did not reach compiler exec"
    );
    Ok(ObservedExecution {
        status,
        observations: receipt.observations,
    })
}

/// Execute an observation-only run using the actual worker sandbox plan.
/// The trace policy starts inside the namespace, not during host setup.
/// This receipt is deliberately separate from cache publication.
///
/// # Errors
/// Returns an error for setup, tracing, timeout, incomplete launch or
/// observation budget failure.
pub fn observe_sandbox(
    plan: &SandboxPlan,
    bubblewrap: &Path,
    invocation: &SandboxInvocation,
    private: &Path,
    io: ObservationIo,
    limits: ObservationLimits,
) -> Result<ObservedExecution> {
    let mut status = tempfile::tempfile_in(private)?;
    let mut command = plan.command(
        bubblewrap,
        invocation,
        status.try_clone()?,
        Some(filter_file(private)?),
    )?;
    command.stdin(io.stdin).stdout(io.stdout).stderr(io.stderr);
    let result = std::thread::scope(|scope| {
        std::thread::Builder::new()
            .name("runtime-observer".into())
            .spawn_scoped(scope, move || observe_on_tracer(command, limits))?
            .join()
            .map_err(|_| anyhow::anyhow!("runtime observation tracer panicked"))?
    })?;
    status.rewind()?;
    verify_status(status, result.status)?;
    Ok(result)
}
