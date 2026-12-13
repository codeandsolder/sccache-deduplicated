//! One bounded, cancellable query-output capture loop. The completion
//! source may be a tracer's eventfd or a directly owned sandbox child pidfd.
use anyhow::{Context, Result, ensure};
use rustix::{
    event::{PollFd, PollFlags, poll},
    time::Timespec,
};
use std::{
    io::{self, Read},
    os::fd::AsFd,
    process::{ChildStderr, ChildStdout},
    time::{Duration, Instant},
};

/// Absolute query deadline and total output budget. The owner supplies
/// cancellation independently of the blocking process or tracer.
pub struct QueryControl<'a> {
    pub deadline: Instant,
    pub output_limit: u64,
    pub cancelled: &'a (dyn Fn() -> bool + Sync),
}

impl QueryControl<'_> {
    /// Check the same deadline and cancellation policy before and during a query.
    /// # Errors
    /// The query was cancelled or its deadline elapsed.
    pub fn check(&self) -> Result<()> {
        ensure!(!(self.cancelled)(), "compiler discovery cancelled");
        ensure!(
            Instant::now() < self.deadline,
            "compiler discovery timed out"
        );
        Ok(())
    }
}

pub enum CaptureState {
    Running,
    Complete,
    #[cfg(all(
        feature = "normalized-discovery",
        target_env = "gnu",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    Failed,
}

pub fn drain_output(
    stdout: ChildStdout,
    stderr: ChildStderr,
    completion: &impl AsFd,
    mut state: impl FnMut() -> Result<CaptureState>,
    control: &QueryControl<'_>,
) -> Result<(Vec<u8>, Vec<u8>)> {
    let mut stdout = Some(stdout);
    let mut stderr = Some(stderr);
    let mut out = Vec::new();
    let mut err = Vec::new();
    let mut remaining = control.output_limit;
    let mut buffer = [0; 8192];
    loop {
        let complete = match state()? {
            CaptureState::Running => false,
            CaptureState::Complete => true,
            #[cfg(all(
                feature = "normalized-discovery",
                target_env = "gnu",
                any(target_arch = "x86_64", target_arch = "aarch64")
            ))]
            CaptureState::Failed => return Ok((out, err)),
        };
        control.check()?;
        if complete && stdout.is_none() && stderr.is_none() {
            return Ok((out, err));
        }
        let (out_ready, err_ready) = {
            // At most three descriptors, no allocation per poll.
            let mut fds = [
                PollFd::new(completion, PollFlags::IN),
                PollFd::new(completion, PollFlags::IN),
                PollFd::new(completion, PollFlags::IN),
            ];
            let mut count = 0;
            let mut add = |fd: Option<_>| {
                fd.map(|fd| {
                    let index = count;
                    fds[index] = fd;
                    count += 1;
                    index
                })
            };
            let oi = add(stdout.as_ref().map(|fd| PollFd::new(fd, PollFlags::IN)));
            let ei = add(stderr.as_ref().map(|fd| PollFd::new(fd, PollFlags::IN)));
            let _ = add((!complete).then(|| PollFd::new(completion, PollFlags::IN)));
            let interval = Timespec::try_from(
                control
                    .deadline
                    .saturating_duration_since(Instant::now())
                    .min(Duration::from_millis(20)),
            )?;
            match poll(&mut fds[..count], Some(&interval)) {
                Err(rustix::io::Errno::INTR) => continue,
                result => {
                    result?;
                }
            }
            let ready = |index: Option<usize>| index.is_some_and(|i| !fds[i].revents().is_empty());
            (ready(oi), ready(ei))
        };
        if out_ready
            && let Some(reader) = stdout.as_mut()
            && !read_output_chunk(reader, &mut buffer, &mut out, &mut remaining)?
        {
            stdout = None;
        }
        if err_ready
            && let Some(reader) = stderr.as_mut()
            && !read_output_chunk(reader, &mut buffer, &mut err, &mut remaining)?
        {
            stderr = None;
        }
    }
}

fn read_output_chunk(
    reader: &mut impl Read,
    buffer: &mut [u8],
    output: &mut Vec<u8>,
    remaining: &mut u64,
) -> Result<bool> {
    let capacity = usize::try_from(
        remaining
            .saturating_add(1)
            .min(u64::try_from(buffer.len())?),
    )?;
    loop {
        match reader.read(&mut buffer[..capacity]) {
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            result => {
                let read = result?;
                *remaining = remaining
                    .checked_sub(u64::try_from(read)?)
                    .context("compiler discovery output exceeded its budget")?;
                output.extend_from_slice(&buffer[..read]);
                return Ok(read != 0);
            }
        }
    }
}

// A sandbox has its own PID namespace and die-with-parent contract. Kill
// the exact unreaped launcher and reap it on every unsuccessful return.
#[cfg(feature = "mapping")]
pub struct RunningChild(pub std::process::Child);

#[cfg(feature = "mapping")]
impl Drop for RunningChild {
    fn drop(&mut self) {
        if !matches!(self.0.try_wait(), Ok(Some(_))) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
}

// A seekable anonymous input avoids blocking on a full pipe before the
// output-draining loop starts. The traced path supplies its private root.
pub fn prepare_stdin(
    command: &mut std::process::Command,
    bytes: Option<&[u8]>,
    private: Option<&std::path::Path>,
    normalize_metadata: bool,
) -> Result<()> {
    use std::io::{Seek as _, Write as _};
    if let Some(bytes) = bytes {
        let mut input = match private {
            Some(path) => tempfile::tempfile_in(path)?,
            None => tempfile::tempfile()?,
        };
        input.write_all(bytes)?;
        if normalize_metadata {
            // The input is an immutable anonymous source, not a caller-owned
            // output. GCC reads its mtime for __TIMESTAMP__, even with an epoch.
            let timestamp = crate::TreeTimestamp::COMPILER;
            let modified = std::time::UNIX_EPOCH
                + Duration::new(u64::try_from(timestamp.seconds)?, timestamp.nanoseconds);
            input.set_times(std::fs::FileTimes::new().set_modified(modified))?;
        }
        input.rewind()?;
        command.stdin(input);
    } else {
        command.stdin(std::process::Stdio::piped());
    }
    Ok(())
}

/// Capture a directly owned metadata query under the shared deadline,
/// cancellation, and combined stream-size limits.
///
/// # Errors
/// Returns process creation, I/O, deadline, cancellation or output-limit errors.
#[cfg(feature = "mapping")]
pub fn capture_command(
    mut command: std::process::Command,
    stdin: Option<&[u8]>,
    control: &QueryControl<'_>,
) -> Result<std::process::Output> {
    use rustix::process::{Pid, PidfdFlags, pidfd_open};
    use std::process::{Output, Stdio};

    control.check()?;
    prepare_stdin(&mut command, stdin, None, false)?;
    control.check()?;
    command.stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child = RunningChild(crate::process_spawn::spawn(command)?);
    drop(child.0.stdin.take());
    let pidfd = pidfd_open(Pid::from_child(&child.0), PidfdFlags::empty())?;
    let stdout = child.0.stdout.take().context("missing discovery stdout")?;
    let stderr = child.0.stderr.take().context("missing discovery stderr")?;
    let (stdout, stderr) = drain_output(
        stdout,
        stderr,
        &pidfd,
        || {
            Ok(if child.0.try_wait()?.is_some() {
                CaptureState::Complete
            } else {
                CaptureState::Running
            })
        },
        control,
    )?;
    control.check()?;
    Ok(Output {
        status: child.0.wait()?,
        stdout,
        stderr,
    })
}

#[cfg(all(test, feature = "mapping"))]
mod tests {
    use super::*;
    use std::process::Command;

    fn shell(script: &str) -> Command {
        let mut command = Command::new("/bin/sh");
        command.args(["-c", script]);
        command
    }

    #[test]
    fn both_streams_share_exact_output_budget() -> Result<()> {
        let control = |limit| QueryControl {
            deadline: Instant::now() + Duration::from_secs(5),
            output_limit: limit,
            cancelled: &|| false,
        };
        let output = capture_command(shell("printf abc; printf def >&2"), None, &control(6))?;
        assert!(output.status.success());
        assert_eq!(output.stdout, b"abc");
        assert_eq!(output.stderr, b"def");
        let error = capture_command(shell("printf abc; printf def >&2"), None, &control(5))
            .err()
            .context("combined budget was not enforced")?;
        assert!(error.to_string().contains("exceeded its budget"));
        Ok(())
    }

    #[test]
    fn captured_stdin_is_complete_and_eof_terminated_without_pipe_deadlock() -> Result<()> {
        let data = b"query input with binary bytes\0\xff".repeat(8192);
        let limit = u64::try_from(data.len())? + 3;
        let control = QueryControl {
            deadline: Instant::now() + Duration::from_secs(5),
            output_limit: limit,
            cancelled: &|| false,
        };
        let output = capture_command(
            shell("/bin/cat; printf err >&2; exit 7"),
            Some(&data),
            &control,
        )?;
        assert_eq!(output.status.code(), Some(7));
        assert_eq!(output.stdout, data);
        assert_eq!(output.stderr, b"err");
        let error = capture_command(shell("/bin/cat; printf err! >&2"), Some(&data), &control)
            .err()
            .context("combined output limit must reject one extra byte")?;
        assert!(error.to_string().contains("exceeded its budget"));
        let empty = capture_command(shell("/bin/cat"), None, &control)?;
        assert!(empty.status.success());
        assert_eq!(empty.stdout, [] as [u8; 0]);
        Ok(())
    }

    #[test]
    fn closed_pipes_do_not_hide_a_running_child_from_deadline_or_cancellation() -> Result<()> {
        for cancel in [false, true] {
            let start = Instant::now();
            let abort = start + Duration::from_millis(100);
            let control = QueryControl {
                deadline: if cancel {
                    start + Duration::from_secs(5)
                } else {
                    abort
                },
                output_limit: 0,
                cancelled: &|| cancel && Instant::now() >= abort,
            };
            let error =
                capture_command(shell("exec 1>&- 2>&-; exec /bin/sleep 30"), None, &control)
                    .err()
                    .context("running query escaped control")?;
            assert!(
                error
                    .to_string()
                    .contains(if cancel { "cancelled" } else { "timed out" })
            );
            assert!(start.elapsed() < Duration::from_secs(5));
        }
        Ok(())
    }
}
