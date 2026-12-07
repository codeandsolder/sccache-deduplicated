//! Linux scheduling attributes are per-thread, inherited by child processes.
//! Apply them only on dedicated compiler threads, never on a shared reactor.
use anyhow::{Context, Result};
use sccache::config::server::ExecutionPriority;

const IOPRIO_WHO_PROCESS: libc::c_int = 1;
const IOPRIO_CLASS_IDLE: libc::c_int = 3 << 13;

pub(super) fn apply(priority: ExecutionPriority) -> Result<()> {
    let current = rustix::process::getpriority_process(None)?;
    rustix::process::setpriority_process(None, current.max(i32::from(priority.nice)))
        .context("set compiler thread niceness")?;
    if priority.batch {
        let parameter = libc::sched_param { sched_priority: 0 };
        // SAFETY: Linux pid zero addresses the calling thread, and the
        // initialized parameter remains valid for the duration of the call.
        if unsafe { libc::sched_setscheduler(0, libc::SCHED_BATCH, &raw const parameter) } < 0 {
            return Err(std::io::Error::last_os_error()).context("set compiler batch scheduling");
        }
    }
    if priority.idle_io {
        // SAFETY: scalar Linux ioprio_set arguments; who=0 selects this thread.
        if unsafe {
            libc::syscall(
                libc::SYS_ioprio_set,
                IOPRIO_WHO_PROCESS,
                0,
                IOPRIO_CLASS_IDLE,
            )
        } < 0
        {
            return Err(std::io::Error::last_os_error()).context("set compiler idle I/O priority");
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustix::process::Pid;
    use std::{
        process::{Command, Stdio},
        sync::mpsc,
    };

    #[derive(Debug, PartialEq, Eq)]
    struct ObservedPriority {
        nice: i32,
        scheduler: libc::c_int,
        io_class: libc::c_long,
    }

    fn observe(pid: Option<Pid>) -> Result<ObservedPriority> {
        let raw_pid = pid.map_or(0, Pid::as_raw_pid);
        // SAFETY: Linux scheduler and I/O priority queries accept scalar PIDs.
        let scheduler = unsafe { libc::sched_getscheduler(raw_pid) };
        if scheduler < 0 {
            return Err(std::io::Error::last_os_error()).context("query scheduler");
        }
        // SAFETY: scalar Linux ioprio_get arguments, with zero meaning this thread.
        let io = unsafe { libc::syscall(libc::SYS_ioprio_get, IOPRIO_WHO_PROCESS, raw_pid) };
        if io < 0 {
            return Err(std::io::Error::last_os_error()).context("query I/O priority");
        }
        Ok(ObservedPriority {
            nice: rustix::process::getpriority_process(pid)?,
            scheduler,
            io_class: io >> 13,
        })
    }

    fn observe_compiler_and_child() -> Result<(ObservedPriority, ObservedPriority)> {
        let thread = observe(None)?;
        // A pipe keeps the child alive until the kernel attributes have been
        // sampled; closing stdin lets it exit even if the observation fails.
        let mut child = Command::new("/bin/cat")
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .spawn()?;
        let observed = Pid::from_raw(i32::try_from(child.id())?)
            .context("invalid child PID")
            .and_then(|pid| observe(Some(pid)));
        drop(child.stdin.take());
        anyhow::ensure!(child.wait()?.success(), "test child failed");
        Ok((thread, observed?))
    }

    #[test]
    fn compiler_pool_priority_is_inherited_by_children_but_not_submission() -> Result<()> {
        let foreground = observe(None)?;
        let (tasks, receive) = mpsc::channel();
        let (report, observations) = mpsc::channel();
        let pool = super::super::spawn_pool(
            "priority-test",
            1,
            receive,
            Some(ExecutionPriority::BACKGROUND),
            move |()| {
                let _ = report.send(observe_compiler_and_child());
            },
        )?;
        tasks.send(())?;
        drop(tasks);
        let (thread, child) = observations.recv()??;
        for handle in pool {
            anyhow::ensure!(handle.join().is_ok(), "compiler pool thread panicked");
        }
        assert_eq!(thread.nice, foreground.nice.max(10));
        assert_eq!(thread.scheduler, libc::SCHED_BATCH);
        assert_eq!(thread.io_class, 3);
        assert_eq!(child, thread);
        assert_eq!(observe(None)?, foreground);
        Ok(())
    }
}
