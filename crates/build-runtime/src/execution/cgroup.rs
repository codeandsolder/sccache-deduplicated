//! Compiler subprocesses may have a separate resource domain inside a
//! delegated node service. The daemon itself never migrates cgroups.
use anyhow::{Context, Result, ensure};
use rustix::{
    fd::OwnedFd,
    fs::{Mode, OFlags, open, openat},
};
use std::{
    fs,
    os::unix::process::CommandExt,
    path::{Component, Path, PathBuf},
    process::Command,
};

const DAEMON_GROUP: &str = "sccache-daemon";
const COMPILER_GROUP: &str = "sccache-compilers";

fn current_group() -> Result<PathBuf> {
    let membership = fs::read_to_string("/proc/self/cgroup")?;
    let relative = membership
        .lines()
        .find_map(|line| line.strip_prefix("0::"))
        .context("unified cgroup membership unavailable")?;
    let relative = Path::new(relative).strip_prefix("/")?;
    ensure!(
        relative
            .components()
            .all(|part| matches!(part, Component::Normal(_))),
        "invalid cgroup membership"
    );
    Ok(Path::new("/sys/fs/cgroup").join(relative))
}

/// An owned handle to the compiler leaf in the node's delegated cgroup.
/// Its open directory pins the exact cgroup generation, not a mutable path.
pub struct CompilerCgroup {
    directory: OwnedFd,
}

impl CompilerCgroup {
    /// Prepare a CPU/I/O-weighted sibling of the daemon subgroup. The service
    /// manager must delegate both controllers and launch the daemon in
    /// `sccache-daemon` (systemd `DelegateSubgroup`).
    /// # Errors
    /// Invalid weights, missing delegation, occupied compiler group or kernel
    /// rejection of a controller or its configured weights.
    pub fn prepare(cpu_weight: u16, io_weight: u16) -> Result<Self> {
        ensure!(
            (1..=10_000).contains(&cpu_weight) && (1..=10_000).contains(&io_weight),
            "compiler cgroup weights must be in 1..=10000"
        );
        let daemon = current_group()?;
        ensure!(
            daemon.file_name().is_some_and(|name| name == DAEMON_GROUP),
            "compiler cgroup requires DelegateSubgroup=sccache-daemon"
        );
        let parent = daemon.parent().context("missing delegated cgroup parent")?;
        ensure!(
            parent != Path::new("/sys/fs/cgroup"),
            "refusing to alter the cgroup root"
        );
        ensure!(
            rustix::fs::statfs(parent)?.f_type == libc::CGROUP2_SUPER_MAGIC,
            "compiler resource domain requires cgroup v2"
        );
        ensure!(
            fs::read_to_string(parent.join("cgroup.procs"))?
                .trim()
                .is_empty(),
            "delegated cgroup parent must not contain processes"
        );
        let controllers = fs::read_to_string(parent.join("cgroup.controllers"))?;
        ensure!(
            ["cpu", "io"]
                .iter()
                .all(|name| controllers.split_whitespace().any(|entry| entry == *name)),
            "compiler cgroup requires delegated cpu and io controllers"
        );
        fs::write(parent.join("cgroup.subtree_control"), "+cpu +io")
            .context("enable delegated compiler controllers")?;
        let compiler = parent.join(COMPILER_GROUP);
        match fs::create_dir(&compiler) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(error).context("create compiler cgroup"),
        }
        ensure!(
            fs::read_to_string(compiler.join("cgroup.type"))?.trim() == "domain"
                && fs::read_to_string(compiler.join("cgroup.events"))?
                    .lines()
                    .any(|line| line == "populated 0"),
            "compiler cgroup must be an unoccupied resource domain"
        );
        fs::write(compiler.join("cpu.weight"), cpu_weight.to_string())
            .context("set compiler cgroup CPU weight")?;
        fs::write(compiler.join("io.weight"), format!("default {io_weight}"))
            .context("set compiler cgroup I/O weight")?;
        let directory = open(
            &compiler,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )?;
        // Check the child-placement permission before admitting work.
        let group = Self { directory };
        drop(group.procs()?);
        Ok(group)
    }

    fn procs(&self) -> Result<OwnedFd> {
        Ok(openat(
            &self.directory,
            "cgroup.procs",
            OFlags::WRONLY | OFlags::CLOEXEC,
            Mode::empty(),
        )?)
    }

    pub(super) fn attach(&self, command: &mut Command) -> Result<()> {
        // Each child gets its own open file description, and only the forked
        // process writes "0" (the writing process itself) into cgroup.procs.
        let procs = self.procs()?;
        // SAFETY: the closure invokes only a raw write on an already-open
        // cgroup descriptor; it performs no allocations or locking after fork.
        unsafe {
            command.pre_exec(move || {
                if rustix::io::write(&procs, b"0")? != 1 {
                    return Err(std::io::Error::from_raw_os_error(libc::EIO));
                }
                Ok(())
            });
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Stdio;

    const TEST: &str =
        "execution::cgroup::tests::delegated_compiler_cgroup_preserves_daemon_membership";

    #[test]
    #[ignore = "requires systemd delegated cpu/io controllers; release qualification"]
    fn delegated_compiler_cgroup_preserves_daemon_membership() -> Result<()> {
        let daemon = current_group()?;
        if !daemon.file_name().is_some_and(|name| name == DAEMON_GROUP) {
            // Run this same archived test in a real, temporary service. No
            // cgroup mocks or mutation of the ordinary test runner's group.
            let output = Command::new("sudo")
                .args([
                    "-n",
                    "systemd-run",
                    "--quiet",
                    "--wait",
                    "--collect",
                    "--pipe",
                    "--property=Delegate=cpu io",
                    "--property=DelegateSubgroup=sccache-daemon",
                    "--property=RuntimeMaxSec=30",
                ])
                .arg(std::env::current_exe()?)
                .args(["--exact", TEST, "--ignored", "--nocapture"])
                .output()?;
            ensure!(
                output.status.success()
                    && String::from_utf8_lossy(&output.stdout)
                        .contains("CGROUP_PLACEMENT_VERIFIED"),
                "delegated kernel regression failed: {} {}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            return Ok(());
        }
        let compiler = daemon
            .parent()
            .context("missing parent")?
            .join(COMPILER_GROUP);
        let cgroup = CompilerCgroup::prepare(37, 23)?;
        assert_eq!(
            fs::read_to_string(compiler.join("cpu.weight"))?.trim(),
            "37"
        );
        assert!(
            fs::read_to_string(compiler.join("io.weight"))?
                .lines()
                .any(|line| line == "default 23")
        );
        let mut command = Command::new("/bin/cat");
        command.stdin(Stdio::piped()).stdout(Stdio::null());
        cgroup.attach(&mut command)?;
        let mut child = command.spawn()?;
        let membership = fs::read_to_string(format!("/proc/{}/cgroup", child.id()));
        drop(child.stdin.take());
        ensure!(child.wait()?.success(), "test child failed");
        let expected = compiler.strip_prefix("/sys/fs/cgroup")?;
        assert!(
            membership?
                .lines()
                .any(|line| line == format!("0::/{}", expected.display()))
        );
        assert_eq!(current_group()?, daemon);
        println!("CGROUP_PLACEMENT_VERIFIED");
        Ok(())
    }
}
