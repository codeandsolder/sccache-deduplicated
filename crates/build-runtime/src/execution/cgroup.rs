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

// Linux exposes I/O cost-model and BFQ weights as separate controller
// interfaces. Apply the requested relative weight to each available
// policy; neither an absent interface nor kernel rejection may silently
// turn a requested I/O policy into CPU-only operation.
fn set_io_weights(directory: &Path, weight: u16) -> Result<()> {
    let mut configured = false;
    for name in ["io.weight", "io.bfq.weight"] {
        let path = directory.join(name);
        if path.try_exists()? {
            fs::write(&path, format!("default {weight}"))
                .with_context(|| format!("set compiler cgroup {name} to {weight}"))?;
            configured = true;
        }
    }
    ensure!(
        configured,
        "kernel has no I/O weight interface; configure CPU-only compiler cgroup"
    );
    Ok(())
}

/// An owned handle to the compiler leaf in the node's delegated cgroup.
/// Its open directory pins the exact cgroup generation, not a mutable path.
pub struct CompilerCgroup {
    directory: OwnedFd,
}

impl CompilerCgroup {
    /// Prepare a CPU-weighted sibling of the daemon subgroup, with optional
    /// I/O weighting. The service manager must delegate the requested
    /// controllers and launch the daemon in `sccache-daemon`.
    /// # Errors
    /// Invalid weights, missing delegation, occupied compiler group or kernel
    /// rejection of a controller or its configured weights.
    pub fn prepare(cpu_weight: u16, io_weight: Option<u16>) -> Result<Self> {
        ensure!(
            (1..=10_000).contains(&cpu_weight)
                && io_weight.is_none_or(|weight| (1..=10_000).contains(&weight)),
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
        let delegated = |name| controllers.split_whitespace().any(|entry| entry == name);
        ensure!(
            delegated("cpu"),
            "compiler cgroup requires delegated CPU controller"
        );
        ensure!(
            io_weight.is_none() || delegated("io"),
            "compiler I/O weight requires delegated I/O controller"
        );
        let enable = if io_weight.is_some() {
            "+cpu +io"
        } else {
            "+cpu"
        };
        fs::write(parent.join("cgroup.subtree_control"), enable)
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
        if let Some(weight) = io_weight {
            set_io_weights(&compiler, weight)?;
        }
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
    const CPU_TEST: &str =
        "execution::cgroup::tests::delegated_cpu_only_cgroup_preserves_daemon_membership";

    #[test]
    #[ignore = "requires systemd delegated cpu/io controllers; release qualification"]
    fn delegated_compiler_cgroup_preserves_daemon_membership() -> Result<()> {
        verify_delegated_domain(TEST, Some(23))
    }

    #[test]
    #[ignore = "requires systemd delegated CPU controller; release qualification"]
    fn delegated_cpu_only_cgroup_preserves_daemon_membership() -> Result<()> {
        verify_delegated_domain(CPU_TEST, None)
    }

    fn verify_delegated_domain(test: &str, io: Option<u16>) -> Result<()> {
        let daemon = current_group()?;
        if daemon.file_name().is_none_or(|name| name != DAEMON_GROUP) {
            let delegate = if io.is_some() {
                "--property=Delegate=cpu io"
            } else {
                "--property=Delegate=cpu"
            };
            let output = Command::new("sudo")
                .args([
                    "-n",
                    "systemd-run",
                    "--quiet",
                    "--wait",
                    "--collect",
                    "--pipe",
                    delegate,
                    "--property=DelegateSubgroup=sccache-daemon",
                    "--property=RuntimeMaxSec=30",
                ])
                .arg(std::env::current_exe()?)
                .args(["--exact", test, "--ignored", "--nocapture"])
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
        let cgroup = match CompilerCgroup::prepare(37, io) {
            Ok(group) => group,
            Err(error)
                if io.is_some()
                    && compiler.is_dir()
                    && !compiler.join("io.weight").exists()
                    && !compiler.join("io.bfq.weight").exists() =>
            {
                assert!(
                    error
                        .to_string()
                        .contains("kernel has no I/O weight interface")
                );
                // Explicit unsupported I/O configuration must fail. A CPU-only
                // request still admits a child in the same real domain.
                CompilerCgroup::prepare(37, None)?
            }
            Err(error) => return Err(error),
        };
        assert_eq!(
            fs::read_to_string(compiler.join("cpu.weight"))?.trim(),
            "37"
        );
        if let Some(weight) = io {
            for name in ["io.weight", "io.bfq.weight"] {
                let path = compiler.join(name);
                if path.exists() {
                    assert!(
                        fs::read_to_string(path)?
                            .lines()
                            .any(|line| line == format!("default {weight}"))
                    );
                }
            }
        }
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

    #[test]
    fn requested_io_weight_updates_available_kernel_interfaces() -> Result<()> {
        let directory = tempfile::tempdir()?;
        assert!(set_io_weights(directory.path(), 23).is_err());
        let bfq = directory.path().join("io.bfq.weight");
        fs::write(&bfq, "default 100")?;
        set_io_weights(directory.path(), 23)?;
        assert_eq!(fs::read_to_string(&bfq)?, "default 23");
        assert!(!directory.path().join("io.weight").exists());
        let generic = directory.path().join("io.weight");
        fs::write(&generic, "default 100")?;
        set_io_weights(directory.path(), 41)?;
        assert_eq!(fs::read_to_string(&bfq)?, "default 41");
        assert_eq!(fs::read_to_string(&generic)?, "default 41");
        fs::remove_file(bfq)?;
        set_io_weights(directory.path(), 29)?;
        assert_eq!(fs::read_to_string(generic)?, "default 29");
        Ok(())
    }
}
