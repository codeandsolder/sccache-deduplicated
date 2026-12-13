//! Exercise the real early-entry build script supervisor without a daemon.
#![cfg(all(target_os = "linux", feature = "dist-client"))]

use std::{
    collections::BTreeMap,
    fs::{self, File},
    io::{Seek, Write},
    os::{
        fd::AsRawFd as _,
        unix::{ffi::OsStrExt as _, fs::PermissionsExt as _, process::CommandExt as _},
    },
    path::Path,
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};

use anyhow::{Context, Result, ensure};

use nix::{
    sys::signal::{Signal, kill},
    unistd::Pid,
};
use rustix::fs::{MemfdFlags, SealFlags, fcntl_add_seals, memfd_create};
use sccache::build_runtime::{BuildPath, CommandSpec};

#[path = "harness/executable.rs"]
mod executable;

fn spec(root: &Path, body: &str) -> Result<CommandSpec> {
    Ok(CommandSpec {
        address_space: sccache::build_runtime::AddressSpaceLayout::Inherited,
        argv0: None,
        umask: 0o077,
        executable: BuildPath::new(b"/bin/sh".to_vec())?,
        stdin: None,
        arguments: vec![b"-c".to_vec(), body.as_bytes().to_vec()],
        cwd: BuildPath::new(root.as_os_str().as_bytes().to_vec())?,
        environment: BTreeMap::from([(b"PATH".to_vec(), b"/usr/bin:/bin".to_vec())]),
    })
}

fn payload(spec: &CommandSpec, sealed: bool, trailing: bool) -> Result<File> {
    let mut file = File::from(memfd_create(
        "script-supervisor-test",
        MemfdFlags::CLOEXEC | MemfdFlags::ALLOW_SEALING,
    )?);
    // Use the typed wire codec independently of the production framing helper.
    let body = sccache_binary_codec::encoding().encode(spec)?;
    // Fixed independent wire fixture: version tag and then the typed payload.
    file.write_all(&u32::try_from(8 + body.len())?.to_be_bytes())?;
    file.write_all(b"SCIPCPC1")?;
    file.write_all(&body)?;
    if trailing {
        file.write_all(b"unexpected")?;
    }
    file.rewind()?;
    if sealed {
        fcntl_add_seals(
            &file,
            SealFlags::WRITE | SealFlags::GROW | SealFlags::SHRINK | SealFlags::SEAL,
        )?;
    }
    Ok(file)
}

fn inherit_payload(command: &mut Command, file: File) {
    // SAFETY: this command owns the live descriptor through spawn, and the
    // child hook changes only the child's descriptor flags.
    unsafe {
        command.pre_exec(move || {
            if libc::fcntl(file.as_raw_fd(), libc::F_SETFD, 0) == -1 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
}

fn inherit_coverage(command: &mut Command) {
    if let Some(profile) = std::env::var_os("LLVM_PROFILE_FILE") {
        command.env("LLVM_PROFILE_FILE", profile);
    }
}

fn launch(timeout: u64, file: File) -> Command {
    let mut command = Command::new(executable::sccache());
    command
        .args([
            "--internal-supervise-build-script",
            &std::process::id().to_string(),
            &timeout.to_string(),
            &file.as_raw_fd().to_string(),
        ])
        .env_clear()
        .stdin(Stdio::null());
    inherit_coverage(&mut command);
    inherit_payload(&mut command, file);
    command
}

fn supervised(root: &Path, timeout: u64, body: &str) -> Result<Command> {
    Ok(launch(timeout, payload(&spec(root, body)?, true, false)?))
}

fn child_pid(root: &Path) -> Result<Pid> {
    let pid: i32 = fs::read_to_string(root.join("child"))?.trim().parse()?;
    ensure!(pid > 0, "invalid test descendant PID");
    Ok(Pid::from_raw(pid))
}

fn assert_gone(pid: Pid) {
    assert_eq!(kill(pid, None), Err(nix::errno::Errno::ESRCH));
}

#[test]
fn completion_waits_for_detached_descendant_output() -> Result<()> {
    let root = tempfile::tempdir()?;
    let status = supervised(root.path(), 10, "setsid /bin/sh -c 'sleep 0.1; printf ready > generated' </dev/null >/dev/null 2>&1 & exit 0")?.status()?;
    assert!(status.success());
    assert_eq!(fs::read(root.path().join("generated"))?, b"ready");
    Ok(())
}

#[test]
fn deadline_terminates_detached_process_tree() -> Result<()> {
    let root = tempfile::tempdir()?;
    let output = supervised(
        root.path(),
        2,
        "setsid /bin/sh -c 'printf %s $$ > child; sleep 60' </dev/null >/dev/null 2>&1 & exit 0",
    )?
    .output()?;
    assert_eq!(output.status.code(), Some(124));
    assert!(String::from_utf8_lossy(&output.stderr).contains("execution deadline"));
    assert_gone(child_pid(root.path())?);
    Ok(())
}

#[test]
fn deadline_is_observed_during_continuous_orphan_exit_activity() -> Result<()> {
    let root = tempfile::tempdir()?;
    // Each producer repeatedly creates short-lived orphaned descendants.
    // Keep at most a small number of active children per producer; this
    // exercises signal coalescing without exhausting the host process limit.
    let output = supervised(
        root.path(),
        2,
        r#"for i in 1 2 3 4; do /bin/sh -c 'while :; do /bin/sh -c "(exit 0) &"; done' & done; printf %s $$ > child; wait"#,
    )?.output()?;
    assert_eq!(output.status.code(), Some(124));
    assert!(String::from_utf8_lossy(&output.stderr).contains("execution deadline"));
    assert_gone(child_pid(root.path())?);
    Ok(())
}

#[test]
fn root_failure_preserves_exit_code_and_terminates_descendants() -> Result<()> {
    let root = tempfile::tempdir()?;
    let status = supervised(root.path(), 10, "setsid /bin/sh -c 'printf %s $$ > child; sleep 60' </dev/null >/dev/null 2>&1 & while test ! -s child; do sleep 0.01; done; exit 7")?.status()?;
    assert_eq!(status.code(), Some(7));
    assert_gone(child_pid(root.path())?);
    Ok(())
}

#[test]
fn inherited_descriptors_and_environment_reach_the_script() -> Result<()> {
    let root = tempfile::tempdir()?;
    let data = root.path().join("leased");
    fs::write(&data, b"lease bytes")?;
    let file = File::open(data)?;
    let fd = file.as_raw_fd();
    let mut script = spec(
        root.path(),
        "test \"$CARGO_MAKEFLAGS\" = fixture && cat \"/proc/self/fd/$LEASE_FD\" && printf %s \"$VALUE\"",
    )?;
    script
        .environment
        .insert(b"LEASE_FD".to_vec(), fd.to_string().into_bytes());
    script
        .environment
        .insert(b"VALUE".to_vec(), b" with spaces".to_vec());
    let mut command = launch(5, payload(&script, true, false)?);
    command.env("CARGO_MAKEFLAGS", "fixture");
    // SAFETY: the live file is retained through spawn. The child hook only
    // changes its own descriptor flags, as the real scratch lease does.
    unsafe {
        command.pre_exec(move || {
            if libc::fcntl(fd, libc::F_SETFD, 0) == -1 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let output = command.output()?;
    assert!(output.status.success());
    assert_eq!(output.stdout, b"lease bytes with spaces");
    Ok(())
}

fn wait_for_child_pid(root: &Path, launcher: &mut Child) -> Result<Pid> {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if let Ok(pid) = child_pid(root) {
            return Ok(pid);
        }
        if let Some(status) = launcher.try_wait()? {
            anyhow::bail!("launcher exited before test child started: {status}");
        }
        if Instant::now() >= deadline {
            let _ = kill(
                Pid::from_raw(i32::try_from(launcher.id())?),
                Signal::SIGTERM,
            );
            let _ = launcher.wait();
            anyhow::bail!("test child did not start");
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

#[test]
fn cancellation_reaps_detached_children() -> Result<()> {
    let root = tempfile::tempdir()?;
    let mut child = supervised(
        root.path(),
        10,
        "setsid /bin/sh -c 'printf %s $$ > child; sleep 60' </dev/null >/dev/null 2>&1 & exit 0",
    )?
    .spawn()?;
    let pid = wait_for_child_pid(root.path(), &mut child)?;
    kill(Pid::from_raw(i32::try_from(child.id())?), Signal::SIGTERM)
        .context("cancel supervisor")?;
    assert_eq!(child.wait()?.code(), Some(143));
    assert_gone(pid);
    Ok(())
}

#[test]
fn exact_script_operands_and_umask_do_not_leak_into_helper() -> Result<()> {
    let root = tempfile::tempdir()?;
    let body = "printf '%s' \"$VALUE\"; printf data > generated";
    let mut script = spec(root.path(), body)?;
    let value = vec![b'v', 0xff, b' '];
    script.environment.insert(b"VALUE".to_vec(), value.clone());
    script.environment.insert(
        b"LD_PRELOAD".to_vec(),
        b"/nonexistent/sccache-script-test.so".to_vec(),
    );
    // Compare loader diagnostics against one direct execution of the exact
    // same script. A helper launched under LD_PRELOAD would emit them twice.
    let direct = Command::new("/bin/sh")
        .args(["-c", body])
        .current_dir(root.path())
        .env_clear()
        .envs(script.environment.iter().map(|(key, value)| {
            (
                std::ffi::OsStr::from_bytes(key),
                std::ffi::OsStr::from_bytes(value),
            )
        }))
        .output()?;
    fs::remove_file(root.path().join("generated"))?;
    let output = launch(5, payload(&script, true, false)?).output()?;
    assert!(output.status.success());
    assert_eq!(output.stdout, value);
    assert_eq!(output.stdout, direct.stdout);
    assert_eq!(output.stderr, direct.stderr);
    assert_eq!(
        fs::metadata(root.path().join("generated"))?
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
    Ok(())
}

#[test]
fn rejects_unsealed_and_nonexact_command_payloads() -> Result<()> {
    let root = tempfile::tempdir()?;
    let script = spec(root.path(), "touch executed")?;
    for (sealed, trailing) in [(false, false), (true, true)] {
        let output = launch(5, payload(&script, sealed, trailing)?).output()?;
        assert!(!output.status.success());
        assert!(!root.path().join("executed").exists());
    }
    Ok(())
}

#[test]
fn launcher_death_reaps_detached_children() -> Result<()> {
    let root = tempfile::tempdir()?;
    let script = spec(
        root.path(),
        "setsid /bin/sh -c 'printf %s $$ > child; sleep 60' </dev/null >/dev/null 2>&1 & exit 0",
    )?;
    let file = payload(&script, true, false)?;
    let mut launcher = Command::new("/bin/sh");
    launcher
        .args([
            "-c",
            "\"$1\" --internal-supervise-build-script \"$$\" 10 \"$2\" & wait \"$!\"",
            "launcher",
        ])
        .arg(executable::sccache())
        .arg(file.as_raw_fd().to_string())
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    inherit_coverage(&mut launcher);
    inherit_payload(&mut launcher, file);
    let mut launcher = launcher.spawn()?;
    let descendant = wait_for_child_pid(root.path(), &mut launcher)?;
    launcher.kill()?;
    launcher.wait()?;
    let deadline = Instant::now() + Duration::from_secs(5);
    while kill(descendant, None).is_ok() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(10));
    }
    assert_gone(descendant);
    Ok(())
}

#[test]
#[ignore = "invoked by nested_discovery_remains_available_under_supervisor"]
fn nested_discovery_fixture() -> Result<()> {
    use sccache::build_runtime::{DiscoveryMode, QueryControl, discovery::query};
    let root = tempfile::tempdir()?;
    let mut command = Command::new("/bin/sh");
    command
        .args(["-c", "printf nested-discovery"])
        .current_dir(root.path());
    let control = QueryControl {
        deadline: Instant::now() + Duration::from_secs(5),
        output_limit: 4096,
        cancelled: &|| false,
    };
    let (output, _) = query(
        command,
        root.path(),
        &std::collections::BTreeSet::new(),
        None,
        DiscoveryMode::CaptureOnly,
        &control,
    )?;
    assert!(output.status.success());
    assert_eq!(output.stdout, b"nested-discovery");
    Ok(())
}

#[test]
fn nested_discovery_remains_available_under_supervisor() -> Result<()> {
    let root = tempfile::tempdir()?;
    let mut script = spec(root.path(), "")?;
    script.executable = BuildPath::new(std::env::current_exe()?.as_os_str().as_bytes().to_vec())?;
    script.arguments = [
        "--exact",
        "nested_discovery_fixture",
        "--ignored",
        "--nocapture",
    ]
    .into_iter()
    .map(|arg| arg.as_bytes().to_vec())
    .collect();
    if let Some(profile) = std::env::var_os("LLVM_PROFILE_FILE") {
        script.environment.insert(
            b"LLVM_PROFILE_FILE".to_vec(),
            profile.as_os_str().as_bytes().to_vec(),
        );
    }
    let output = launch(10, payload(&script, true, false)?).output()?;
    ensure!(
        output.status.success(),
        "nested discovery failed: {} {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(String::from_utf8_lossy(&output.stdout).contains("1 passed"));
    Ok(())
}
