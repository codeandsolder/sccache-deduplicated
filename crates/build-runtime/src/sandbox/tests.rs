use std::{
    ffi::OsString,
    os::unix::{ffi::OsStringExt, fs::symlink},
};

use super::*;

fn control() -> QueryControl<'static> {
    QueryControl {
        deadline: std::time::Instant::now() + std::time::Duration::from_secs(30),
        output_limit: 1 << 20,
        cancelled: &|| false,
    }
}

fn invocation(env: Vec<(OsString, OsString)>) -> Result<SandboxInvocation> {
    SandboxInvocation::new(
        "/usr/bin/env".into(),
        Vec::new(),
        Path::new("/"),
        env,
        0o022,
    )
}

#[test]
fn environment_hashing_preserves_bytes_and_empty_values() -> Result<()> {
    let invalid_utf8 = OsString::from_vec(vec![b'x', 0xff]);
    let first = invocation(vec![
        ("B".into(), invalid_utf8.clone()),
        ("A".into(), "".into()),
    ])?;
    let second = invocation(vec![("A".into(), "".into()), ("B".into(), invalid_utf8)])?;
    assert_eq!(first.input_components()?, second.input_components()?);
    assert_ne!(
        first.input_components()?,
        invocation(vec![("B".into(), "x".into())])?.input_components()?
    );
    assert_ne!(
        invocation(vec![("A".into(), "".into())])?.input_components()?,
        invocation(vec![])?.input_components()?
    );
    assert!(invocation(vec![("A".into(), "".into()), ("A".into(), "b".into())]).is_err());
    assert!(invocation(vec![("A=B".into(), "".into())]).is_err());
    assert!(invocation(vec![("A".into(), OsString::from_vec(vec![0]))]).is_err());
    Ok(())
}

#[test]
fn observed_and_executed_commands_agree_on_native_byte_inputs() -> Result<()> {
    use crate::wire::LinkRequest;
    let valid = CommandSpec {
        address_space: crate::AddressSpaceLayout::Inherited,
        argv0: None,
        umask: 0o022,
        executable: BuildPath::new(b"/bin/tool".to_vec())?,
        cwd: BuildPath::new(b"/src".to_vec())?,
        arguments: vec![Vec::new(), vec![0xff]],
        environment: BTreeMap::from([(vec![0xfe], Vec::new()), (b"VALUE".to_vec(), vec![0xff])]),
        stdin: None,
    };
    let observed = |spec: &CommandSpec| LinkRequest {
        arguments: spec.arguments.clone(),
        cwd: spec.cwd.clone(),
        environment: spec.environment.clone(),
        responses: BTreeMap::new(),
        snapshots: BTreeMap::new(),
        existing_paths: BTreeMap::new(),
    };
    let direct = |spec: &CommandSpec| {
        SandboxInvocation::new(
            OsString::from_vec(spec.executable.as_bytes().to_vec()),
            spec.arguments
                .iter()
                .cloned()
                .map(OsString::from_vec)
                .collect(),
            Path::new(OsStr::from_bytes(spec.cwd.as_bytes())),
            spec.environment.iter().map(|(key, value)| {
                (
                    OsString::from_vec(key.clone()),
                    OsString::from_vec(value.clone()),
                )
            }),
            spec.umask,
        )
    };
    observed(&valid).validate()?;
    assert_eq!(SandboxInvocation::from_spec(&valid)?, direct(&valid)?);
    assert_eq!(
        SandboxInvocation::from_spec(&valid)?.input_components()?,
        valid.input_components()?
    );
    let mut invalid = Vec::new();
    let mut arg = valid.clone();
    arg.arguments.push(vec![b'x', 0]);
    invalid.push(arg);
    for (name, value) in [
        (vec![], vec![]),
        (vec![0], vec![]),
        (b"A=B".to_vec(), vec![]),
        (b"A".to_vec(), vec![0]),
    ] {
        let mut spec = valid.clone();
        spec.environment.insert(name, value);
        invalid.push(spec);
    }
    for spec in invalid {
        assert!(spec.validate().is_err());
        assert!(observed(&spec).validate().is_err());
        assert!(SandboxInvocation::from_spec(&spec).is_err());
        assert!(direct(&spec).is_err());
    }
    Ok(())
}

#[test]
fn layout_is_independent_of_host_paths_and_mounts_are_explicit() -> Result<()> {
    let first = tempfile::tempdir()?;
    let second = tempfile::tempdir()?;
    let source = tempfile::tempdir()?;
    let mut a = SandboxPlan::new(first.path(), MountAccess::ReadOnly)?;
    let mut b = SandboxPlan::new(second.path(), MountAccess::ReadOnly)?;
    let dest = SandboxPath::new(Path::new("/deps"))?;
    a.bind(source.path(), dest.clone(), MountAccess::ReadOnly)?;
    b.bind(second.path(), dest.clone(), MountAccess::ReadOnly)?;
    assert_eq!(a.layout_fingerprint()?, b.layout_fingerprint()?);
    b.tmpfs(SandboxPath::new(Path::new("/out"))?)?;
    assert_ne!(a.layout_fingerprint()?, b.layout_fingerprint()?);
    assert!(a.bind(source.path(), dest, MountAccess::Writable).is_err());
    assert!(a.tmpfs(SandboxPath::new(Path::new("/proc/foo"))?).is_err());
    assert!(SandboxPath::new(Path::new("/abc/../def")).is_err());
    assert!(SandboxPath::new(Path::new("relative")).is_err());
    assert!(SandboxPlan::new(Path::new("/"), MountAccess::ReadOnly).is_err());

    let command = b.command(
        Path::new("/usr/bin/bwrap"),
        &invocation(vec![("X".into(), "1".into())])?,
        tempfile::tempfile()?,
    )?;
    let arguments: Vec<_> = command.get_args().collect();
    assert!(arguments.contains(&OsStr::new("--clearenv")));
    assert!(arguments.contains(&OsStr::new("--disable-userns")));
    assert!(arguments.contains(&OsStr::new("--unshare-net")));
    assert!(
        arguments
            .windows(2)
            .any(|pair| pair == [OsStr::new("--tmpfs"), OsStr::new("/out")])
    );
    Ok(())
}

#[test]
#[cfg(all(
    target_endian = "little",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
fn discovery_command_seals_namespaces_without_procfs() -> Result<()> {
    let root = tempfile::tempdir()?;
    let plan = SandboxPlan::new(root.path(), MountAccess::ReadOnly)?;
    let invocation = invocation(Vec::new())?;
    let launcher = Path::new("/usr/bin/bwrap");
    let worker = plan.command(launcher, &invocation, tempfile::tempfile()?)?;
    let discovery = plan.discovery_command(launcher, &invocation, tempfile::tempfile()?)?;
    let normalize = |command: &Command| {
        let mut args: Vec<_> = command.get_args().map(OsStr::to_owned).collect();
        // Status descriptor allocation is independent of the mount policy.
        args[1] = "status-fd".into();
        args
    };
    let mut expected = normalize(&worker);
    let mut discovery = normalize(&discovery);
    let filter = discovery
        .iter()
        .position(|arg| arg == "--seccomp")
        .context("discovery seccomp filter")?;
    discovery.splice(filter..filter + 2, [OsString::from("--disable-userns")]);
    let offset = expected
        .iter()
        .position(|arg| arg == "--proc")
        .context("worker proc mount")?;
    assert_eq!(expected[offset + 1], "/proc");
    expected.drain(offset..offset + 2);
    assert_eq!(discovery, expected);
    Ok(())
}

fn isolated_fixture() -> Result<(tempfile::TempDir, tempfile::TempDir, SandboxPlan)> {
    let root = tempfile::tempdir()?;
    let output = tempfile::tempdir()?;
    for path in ["workspace", "out", "tmp"] {
        fs::create_dir(root.path().join(path))?;
    }
    fs::write(root.path().join("workspace/input"), b"original")?;
    let mut plan = host_runtime_probe_plan(root.path())?;
    plan.bind(
        output.path(),
        SandboxPath::new(Path::new("/out"))?,
        MountAccess::Writable,
    )?;
    plan.tmpfs(SandboxPath::new(Path::new("/tmp"))?)?;
    Ok((root, output, plan))
}

#[test]
#[ignore = "requires Linux Bubblewrap and a kernel permitting nonrandomized process address layouts"]
fn nonrandomized_address_space_is_action_scoped() -> Result<()> {
    let (root, _output, plan) = isolated_fixture()?;
    let bubblewrap = Path::new("/usr/bin/bwrap");
    let parent = fs::read_to_string("/proc/self/personality")?;
    let parent = u32::from_str_radix(parent.trim(), 16)?;
    let inherited = SandboxInvocation::new(
        "/bin/sh".into(),
        vec![
            "-c".into(),
            "read flags < /proc/self/personality && printf '%s' \"$flags\"".into(),
        ],
        Path::new("/workspace"),
        [],
        0o022,
    )?;
    let observe = |invocation: &SandboxInvocation| -> Result<u32> {
        let mut status = tempfile::tempfile()?;
        let output = plan
            .command(bubblewrap, invocation, status.try_clone()?)?
            .output()?;
        status.rewind()?;
        verify_status(status, output.status)?;
        assert!(output.status.success());
        Ok(u32::from_str_radix(
            std::str::from_utf8(&output.stdout)?.trim(),
            16,
        )?)
    };
    probe_nonrandomized_address_space(bubblewrap, root.path())?;
    let ordinary = observe(&inherited)?;
    let fixed = inherited
        .clone()
        .with_address_space(AddressSpaceLayout::NonRandomized);
    assert_ne!(fixed.input_components()?, inherited.input_components()?);
    assert_ne!(
        observe(&fixed)? & libc::ADDR_NO_RANDOMIZE.cast_unsigned(),
        0
    );
    assert_eq!(observe(&inherited)?, ordinary);
    assert_eq!(
        u32::from_str_radix(fs::read_to_string("/proc/self/personality")?.trim(), 16)?,
        parent
    );
    Ok(())
}

#[test]
#[ignore = "requires installed Bubblewrap and enabled Linux user namespaces"]
fn executes_explicit_process_name_without_changing_executable() -> Result<()> {
    use std::io::Seek as _;
    let (_root, _output, plan) = isolated_fixture()?;
    let mut command = CommandSpec {
        address_space: crate::AddressSpaceLayout::Inherited,
        argv0: None,
        umask: 0o022,
        executable: BuildPath::new(b"/bin/sh".to_vec())?,
        arguments: vec![b"-c".to_vec(), b"printf '%s' \"$0\"".to_vec()],
        cwd: BuildPath::new(b"/workspace".to_vec())?,
        environment: BTreeMap::new(),
        stdin: None,
    };
    let original = command.input_components()?;
    let name = vec![b'c', b'c', 0xff];
    command.argv0 = Some(name.clone());
    let invocation = SandboxInvocation::from_spec(&command)?;
    assert_ne!(command.input_components()?, original);
    assert_eq!(invocation.input_components()?, command.input_components()?);
    let mut status = tempfile::tempfile()?;
    let result = plan
        .command(
            Path::new("/usr/bin/bwrap"),
            &invocation,
            status.try_clone()?,
        )?
        .output()?;
    status.rewind()?;
    verify_status(status, result.status)?;
    assert!(result.status.success());
    assert_eq!(result.stdout, name);
    command.argv0 = Some(vec![0]);
    assert!(SandboxInvocation::from_spec(&command).is_err());
    Ok(())
}

#[test]
#[ignore = "requires installed Bubblewrap and enabled Linux user namespaces"]
fn executes_isolated_process_with_readonly_inputs_and_private_outputs() -> Result<()> {
    use std::{io::Seek, os::unix::fs::PermissionsExt};
    let (root, output, plan) = isolated_fixture()?;

    let invocation = SandboxInvocation::new(
        "/bin/sh".into(),
        vec!["-c".into(), "test \"$PRESENT\" = value && test \"${EMPTY+x}\" = x && test -z \"${HOST_SENTINEL+x}\" && test \"$(/usr/bin/id -u)\" = 1000 && test \"$(/usr/bin/hostname)\" = sccache-build && ! (echo bad > /workspace/input) && /usr/bin/cat /workspace/input > /out/result && echo tmp > /tmp/scratch".into()],
        Path::new("/workspace"),
        [("PRESENT".into(), "value".into()), ("EMPTY".into(), "".into())],
        0o077,
    )?;
    let mut status = tempfile::tempfile()?;
    let result = plan
        .command(
            Path::new("/usr/bin/bwrap"),
            &invocation,
            status.try_clone()?,
        )?
        .env("HOST_SENTINEL", "must-not-leak")
        .output()?;
    ensure!(
        result.status.success(),
        "sandbox command failed: {}",
        String::from_utf8_lossy(&result.stderr)
    );
    status.rewind()?;
    verify_status(status, result.status)?;
    assert_eq!(fs::read(output.path().join("result"))?, b"original");
    assert_eq!(
        fs::metadata(output.path().join("result"))?
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
    assert_eq!(fs::read(root.path().join("workspace/input"))?, b"original");
    assert!(!root.path().join("tmp/scratch").exists());
    Ok(())
}

#[test]
#[ignore = "requires installed Bubblewrap and enabled Linux user namespaces"]
#[cfg(all(
    target_endian = "little",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
fn discovery_executes_without_procfs_and_denies_nested_namespaces() -> Result<()> {
    let (_root, _output, plan) = isolated_fixture()?;
    let discovery = SandboxInvocation::new(
        "/bin/sh".into(),
        vec!["-c".into(), "test ! -e /proc/self && test -x /usr/bin/unshare && ! /usr/bin/unshare --user /usr/bin/true && /usr/bin/cat /workspace/input".into()],
        Path::new("/workspace"),
        Vec::new(),
        0o077,
    )?;
    let result = plan.discovery_output(Path::new("/usr/bin/bwrap"), &discovery, &control())?;
    assert_eq!(result.stdout, b"original");
    assert!(String::from_utf8_lossy(&result.stderr).contains("Operation not permitted"));
    Ok(())
}

#[test]
#[ignore = "requires installed Bubblewrap, ptrace and enabled Linux user namespaces"]
#[cfg(all(
    feature = "normalized-discovery",
    target_env = "gnu",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
fn discovery_bound_input_metadata_matches_snapshot() -> Result<()> {
    use std::os::unix::fs::PermissionsExt as _;
    let (root, output, mut plan) = isolated_fixture()?;
    let input = output.path().join("caller");
    fs::write(&input, b"source")?;
    fs::set_permissions(&input, fs::Permissions::from_mode(0o644))?;
    let original = crate::TreeTimestamp {
        seconds: 456,
        nanoseconds: 0,
    };
    crate::tree_fs::set_timestamp(&input, original)?;
    let admitted = crate::TreeMetadata {
        mode: 0o444,
        modified: crate::TreeTimestamp::COMPILER,
    };
    plan.bind_probe_file(
        &input,
        SandboxPath::new(Path::new("/workspace/input"))?,
        admitted,
    )?;
    symlink("input", root.path().join("workspace/alias"))?;
    // GNU stat treats "-" as a literal filename, not stdin. Use a real
    // descriptor metadata query without relying on procfs or magic links.
    let probe_source = root.path().join("workspace/descriptor.c");
    let probe = root.path().join("workspace/descriptor");
    fs::write(
        &probe_source,
        r#"
#include <stdio.h>
#include <sys/stat.h>
#include <unistd.h>
int main(void) {
    struct stat st;
    if (fstat(STDIN_FILENO, &st)) return 1;
    printf("%o %lld %lld\n", (unsigned)(st.st_mode & 0777),
           (long long)st.st_mtime, (long long)st.st_size);
    return 0;
}
"#,
    )?;
    let compiled = Command::new("gcc")
        .arg(&probe_source)
        .arg("-o")
        .arg(&probe)
        .output()?;
    ensure!(
        compiled.status.success(),
        "{}",
        String::from_utf8_lossy(&compiled.stderr)
    );
    let discovery = SandboxInvocation::new(
        "/bin/sh".into(),
        vec![
            "-c".into(),
            concat!(
                "test ! -e /proc/self && ",
                "! /usr/bin/unshare --user /usr/bin/true && ",
                "/usr/bin/stat -Lc '%a %Y %s' /workspace/input /workspace/alias && ",
                "/workspace/descriptor </workspace/input && ",
                "printf scratch >/tmp/local && ",
                "/usr/bin/touch -d @789 /tmp/local && ",
                "/usr/bin/stat -c '%Y' /tmp/local",
            )
            .into(),
        ],
        Path::new("/workspace"),
        Vec::new(),
        0o022,
    )?;
    let result = plan.discovery_output(Path::new("/usr/bin/bwrap"), &discovery, &control())?;
    let line = format!("444 {} 6", admitted.modified.seconds);
    assert_eq!(
        String::from_utf8(result.stdout)?,
        format!("{line}\n{line}\n{line}\n789\n")
    );
    let physical = fs::metadata(input)?;
    assert_eq!(physical.permissions().mode() & 0o777, 0o644);
    assert_eq!(
        physical.modified()?,
        std::time::UNIX_EPOCH + std::time::Duration::from_secs(456)
    );
    Ok(())
}

#[test]
#[cfg(all(
    target_endian = "little",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
fn discovery_rejects_successful_launcher_without_child_status() -> Result<()> {
    let root = tempfile::tempdir()?;
    let plan = SandboxPlan::new(root.path(), MountAccess::ReadOnly)?;
    let invocation = invocation(Vec::new())?;
    let error = plan
        .discovery_output(Path::new("/bin/true"), &invocation, &control())
        .err()
        .context("missing child status accepted")?;
    assert!(format!("{error:#}").contains("missing Bubblewrap start record"));
    Ok(())
}

#[test]
fn compiler_failure_is_distinct_from_sandbox_failure() -> Result<()> {
    use std::os::unix::process::ExitStatusExt;
    let failure = ExitStatus::from_raw(1 << 8);
    let valid = br#"{ "child-pid": 123, "mnt-namespace": 456 }
{ "exit-code": 1 }
"#;
    verify_status(valid.as_slice(), failure)?;
    for invalid in [
        b"".as_slice(),
        br#"{ "child-pid": 123 }"#,
        br#"{ "child-pid": 123 } { "exit-code": 0 }"#,
        br#"{ "exit-code": 1 }"#,
    ] {
        assert!(verify_status(invalid, failure).is_err());
    }
    Ok(())
}

#[cfg(all(
    feature = "normalized-discovery",
    target_env = "gnu",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
#[test]
#[ignore = "requires installed Bubblewrap, ptrace and enabled Linux user namespaces"]
fn observes_worker_namespace_lookup_outcomes_and_directory_entries() -> Result<()> {
    use crate::{
        discovery::runtime::{filter_file, observe_command},
        runtime_receipt::{LookupKind, LookupOutcome, RuntimeObservation},
    };
    use std::{io::Seek, os::unix::fs::PermissionsExt, process::Stdio};
    let (root, output, plan) = isolated_fixture()?;
    let missing_interpreter = root.path().join("workspace/script");
    fs::write(&missing_interpreter, b"#!/workspace/interpreter\nexit 0\n")?;
    fs::set_permissions(&missing_interpreter, fs::Permissions::from_mode(0o755))?;
    let invocation = SandboxInvocation::new(
        "/bin/sh".into(),
        vec!["-c".into(), "test -e input && ! test -e missing && ! test -e input/child && /usr/bin/ls -a . >/dev/null && /usr/bin/cat input >/out/result && echo scratch >/tmp/transient && mv /tmp/transient /tmp/renamed && ! /workspace/missing-command && ! /workspace/script".into()],
        Path::new("/workspace"),
        [("PATH".into(), "/usr/bin:/bin".into())],
        0o077,
    )?;
    let mut status = tempfile::tempfile()?;
    let mut command = plan.observation_command(
        Path::new("/usr/bin/bwrap"),
        &invocation,
        status.try_clone()?,
        filter_file(output.path())?,
    )?;
    command
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::inherit());
    let control = control();
    let session = crate::discovery::runtime::ObservationSession::new(8 << 20)?;
    let exit = observe_command(command, &session, &mut || control.check())?;
    let receipt = session.finish()?;
    status.rewind()?;
    verify_status(status, exit)?;
    assert!(exit.success());
    let lookup = |path: &[u8], expected: Option<i32>| {
        receipt.observations.iter().any(|entry| matches!(entry, RuntimeObservation::Lookup { path: actual, outcome, .. } if actual.as_bytes() == path && match (outcome, expected) {
            (LookupOutcome::Success { .. }, None) => true,
            (LookupOutcome::Error(error), Some(expected)) => *error == expected,
            _ => false,
        }))
    };
    assert!(lookup(b"/workspace/input", None));
    assert!(lookup(b"/workspace/missing", Some(libc::ENOENT)));
    assert!(lookup(b"/workspace/input/child", Some(libc::ENOTDIR)));
    assert!(lookup(b"/workspace/missing-command", Some(libc::ENOENT)));
    assert!(receipt.observations.iter().any(|entry| matches!(entry,
        RuntimeObservation::Lookup { path, kind: LookupKind::Execute { missing_interpreters, .. }, outcome: LookupOutcome::Error(libc::ENOENT), .. }
        if path.as_bytes() == b"/workspace/script" && missing_interpreters.len() == 1
            && missing_interpreters[0].as_bytes() == b"/workspace/interpreter"
    )));
    assert!(lookup(b"/tmp/transient", None));
    assert!(receipt.observations.iter().any(|entry| matches!(entry, RuntimeObservation::Directory {path, entries, ..} if path.as_bytes() == b"/workspace" && entries.iter().any(|entry| entry.name == b"input"))));
    assert!(receipt.observations.iter().any(|entry| matches!(entry, RuntimeObservation::Directory {path, end: true, ..} if path.as_bytes() == b"/workspace")));
    assert!(receipt.observations.iter().any(|entry| matches!(entry, RuntimeObservation::Executed {path, interpreter: Some(_), ..} if path.as_bytes() == b"/bin/sh")));
    assert!(receipt.observations.iter().any(|entry| matches!(entry, RuntimeObservation::Executed {path, ..} if path.as_bytes() == b"/usr/bin/cat")));
    assert!(receipt.observations.iter().any(|entry| matches!(entry, RuntimeObservation::Mutation {path, target: Some(target), outcome: LookupOutcome::Success {..}, ..} if path.as_bytes() == b"/tmp/transient" && target.as_bytes() == b"/tmp/renamed")));
    assert!(!receipt.observations.iter().any(|entry| {
        match entry {
            RuntimeObservation::AnonymousFile { .. }
            | RuntimeObservation::SourceStartupBegin { .. }
            | RuntimeObservation::SourceStartupEnd { .. }
            | RuntimeObservation::DescriptorMetadata { .. }
            | RuntimeObservation::AnalysisComplete
            | RuntimeObservation::CompilationComplete => false,
            RuntimeObservation::AnalyzedSource { path }
            | RuntimeObservation::Lookup { path, .. }
            | RuntimeObservation::Directory { path, .. }
            | RuntimeObservation::DirectoryExtent { path, .. }
            | RuntimeObservation::Executed { path, .. }
            | RuntimeObservation::Mutation { path, .. } => {
                path.as_bytes()
                    .starts_with(root.path().as_os_str().as_bytes())
                    || path
                        .as_bytes()
                        .starts_with(output.path().as_os_str().as_bytes())
            }
        }
    }));
    assert_eq!(fs::read(output.path().join("result"))?, b"original");
    Ok(())
}

#[cfg(all(
    feature = "normalized-discovery",
    target_env = "gnu",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
#[test]
#[ignore = "requires installed Bubblewrap, ptrace and enabled Linux user namespaces"]
fn runtime_group_exit_preserves_completed_path_observations() -> Result<()> {
    use crate::{
        discovery::runtime::{ObservationSession, filter_file, observe_command},
        runtime_receipt::{LookupKind, LookupOutcome, RuntimeObservation},
    };
    use std::{io::Seek, process::Stdio};
    let (root, output, plan) = isolated_fixture()?;
    let source = root.path().join("workspace/group-exit.c");
    let executable = root.path().join("workspace/group-exit");
    fs::write(
        &source,
        r#"
#include <pthread.h>
#include <stdatomic.h>
#include <fcntl.h>
#include <unistd.h>
#include <sched.h>
#include <sys/stat.h>
static atomic_int ready, finish;
static void *worker(void *terminate) {
    int fd = open("/workspace/input", O_RDONLY);
    char bytes[8];
    if (fd < 0 || read(fd, bytes, sizeof bytes) != 8 || close(fd)) _exit(22);
    atomic_fetch_add(&ready, 1);
    for (;;) {
        if (terminate && atomic_load(&finish)) _exit(0);
        struct stat st;
        if (stat("/workspace/input", &st) || st.st_size != 8) _exit(23);
        int file = open("/workspace/input", O_RDONLY);
        if (file < 0 || close(file)) _exit(24);
    }
}
int main(int argc, char **argv) {
    (void)argv;
    pthread_t threads[8];
    for (int i = 0; i < 8; ++i)
        if (pthread_create(&threads[i], 0, worker, (i == 0 && argc > 1) ? (void *)1 : 0)) return 21;
    while (atomic_load(&ready) != 8) sched_yield();
    int out = open("/out/result", O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (out < 0 || write(out, "complete", 8) != 8 || close(out)) return 25;
    atomic_store(&finish, 1);
    if (argc == 1) _exit(0);
    for (;;) sched_yield();
}
"#,
    )?;
    let compiled = Command::new("gcc")
        .args(["-O2", "-pthread"])
        .arg(&source)
        .arg("-o")
        .arg(&executable)
        .output()?;
    ensure!(
        compiled.status.success(),
        "{}",
        String::from_utf8_lossy(&compiled.stderr)
    );
    for iteration in 0..12 {
        let invocation = SandboxInvocation::new(
            "/workspace/group-exit".into(),
            if iteration % 2 == 0 {
                Vec::new()
            } else {
                vec!["thread".into()]
            },
            Path::new("/workspace"),
            [],
            0o077,
        )?;
        let mut status = tempfile::tempfile()?;
        let mut command = plan.observation_command(
            Path::new("/usr/bin/bwrap"),
            &invocation,
            status.try_clone()?,
            filter_file(output.path())?,
        )?;
        command
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::inherit());
        let control = control();
        let session = ObservationSession::new(8 << 20)?;
        let exit = observe_command(command, &session, &mut || control.check())?;
        let receipt = session.finish()?;
        status.rewind()?;
        verify_status(status, exit)?;
        assert!(exit.success());
        assert_eq!(fs::read(output.path().join("result"))?, b"complete");
        fs::remove_file(output.path().join("result"))?;
        for expected in [b"/workspace/input".as_slice(), b"/out/result".as_slice()] {
            assert!(receipt.observations.iter().any(|entry| matches!(entry,
                RuntimeObservation::Lookup { path, kind: LookupKind::Open { .. }, outcome: LookupOutcome::Success { .. }, .. }
                if path.as_bytes() == expected
            )));
        }
    }
    Ok(())
}
