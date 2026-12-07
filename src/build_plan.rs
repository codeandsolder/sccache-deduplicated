//! Execute a frontend-supplied DAG through the existing managed compiler client.
//! The plan controls readiness; the daemon still owns worker admission and
//! content-addressed artifacts. No compiler wrapper process is spawned per node.

use std::{
    collections::BTreeMap,
    ffi::{OsStr, OsString},
    fs,
    io::{self, IsTerminal, Write},
    num::NonZeroUsize,
    os::unix::{
        ffi::{OsStrExt as _, OsStringExt as _},
        fs::{MetadataExt as _, OpenOptionsExt as _},
    },
    path::Path,
    process::{Command, Stdio},
    sync::mpsc,
    thread,
};

use anyhow::{Context, Result, ensure};
use sccache_build::{
    BuildGraph, PlanAction, PlanCommand, PlanCompletion, PlanNode, ScriptCompletion, ScriptOutputs,
};

use crate::commands::{CompileInvocation, CompileSession};

fn environment(command: &PlanCommand) -> BTreeMap<Vec<u8>, Vec<u8>> {
    let mut env: BTreeMap<_, _> = if command.inherit_environment {
        std::env::vars_os()
            .map(|(name, value)| (name.into_vec(), value.into_vec()))
            .collect()
    } else {
        BTreeMap::new()
    };
    for change in &command.environment {
        match &change.value {
            Some(value) => {
                env.insert(change.name.clone(), value.clone());
            }
            None => {
                env.remove(&change.name);
            }
        }
    }
    // Never inherit a stale external Cargo/make jobserver. Local actions use
    // the session's jobserver instead; remote jobs use worker admission.
    for name in crate::script_supervisor::JOBSERVER_ENV {
        env.remove(name.as_bytes());
    }
    env
}

fn invocation(command: &PlanCommand) -> CompileInvocation<'_> {
    CompileInvocation {
        exe: command.executable.as_path(),
        cwd: command.cwd.as_path(),
        cmdline: command
            .arguments
            .iter()
            .map(|arg| OsStr::from_bytes(arg).to_owned())
            .collect(),
        env_vars: environment(command)
            .into_iter()
            .map(|(name, value)| (OsString::from_vec(name), OsString::from_vec(value)))
            .collect(),
    }
}

fn publish(source: &Path, destination: &Path) -> Result<()> {
    // Use a sibling temporary file and atomic rename, so consumers never
    // observe partially installed final artifacts.
    let parent = destination.parent().context("publication has no parent")?;
    let temporary = tempfile::NamedTempFile::new_in(parent)?;
    fs::copy(source, temporary.path())?;
    temporary.persist(destination)?;
    Ok(())
}

/// Cargo's compiler templates use structured rustc diagnostics. Render the
/// diagnostic payload, not the surrounding artifact/unused-extern events.
fn render_diagnostics(bytes: &[u8]) -> Result<()> {
    let mut stderr = io::stderr().lock();
    for line in bytes.split_inclusive(|byte| *byte == b'\n') {
        if let Ok(value) = serde_json::from_slice::<serde_json::Value>(line) {
            match value
                .get("$message_type")
                .and_then(serde_json::Value::as_str)
            {
                Some("diagnostic") => {
                    if let Some(rendered) =
                        value.get("rendered").and_then(serde_json::Value::as_str)
                    {
                        if stderr.is_terminal() {
                            stderr.write_all(rendered.as_bytes())?;
                        } else {
                            strip_ansi_escapes::Writer::new(&mut stderr)
                                .write_all(rendered.as_bytes())?;
                        }
                        continue;
                    }
                }
                Some("artifact" | "unused-externs" | "future-incompat") => continue,
                _ => {}
            }
        }
        stderr.write_all(line)?;
    }
    Ok(())
}

fn local_command(command: &PlanCommand, inherit_stdin: bool) -> Command {
    let invocation = invocation(command);
    let mut process = Command::new(invocation.exe);
    process
        .args(invocation.cmdline)
        .current_dir(invocation.cwd)
        .env_clear()
        .envs(invocation.env_vars)
        .stdin(if inherit_stdin {
            Stdio::inherit()
        } else {
            Stdio::null()
        });
    process
}

fn script_command(command: &PlanCommand, timeout_secs: u64) -> Result<Command> {
    let spec = sccache_build::CommandSpec {
        umask: crate::util::current_umask().context("read local script umask")?,
        executable: command.executable.clone(),
        stdin: None,
        arguments: command.arguments.clone(),
        cwd: command.cwd.clone(),
        environment: environment(command),
    };
    crate::script_supervisor::command(&spec, timeout_secs)
}

fn same_file(left: &fs::Metadata, right: &fs::Metadata) -> bool {
    (left.dev(), left.ino(), left.file_type()) == (right.dev(), right.ino(), right.file_type())
}

// Bind captured diagnostics to the actual streams opened by the executor,
// not to arbitrary files subsequently installed at their names.
fn verify_output(path: &Path, file: &fs::File) -> Result<()> {
    ensure!(
        same_file(&fs::symlink_metadata(path)?, &file.metadata()?),
        "build script replaced its declared output {}",
        path.display()
    );
    Ok(())
}

fn capture_stream(path: &Path) -> Result<(fs::File, fs::File)> {
    let write = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .with_context(|| format!("create build script stream {}", path.display()))?;
    // Independent read position; the child receives a write-only stdout/stderr,
    // with the same access semantics as ordinary process redirection.
    let read = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    ensure!(
        same_file(&write.metadata()?, &read.metadata()?),
        "build script stream changed during initialization"
    );
    Ok((write, read))
}

/// Initialize a fresh script-owned tree and streams, never silently reuse or
/// truncate previous outputs. The process remains in the managed local lease.
fn execute_script(
    mut process: Command,
    outputs: &ScriptOutputs,
    run: impl FnOnce(Command) -> Result<std::process::ExitStatus>,
) -> Result<ScriptCompletion> {
    let tree = outputs.tree.as_path();
    fs::create_dir(tree)
        .with_context(|| format!("create fresh build script tree {}", tree.display()))?;
    let (stdout_write, mut stdout) = capture_stream(outputs.stdout.as_path())?;
    let (stderr_write, mut stderr) = capture_stream(outputs.stderr.as_path())?;
    process.stdout(stdout_write).stderr(stderr_write);
    let status = run(process)?;
    if !status.success() {
        // Read the original captures, not possibly replaced pathnames.
        let mut diagnostics = io::stderr().lock();
        for file in [&mut stdout, &mut stderr] {
            io::copy(file, &mut diagnostics)?;
        }
        anyhow::bail!("build script exited with {status}");
    }
    // A script may atomically replace its own generated directory. The
    // final root must be a real directory, not an alias to another tree.
    let directory = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(tree)
        .context("open completed build script tree")?;
    verify_output(tree, &directory)?;
    verify_output(outputs.stdout.as_path(), &stdout)?;
    verify_output(outputs.stderr.as_path(), &stderr)?;
    Ok(ScriptCompletion {
        tree: directory,
        stdout,
        stderr,
    })
}

pub fn execute_node(session: &CompileSession<'_>, node: &PlanNode) -> Result<PlanCompletion> {
    node.validate()?;
    for directory in &node.directories {
        fs::create_dir_all(directory.as_path())?;
    }
    match &node.action {
        PlanAction::Noop => {}
        PlanAction::Compile { command } => {
            let mut invocation = invocation(command);
            // The site wrapper opts Cargo invocations into canonical path
            // identity. Preserve that policy when it is no longer a subprocess.
            let cargo = invocation
                .env_vars
                .iter()
                .any(|(key, _)| key == "CARGO_MANIFEST_DIR");
            if cargo {
                invocation
                    .env_vars
                    .retain(|(key, _)| key != "SCCACHE_EXPERIMENTAL_CANONICAL_RUST");
                invocation
                    .env_vars
                    .push(("SCCACHE_EXPERIMENTAL_CANONICAL_RUST".into(), "1".into()));
            }
            let mut stdout = Vec::new();
            let mut stderr = Vec::new();
            let code = session.execute(invocation, &mut stdout, &mut stderr)?;
            io::stdout().lock().write_all(&stdout)?;
            if cargo {
                render_diagnostics(&stderr)?;
            } else {
                io::stderr().lock().write_all(&stderr)?;
            }
            ensure!(code == 0, "compiler exited with status {code}");
        }
        PlanAction::Process {
            command,
            inherit_stdin,
        } => {
            let status = session.execute_process(local_command(command, *inherit_stdin))?;
            ensure!(status.success(), "process exited with {status}");
        }
        PlanAction::BuildScript { command, outputs } => {
            let command = script_command(command, session.script_timeout_secs())?;
            return execute_script(command, outputs, |process| session.execute_process(process))
                .map(PlanCompletion::BuildScript);
        }
        PlanAction::Publish { artifacts } => {
            for artifact in artifacts {
                publish(artifact.source.as_path(), artifact.destination.as_path())?;
            }
        }
    }
    for output in &node.required_outputs {
        ensure!(
            output.as_path().try_exists()?,
            "successful action did not produce {}",
            output.as_path().display()
        );
    }
    Ok(PlanCompletion::Finished)
}

/// Dispatch the ready frontier with a bound on outstanding requests, not a
/// CPU quota. Do not send dependent actions until their artifacts are ready.
/// After a failure, drain already submitted requests before returning.
pub fn dispatch(
    mut graph: BuildGraph,
    max_in_flight: NonZeroUsize,
    execute: impl Fn(usize) -> Result<()> + Sync,
) -> Result<()> {
    thread::scope(|scope| {
        let (sender, receiver) = mpsc::channel();
        let mut active = 0;
        let mut failure = None;
        while !graph.is_complete() {
            while failure.is_none() && active < max_in_flight.get() {
                let Some(index) = graph.take_ready() else {
                    break;
                };
                let send = sender.clone();
                let execute = &execute;
                thread::Builder::new().spawn_scoped(scope, move || {
                    // A worker panic must not leave the dispatcher blocked on
                    // a completion message that can never be sent.
                    let result =
                        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| execute(index)))
                            .unwrap_or_else(|_| {
                                Err(anyhow::anyhow!("build node {index} panicked"))
                            });
                    let _ = send.send((index, result));
                })?;
                active += 1;
            }
            if active == 0 {
                break;
            }
            let (index, result) = receiver.recv()?;
            active -= 1;
            match result {
                Ok(()) => graph.complete(index)?,
                Err(error) => {
                    if failure.is_none() {
                        failure = Some(error);
                    }
                }
            }
        }
        if let Some(error) = failure {
            return Err(error);
        }
        ensure!(graph.is_complete(), "build graph stalled");
        Ok(())
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{
        Barrier, Mutex,
        atomic::{AtomicBool, Ordering},
    };

    fn script_fixture(root: &Path, body: &str) -> Result<(PlanCommand, ScriptOutputs)> {
        let path = |name| {
            sccache_build::BuildPath::new(root.join(name).into_os_string().into_encoded_bytes())
        };
        let outputs = ScriptOutputs {
            tree: path("out")?,
            stdout: path("stdout")?,
            stderr: path("stderr")?,
        };
        let command = PlanCommand {
            executable: sccache_build::BuildPath::new(b"/bin/sh".to_vec())?,
            cwd: sccache_build::BuildPath::new(root.as_os_str().as_encoded_bytes().to_vec())?,
            arguments: vec![b"-c".to_vec(), body.as_bytes().to_vec()],
            inherit_environment: false,
            environment: vec![sccache_build::EnvironmentChange {
                name: b"OUT_DIR".to_vec(),
                value: Some(outputs.tree.as_bytes().to_vec()),
            }],
        };
        Ok((command, outputs))
    }

    #[test]
    fn capture_stream_reads_original_bytes_with_independent_position() -> Result<()> {
        let root = tempfile::tempdir()?;
        let path = root.path().join("stdout");
        let (mut writer, mut reader) = capture_stream(&path)?;
        writer.write_all(b"original")?;
        let mut bytes = Vec::new();
        std::io::Read::read_to_end(&mut reader, &mut bytes)?;
        assert_eq!(bytes, b"original");
        fs::rename(&path, root.path().join("old"))?;
        fs::write(&path, b"forged")?;
        assert!(verify_output(&path, &reader).is_err());
        writer.write_all(b" suffix")?;
        bytes.clear();
        std::io::Read::read_to_end(&mut reader, &mut bytes)?;
        assert_eq!(bytes, b" suffix");
        Ok(())
    }

    #[test]
    fn build_script_owns_fresh_generated_tree_and_captures() -> Result<()> {
        let root = tempfile::tempdir()?;
        let (command, outputs) = script_fixture(
            root.path(),
            "test -d \"$OUT_DIR\" && printf data > \"$OUT_DIR/generated\" && printf 'cargo::rustc-env=X=1\n' && printf diagnostic >&2",
        )?;
        let mut completed =
            execute_script(local_command(&command, false), &outputs, |mut process| {
                Ok(process.status()?)
            })?;
        let mut bytes = Vec::new();
        std::io::Read::read_to_end(&mut completed.stdout, &mut bytes)?;
        assert_eq!(bytes, b"cargo::rustc-env=X=1\n");
        assert!(completed.tree.metadata()?.is_dir());
        assert_eq!(fs::read(outputs.tree.as_path().join("generated"))?, b"data");
        assert_eq!(
            fs::read(outputs.stdout.as_path())?,
            b"cargo::rustc-env=X=1\n"
        );
        assert_eq!(fs::read(outputs.stderr.as_path())?, b"diagnostic");
        let ran = AtomicBool::new(false);
        assert!(
            execute_script(local_command(&command, false), &outputs, |_| {
                ran.store(true, Ordering::Relaxed);
                anyhow::bail!("unexpected execution")
            })
            .is_err()
        );
        assert!(!ran.load(Ordering::Relaxed));
        assert_eq!(fs::read(outputs.tree.as_path().join("generated"))?, b"data");
        Ok(())
    }

    #[test]
    fn build_script_can_atomically_replace_generated_directory() -> Result<()> {
        let root = tempfile::tempdir()?;
        let (command, outputs) = script_fixture(
            root.path(),
            "mkdir next; printf fresh > next/data; rmdir \"$OUT_DIR\"; mv next \"$OUT_DIR\"",
        )?;
        execute_script(local_command(&command, false), &outputs, |mut process| {
            Ok(process.status()?)
        })?;
        assert_eq!(fs::read(outputs.tree.as_path().join("data"))?, b"fresh");
        Ok(())
    }

    #[test]
    fn build_script_rejects_missing_tree_and_replaced_capture_streams() -> Result<()> {
        for body in [
            "mv stdout old; printf forged > stdout",
            "mv stderr old; ln -s old stderr",
            "rmdir \"$OUT_DIR\"",
            "mv \"$OUT_DIR\" old; ln -s old \"$OUT_DIR\"",
        ] {
            let root = tempfile::tempdir()?;
            let (command, outputs) = script_fixture(root.path(), body)?;
            let result = execute_script(local_command(&command, false), &outputs, |mut process| {
                Ok(process.status()?)
            });
            assert!(result.is_err(), "accepted replaced output: {body}");
        }
        Ok(())
    }

    #[test]
    fn independent_nodes_run_concurrently_and_join_observes_completion() -> Result<()> {
        let graph = BuildGraph::new(&[vec![], vec![], vec![0, 1]], &[1, 1, 1])?;
        let barrier = Barrier::new(2);
        let completed = Mutex::new(Vec::new());
        dispatch(
            graph,
            NonZeroUsize::new(2).context("invalid width")?,
            |index| {
                if index < 2 {
                    barrier.wait();
                } else {
                    assert_eq!(
                        completed
                            .lock()
                            .map_err(|_| anyhow::anyhow!("completion record poisoned"))?
                            .len(),
                        2
                    );
                }
                completed
                    .lock()
                    .map_err(|_| anyhow::anyhow!("completion record poisoned"))?
                    .push(index);
                Ok(())
            },
        )?;
        assert_eq!(
            completed
                .into_inner()
                .map_err(|_| anyhow::anyhow!("completion record poisoned"))?
                .last(),
            Some(&2)
        );
        Ok(())
    }

    #[test]
    fn failed_node_never_releases_dependents() -> Result<()> {
        let graph = BuildGraph::new(&[vec![], vec![0]], &[1, 1])?;
        let attempted = AtomicBool::new(false);
        let result = dispatch(graph, NonZeroUsize::MIN, |index| {
            if index == 0 {
                anyhow::bail!("failure");
            }
            attempted.store(true, Ordering::Relaxed);
            Ok(())
        });
        assert!(result.is_err());
        assert!(!attempted.load(Ordering::Relaxed));
        Ok(())
    }

    #[test]
    fn panic_is_reported_instead_of_waiting_for_a_lost_message() -> Result<()> {
        let graph = BuildGraph::new(&[vec![]], &[1])?;
        let result = dispatch(graph, NonZeroUsize::MIN, |_| {
            std::panic::resume_unwind(Box::new("injected unwind"))
        });
        assert!(result.is_err());
        Ok(())
    }

    #[test]
    fn publication_replaces_final_file_atomically() -> Result<()> {
        let root = tempfile::tempdir()?;
        let input = root.path().join("input");
        let output = root.path().join("output");
        fs::write(&input, b"new result")?;
        fs::write(&output, b"old result")?;
        publish(&input, &output)?;
        assert_eq!(fs::read(output)?, b"new result");
        Ok(())
    }
}
