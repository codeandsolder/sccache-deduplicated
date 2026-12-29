//! Execute a frontend-supplied DAG through the existing managed compiler client.
//! The plan controls readiness; the daemon still owns worker admission and
//! content-addressed artifacts. No compiler wrapper process is spawned per node.

use std::{
    ffi::OsStr,
    fs,
    io::{self, IsTerminal, Read as _, Write},
    os::unix::{
        ffi::OsStrExt as _,
        fs::{MetadataExt as _, OpenOptionsExt as _},
    },
    path::Path,
    process::{Command, Stdio},
    sync::mpsc,
    thread,
    time::{Duration, Instant},
};

use anyhow::{Context, Result, ensure};
use sccache_build::{
    ArtifactPublication, BuildGraph, BuildPath, CommandSpec, PinnedInput, PlanAction,
    PlanCompletion, PlanNode, ScriptCompletion, ScriptOutputs,
    intermediate_fs::{PublicationCopier, PublicationCopy},
};

use crate::{
    commands::{CompileInvocation, CompileSession},
    output_staging::{StageDirectories, StagedFile},
};

mod early;

fn invocation(
    command: &CommandSpec,
    planned: sccache_build::CompilerPlanRequest,
) -> CompileInvocation<'_> {
    CompileInvocation {
        planned: Some(planned),
        exe: command.executable.as_path(),
        cwd: command.cwd.as_path(),
        cmdline: command
            .arguments
            .iter()
            .map(|arg| OsStr::from_bytes(arg).to_owned())
            .collect(),
        env_vars: command
            .environment
            .iter()
            .map(|(name, value)| {
                (
                    OsStr::from_bytes(name).to_owned(),
                    OsStr::from_bytes(value).to_owned(),
                )
            })
            .collect(),
    }
}

#[derive(Default)]
struct PublicationStats {
    files: usize,
    retained_files: usize,
    cloned_files: usize,
    logical_bytes: u64,
    allocated_bytes: u64,
    queue: Duration,
    open: Duration,
    copy: Duration,
    stage: Duration,
    persist: Duration,
}

impl PublicationStats {
    fn trace(&self, start: u64, failed: bool) {
        use crate::latency_trace::{self, LatencySpan};
        let mut span = LatencySpan::standalone(
            "sccache-client",
            "planner_artifact_publication",
            start,
            latency_trace::unix_nanos(),
        );
        span.error = failed;
        span.attributes = vec![
            ("sccache.publication.files", self.files.to_string()),
            (
                "sccache.publication.retained_files",
                self.retained_files.to_string(),
            ),
            (
                "sccache.publication.cloned_files",
                self.cloned_files.to_string(),
            ),
            (
                "sccache.publication.logical_bytes",
                self.logical_bytes.to_string(),
            ),
            (
                "sccache.publication.staged_allocated_bytes",
                self.allocated_bytes.to_string(),
            ),
            (
                "sccache.publication.queue_ns",
                self.queue.as_nanos().to_string(),
            ),
            (
                "sccache.publication.open_ns",
                self.open.as_nanos().to_string(),
            ),
            (
                "sccache.publication.copy_ns",
                self.copy.as_nanos().to_string(),
            ),
            (
                "sccache.publication.stage_ns",
                self.stage.as_nanos().to_string(),
            ),
            (
                "sccache.publication.persist_ns",
                self.persist.as_nanos().to_string(),
            ),
        ];
        latency_trace::submit(vec![span]);
    }
}

fn copy_ordinary(
    input: &PinnedInput,
    destination: &mut impl Write,
    size: u64,
) -> Result<PublicationCopy> {
    let time = Instant::now();
    let mut input = input.open_data()?;
    let open = time.elapsed();
    let time = Instant::now();
    // Bound the copy to the observed length, then verify the original
    // inode after the copy. A growing or truncated input is not a result.
    let copied = io::copy(&mut (&mut input).take(size), destination)?;
    ensure!(copied == size, "incomplete publication source");
    Ok(PublicationCopy {
        queue: Duration::ZERO,
        open,
        copy: time.elapsed(),
        cloned: false,
    })
}

fn stage_publication(
    directories: &mut StageDirectories,
    artifact: &ArtifactPublication,
    copier: Option<&PublicationCopier>,
    stats: &mut PublicationStats,
) -> Result<StagedFile> {
    let started = Instant::now();
    let source = artifact.source.as_path();
    let destination = artifact.destination.as_path();
    // Pin the completed regular inode, rather than reopening the source
    // pathname during copy. O_PATH also avoids waiting on special files.
    let pinned = PinnedInput::open(source, true)
        .with_context(|| format!("pin publication source {}", source.display()))?;
    let size = pinned.size()?;
    let permissions = pinned.file().metadata()?.permissions();
    let parent = destination.parent().context("publication has no parent")?;
    let (stage, mut output) = directories.create(parent)?;
    let retained = copier
        .map(|copier| copier.copy_retained(&pinned, &output))
        .transpose()?
        .flatten();
    let used_retained = retained.is_some();
    let copy = match retained {
        Some(copy) => copy,
        None => copy_ordinary(&pinned, &mut output, size)
            .with_context(|| format!("copy publication source {}", source.display()))?,
    };
    pinned.verify()?;
    output.set_permissions(permissions)?;
    let metadata = output.metadata()?;
    ensure!(metadata.len() == size, "publication length mismatch");
    stats.files += 1;
    stats.retained_files += usize::from(used_retained);
    stats.cloned_files += usize::from(copy.cloned);
    stats.logical_bytes = stats.logical_bytes.saturating_add(size);
    stats.allocated_bytes = stats
        .allocated_bytes
        .saturating_add(metadata.blocks().saturating_mul(512));
    stats.queue += copy.queue;
    stats.open += copy.open;
    stats.copy += copy.copy;
    stats.stage += started.elapsed();
    Ok(stage)
}

/// Stage every output from the original source namespace before replacing
/// any destination. Each name changes atomically; an unreadable or changed
/// source cannot leave a partial publication, and source/destination aliases
/// cannot feed newly published bytes into a later copy.
pub fn publish(
    artifacts: &[ArtifactPublication],
    copier: Option<&PublicationCopier>,
) -> Result<()> {
    let start = (!artifacts.is_empty() && crate::latency_trace::enabled())
        .then(crate::latency_trace::unix_nanos);
    let mut stats = PublicationStats::default();
    let result = publish_staged(artifacts, copier, &mut stats);
    if let Some(start) = start {
        stats.trace(start, result.is_err());
    }
    result
}

fn publish_staged(
    artifacts: &[ArtifactPublication],
    copier: Option<&PublicationCopier>,
    stats: &mut PublicationStats,
) -> Result<()> {
    let mut directories = StageDirectories::default();
    let staged = artifacts
        .iter()
        .map(|artifact| stage_publication(&mut directories, artifact, copier, stats))
        .collect::<Result<Vec<_>>>()?;
    let start = Instant::now();
    let result = artifacts
        .iter()
        .zip(staged)
        .try_for_each(|(artifact, stage)| stage.persist(artifact.destination.as_path()));
    stats.persist = start.elapsed();
    result
}

/// Cargo's compiler templates use structured rustc diagnostics. Render the
/// diagnostic payload, not the surrounding artifact/unused-extern events.
fn render_diagnostics(
    bytes: &[u8],
    mut observe: impl FnMut(&serde_json::Value) -> Result<()>,
) -> Result<()> {
    let mut stderr = io::stderr().lock();
    for line in bytes.split_inclusive(|byte| *byte == b'\n') {
        if let Ok(value) = serde_json::from_slice::<serde_json::Value>(line) {
            match value
                .get("$message_type")
                .and_then(serde_json::Value::as_str)
            {
                Some("diagnostic") => {
                    observe(&value)?;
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

pub fn local_command(command: &CommandSpec, inherit_stdin: bool) -> Command {
    use std::os::unix::process::CommandExt as _;
    let mut process = Command::new(command.executable.as_path());
    if let Some(argv0) = &command.argv0 {
        process.arg0(OsStr::from_bytes(argv0));
    }
    process
        .args(command.arguments.iter().map(|arg| OsStr::from_bytes(arg)))
        .current_dir(command.cwd.as_path())
        .env_clear()
        .envs(
            command
                .environment
                .iter()
                .map(|(name, value)| (OsStr::from_bytes(name), OsStr::from_bytes(value))),
        )
        .stdin(if inherit_stdin {
            Stdio::inherit()
        } else {
            Stdio::null()
        });
    let mask = command.umask;
    // SAFETY: this changes only the newly forked child's process mask.
    unsafe {
        process.pre_exec(move || {
            libc::umask(mask);
            Ok(())
        });
    }
    process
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

pub fn execute_node(
    session: &CompileSession<'_>,
    node: &PlanNode,
    artifact_ready: &(dyn Fn(&BuildPath) -> Result<()> + Sync),
    copier: &PublicationCopier,
    mut observe: impl FnMut(&CommandSpec, &serde_json::Value) -> Result<()>,
) -> Result<PlanCompletion> {
    node.validate()?;
    for directory in &node.directories {
        fs::create_dir_all(directory.as_path())?;
    }
    match &node.action {
        PlanAction::CreateDirectory { path } => {
            fs::create_dir(path.as_path()).with_context(|| {
                format!(
                    "create fresh configured output {}",
                    path.as_path().display()
                )
            })?;
        }
        PlanAction::Compile { command, inputs } => {
            ensure!(
                crate::util::current_umask() == Some(command.umask),
                "native compiler process mask differs from plan"
            );
            let invocation = invocation(
                command,
                inputs.request(&command.cwd, &node.required_outputs, &node.early_outputs)?,
            );
            let cargo = command
                .environment
                .contains_key(b"CARGO_MANIFEST_DIR".as_slice());
            let mut stdout = Vec::new();
            let mut stderr = Vec::new();
            let code = early::with_artifact_watch(&node.early_outputs, artifact_ready, || {
                session.execute(invocation, &mut stdout, &mut stderr)
            })?;
            io::stdout().lock().write_all(&stdout)?;
            if cargo {
                render_diagnostics(&stderr, |diagnostic| observe(command, diagnostic))?;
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
            let command =
                crate::script_supervisor::command(command, session.script_timeout_secs())?;
            return execute_script(command, outputs, |process| session.execute_process(process))
                .map(PlanCompletion::BuildScript);
        }
        PlanAction::Publish { artifacts } => publish(artifacts, Some(copier))?,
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

/// Dispatch ready work up to the managed IPC admission capacity, not a
/// caller-selected concurrency limit. The daemon owns execution admission.
/// Do not send dependent actions until their artifacts are ready.
/// After a failure, drain already submitted requests before returning.
pub fn dispatch(
    mut graph: BuildGraph,
    connection_capacity: usize,
    execute: impl Fn(usize, &(dyn Fn(&BuildPath) -> Result<()> + Sync)) -> Result<()> + Sync,
) -> Result<()> {
    enum Event {
        Artifact { producer: usize, path: BuildPath },
        Finished(usize, Result<()>),
    }
    ensure!(connection_capacity > 0, "missing build admission capacity");
    let started = std::time::Instant::now();
    thread::scope(|scope| {
        let (sender, receiver) = mpsc::channel();
        let mut active = 0;
        let mut failure = None;
        while !graph.is_complete() {
            while failure.is_none() && active < connection_capacity {
                let Some(index) = graph.take_ready() else {
                    break;
                };
                debug!(
                    "native build dispatch node={index} elapsed_us={}",
                    started.elapsed().as_micros()
                );
                let send = sender.clone();
                let execute = &execute;
                thread::Builder::new().spawn_scoped(scope, move || {
                    // A worker panic must not leave the dispatcher blocked on
                    // a completion message that can never be sent.
                    let notify = |path: &BuildPath| -> Result<()> {
                        send.send(Event::Artifact {
                            producer: index,
                            path: path.clone(),
                        })?;
                        Ok(())
                    };
                    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        execute(index, &notify)
                    }))
                    .unwrap_or_else(|_| Err(anyhow::anyhow!("build node {index} panicked")));
                    let _ = send.send(Event::Finished(index, result));
                })?;
                active += 1;
            }
            if active == 0 {
                break;
            }
            let result = match receiver.recv()? {
                Event::Artifact { producer, path } => {
                    if failure.is_none() {
                        debug!(
                            "native build artifact node={producer} elapsed_us={}",
                            started.elapsed().as_micros()
                        );
                        graph.artifact_ready(producer, &path)
                    } else {
                        Ok(())
                    }
                }
                Event::Finished(index, result) => {
                    debug!(
                        "native build complete node={index} elapsed_us={}",
                        started.elapsed().as_micros()
                    );
                    active -= 1;
                    result.and_then(|()| graph.complete(index))
                }
            };
            if let Err(error) = result
                && failure.is_none()
            {
                failure = Some(error);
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
    use std::os::unix::fs::PermissionsExt as _;
    use std::sync::{
        Barrier, Condvar, Mutex,
        atomic::{AtomicBool, Ordering},
    };

    fn script_fixture(root: &Path, body: &str) -> Result<(CommandSpec, ScriptOutputs)> {
        let path = |name| {
            sccache_build::BuildPath::new(root.join(name).into_os_string().into_encoded_bytes())
        };
        let outputs = ScriptOutputs {
            tree: path("out")?,
            stdout: path("stdout")?,
            stderr: path("stderr")?,
        };
        let command = CommandSpec {
            address_space: crate::build_runtime::AddressSpaceLayout::Inherited,
            argv0: None,
            umask: 0o022,
            stdin: None,
            executable: sccache_build::BuildPath::new(b"/bin/sh".to_vec())?,
            cwd: sccache_build::BuildPath::new(root.as_os_str().as_encoded_bytes().to_vec())?,
            arguments: vec![b"-c".to_vec(), body.as_bytes().to_vec()],
            environment: std::collections::BTreeMap::from([(
                b"OUT_DIR".to_vec(),
                outputs.tree.as_bytes().to_vec(),
            )]),
        };
        Ok((command, outputs))
    }

    #[test]
    fn local_process_uses_the_declared_command_mask_and_raw_environment() -> Result<()> {
        let root = tempfile::tempdir()?;
        let (mut command, _) =
            script_fixture(root.path(), "printf %s \"$VALUE\"; printf data > generated")?;
        command.umask = 0o077;
        command
            .environment
            .insert(b"VALUE".to_vec(), vec![b'x', 0xff]);
        let output = local_command(&command, false).output()?;
        assert!(output.status.success());
        assert_eq!(output.stdout, [b'x', 0xff]);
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
        let graph = BuildGraph::new(&[vec![], vec![], vec![0.into(), 1.into()]], &[1, 1, 1])?;
        let barrier = Barrier::new(2);
        let completed = Mutex::new(Vec::new());
        dispatch(graph, 256, |index, _| {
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
        })?;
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
    fn ready_frontier_is_not_limited_to_the_previous_default() -> Result<()> {
        const READY: usize = 65;
        let graph = BuildGraph::new(&[const { Vec::new() }; READY], &[1; READY])?;
        let config = crate::config::Config::default();
        let session = CompileSession::new(&config, true)?;
        let started = Mutex::new(0);
        let all_started = Condvar::new();
        dispatch(graph, session.build_dispatch_capacity(), |_, _| {
            let mut count = started
                .lock()
                .map_err(|_| anyhow::anyhow!("start counter poisoned"))?;
            *count += 1;
            let last = *count == READY;
            drop(count);
            if last {
                all_started.notify_all();
            }
            let (remaining, _) = all_started
                .wait_timeout_while(
                    started
                        .lock()
                        .map_err(|_| anyhow::anyhow!("start counter poisoned"))?,
                    std::time::Duration::from_secs(10),
                    |count| *count < READY,
                )
                .map_err(|_| anyhow::anyhow!("start counter poisoned"))?;
            let ready = *remaining == READY;
            drop(remaining);
            ensure!(ready, "ready work was throttled");
            Ok(())
        })
    }

    #[test]
    fn failed_node_never_releases_dependents() -> Result<()> {
        let graph = BuildGraph::new(&[vec![], vec![0.into()]], &[1, 1])?;
        let attempted = AtomicBool::new(false);
        let result = dispatch(graph, 256, |index, _| {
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
    fn late_producer_failure_blocks_publication_after_consumer_execution() -> Result<()> {
        use sccache_build::BuildDependency;
        let metadata = BuildPath::new(b"/out/libproducer.rmeta".to_vec())?;
        let graph = BuildGraph::new(
            &[
                vec![],
                vec![BuildDependency::Artifact {
                    producer: 0,
                    path: metadata.clone(),
                }],
                vec![BuildDependency::Complete(1)],
            ],
            &[10, 5, 1],
        )?;
        let (consumer_done, done) = mpsc::sync_channel(1);
        let done = Mutex::new(done);
        let attempted = AtomicBool::new(false);
        let result = dispatch(graph, 256, |index, artifact_ready| match index {
            0 => {
                artifact_ready(&metadata)?;
                done.lock()
                    .map_err(|_| anyhow::anyhow!("completion channel poisoned"))?
                    .recv_timeout(std::time::Duration::from_secs(5))?;
                anyhow::bail!("producer failed during code generation");
            }
            1 => {
                consumer_done.send(())?;
                Ok(())
            }
            _ => {
                attempted.store(true, Ordering::Relaxed);
                Ok(())
            }
        });
        assert!(
            result
                .is_err_and(|error| error.to_string() == "producer failed during code generation")
        );
        assert!(!attempted.load(Ordering::Relaxed));
        Ok(())
    }

    #[test]
    fn panic_is_reported_instead_of_waiting_for_a_lost_message() -> Result<()> {
        let graph = BuildGraph::new(&[vec![]], &[1])?;
        let result = dispatch(graph, 256, |_, _| {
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
        fs::set_permissions(&input, fs::Permissions::from_mode(0o751))?;
        let original = fs::File::open(&output)?;
        publish(&[publication(&input, &output)?], None)?;
        assert_eq!(fs::read(&output)?, b"new result");
        assert_eq!(fs::metadata(&output)?.permissions().mode() & 0o777, 0o751);
        let mut bytes = Vec::new();
        (&original).read_to_end(&mut bytes)?;
        assert_eq!(bytes, b"old result");
        Ok(())
    }

    #[test]
    fn published_file_keeps_source_independent_after_mutation() -> Result<()> {
        use std::os::unix::fs::FileExt;
        let root = tempfile::tempdir()?;
        let source = root.path().join("source");
        let destination = root.path().join("destination");
        let sparse = fs::OpenOptions::new()
            .create_new(true)
            .read(true)
            .write(true)
            .open(&source)?;
        sparse.set_len(2 * 1024 * 1024)?;
        sparse.write_all_at(b"tail", 2 * 1024 * 1024 - 4)?;
        fs::set_permissions(&source, fs::Permissions::from_mode(0o751))?;
        let output = [publication(&source, &destination)?];
        publish(&output, None)?;
        assert_eq!(fs::read(&source)?, fs::read(&destination)?);
        assert_eq!(
            fs::metadata(&destination)?.permissions().mode() & 0o777,
            0o751
        );
        assert_ne!(
            fs::metadata(&source)?.ino(),
            fs::metadata(&destination)?.ino()
        );
        fs::write(&destination, b"changed")?;
        assert_eq!(fs::metadata(&source)?.len(), 2 * 1024 * 1024);
        let mut tail = [0; 4];
        sparse.read_exact_at(&mut tail, 2 * 1024 * 1024 - 4)?;
        assert_eq!(&tail, b"tail");
        Ok(())
    }

    fn publication(source: &Path, destination: &Path) -> Result<ArtifactPublication> {
        Ok(ArtifactPublication {
            source: BuildPath::new(source.as_os_str().as_bytes().to_vec())?,
            destination: BuildPath::new(destination.as_os_str().as_bytes().to_vec())?,
        })
    }

    #[test]
    fn publication_snapshots_all_sources_before_replacing_destinations() -> Result<()> {
        let root = tempfile::tempdir()?;
        let first = root.path().join("first");
        let second = root.path().join("second");
        fs::write(&first, b"first")?;
        fs::write(&second, b"second")?;
        publish(
            &[publication(&first, &second)?, publication(&second, &first)?],
            None,
        )?;
        assert_eq!(fs::read(&first)?, b"second");
        assert_eq!(fs::read(&second)?, b"first");
        assert_eq!(fs::read_dir(root.path())?.count(), 2);
        Ok(())
    }

    #[test]
    fn publication_rejects_unavailable_source_before_replacing_any_output() -> Result<()> {
        let root = tempfile::tempdir()?;
        let source = root.path().join("source");
        let missing = root.path().join("missing");
        let first = root.path().join("first");
        let second = root.path().join("second");
        fs::write(&source, b"new")?;
        fs::write(&first, b"old first")?;
        fs::write(&second, b"old second")?;
        let artifacts = [
            publication(&source, &first)?,
            publication(&missing, &second)?,
        ];
        assert!(publish(&artifacts, None).is_err());
        assert_eq!(fs::read(&first)?, b"old first");
        assert_eq!(fs::read(&second)?, b"old second");
        assert_eq!(fs::read_dir(root.path())?.count(), 3);

        // A FIFO substituted for an output source is not a completed
        // regular file and must not wait for a writer.
        rustix::fs::mknodat(
            rustix::fs::CWD,
            &missing,
            rustix::fs::FileType::Fifo,
            rustix::fs::Mode::RUSR | rustix::fs::Mode::WUSR,
            0,
        )?;
        assert!(publish(&artifacts, None).is_err());
        assert_eq!(fs::read(&first)?, b"old first");
        assert_eq!(fs::read(&second)?, b"old second");
        assert_eq!(fs::read_dir(root.path())?.count(), 4);
        Ok(())
    }
}
