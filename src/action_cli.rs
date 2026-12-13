//! Explicit reproducible command actions. Physical input and delivery paths
//! never enter the execution identity.
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File},
    io::Write,
    os::unix::process::ExitStatusExt,
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, ensure};
use serde::Deserialize;

use crate::{
    build_runtime::{
        ActionMode, BuildPath, CommandInput, CommandSpec, ContentId, ExecutionRoot, ExecutionSpec,
        MappedMetadata, MappedTree, OutputKind, OutputSpec, PreparedTree, TreeEntry, TreeMetadata,
        TreePath, TreeRecipe, TreeTimestamp,
    },
    client::{CompileObserver, connect_to_server},
    dist::native::{NativeBuildSource, broker::ActionSubmission},
    protocol::{
        CompileFinished, CompileIdentity, CompileResponse, DeclaredAction, NativeCompileReport,
        NativeStage, Request, Response,
    },
    session::IpcSession,
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Declaration {
    // An explicit semantic promise, not inferred from a shell command.
    reproducible: bool,
    #[serde(default)]
    address_space: crate::build_runtime::AddressSpaceLayout,
    platform_contract: String,
    executable: String,
    argv0: Option<String>,
    arguments: Vec<String>,
    cwd: String,
    environment: BTreeMap<String, String>,
    umask: u32,
    mounts: BTreeMap<String, DeclaredMount>,
    directories: Vec<String>,
    scratch: Vec<String>,
    stdin: Option<PathBuf>,
    outputs: BTreeMap<String, DeclaredOutput>,
    receipt: Option<PathBuf>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DeclaredMount {
    source: PathBuf,
    #[serde(default)]
    timestamps: TimestampPolicy,
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "snake_case")]
enum TimestampPolicy {
    #[default]
    Normalize,
    Preserve,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DeclaredOutput {
    path: String,
    destination: PathBuf,
    kind: OutputKind,
    required: bool,
}

fn sandbox_path(path: String) -> Result<BuildPath> {
    BuildPath::new(path.into_bytes())
}

fn directory(root: &mut MappedTree, path: &BuildPath) -> Result<()> {
    if path.as_bytes() != b"/" {
        root.add_directory(TreePath::new(path.as_bytes()[1..].to_vec())?)?;
    }
    Ok(())
}

fn delivery_path(base: &Path, path: &Path) -> Result<PathBuf> {
    let path = base.join(path);
    let parent = path
        .parent()
        .context("missing delivery parent")?
        .canonicalize()?;
    let name = path.file_name().context("missing delivery filename")?;
    Ok(parent.join(name))
}

fn overlaps(a: &Path, b: &Path) -> bool {
    a.starts_with(b) || b.starts_with(a)
}

fn validate_delivery(
    base: &Path,
    receipt: Option<PathBuf>,
    destinations: &BTreeMap<String, PathBuf>,
    physical_inputs: &[PathBuf],
) -> Result<Option<PathBuf>> {
    let receipt = receipt.map(|path| delivery_path(base, &path)).transpose()?;
    for destination in destinations.values().chain(receipt.iter()) {
        ensure!(
            !physical_inputs
                .iter()
                .any(|source| overlaps(source, destination)),
            "delivery destination overlaps an immutable input"
        );
    }
    if let Some(path) = &receipt {
        ensure!(
            matches!(fs::symlink_metadata(path), Err(error) if error.kind() == std::io::ErrorKind::NotFound),
            "action receipt destination must not exist"
        );
        ensure!(
            !destinations
                .values()
                .any(|destination| overlaps(path, destination)),
            "action receipt overlaps a declared output"
        );
    }
    Ok(receipt)
}

fn prepare_stdin(
    base: &Path,
    source: Option<PathBuf>,
    inputs: &mut Vec<PreparedTree>,
    physical_inputs: &mut Vec<PathBuf>,
    check: &mut crate::build_runtime::Checkpoint<'_>,
) -> Result<Option<CommandInput>> {
    let stdin = source
        .map(|source| -> Result<_> {
            let path = TreePath::new(b"stdin".to_vec())?;
            let mut input = MappedTree::new(TreeMetadata::COMPILER_DIRECTORY);
            let source = base.join(source).canonicalize()?;
            physical_inputs.push(source.clone());
            input.add_file(path.clone(), source, MappedMetadata::Preserve)?;
            let tree = input.prepare_checked(check)?;
            let Some(TreeEntry::File { blob, .. }) = tree.manifest().entries.get(&path) else {
                anyhow::bail!("stdin is not a regular file");
            };
            let stdin = CommandInput {
                tree: tree.id(),
                blob: *blob,
            };
            inputs.push(tree);
            Ok(stdin)
        })
        .transpose()?;
    Ok(stdin)
}

fn prepare_outputs(
    base: &Path,
    declared: BTreeMap<String, DeclaredOutput>,
) -> Result<(BTreeMap<String, OutputSpec>, BTreeMap<String, PathBuf>)> {
    let mut outputs = BTreeMap::new();
    let mut destinations = BTreeMap::new();
    for (name, output) in declared {
        ensure!(
            matches!(output.kind, OutputKind::File | OutputKind::Tree),
            "command actions require complete file or tree outputs"
        );
        let path = sandbox_path(output.path)?;
        destinations.insert(name.clone(), delivery_path(base, &output.destination)?);
        outputs.insert(
            name,
            OutputSpec {
                path,
                required: output.required,
                kind: output.kind,
            },
        );
    }
    Ok((outputs, destinations))
}

#[expect(
    clippy::too_many_lines,
    reason = "prepare one complete declared action transaction"
)]
fn prepare(
    declaration: Declaration,
    base: &Path,
    check: &mut crate::build_runtime::Checkpoint<'_>,
) -> Result<(ActionSubmission, Option<PathBuf>)> {
    check()?;
    ensure!(
        declaration.reproducible && !declaration.platform_contract.is_empty(),
        "native action requires an explicit reproducibility and platform declaration"
    );
    let mut skeleton = MappedTree::new(TreeMetadata::COMPILER_DIRECTORY);
    for path in ["/tmp", "/proc", "/dev"] {
        directory(&mut skeleton, &sandbox_path(path.into())?)?;
    }
    for path in declaration.directories {
        directory(&mut skeleton, &sandbox_path(path)?)?;
    }
    let scratch = declaration
        .scratch
        .into_iter()
        .map(sandbox_path)
        .collect::<Result<BTreeSet<_>>>()?;
    for path in &scratch {
        directory(&mut skeleton, path)?;
    }
    let mut inputs = Vec::new();
    let mut physical_inputs = Vec::new();
    let mut mounts = BTreeMap::new();
    for (target, mount) in declaration.mounts {
        let target = sandbox_path(target)?;
        directory(&mut skeleton, &target)?;
        let source = base.join(mount.source).canonicalize()?;
        physical_inputs.push(source.clone());
        let tree = PreparedTree::capture_directory(
            &File::open(&source).with_context(|| format!("open input {}", source.display()))?,
            check,
            |_, _| Ok(None),
        )?;
        let tree = match mount.timestamps {
            TimestampPolicy::Normalize => tree.with_timestamp(TreeTimestamp::COMPILER)?,
            TimestampPolicy::Preserve => tree,
        };
        mounts.insert(target, tree.id());
        inputs.push(tree);
    }
    let (outputs, destinations) = prepare_outputs(base, declaration.outputs)?;
    let stdin = prepare_stdin(
        base,
        declaration.stdin,
        &mut inputs,
        &mut physical_inputs,
        check,
    )?;
    let root = skeleton.prepare_checked(check)?;
    let recipe = TreeRecipe::union(TreeMetadata::COMPILER_DIRECTORY, [root.id()]);
    inputs.push(root);
    let spec = ExecutionSpec {
        unkeyed_environment: std::collections::BTreeSet::new(),
        late_link: None,
        runtime_dependencies: crate::build_runtime::wire::RuntimeDependencies::Static,
        rust_argument_offset: None,
        source_driver: None,
        early_outputs: BTreeSet::new(),
        compiler_result: None,
        working_inputs: BTreeSet::new(),
        working_producer: None,
        scratch,
        platform: ContentId::of(declaration.platform_contract.as_bytes()),
        root: ExecutionRoot::resolve_prepared(recipe, &inputs)?,
        mounts,
        command: CommandSpec {
            address_space: declaration.address_space,
            argv0: declaration.argv0.map(String::into_bytes),
            executable: sandbox_path(declaration.executable)?,
            arguments: declaration
                .arguments
                .into_iter()
                .map(String::into_bytes)
                .collect(),
            cwd: sandbox_path(declaration.cwd)?,
            environment: declaration
                .environment
                .into_iter()
                .map(|(key, value)| (key.into_bytes(), value.into_bytes()))
                .collect(),
            umask: declaration.umask,
            stdin,
        },
        outputs,
    };
    spec.validate()?;
    let receipt = validate_delivery(base, declaration.receipt, &destinations, &physical_inputs)?;
    Ok((
        ActionSubmission {
            dependency_resolver: None,
            spec,
            mode: ActionMode::Reuse,
            inputs,
            destinations,
            retained: BTreeSet::new(),
            native_descriptors: None,
            relocate_split_dwarf: false,
            gcov_delivery: None,
        },
        receipt,
    ))
}

/// Prepare and deliver a command in the caller's filesystem, using only the
/// authenticated private broker on shared deployments.
pub async fn execute(
    path: PathBuf,
    session: &IpcSession,
    preparation: Option<crate::jobserver::remote::RemoteClient>,
    descriptors: Option<std::sync::Arc<crate::dist::native::broker::NativeDescriptors>>,
    runtime: &tokio::runtime::Handle,
) -> Result<CompileFinished> {
    use crate::server::activity::{self, IntervalKind, Phase, TraceInterval};
    let permit = if let Some(preparation) = preparation {
        activity::phase(Phase::PreparationAdmission);
        Some(preparation.acquire().await?)
    } else {
        None
    };
    activity::phase(Phase::HashInputs);
    let (mut submission, receipt) = crate::compiler::preparation::blocking(runtime, move || {
        let _permit = permit;
        let _capture = TraceInterval::new(IntervalKind::MappedInputCapture);
        let path = path.canonicalize()?;
        let declaration: Declaration = serde_json::from_reader(File::open(&path)?)?;
        prepare(
            declaration,
            path.parent().context("missing manifest parent")?,
            &mut crate::compiler::preparation::checkpoint,
        )
    })
    .await??;
    submission.native_descriptors = descriptors;
    let (_, key) = activity::record_action_fingerprint(&submission.spec)?;
    let started = std::time::Instant::now();
    let result = session.run_declared_action(submission).await?;
    let report = activity::native_stage(NativeCompileReport {
        key,
        mode: ActionMode::Reuse,
        source: result.source,
        stage: NativeStage::Command,
        successful: result.output.status.success(),
        duration: started.elapsed(),
    });
    if result.output.status.success() {
        let manifest = result
            .manifest
            .context("successful action without verified result")?;
        if let Some(path) = receipt {
            sccache_atomic_file::create_new(
                &path,
                sccache_atomic_file::Durability::File,
                |file| {
                    serde_json::to_writer(
                        file.as_file_mut(),
                        &serde_json::json!({
                            "action": blake3::Hash::from_bytes(key.0).to_hex().as_str(),
                            "result": blake3::Hash::from_bytes(manifest.id()?.0).to_hex().as_str(),
                            "cache_hit": result.source == NativeBuildSource::Hit,
                        }),
                    )?;
                    Ok(())
                },
            )?;
        }
    }
    let finished = CompileFinished {
        retcode: result.output.status.code(),
        signal: result.output.status.signal(),
        stdout: result.output.stdout,
        stderr: result.output.stderr,
        native: vec![report],
        ..CompileFinished::default()
    };
    activity::finished(&finished);
    Ok(finished)
}

fn run(path: &Path) -> Result<i32> {
    let path = path.canonicalize()?;
    let declaration: Declaration = serde_json::from_reader(File::open(&path)?)?;
    let identity = CompileIdentity {
        client_pid: std::process::id(),
        exe: declaration.executable.as_str().into(),
        cwd: declaration.cwd.as_str().into(),
    };
    let address = crate::commands::get_addr();
    let mut connection = connect_to_server(&address).context("managed native daemon required")?;
    let result = match connection.request(Request::DeclaredAction(DeclaredAction {
        manifest: path.clone(),
        identity: identity.clone(),
    }))? {
        Response::Compile(CompileResponse::CompileStarted) => {
            let Response::CompileFinished(finished) = connection.read_one_response()? else {
                anyhow::bail!("unexpected declared command result");
            };
            finished
        }
        Response::DeclaredActionClient => {
            let observer = CompileObserver::connect(&address, &identity)?;
            let runtime = crate::http_client::io_runtime()?;
            runtime.block_on(observer.run(async {
                let session = IpcSession::connect(connection).await?;
                execute(path, &session, None, None, runtime).await
            }))?
        }
        other => anyhow::bail!("unexpected declared command response: {other:?}"),
    };
    std::io::stdout().lock().write_all(&result.stdout)?;
    std::io::stderr().lock().write_all(&result.stderr)?;
    Ok(result
        .retcode
        .unwrap_or_else(|| 128 + result.signal.unwrap_or(0)))
}

pub fn run_if_requested() -> Option<Result<i32>> {
    let mut args = std::env::args_os().skip(1);
    if args.next().as_deref() != Some(std::ffi::OsStr::new("--native-action")) {
        return None;
    }
    Some((|| {
        let path = args
            .next()
            .context("usage: sccache --native-action MANIFEST.json")?;
        ensure!(args.next().is_none(), "unexpected native action arguments");
        run(Path::new(&path))
    })())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn declaration(input: &str, destination: &str) -> Result<Declaration> {
        Ok(serde_json::from_value(serde_json::json!({
            "reproducible": true,
            "platform_contract": "test-platform",
            "executable": "/src/tool",
            "arguments": ["/src/input"],
            "cwd": "/src",
            "environment": {"LC_ALL":"C","PREFIX":"one"},
            "umask": 23,
            "mounts": {"/src": {"source":input}},
            "directories": ["/out"],
            "scratch": ["/scratch"],
            "stdin": "stdin",
            "outputs": {"result": {"path":"/out/result", "destination":destination, "kind":"File", "required":true}},
            "receipt": null
        }))?)
    }

    fn key(declaration: Declaration, base: &Path) -> Result<crate::build_runtime::ActionKey> {
        prepare(declaration, base, &mut || Ok(()))?
            .0
            .spec
            .action_request()?
            .action_fingerprint()?
            .key()
    }

    #[test]
    fn exact_action_identity_tracks_inputs_not_delivery_paths() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let base = temp.path();
        let source = base.join("source");
        fs::create_dir(&source)?;
        fs::write(source.join("tool"), "#!/bin/sh\ncat input")?;
        fs::set_permissions(source.join("tool"), fs::Permissions::from_mode(0o755))?;
        fs::write(source.join("input"), b"one")?;
        fs::write(base.join("stdin"), b"stdin")?;
        let first = key(declaration("source", "result")?, base)?;
        let exact = |name| -> Result<_> {
            let mut action = declaration(name, "different-output")?;
            action
                .mounts
                .get_mut("/src")
                .context("source mount")?
                .timestamps = TimestampPolicy::Preserve;
            key(action, base)
        };
        let original_exact = exact("source")?;
        let relocated = base.join("relocated");
        fs::rename(&source, &relocated)?;
        let baseline = || key(declaration("relocated", "different-output")?, base);
        assert_eq!(baseline()?, first);
        assert_eq!(exact("relocated")?, original_exact);
        File::open(relocated.join("input"))?
            .set_times(std::fs::FileTimes::new().set_modified(std::time::UNIX_EPOCH))?;
        assert_eq!(baseline()?, first);
        assert_ne!(exact("relocated")?, original_exact);
        let mut changed = declaration("relocated", "different-output")?;
        changed.environment.insert("PREFIX".into(), "two".into());
        assert_ne!(key(changed, base)?, first);
        fs::set_permissions(relocated.join("tool"), fs::Permissions::from_mode(0o644))?;
        let permissions = baseline()?;
        assert_ne!(permissions, first);
        fs::write(relocated.join("tool"), "#!/bin/sh\nexit 1")?;
        let tool = baseline()?;
        assert_ne!(tool, permissions);
        fs::write(relocated.join("input"), b"two")?;
        let data = baseline()?;
        assert_ne!(data, tool);
        fs::write(relocated.join("optional"), b"new")?;
        let negative = baseline()?;
        assert_ne!(negative, data);
        fs::write(base.join("stdin"), b"changed")?;
        assert_ne!(baseline()?, negative);
        let mut changed = declaration("relocated", "different-output")?;
        changed.reproducible = false;
        assert!(prepare(changed, base, &mut || Ok(())).is_err());
        assert!(
            prepare(
                declaration("relocated", "relocated/input")?,
                base,
                &mut || Ok(())
            )
            .is_err()
        );
        Ok(())
    }
}
