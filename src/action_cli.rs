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
    executable: String,
    argv0: Option<String>,
    arguments: Vec<String>,
    cwd: String,
    environment: BTreeMap<String, String>,
    umask: u32,
    mounts: BTreeMap<String, DeclaredMount>,
    /// Complete read-only environment from an administrator-provisioned
    /// installation. The physical selection path is not a cache input.
    environment_root: Option<PathBuf>,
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

fn prepare_mounts(
    base: &Path,
    declared: BTreeMap<String, DeclaredMount>,
    skeleton: &mut MappedTree,
    inputs: &mut Vec<PreparedTree>,
    physical_inputs: &mut Vec<PathBuf>,
    check: &mut crate::build_runtime::Checkpoint<'_>,
) -> Result<BTreeMap<BuildPath, crate::build_runtime::TreeId>> {
    let mut mounts = BTreeMap::new();
    for (target, mount) in declared {
        let target = sandbox_path(target)?;
        directory(skeleton, &target)?;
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
    Ok(mounts)
}

fn prepare_layout(
    directories: Vec<String>,
    scratch: Vec<String>,
) -> Result<(MappedTree, BTreeSet<BuildPath>)> {
    let mut skeleton = MappedTree::new(TreeMetadata::COMPILER_DIRECTORY);
    for path in ["/tmp", "/proc", "/dev"] {
        directory(&mut skeleton, &sandbox_path(path.into())?)?;
    }
    for path in directories {
        directory(&mut skeleton, &sandbox_path(path)?)?;
    }
    let scratch = scratch
        .into_iter()
        .map(sandbox_path)
        .collect::<Result<BTreeSet<_>>>()?;
    for path in &scratch {
        directory(&mut skeleton, path)?;
    }
    Ok((skeleton, scratch))
}

fn prepare_environment_root(
    skeleton: PreparedTree,
    environment: Option<&crate::server::shared::installations::PreparedEnvironment>,
    scratch: &BTreeSet<BuildPath>,
    outputs: &BTreeMap<String, OutputSpec>,
    mounts: &mut BTreeMap<BuildPath, crate::build_runtime::TreeId>,
    inputs: &mut Vec<PreparedTree>,
) -> Result<TreeRecipe> {
    let mut base_inputs = environment
        .map(|environment| environment.residual().clone())
        .into_iter()
        .chain(std::iter::once(skeleton))
        .collect::<Vec<_>>();
    let directories = TreeMetadata::COMPILER_DIRECTORY;
    let recipe = if let Some(environment) = environment {
        // Declared mounts and writable paths must not be hidden beneath an
        // independent base component mount. Compose intersecting components
        // into the root and retain every other component as a CAS mount.
        let excluded = scratch
            .iter()
            .chain(mounts.keys())
            .chain(outputs.values().map(|output| &output.path))
            .cloned()
            .collect();
        let (layers, base_mounts) = environment.apply(&mut base_inputs, &excluded)?;
        for (path, tree) in base_mounts {
            ensure!(
                mounts.insert(path, tree).is_none(),
                "conflicting managed environment mount"
            );
        }
        TreeRecipe {
            directories,
            layers,
            hardlinks: BTreeSet::new(),
        }
    } else {
        TreeRecipe::union(directories, base_inputs.iter().map(PreparedTree::id))
    };
    inputs.extend(base_inputs);
    Ok(recipe)
}

fn prepare(
    declaration: Declaration,
    base: &Path,
    environment: Option<&crate::server::shared::installations::PreparedEnvironment>,
    platform: ContentId,
    check: &mut crate::build_runtime::Checkpoint<'_>,
) -> Result<(ActionSubmission, Option<PathBuf>)> {
    check()?;
    ensure!(
        declaration.reproducible,
        "native action requires an explicit reproducibility declaration"
    );
    let (mut skeleton, scratch) = prepare_layout(declaration.directories, declaration.scratch)?;
    let mut inputs = Vec::new();
    let mut physical_inputs = Vec::new();
    if let Some(root) = declaration.environment_root {
        ensure!(
            environment.is_some(),
            "managed action requires an admitted environment"
        );
        physical_inputs.push(base.join(root).canonicalize()?);
    } else {
        ensure!(
            environment.is_none(),
            "unexpected managed action environment"
        );
    }
    let mut mounts = prepare_mounts(
        base,
        declaration.mounts,
        &mut skeleton,
        &mut inputs,
        &mut physical_inputs,
        check,
    )?;
    let (outputs, destinations) = prepare_outputs(base, declaration.outputs)?;
    let stdin = prepare_stdin(
        base,
        declaration.stdin,
        &mut inputs,
        &mut physical_inputs,
        check,
    )?;
    let recipe = prepare_environment_root(
        skeleton.prepare_checked(check)?,
        environment,
        &scratch,
        &outputs,
        &mut mounts,
        &mut inputs,
    )?;
    let spec = ExecutionSpec {
        unkeyed_environment: std::collections::BTreeSet::new(),
        late_link: None,
        runtime_dependencies: crate::build_runtime::wire::RuntimeDependencies::Static,
        incremental_auxiliary: None,
        rust_argument_offset: None,
        incremental_toolchain: None,
        early_outputs: BTreeSet::new(),
        compiler_result: None,
        working_inputs: BTreeSet::new(),
        working_producer: None,
        scratch,
        platform,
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

fn admitted_environment(
    base: &Path,
    root: Option<&Path>,
    memos: Option<&crate::server::shared::digests::MemoTransport>,
) -> Result<Option<std::sync::Arc<crate::server::shared::installations::PreparedEnvironment>>> {
    #[cfg(all(
        target_env = "gnu",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    let environment = root
        .map(|root| {
            let root = base.join(root).canonicalize()?;
            let memos = memos.context("managed environment requires the installation broker")?;
            crate::server::shared::installations::ManagedEnvironment::select(&root, |descriptor| {
                memos.installation(descriptor)
            })?
            .context("managed environment is not admitted")?
            .layout()
        })
        .transpose()?;
    #[cfg(not(all(
        target_env = "gnu",
        any(target_arch = "x86_64", target_arch = "aarch64")
    )))]
    let environment = {
        let _ = memos;
        ensure!(
            root.is_none(),
            "managed environment requires a supported GNU Linux architecture"
        );
        None::<std::sync::Arc<crate::server::shared::installations::PreparedEnvironment>>
    };
    Ok(environment)
}

/// Prepare and deliver a command in the caller's filesystem, using only the
/// authenticated private broker on shared deployments.
pub async fn execute(
    path: PathBuf,
    session: &IpcSession,
    preparation: Option<crate::jobserver::remote::RemoteClient>,
    descriptors: Option<std::sync::Arc<crate::dist::native::broker::NativeDescriptors>>,
    memos: Option<crate::server::shared::digests::MemoTransport>,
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
    let platform = session.native_policy()?.platform;
    let (mut submission, receipt) = crate::compiler::preparation::blocking(runtime, move || {
        let _permit = permit;
        let _capture = TraceInterval::new(IntervalKind::MappedInputCapture);
        let path = path.canonicalize()?;
        let declaration: Declaration = serde_json::from_reader(File::open(&path)?)?;
        let base = path.parent().context("missing manifest parent")?;
        let environment = admitted_environment(
            base,
            declaration.environment_root.as_deref(),
            memos.as_ref(),
        )?;
        prepare(
            declaration,
            base,
            environment.as_deref(),
            platform,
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
                let memos = if declaration.environment_root.is_some() {
                    session.compiler_memos().await
                } else {
                    None
                };
                execute(path, &session, None, None, memos, runtime).await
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
        prepare(
            declaration,
            base,
            None,
            ContentId::of(b"test-platform"),
            &mut || Ok(()),
        )?
        .0
        .spec
        .action_request()?
        .action_fingerprint()?
        .key()
    }

    #[test]
    fn declared_action_reuses_complete_environment_as_an_immutable_root() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let base = temp.path();
        fs::create_dir(base.join("source"))?;
        fs::create_dir(base.join("environment"))?;
        fs::write(base.join("source/input"), b"one")?;
        fs::write(base.join("stdin"), b"stdin")?;
        let prepare_with = |contents: &[u8]| -> Result<_> {
            // The local selection directory has no compiler files. The
            // retained CAS generation supplies the entire worker base.
            let mut action = declaration("source", "result")?;
            action.environment_root = Some("environment".into());
            action.executable = "/usr/bin/tool".into();
            let mut root = MappedTree::new(TreeMetadata::COMPILER_DIRECTORY);
            let path = TreePath::new(b"usr/bin/tool".to_vec())?;
            root.add_bytes(
                path.clone(),
                contents.to_vec(),
                TreeMetadata::compiler_file(0o755),
            )?;
            let root = root.prepare()?;
            let id = root.id();
            let environment =
                crate::server::shared::installations::PreparedEnvironment::whole(root);
            let (submission, _) = prepare(
                action,
                base,
                Some(&environment),
                ContentId::of(b"test-platform"),
                &mut || Ok(()),
            )?;
            assert!(
                submission
                    .spec
                    .root
                    .recipe
                    .layers
                    .iter()
                    .any(|layer| layer.tree == id)
            );
            let manifests = submission
                .inputs
                .iter()
                .map(|tree| (tree.id(), tree.manifest()))
                .collect();
            let composed = submission.spec.root.recipe.compose(&manifests)?;
            assert!(
                matches!(composed.entries.get(&path), Some(TreeEntry::File { blob, .. }) if blob.id == ContentId::of(contents))
            );
            submission
                .spec
                .action_request()?
                .action_fingerprint()?
                .key()
        };
        let first = prepare_with(b"compiler v1")?;
        assert_eq!(first, prepare_with(b"compiler v1")?);
        assert_ne!(first, prepare_with(b"compiler v2")?);
        let mut action = declaration("source", "result")?;
        action.environment_root = Some("environment".into());
        assert!(
            prepare(
                action,
                base,
                None,
                ContentId::of(b"test-platform"),
                &mut || Ok(())
            )
            .is_err()
        );
        Ok(())
    }

    #[test]
    fn declared_action_mounts_unmodified_environment_components() -> Result<()> {
        use crate::server::shared::installations::PreparedEnvironment;
        let temp = tempfile::tempdir()?;
        let base = temp.path();
        fs::create_dir(base.join("source"))?;
        fs::create_dir(base.join("environment"))?;
        fs::write(base.join("source/input"), b"one")?;
        fs::write(base.join("stdin"), b"stdin")?;
        let platform = ContentId::of(b"authenticated session platform");
        let prepare_with = |contents: &[u8]| -> Result<_> {
            let mut action = declaration("source", "result")?;
            action.environment_root = Some("environment".into());
            action.executable = "/usr/lib/tool-0".into();
            let source = action.mounts.remove("/src").context("source mount")?;
            action.cwd = "/usr/include/project".into();
            action.mounts.insert(action.cwd.clone(), source);
            let mut tree = MappedTree::new(TreeMetadata::COMPILER_DIRECTORY);
            for directory in ["usr/lib", "usr/include"] {
                for index in 0..128 {
                    tree.add_bytes(
                        TreePath::new(format!("{directory}/tool-{index}").into_bytes())?,
                        if index == 0 { contents } else { b"base" }.to_vec(),
                        TreeMetadata::compiler_file(0o755),
                    )?;
                }
            }
            let tree = tree.prepare()?;
            let layout = PreparedEnvironment::partition_fixture(tree.manifest())?;
            let (submission, _) = prepare(action, base, Some(&layout), platform, &mut || Ok(()))?;
            let spec = &submission.spec;
            assert_eq!(spec.platform, platform);
            let mounted = spec
                .mounts
                .keys()
                .map(BuildPath::as_bytes)
                .collect::<Vec<_>>();
            assert_eq!(mounted, [b"/usr/include/project".as_slice(), b"/usr/lib"]);
            let composed = spec.root.recipe.compose_prepared(&submission.inputs)?;
            assert!(!composed.entries.contains_key(b"usr/lib/tool-0".as_slice()));
            assert!(
                composed
                    .entries
                    .contains_key(b"usr/include/tool-0".as_slice())
            );
            let mount_id = spec.mounts[&BuildPath::new(b"/usr/lib".to_vec())?];
            let component = submission
                .inputs
                .iter()
                .find(|tree| tree.id() == mount_id)
                .context("missing mounted environment component")?;
            assert!(matches!(
                component.manifest().entries.get(b"tool-0".as_slice()),
                Some(TreeEntry::File { blob, .. }) if blob.id == ContentId::of(contents)
            ));
            spec.action_request()?.action_fingerprint()?.key()
        };
        let first = prepare_with(b"compiler v1")?;
        assert_eq!(first, prepare_with(b"compiler v1")?);
        assert_ne!(first, prepare_with(b"compiler v2")?);
        Ok(())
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
        assert!(
            prepare(
                changed,
                base,
                None,
                ContentId::of(b"test-platform"),
                &mut || Ok(())
            )
            .is_err()
        );
        assert!(
            prepare(
                declaration("relocated", "relocated/input")?,
                base,
                None,
                ContentId::of(b"test-platform"),
                &mut || Ok(())
            )
            .is_err()
        );
        Ok(())
    }
}
