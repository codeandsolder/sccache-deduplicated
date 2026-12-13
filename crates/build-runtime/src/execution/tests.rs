use std::{collections::BTreeMap, fs, io::Read, process::Command};

use super::*;
use crate::{
    BuildPath, CommandSpec, ExecutionRoot, OutputSpec, TreeManifest, TreeMetadata, TreeRecipe,
    TreeTimestamp,
};

fn execute_test(
    spec: &ExecutionSpec,
    store: &NativeStore,
    policy: &ExecutionPolicy,
    budget: Option<StageBudget>,
    progress: impl FnMut() -> Result<()>,
) -> Result<CapturedExecution> {
    let inputs = acquire_execution_inputs(spec, store)?;
    execute(
        spec,
        store,
        policy,
        &inputs,
        budget,
        progress,
        ExecutionObserver {
            phase: |_| {},
            early: None,
        },
    )
}

fn metadata(mode: u32) -> TreeMetadata {
    TreeMetadata {
        mode,
        modified: TreeTimestamp {
            seconds: 1,
            nanoseconds: 0,
        },
    }
}

fn add_parents(entries: &mut BTreeMap<TreePath, TreeEntry>, path: &[u8]) -> Result<()> {
    for (index, _) in path.iter().enumerate().filter(|(_, byte)| **byte == b'/') {
        entries
            .entry(TreePath::new(path[..index].to_vec())?)
            .or_insert_with(|| TreeEntry::Directory(metadata(0o755)));
    }
    Ok(())
}

fn shell_root(store: &NativeStore) -> Result<crate::TreeId> {
    shell_root_with_tools(store, &["/bin/sh"])
}

fn shell_root_with_tools(store: &NativeStore, tools: &[&str]) -> Result<crate::TreeId> {
    let mut entries = BTreeMap::new();
    for path in [
        b"bin".as_slice(),
        b"out",
        b"out/nested",
        b"tmp",
        b"proc",
        b"dev",
        b"src",
        b"other",
    ] {
        entries.insert(
            TreePath::new(path.to_vec())?,
            TreeEntry::Directory(metadata(0o755)),
        );
    }
    let mut paths = BTreeMap::new();
    for tool in tools {
        paths.insert(
            PathBuf::from(tool),
            PathBuf::from(tool.strip_prefix('/').context("tool path")?),
        );
        let dependencies = Command::new("ldd").arg(tool).output()?;
        ensure!(
            dependencies.status.success(),
            "cannot determine tool dependencies"
        );
        let dependencies = std::str::from_utf8(&dependencies.stdout)?;
        for line in dependencies.lines() {
            if let Some(path) = line.split_whitespace().find(|part| part.starts_with('/')) {
                paths.insert(
                    PathBuf::from(path),
                    PathBuf::from(path.strip_prefix('/').context("library path")?),
                );
            }
        }
    }
    let mut staged = BTreeMap::new();
    for (source, target) in paths {
        let path = target.as_os_str().as_bytes();
        add_parents(&mut entries, path)?;
        let blob = store.stage(File::open(source)?)?;
        let reference = blob.reference();
        staged.entry(reference.id).or_insert(blob);
        entries.insert(
            TreePath::new(path.to_vec())?,
            TreeEntry::File {
                blob: reference,
                metadata: metadata(0o755),
            },
        );
    }
    let manifest = TreeManifest {
        root: metadata(0o755),
        entries,
    };
    store.publish_tree(&manifest, staged.into_values().collect())
}

/// Compile-like execution with a stable executable and header tree but
/// different source content. A whole-tree action identity is still supplied
/// each time; the worker reuses the pinned base view internally.

#[test]
#[ignore = "requires Linux Bubblewrap and ldd"]
fn changing_directory_entries_uses_correct_sandbox_namespace() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    verify_directory_execution(tmp.path())?;
    let checkout = std::env::current_dir()?;
    let checkout_backed = tempfile::tempdir_in(checkout)?;
    verify_directory_execution(checkout_backed.path())?;
    Ok(())
}

fn initial_directory_execution_tree(store: &NativeStore) -> Result<(TreeManifest, crate::TreeId)> {
    let shell = shell_root(store)?;
    let mut manifest = store
        .lookup_tree(shell)?
        .context("test shell unavailable")?
        .manifest()
        .clone();
    manifest.entries.insert(
        TreePath::new(b"src/work".to_vec())?,
        TreeEntry::Directory(metadata(0o755)),
    );
    let first_source = store.stage(&b"alpha\n"[..])?;
    let obsolete = store.stage(&b"obsolete"[..])?;
    let headers = store.stage(&b"header"[..])?;
    manifest.entries.insert(
        TreePath::new(b"src/work/source".to_vec())?,
        TreeEntry::File {
            blob: first_source.reference(),
            metadata: metadata(0o644),
        },
    );
    manifest.entries.insert(
        TreePath::new(b"src/work/alias".to_vec())?,
        TreeEntry::Hardlink(TreePath::new(b"src/work/source".to_vec())?),
    );
    manifest.entries.insert(
        TreePath::new(b"src/work/removed".to_vec())?,
        TreeEntry::File {
            blob: obsolete.reference(),
            metadata: metadata(0o644),
        },
    );
    manifest.entries.insert(
        TreePath::new(b"src/work/sym".to_vec())?,
        TreeEntry::Symlink {
            target: b"source".to_vec(),
            modified: metadata(0o755).modified,
        },
    );
    for number in 0..96 {
        manifest.entries.insert(
            TreePath::new(format!("src/header-{number:03}").into_bytes())?,
            TreeEntry::File {
                blob: headers.reference(),
                metadata: metadata(0o644),
            },
        );
    }
    let first = store.publish_tree(&manifest, vec![first_source, obsolete, headers])?;
    Ok((manifest, first))
}

fn shell_with_immutable_file(
    store: &NativeStore,
    path: &[u8],
    contents: &[u8],
    tools: &[&str],
) -> Result<(TreeManifest, crate::TreeId)> {
    let shell = shell_root_with_tools(store, tools)?;
    let mut manifest = store
        .lookup_tree(shell)?
        .context("missing shell")?
        .manifest()
        .clone();
    let input = store.stage(contents)?;
    add_parents(&mut manifest.entries, path)?;
    manifest.entries.insert(
        TreePath::new(path.to_vec())?,
        TreeEntry::File {
            blob: input.reference(),
            metadata: metadata(0o644),
        },
    );
    let base = store.publish_tree(&manifest, vec![input])?;
    Ok((manifest, base))
}

fn shell_output_fixture(
    parent: &Path,
    first: crate::TreeId,
    platform: ContentId,
    script: &[u8],
) -> Result<(ExecutionSpec, ExecutionPolicy)> {
    let spec = ExecutionSpec {
        unkeyed_environment: std::collections::BTreeSet::new(),
        late_link: None,
        runtime_dependencies: crate::wire::RuntimeDependencies::Static,
        rust_argument_offset: None,
        source_driver: None,
        early_outputs: std::collections::BTreeSet::new(),
        compiler_result: None,
        working_inputs: std::collections::BTreeSet::new(),
        working_producer: None,
        scratch: std::collections::BTreeSet::new(),
        platform,
        root: ExecutionRoot {
            id: first,
            recipe: TreeRecipe::union(metadata(0o755), [first]),
        },
        mounts: BTreeMap::new(),
        command: CommandSpec {
            address_space: crate::AddressSpaceLayout::Inherited,
            argv0: None,
            umask: 0o022,
            stdin: None,
            executable: BuildPath::new(b"/bin/sh".to_vec())?,
            arguments: vec![b"-c".to_vec(), script.to_vec()],
            cwd: BuildPath::new(b"/src".to_vec())?,
            environment: BTreeMap::new(),
        },
        outputs: BTreeMap::from([(
            "object".into(),
            OutputSpec {
                path: BuildPath::new(b"/out/nested/object".to_vec())?,
                required: true,
                kind: crate::OutputKind::File,
            },
        )]),
    };
    let policy = ExecutionPolicy {
        platform,
        bubblewrap: "/usr/bin/bwrap".into(),
        scratch: parent.to_owned(),
        timeout: Duration::from_secs(20),
        max_result_bytes: 1024,
        compiler_cgroup: None,
    };
    Ok((spec, policy))
}

fn read_shell_output(
    spec: &ExecutionSpec,
    store: &NativeStore,
    policy: &ExecutionPolicy,
) -> Result<Vec<u8>> {
    let execution = execute_test(spec, store, policy, None, || Ok(()))?;
    let manifest = execution
        .successful_result()
        .context("shell action failed")?;
    let mut bytes = Vec::new();
    execution
        .open_blob(manifest.outputs["object"].test_file_blob().id)?
        .read_to_end(&mut bytes)?;
    Ok(bytes)
}

#[test]
#[ignore = "requires Linux Bubblewrap and ldd"]
fn composed_caller_hardlinks_retain_worker_inode_and_write_propagation() -> Result<()> {
    use crate::{MappedMetadata, MappedTree};
    let directory = tempfile::tempdir()?;
    let store = NativeStore::open(&directory.path().join("store"))?;
    let shell = shell_root(&store)?;
    let source = directory.path().join("source");
    let alias = directory.path().join("alias");
    let independent = directory.path().join("independent");
    fs::write(&source, b"initial\n")?;
    fs::hard_link(&source, &alias)?;
    fs::write(&independent, b"initial\n")?;
    let capture = |files: &[(&[u8], &Path)]| -> Result<_> {
        let mut mapping = MappedTree::new(metadata(0o755));
        for (logical, physical) in files {
            mapping.add_file(
                TreePath::new(logical.to_vec())?,
                physical.to_path_buf(),
                MappedMetadata::Normalize(metadata(0o755).modified),
            )?;
        }
        mapping.prepare()
    };
    let first = capture(&[(b"src/source", &source), (b"src/independent", &independent)])?;
    let second = capture(&[(b"src/alias", &alias)])?;
    let first_lease = first.import(&store)?;
    let second_lease = second.import(&store)?;
    let mut recipe = TreeRecipe::union(metadata(0o755), [first.id(), second.id()]);
    recipe.capture_hardlinks([&first, &second])?;
    recipe.layers.insert(
        0,
        crate::TreeLayer {
            tree: shell,
            kind: crate::TreeLayerKind::Immutable,
            source: None,
            destination: None,
        },
    );
    let (mut spec, policy) = shell_output_fixture(
        directory.path(),
        shell,
        ContentId::of(b"cross-layer inode test"),
        br#"test source -ef alias || exit 3
test ! source -ef independent || exit 4
printf 'changed\n' > source
IFS= read -r value < alias
IFS= read -r unchanged < independent
printf '%s:%s' "$value" "$unchanged" > /out/nested/object"#,
    )?;
    spec.root = ExecutionRoot {
        id: store.lease_recipe(&recipe)?.id(),
        recipe,
    };
    spec.scratch.insert(BuildPath::new(b"/src".to_vec())?);
    assert_eq!(
        read_shell_output(&spec, &store, &policy)?,
        b"changed:initial"
    );
    assert_eq!(fs::read(&source)?, b"initial\n");
    drop((first_lease, second_lease));
    Ok(())
}

#[test]
#[ignore = "requires Linux Bubblewrap and ldd"]
fn command_stdin_is_read_from_its_declared_unmounted_tree() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let store = NativeStore::open(&dir.path().join("store"))?;
    let root = shell_root(&store)?;
    let (mut spec, policy) = shell_output_fixture(
        dir.path(),
        root,
        ContentId::of(b"stdin"),
        br#"test ! -e /stdin; test -f /dev/stdin; test -r /dev/stdin; IFS= read -r line </dev/stdin; printf '%s' "$line" > /out/nested/object"#,
    )?;
    let bytes = b"immutable input\n";
    let staged = store.stage(&bytes[..])?;
    let blob = staged.reference();
    let tree = store.publish_tree(
        &TreeManifest {
            root: metadata(0o755),
            entries: BTreeMap::from([(
                TreePath::new(b"stdin".to_vec())?,
                TreeEntry::File {
                    blob,
                    metadata: metadata(0o644),
                },
            )]),
        },
        vec![staged],
    )?;
    spec.command.stdin = Some(crate::CommandInput { tree, blob });
    assert_eq!(
        read_shell_output(&spec, &store, &policy)?,
        b"immutable input"
    );
    spec.command.stdin.as_mut().unwrap().blob.size += 1;
    assert!(execute_test(&spec, &store, &policy, None, || Ok(())).is_err());
    Ok(())
}

fn verify_directory_execution(parent: &Path) -> Result<()> {
    let store = NativeStore::open(&parent.join("store"))?;
    let (mut manifest, first) = initial_directory_execution_tree(&store)?;
    let platform = ContentId::of(b"subtree differential");
    let (mut spec, policy) = shell_output_fixture(parent, first, platform, br#"IFS= read -r line < /src/work/sym; if test -e /src/work/removed; then suffix=old; else suffix=new; fi; printf '%s:%s' "$line" "$suffix" > /out/nested/object"#)?;
    let run = |spec: &ExecutionSpec| read_shell_output(spec, &store, &policy);
    assert_eq!(run(&spec)?, b"alpha:old");

    let second_source = store.stage(&b"beta\n"[..])?;
    let added = store.stage(&b"gamma\n"[..])?;
    manifest.entries.insert(
        TreePath::new(b"src/work/source".to_vec())?,
        TreeEntry::File {
            blob: second_source.reference(),
            metadata: metadata(0o644),
        },
    );
    manifest
        .entries
        .remove(&TreePath::new(b"src/work/removed".to_vec())?);
    manifest.entries.insert(
        TreePath::new(b"src/work/added".to_vec())?,
        TreeEntry::File {
            blob: added.reference(),
            metadata: metadata(0o644),
        },
    );
    manifest.entries.insert(
        TreePath::new(b"src/work/sym".to_vec())?,
        TreeEntry::Symlink {
            target: b"added".to_vec(),
            modified: metadata(0o755).modified,
        },
    );
    let second = store.publish_tree(&manifest, vec![second_source, added])?;
    spec.root = ExecutionRoot {
        id: second,
        recipe: TreeRecipe::union(metadata(0o755), [second]),
    };
    // Inspect the optional store-level overlay before execution can cache
    // an exact view of the target tree.
    let target = store.lookup_tree(second)?.context("target root missing")?;
    let view = store.mount_tree_protected(
        usize::MAX,
        target,
        parent,
        &[PathBuf::from("out")],
        &mut || Ok(()),
    )?;
    let bindings = view.overlay_bindings().collect::<Vec<_>>();
    assert_eq!(bindings.len(), 1);
    assert_eq!(bindings[0].0, &TreePath::new(b"src/work".to_vec())?);
    assert_eq!(
        fs::metadata(bindings[0].1.join("source"))?.ino(),
        fs::metadata(bindings[0].1.join("alias"))?.ino()
    );
    drop(view);
    assert_eq!(run(&spec)?, b"gamma:new");
    Ok(())
}

#[test]
#[ignore = "requires Linux Bubblewrap, FUSE and ldd"]
fn large_changed_input_closure_executes_without_per_file_bind_arguments() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let store = NativeStore::open(&directory.path().join("store"))?;
    let shell = shell_root(&store)?;
    let shell = store.lookup_tree(shell)?.context("missing shell root")?;
    let mut manifest = shell.manifest().clone();
    let original = store.stage(&b"old\n"[..])?;
    for index in 0..6400 {
        manifest.entries.insert(
            TreePath::new(format!("src/header-{index:04}").into_bytes())?,
            TreeEntry::File {
                blob: original.reference(),
                metadata: metadata(0o644),
            },
        );
    }
    let first = store.publish_tree(&manifest, vec![original])?;
    let (mut spec, policy) = shell_output_fixture(
        directory.path(),
        first,
        ContentId::of(b"large-overlay-root"),
        br#"IFS= read -r first < /src/header-0000
IFS= read -r changed < /src/header-3000
IFS= read -r unchanged < /src/header-6399
printf '%s:%s:%s' "$first" "$changed" "$unchanged" > /out/nested/object"#,
    )?;
    assert_eq!(read_shell_output(&spec, &store, &policy)?, b"old:old:old");

    // Less than half the root changes, so an unbounded overlay optimizer
    // would choose 3001 individual bind mounts (9003 launcher arguments).
    let changed = store.stage(&b"new\n"[..])?;
    for index in 0..3001 {
        manifest.entries.insert(
            TreePath::new(format!("src/header-{index:04}").into_bytes())?,
            TreeEntry::File {
                blob: changed.reference(),
                metadata: metadata(0o644),
            },
        );
    }
    let target = store.publish_tree(&manifest, vec![changed])?;
    spec.root = ExecutionRoot {
        id: target,
        recipe: TreeRecipe::union(metadata(0o755), [target]),
    };
    assert_eq!(read_shell_output(&spec, &store, &policy)?, b"new:new:old");
    Ok(())
}

#[test]
#[ignore = "requires Linux Bubblewrap, FUSE and ldd"]
fn linker_continuation_shares_argument_budget_across_live_input_views() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let store = NativeStore::open(&directory.path().join("store"))?;
    let shell = shell_root(&store)?;
    let (mut spec, policy) = shell_output_fixture(
        directory.path(),
        shell,
        ContentId::of(b"multi-view-overlay-budget"),
        br#"IFS= read -r left < /src/left-00
IFS= read -r right < /other/right-00
printf '%s:%s' "$left" "$right" > /out/nested/object"#,
    )?;
    let mut changed_trees = BTreeMap::new();
    for (mount, prefix) in [
        (b"/src".as_slice(), "left"),
        (b"/other".as_slice(), "right"),
    ] {
        let mount = BuildPath::new(mount.to_vec())?;
        let original = store.stage(&b"old\n"[..])?;
        let mut manifest = TreeManifest {
            root: metadata(0o755),
            entries: BTreeMap::new(),
        };
        for index in 0..32 {
            manifest.entries.insert(
                TreePath::new(format!("{prefix}-{index:02}").into_bytes())?,
                TreeEntry::File {
                    blob: original.reference(),
                    metadata: metadata(0o644),
                },
            );
        }
        let base = store.publish_tree(&manifest, vec![original])?;
        spec.mounts.insert(mount.clone(), base);
        let changed = store.stage(format!("{prefix}\n").as_bytes())?;
        for index in 0..5 {
            manifest.entries.insert(
                TreePath::new(format!("{prefix}-{index:02}").into_bytes())?,
                TreeEntry::File {
                    blob: changed.reference(),
                    metadata: metadata(0o644),
                },
            );
        }
        changed_trees.insert(mount, store.publish_tree(&manifest, vec![changed])?);
    }
    assert_eq!(read_shell_output(&spec, &store, &policy)?, b"old:old");
    spec.mounts = changed_trees;
    let inputs = acquire_execution_inputs(&spec, &store)?;
    let build =
        PreparedBuild::prepare(&spec, &store, directory.path(), &inputs, None, &mut || {
            Ok(())
        })?;
    // The short original invocation permits both five-file overlays. The
    // actual linker argv leaves room for only six, not ten. A continuation
    // must keep its live writable mounts while changing immutable views.
    let mut command = spec.command.clone();
    command.arguments[1] = br#"IFS= read -r left < /src/left-00
IFS= read -r right < /other/right-00
IFS= read -r stable_left < /src/left-31
IFS= read -r stable_right < /other/right-31
IFS= read -r live < /out/nested/live
printf '%s:%s:%s:%s:%s' "$left" "$right" "$stable_left" "$stable_right" "$live""#
        .to_vec();
    command.arguments.extend((0..8937).map(|_| b"x".to_vec()));
    let root = &build.views[&BuildPath::new(b"/".to_vec())?];
    fs::write(
        root.writable_path(Path::new("out/nested"))?.join("live"),
        b"codegen\n",
    )?;
    let status = tempfile::tempfile_in(directory.path())?;
    let execution = LinkExecution {
        namespace: link_probe::LinkNamespace::new(&status),
        build: &build,
        store: &store,
        late: std::cell::RefCell::default(),
        policy: &policy,
        deadline: Instant::now() + policy.timeout,
        diagnostic_limit: 1024,
        #[cfg(all(
            feature = "normalized-discovery",
            target_env = "gnu",
            any(target_arch = "x86_64", target_arch = "aarch64")
        ))]
        observation: None,
    };
    let reply = execution.run(&command, &mut || Ok(()))?;
    assert_eq!(reply.status, LinkExit::Code(0));
    assert_eq!(reply.stdout, b"left:right:old:old:codegen");
    Ok(())
}

#[test]
#[ignore = "requires Linux Bubblewrap and ldd"]
fn distinct_roots_execute_their_own_source_bytes_via_cached_file_overlays() -> Result<()> {
    let temporary = tempfile::tempdir()?;
    let store = NativeStore::open(&temporary.path().join("store"))?;
    let toolchain = shell_root_with_tools(&store, &["/bin/sh", "/usr/bin/stat"])?;
    let mut manifest = store
        .lookup_tree(toolchain)?
        .context("test shell tree missing")?
        .manifest()
        .clone();
    let source_path = TreePath::new(b"src/source".to_vec())?;
    let original = store.stage(&b"first\n"[..])?;
    manifest.entries.insert(
        source_path.clone(),
        TreeEntry::File {
            blob: original.reference(),
            metadata: metadata(0o644),
        },
    );
    let header = store.stage(&b"identical header\n"[..])?;
    for index in 0..96 {
        manifest.entries.insert(
            TreePath::new(format!("src/header-{index:03}").into_bytes())?,
            TreeEntry::File {
                blob: header.reference(),
                metadata: metadata(0o644),
            },
        );
    }
    let first = store.publish_tree(&manifest, vec![original, header])?;
    let platform = ContentId::of(b"overlay test platform");
    let (mut spec, policy) = shell_output_fixture(
        temporary.path(),
        first,
        platform,
        br#"IFS= read -r line < /src/source; printf '%s' "$line" > /out/nested/object"#,
    )?;
    let output = |spec: &ExecutionSpec| read_shell_output(spec, &store, &policy);
    assert_eq!(output(&spec)?, b"first");

    let changed = store.stage(&b"second\n"[..])?;
    manifest.entries.insert(
        source_path,
        TreeEntry::File {
            blob: changed.reference(),
            metadata: metadata(0o644),
        },
    );
    let second = store.publish_tree(&manifest, vec![changed])?;
    spec.root = ExecutionRoot {
        id: second,
        recipe: TreeRecipe::union(metadata(0o755), [second]),
    };
    // Inspect the optional store-level overlay before execution can cache
    // an exact view of the target tree.
    let target = store.lookup_tree(second)?.context("second input missing")?;
    let view = store.mount_tree_protected(
        usize::MAX,
        target,
        temporary.path(),
        &[PathBuf::from("out")],
        &mut || Ok(()),
    )?;
    assert_eq!(view.overlay_bindings().count(), 1);
    assert_eq!(
        view.overlay_stats()
            .context("missing clone statistics")?
            .cloned_files,
        0
    );
    drop(view);
    assert_eq!(output(&spec)?, b"second");

    verify_observed_mount_identity(&mut spec, &store, &policy)
}

fn verify_observed_mount_identity(
    spec: &mut ExecutionSpec,
    store: &NativeStore,
    policy: &ExecutionPolicy,
) -> Result<()> {
    // A real compiler may compare devices to select an input. Warm and
    // cold resident views must expose the same mount topology to an observed
    // action, including its linker continuation.
    spec.runtime_dependencies = crate::wire::RuntimeDependencies::Observe { max_attempts: 2 };
    spec.command.arguments[1] = br#"set -e
source=$(/usr/bin/stat -c %d /src/source)
header=$(/usr/bin/stat -c %d /src/header-000)
test -n "$source" && test "$source" = "$header""#
        .to_vec();
    let inputs = acquire_execution_inputs(spec, store)?;
    let build =
        PreparedBuild::prepare(spec, store, &policy.scratch, &inputs, None, &mut || Ok(()))?;
    let (continuation, _views) =
        build.continuation_plan(store, &policy.scratch, &build.invocation, None, &mut || {
            Ok(())
        })?;
    for plan in [&build.plan, &continuation] {
        let result = run_child(
            plan,
            Stdio::null(),
            &build.invocation,
            policy,
            Instant::now() + policy.timeout,
            &mut || Ok(()),
            None,
        )?;
        assert!(result.status.success(), "observed input devices differ");
    }
    Ok(())
}

#[test]
#[ignore = "requires Linux Bubblewrap and ldd"]
fn executes_from_content_addressed_inputs_and_captures_outputs_without_archives() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let store = NativeStore::open(&dir.path().join("store"))?;
    let root = shell_root(&store)?;
    let input = store.stage(&b"hello native\n"[..])?;
    let tree = TreeManifest {
        root: metadata(0o755),
        entries: BTreeMap::from([(
            TreePath::new(b"input".to_vec())?,
            TreeEntry::File {
                blob: input.reference(),
                metadata: metadata(0o644),
            },
        )]),
    };
    let original_manifest = tree;
    let src = store.publish_tree(&original_manifest, vec![input])?;
    let platform = ContentId::of(b"test platform");
    let mut spec = ExecutionSpec {
        unkeyed_environment: std::collections::BTreeSet::new(),
        late_link: None,
        runtime_dependencies: crate::wire::RuntimeDependencies::Static,
        rust_argument_offset: None,
        source_driver: None,
        early_outputs: std::collections::BTreeSet::new(),
        compiler_result: None,
        working_inputs: std::collections::BTreeSet::new(),
        working_producer: None,
        scratch: std::collections::BTreeSet::new(),
        platform, root: ExecutionRoot { id: root, recipe: TreeRecipe::union(metadata(0o755), [root]) },
        mounts: BTreeMap::from([(BuildPath::new(b"/src".to_vec())?, src)]),
        command: CommandSpec {
            address_space: crate::AddressSpaceLayout::Inherited,
            argv0: None,
            umask: 0o022,
            stdin: None,
            executable: BuildPath::new(b"/bin/sh".to_vec())?,
            arguments: vec![b"-c".to_vec(), b"IFS= read -r word < /src/input; printf '%s' \"$word\" > /out/nested/object; printf 'diagnostic' >&2".to_vec()],
            cwd: BuildPath::new(b"/src".to_vec())?,
            environment: BTreeMap::new(),
        },
        outputs: BTreeMap::from([
            ("obj".into(), OutputSpec { path: BuildPath::new(b"/out/nested/object".to_vec())?, required: true, kind: crate::OutputKind::File }),
            ("optional".into(), OutputSpec { path: BuildPath::new(b"/out/optional".to_vec())?, required: false, kind: crate::OutputKind::File }),
        ]),
    };
    let policy = ExecutionPolicy {
        platform,
        bubblewrap: "/usr/bin/bwrap".into(),
        scratch: dir.path().into(),
        timeout: Duration::from_secs(10),
        max_result_bytes: 1024,
        compiler_cgroup: None,
    };
    let result = execute_test(&spec, &store, &policy, None, || Ok(()))?;
    let manifest = result.successful_result().context("native shell failed")?;
    spec.action_request()?.validate_result(manifest)?;
    let object = manifest.outputs.get("obj").context("object missing")?;
    let mut bytes = Vec::new();
    let mut a = result.open_blob(object.test_file_blob().id)?;
    let mut b = result.open_blob(object.test_file_blob().id)?;
    let mut first = [0];
    a.read_exact(&mut first)?;
    b.read_to_end(&mut bytes)?;
    assert_eq!(bytes, b"hello native");
    assert_eq!(first, [b'h']);
    assert_eq!(
        result.diagnostics().1.context("stderr missing")?.id,
        ContentId::of(b"diagnostic")
    );
    assert_eq!(store.stats()?.actions, 0);

    let mut forged = spec.clone();
    forged.root.id = crate::TreeId([0xA5; 32]);
    assert!(execute_test(&forged, &store, &policy, None, || Ok(())).is_err());

    // Failures must retain diagnostics without publishing a successful entry.
    spec.command.arguments[1] = b"printf 'failed' >&2; exit 7".to_vec();
    let result = execute_test(&spec, &store, &policy, None, || Ok(()))?;
    assert_eq!(result.status().code(), Some(7));
    assert!(result.successful_result().is_none());
    assert_eq!(
        result.diagnostics().1.context("stderr missing")?.id,
        ContentId::of(b"failed")
    );
    verify_writable_mounts_and_invalid_outputs(
        &mut spec,
        &store,
        &policy,
        src,
        &original_manifest,
    )?;
    Ok(())
}

fn verify_generated_only_output(
    spec: &mut ExecutionSpec,
    store: &NativeStore,
    policy: &ExecutionPolicy,
) -> Result<()> {
    // Generated-only mode never returns existing input files, even if the
    // original logical output directory also contains compiler dependencies.
    spec.outputs.get_mut("codegen").context("output")?.kind = crate::OutputKind::GeneratedTree;
    spec.command.arguments[1] =
        b"printf generated > /src/first.o; printf second > /src/second.o".to_vec();
    let result = execute_test(spec, store, policy, None, || Ok(()))?;
    let manifest = result
        .successful_result()
        .context("generated output execution failed")?;
    let Artifact::GeneratedTree(tree) = &manifest.outputs["codegen"] else {
        anyhow::bail!("expected generated directory output");
    };
    assert_eq!(tree.entries.len(), 2);
    assert!(
        !tree
            .entries
            .contains_key(&TreePath::new(b"input".to_vec())?)
    );
    assert!(
        !manifest
            .blobs()?
            .contains_key(&ContentId::of(b"hello native\n"))
    );
    assert_eq!(manifest.logical_bytes()?, 15);
    for path in [b"first.o".as_slice(), b"second.o"] {
        let Some(TreeEntry::File { blob, .. }) = tree.entries.get(&TreePath::new(path.to_vec())?)
        else {
            anyhow::bail!("generated file missing");
        };
        assert!(result.open_blob(blob.id).is_ok());
    }
    spec.command.arguments[1] = b"printf replaced > /src/input".to_vec();
    assert!(execute_test(spec, store, policy, None, || Ok(())).is_err());
    Ok(())
}

fn verify_writable_mounts_and_invalid_outputs(
    spec: &mut ExecutionSpec,
    store: &NativeStore,
    policy: &ExecutionPolicy,
    src: crate::TreeId,
    original_manifest: &TreeManifest,
) -> Result<()> {
    // Two mounts of the same tree must be independent even when one is
    // writable. Preserve the compiler's relative output path and input
    // dependencies without rewriting any invocation arguments.
    spec.mounts.insert(BuildPath::new(b"/other".to_vec())?, src);
    spec.outputs = BTreeMap::from([
        (
            "object".into(),
            OutputSpec {
                path: BuildPath::new(b"/src/object".to_vec())?,
                required: true,
                kind: crate::OutputKind::File,
            },
        ),
        (
            "scratch".into(),
            OutputSpec {
                path: BuildPath::new(b"/tmp/result".to_vec())?,
                required: true,
                kind: crate::OutputKind::File,
            },
        ),
    ]);
    spec.command.arguments[1] = br#"printf new > object; test ! -e /other/object || exit 8; IFS= read -r word < /other/input; printf '%s' "$word" > /tmp/result"#.to_vec();
    let result = execute_test(spec, store, policy, None, || Ok(()))?;
    let manifest = result
        .successful_result()
        .context("in-place output execution failed")?;
    let mut content = Vec::new();
    result
        .open_blob(manifest.outputs["scratch"].test_file_blob().id)?
        .read_to_end(&mut content)?;
    assert_eq!(content, b"hello native");
    assert!(
        !store
            .lookup_tree(src)?
            .context("missing original tree")?
            .manifest()
            .entries
            .contains_key(&TreePath::new(b"object".to_vec())?)
    );

    let file_outputs = spec.outputs.clone();
    spec.outputs = BTreeMap::from([(
        "codegen".into(),
        OutputSpec {
            path: BuildPath::new(b"/src".to_vec())?,
            required: true,
            kind: crate::OutputKind::Tree,
        },
    )]);
    spec.command.arguments[1] = b"printf generated > /src/first.o; printf second > /src/second.o; printf changed > /src/input".to_vec();
    let result = execute_test(spec, store, policy, None, || Ok(()))?;
    let manifest = result
        .successful_result()
        .context("tree output execution failed")?;
    spec.action_request()?.validate_result(manifest)?;
    let Artifact::Tree(tree) = &manifest.outputs["codegen"] else {
        anyhow::bail!("expected complete directory output");
    };
    assert_eq!(tree.entries.len(), 3);
    let mut seen = BTreeMap::new();
    for (path, entry) in &tree.entries {
        let TreeEntry::File { blob, .. } = entry else {
            anyhow::bail!("expected file");
        };
        let mut bytes = Vec::new();
        result.open_blob(blob.id)?.read_to_end(&mut bytes)?;
        seen.insert(path.as_bytes(), bytes);
    }
    assert_eq!(seen[b"first.o".as_slice()], b"generated");
    assert_eq!(seen[b"second.o".as_slice()], b"second");
    assert_eq!(seen[b"input".as_slice()], b"changed");
    assert_eq!(
        store
            .lookup_tree(src)?
            .context("original input")?
            .manifest(),
        original_manifest
    );
    verify_generated_only_output(spec, store, policy)?;

    spec.outputs = file_outputs;
    spec.command.arguments[1] = b"printf new > object".to_vec();

    // A directory cannot serve as a regular-file replacement.
    spec.outputs.get_mut("object").context("output")?.path = BuildPath::new(b"/src".to_vec())?;
    assert!(execute_test(spec, store, policy, None, || Ok(())).is_err());
    spec.outputs.get_mut("object").context("output")?.path =
        BuildPath::new(b"/src/missing/object".to_vec())?;
    assert!(execute_test(spec, store, policy, None, || Ok(())).is_err());
    // A symlink must never make host bytes a cached output.
    spec.command.arguments[1] = b"printf ok > /out/nested/object".to_vec();
    spec.platform = ContentId::of(b"incorrect");
    assert!(execute_test(spec, store, policy, None, || Ok(())).is_err());
    Ok(())
}

#[test]
fn rejects_symlink_and_fifo_outputs_without_following_or_blocking() -> Result<()> {
    use std::os::unix::fs::symlink;
    let dir = tempfile::tempdir()?;
    let output = dir.path().join("object");
    symlink("/etc/passwd", &output)?;
    let mut capture = Capture {
        files: BTreeMap::new(),
        staged: BTreeMap::new(),
        budget: None,
        remaining: 100,
        scratch: dir.path().to_path_buf(),
    };
    let spec = ExecutionSpec {
        unkeyed_environment: std::collections::BTreeSet::new(),
        late_link: None,
        runtime_dependencies: crate::wire::RuntimeDependencies::Static,
        rust_argument_offset: None,
        source_driver: None,
        early_outputs: std::collections::BTreeSet::new(),
        compiler_result: None,
        working_inputs: std::collections::BTreeSet::new(),
        working_producer: None,
        scratch: std::collections::BTreeSet::new(),
        platform: ContentId::of(b"platform"),
        root: ExecutionRoot {
            id: crate::TreeId([0; 32]),
            recipe: TreeRecipe::union(metadata(0o755), [crate::TreeId([0; 32])]),
        },
        mounts: BTreeMap::new(),
        command: CommandSpec {
            address_space: crate::AddressSpaceLayout::Inherited,
            argv0: None,
            umask: 0o022,
            stdin: None,
            executable: BuildPath::new(b"/bin/sh".to_vec())?,
            arguments: Vec::new(),
            cwd: BuildPath::new(b"/".to_vec())?,
            environment: BTreeMap::new(),
        },
        outputs: BTreeMap::from([(
            "obj".into(),
            OutputSpec {
                path: BuildPath::new(b"/out/object".to_vec())?,
                required: true,
                kind: crate::OutputKind::File,
            },
        )]),
    };
    let locations = BTreeMap::from([(
        "obj".into(),
        OutputLocation {
            directory: File::open(dir.path())?,
            relative: "object".into(),
            baseline: None,
            previous_file: None,
        },
    )]);
    assert!(
        capture
            .remaining_outputs(&locations, &spec, BTreeMap::new(), &mut || Ok(()))
            .is_err()
    );
    fs::remove_file(&output)?;
    rustix::fs::mknodat(
        rustix::fs::CWD,
        &output,
        rustix::fs::FileType::Fifo,
        Mode::RUSR | Mode::WUSR,
        0,
    )?;
    assert!(
        capture
            .remaining_outputs(&locations, &spec, BTreeMap::new(), &mut || Ok(()))
            .is_err()
    );
    Ok(())
}

fn generated_identity_spec() -> Result<ExecutionSpec> {
    use crate::{CompilerResultIdentity, OutputKind};
    Ok(ExecutionSpec {
        unkeyed_environment: std::collections::BTreeSet::new(),
        late_link: None,
        runtime_dependencies: crate::wire::RuntimeDependencies::Static,
        rust_argument_offset: None,
        source_driver: None,
        early_outputs: std::collections::BTreeSet::new(),
        compiler_result: Some(CompilerResultIdentity {
            semantic: ContentId::of(b"compiler"),
        }),
        working_inputs: std::collections::BTreeSet::new(),
        working_producer: None,
        scratch: std::collections::BTreeSet::new(),
        platform: ContentId::of(b"platform"),
        root: ExecutionRoot {
            id: crate::TreeId([0; 32]),
            recipe: TreeRecipe::union(metadata(0o755), [crate::TreeId([0; 32])]),
        },
        mounts: BTreeMap::new(),
        command: CommandSpec {
            address_space: crate::AddressSpaceLayout::Inherited,
            argv0: None,
            umask: 0o022,
            stdin: None,
            executable: BuildPath::new(b"/bin/tool".to_vec())?,
            arguments: Vec::new(),
            cwd: BuildPath::new(b"/".to_vec())?,
            environment: BTreeMap::new(),
        },
        outputs: BTreeMap::from([(
            "generated".into(),
            OutputSpec {
                path: BuildPath::new(b"/out".to_vec())?,
                required: true,
                kind: OutputKind::GeneratedTree,
            },
        )]),
    })
}

// Use real rustc output at the worker's capture boundary, without the
// expensive whole-toolchain sandbox fixture. The exact manifest and blob
// closure are then materialized by the normal downstream tree mechanism.
struct SplitLinkCaptureFixture {
    root: tempfile::TempDir,
    rustc: PathBuf,
    spec: ExecutionSpec,
}

impl SplitLinkCaptureFixture {
    fn new() -> Result<Self> {
        let root = tempfile::tempdir()?;
        fs::create_dir(root.path().join("out"))?;
        let compiler = Command::new("rustc")
            .args(["--print", "sysroot"])
            .output()?;
        ensure!(compiler.status.success(), "rustc sysroot lookup failed");
        let rustc = PathBuf::from(std::str::from_utf8(&compiler.stdout)?.trim()).join("bin/rustc");
        let mut spec = generated_identity_spec()?;
        spec.command.executable = BuildPath::new(b"/compiler/bin/rustc".to_vec())?;
        spec.rust_argument_offset = Some(0);
        spec.command.arguments = [
            crate::RUST_INCREMENTAL_ARGUMENT,
            "-Z",
            "no-link",
            "--crate-name=input",
            "--crate-type=bin",
            "--edition=2024",
            "--emit=link,dep-info",
            "--out-dir=out",
            "-Ccodegen-units=16",
            "input.rs",
        ]
        .map(|arg| arg.as_bytes().to_vec())
        .to_vec();
        Ok(Self { root, rustc, spec })
    }

    fn source(&self, value: u32) -> Result<()> {
        fs::write(
            self.root.path().join("input.rs"),
            format!(
                r#"
#![feature(link_cfg)]
#![allow(internal_features)]
#[link(name = "m", cfg(all(unix, not(target_os = "windows"))))]
unsafe extern "C" {{ fn cos(x: f64) -> f64; }}
pub fn value() -> u32 {{ {value} }}
pub fn other() -> u32 {{ 17 }}
fn main() {{
    assert_eq!(unsafe {{ cos(std::hint::black_box(0.0)) }}, 1.0);
    println!("{{}}", value());
}}
"#
            ),
        )?;
        Ok(())
    }

    fn codegen(&self, baseline: Option<GeneratedBaseline>) -> Result<CapturedExecution> {
        let stdout = tempfile::tempfile_in(self.root.path())?;
        let stderr = tempfile::tempfile_in(self.root.path())?;
        let status = Command::new(&self.rustc)
            .current_dir(self.root.path())
            .args(
                self.spec.command.arguments[1..]
                    .iter()
                    .map(|arg| OsStr::from_bytes(arg)),
            )
            .arg("-Cincremental=state")
            .stdout(Stdio::from(stdout.try_clone()?))
            .stderr(Stdio::from(stderr.try_clone()?))
            .status()?;
        let result = capture_process_result(
            ProcessResult {
                status,
                stdout,
                stderr,
            },
            &self.spec,
            &BTreeMap::from([(
                "generated".into(),
                OutputLocation {
                    directory: File::open(self.root.path().join("out"))?,
                    relative: PathBuf::new(),
                    baseline,
                    previous_file: None,
                },
            )]),
            Capture {
                files: BTreeMap::new(),
                staged: BTreeMap::new(),
                budget: None,
                remaining: 16 * 1024 * 1024,
                scratch: self.root.path().to_owned(),
            },
            None,
            &mut || Ok(()),
        )?;
        if !result.status().success() {
            let mut diagnostic = String::new();
            if let Some(stderr) = result.diagnostics().1 {
                result
                    .open_blob(stderr.id)?
                    .read_to_string(&mut diagnostic)?;
            }
            anyhow::bail!("rustc failed: {diagnostic}");
        }
        let manifest = result
            .successful_result()
            .context("missing generated result")?;
        self.spec.validate_result(manifest, None)?;
        let Artifact::GeneratedTree(tree) = &manifest.outputs["generated"] else {
            anyhow::bail!("missing generated tree");
        };
        for (path, entry) in &tree.entries {
            if let TreeEntry::File { blob, .. } = entry {
                assert_eq!(
                    blob.id,
                    ContentId::of(&fs::read(
                        self.root
                            .path()
                            .join("out")
                            .join(host_path(path.as_bytes()))
                    )?)
                );
            }
        }
        assert_eq!(
            result.files.keys().copied().collect::<BTreeSet<_>>(),
            manifest.blobs()?.into_keys().collect()
        );
        Ok(result)
    }

    fn clear_output(&self) -> Result<()> {
        fs::remove_dir_all(self.root.path().join("out"))?;
        fs::create_dir(self.root.path().join("out"))?;
        Ok(())
    }

    fn replay(&self, result: &CapturedExecution) -> Result<ContentId> {
        let manifest = result
            .successful_result()
            .context("missing generated result")?;
        let Artifact::GeneratedTree(tree) = &manifest.outputs["generated"] else {
            anyhow::bail!("missing generated tree");
        };
        let root = self.root.path();
        let staged = crate::materialize_tree(tree, root, &mut || Ok(()), |blob, path, _| {
            crate::copy_verified(result.open_blob(blob.id)?, blob, File::create(path)?)
        })?;
        fs::remove_dir_all(root.join("out"))?;
        staged.publish(&root.join("out"))?;
        let replay = Command::new(&self.rustc)
            .current_dir(root)
            .arg("-Zlink-only")
            .args(
                self.spec.command.arguments[3..self.spec.command.arguments.len() - 1]
                    .iter()
                    .map(|arg| OsStr::from_bytes(arg)),
            )
            .arg("out/input.rlink")
            .output()?;
        ensure!(
            replay.status.success(),
            "link replay failed: {}",
            String::from_utf8_lossy(&replay.stderr)
        );
        let exe = root.join("out/input");
        let run = Command::new(&exe).output()?;
        assert!(run.status.success());
        assert_eq!(run.stdout, b"43\n");
        let linked = ContentId::of(&fs::read(exe)?);
        self.clear_output()?;
        Ok(linked)
    }
}

#[test]
#[ignore = "requires nightly rustc and host linker"]
fn incremental_split_link_capture_replays_opaque_results() -> Result<()> {
    let fixture = SplitLinkCaptureFixture::new()?;
    fixture.source(42)?;
    let first = fixture.codegen(None)?;
    fixture.clear_output()?;
    fixture.source(43)?;
    let warm = fixture.codegen(None)?;
    let warm_link = fixture.replay(&warm)?;
    fs::remove_dir_all(fixture.root.path().join("state"))?;
    let cold = fixture.codegen(None)?;
    assert_ne!(first.successful_result(), warm.successful_result());
    assert_eq!(warm_link, fixture.replay(&cold)?);
    Ok(())
}

#[test]
#[ignore = "requires nightly rustc and host linker"]
fn incremental_split_link_capture_preserves_explicit_auxiliary_outputs() -> Result<()> {
    let mut fixture = SplitLinkCaptureFixture::new()?;
    for arg in &mut fixture.spec.command.arguments {
        match arg.as_slice() {
            b"--emit=link,dep-info" => *arg = b"--emit=link,dep-info,llvm-ir,asm,llvm-bc".to_vec(),
            b"-Ccodegen-units=16" => *arg = b"-Ccodegen-units=1".to_vec(),
            _ => {}
        }
    }
    fixture.source(42)?;
    fixture.codegen(None)?;
    fixture.clear_output()?;
    fixture.source(43)?;
    let warm = fixture.codegen(None)?;
    let manifest = warm
        .successful_result()
        .context("missing generated result")?;
    let Artifact::GeneratedTree(tree) = &manifest.outputs["generated"] else {
        anyhow::bail!("missing generated tree");
    };
    for name in ["input.bc", "input.ll", "input.s", "input.d"] {
        let TreeEntry::File { blob, .. } = &tree.entries[name.as_bytes()] else {
            anyhow::bail!("missing explicit emit {name}");
        };
        assert_eq!(
            blob.id,
            ContentId::of(&fs::read(fixture.root.path().join("out").join(name))?)
        );
    }
    let warm_link = fixture.replay(&warm)?;
    fs::remove_dir_all(fixture.root.path().join("state"))?;
    let cold = fixture.codegen(None)?;
    assert_eq!(warm_link, fixture.replay(&cold)?);
    Ok(())
}

#[test]
#[ignore = "requires nightly rustc and host linker"]
fn split_link_capture_preserves_colliding_immutable_input() -> Result<()> {
    let fixture = SplitLinkCaptureFixture::new()?;
    fixture.source(43)?;
    let reference = fixture.codegen(None)?;
    let path = crate::TreePath::new(b"unrelated.0000000.rcgu.o".to_vec())?;
    fixture.clear_output()?;
    let output = fixture.root.path().join("out");
    let file = output.join(host_path(path.as_bytes()));
    let bytes = b"immutable caller input at canonical compiler path";
    fs::write(&file, bytes)?;
    let directory = File::open(&output)?;
    let input = crate::source::capture_tree(&directory, &mut || Ok(()), |_, _, _, _| {
        Ok(BlobRef {
            id: ContentId::of(bytes),
            size: u64::try_from(bytes.len())?,
        })
    })?;
    let baseline =
        GeneratedBaseline::capture(&directory, Path::new(""), &input, &input, &mut || Ok(()))?;
    let captured = fixture.codegen(Some(baseline))?;
    let result = captured
        .successful_result()
        .context("missing generated result")?;
    let Artifact::GeneratedTree(actual) = &result.outputs["generated"] else {
        anyhow::bail!("missing generated tree");
    };
    assert!(!actual.entries.contains_key(&path));
    assert_eq!(fs::read(file)?, bytes);
    assert_eq!(fixture.replay(&captured)?, fixture.replay(&reference)?);
    Ok(())
}

#[test]
fn generated_output_content_identity_ignores_capture_timestamps_and_modes() -> Result<()> {
    use crate::OutputKind;
    use std::{
        os::unix::fs::{PermissionsExt, symlink},
        time::{Duration, UNIX_EPOCH},
    };
    let tmp = tempfile::tempdir()?;
    let dir = tmp.path().join("output");
    fs::create_dir(&dir)?;
    let nested = dir.join("nested");
    fs::create_dir(&nested)?;
    let object = nested.join("object.o");
    fs::write(&object, b"identical codegen bytes")?;
    fs::hard_link(&object, dir.join("alias.o"))?;
    symlink("nested/object.o", dir.join("link"))?;
    let mut spec = generated_identity_spec()?;
    let capture = |spec: &ExecutionSpec, mode, seconds| -> Result<ResultManifest> {
        fs::set_permissions(&object, fs::Permissions::from_mode(mode))?;
        let time = UNIX_EPOCH + Duration::from_secs(seconds);
        for path in [&dir, &nested, &object] {
            File::open(path)?.set_times(fs::FileTimes::new().set_modified(time))?;
        }
        let mut capture = Capture {
            files: BTreeMap::new(),
            staged: BTreeMap::new(),
            budget: None,
            remaining: 4096,
            scratch: tmp.path().to_owned(),
        };
        let locations = BTreeMap::from([(
            "generated".into(),
            OutputLocation {
                directory: File::open(&dir)?,
                relative: PathBuf::new(),
                baseline: None,
                previous_file: None,
            },
        )]);
        Ok(ResultManifest {
            exit_code: 0,
            outputs: capture.remaining_outputs(
                &locations,
                spec,
                BTreeMap::new(),
                &mut || Ok(()),
            )?,
            stdout: None,
            stderr: None,
        })
    };
    let first = capture(&spec, 0o600, 100)?;
    let second = capture(&spec, 0o664, 200)?;
    assert_eq!(first, second);
    assert_eq!(first.id()?, second.id()?);
    let Artifact::GeneratedTree(tree) = &second.outputs["generated"] else {
        anyhow::bail!("generated tree missing")
    };
    assert_eq!(tree.root, TreeMetadata::COMPILER_DIRECTORY);
    assert_eq!(tree.blobs()?.len(), 1);
    assert!(
        tree.entries
            .values()
            .any(|entry| matches!(entry, TreeEntry::Hardlink(_)))
    );
    assert_ne!(first.id()?, capture(&spec, 0o755, 300)?.id()?);
    fs::write(&object, b"changed codegen bytes")?;
    assert_ne!(first.id()?, capture(&spec, 0o644, 400)?.id()?);
    let request = spec.action_request()?;
    assert!(
        request
            .action_fingerprint()?
            .components
            .contains_key("output/generated-metadata")
    );
    assert!(
        request
            .fingerprint
            .components
            .contains_key("output/generated-metadata")
    );
    // Generic exact tree capture still preserves the declared metadata.
    spec.compiler_result = None;
    spec.outputs
        .get_mut("generated")
        .context("generated output")?
        .kind = OutputKind::Tree;
    assert_ne!(
        capture(&spec, 0o644, 500)?.id()?,
        capture(&spec, 0o644, 600)?.id()?
    );
    assert!(
        !spec
            .action_request()?
            .fingerprint
            .components
            .contains_key("output/generated-metadata")
    );
    Ok(())
}

#[tokio::test]
async fn captured_output_publication_reuses_original_inode() -> Result<()> {
    use crate::{ActionFingerprint, ActionMode, SpacePolicy};
    use std::io::Write as _;

    let dir = tempfile::tempdir()?;
    let store = NativeStore::open_managed(
        1,
        dir.path(),
        dir.path(),
        SpacePolicy {
            min_available_bytes: 100,
            target_available_bytes: 200,
            max_resident_bytes: Some(1024 * 1024),
            target_resident_bytes: Some(1024 * 1024),
            max_evictions_per_pass: 4,
            gc_batch: 16,
        },
    )?;
    let mut capture = Capture {
        files: BTreeMap::new(),
        staged: BTreeMap::new(),
        budget: Some(store.reserve_staging(4096)?),
        remaining: 4096,
        scratch: dir.path().to_path_buf(),
    };
    let bytes = b"one physical compiler output, used twice";
    let mut input = tempfile::tempfile_in(dir.path())?;
    input.write_all(bytes)?;
    let blob = capture.file(input.try_clone()?, &mut || Ok(()))?;
    assert_eq!(capture.file(input, &mut || Ok(()))?, blob);
    assert_eq!(capture.staged.len(), 1);
    let mut result = CapturedExecution {
        status: ExitStatus::from_raw(0),
        timings: ExecutionTimings::default(),
        manifest: ResultManifest {
            exit_code: 0,
            outputs: BTreeMap::from([("obj".into(), Artifact::File { blob, mode: None })]),
            stdout: None,
            stderr: None,
        },
        files: capture.files,
        staged: capture.staged,
        encoding: BlobEncoding::ZstdChunks,
        incremental: None,
        _early_leases: Vec::new(),
    };
    drop(capture.budget);
    assert_eq!(
        store.space_status()?.forecast_bytes,
        Some(store.staging_forecast(blob.size, NativeStore::physical_encoding())?)
    );
    assert_eq!(store.space_status()?.reserved_bytes, Some(0));
    let before = result.open_file(blob.id)?.metadata()?;
    let mut existing = store.reserve_upload(&result.manifest)?;
    assert_eq!(existing.missing(), &[blob]);
    let mut staged = result.seal_staged(existing.missing()).await?;
    assert_eq!(store.space_status()?.reserved_bytes, Some(0));
    store.admit_verified_group(&mut existing, &mut staged)?;
    let lease = store
        .publish_pinned_async(
            ActionFingerprint {
                schema: "capture-test".into(),
                components: BTreeMap::new(),
            },
            result.manifest.clone(),
            staged,
            ActionMode::Reuse,
            existing,
        )
        .await?;
    let after = lease.open_file(blob.id)?.metadata()?;
    assert_eq!((before.dev(), before.ino()), (after.dev(), after.ino()));
    let mut decoded = Vec::new();
    result.open_blob(blob.id)?.read_to_end(&mut decoded)?;
    assert_eq!(decoded, bytes);
    assert_eq!(store.space_status()?.reserved_bytes, Some(0));
    assert_eq!(fs::read_dir(dir.path().join("staging"))?.count(), 0);
    Ok(())
}

#[test]
#[ignore = "requires Linux Bubblewrap and ldd"]
fn resident_execution_isolates_concurrent_writable_state() -> Result<()> {
    for directory in [
        tempfile::tempdir()?,
        tempfile::tempdir_in(std::env::current_dir()?)?,
    ] {
        let store = NativeStore::open(&directory.path().join("store"))?;
        let id = shell_root(&store)?;
        let (spec, policy) = shell_output_fixture(
            directory.path(),
            id,
            ContentId::of(b"resident concurrency"),
            b"",
        )?;
        let inputs = acquire_execution_inputs(&spec, &store)?;
        assert!(admitted_inputs(&spec, &store, &[]).is_err());
        let barrier = std::sync::Barrier::new(8);
        std::thread::scope(|scope| -> Result<()> {
            let handles = (0..8).map(|index| {
                let (store, policy, inputs, barrier) = (&store, &policy, &inputs, &barrier);
                let mut spec = spec.clone();
                scope.spawn(move || -> Result<()> {
                    let script = format!("test ! -e /tmp/marker && test ! -e /out/nested/object || exit 9; printf '{index}' > /tmp/marker; printf '{index}' > /out/nested/object");
                    spec.command.arguments[1] = script.into_bytes();
                    barrier.wait();
                    let mut phases = Vec::new();
                    let captured = execute(&spec, store, policy, inputs, None, || Ok(()), ExecutionObserver { phase: |phase| phases.push(phase), early: None })?;
                    assert_eq!(phases, [ExecutionPhase::Preparation, ExecutionPhase::Process, ExecutionPhase::Capture]);
                    let result = captured.successful_result().context("isolated job failed")?;
                    let mut output = Vec::new();
                    captured.open_blob(result.outputs["object"].test_file_blob().id)?.read_to_end(&mut output)?;
                    assert_eq!(output, index.to_string().as_bytes());
                    Ok(())
                })
            }).collect::<Vec<_>>();
            for handle in handles {
                handle.join().expect("execution worker")?;
            }
            Ok(())
        })?;
    }
    Ok(())
}

#[test]
fn pidfd_wait_reaps_completed_and_cancelled_children() -> Result<()> {
    let stderr = tempfile::tempfile()?;
    let mut child = RunningChild(Command::new("/bin/sh").args(["-c", "exit 17"]).spawn()?);
    assert_eq!(
        child
            .wait(
                Instant::now() + Duration::from_secs(5),
                &stderr,
                None,
                &mut || Ok(())
            )?
            .code(),
        Some(17)
    );
    for timeout in [true, false] {
        let mut child = RunningChild(Command::new("/bin/sleep").arg("30").spawn()?);
        let pidfd = pidfd_open(Pid::from_child(&child.0), PidfdFlags::empty())?;
        let result = if timeout {
            child.wait(
                Instant::now() + Duration::from_millis(10),
                &stderr,
                None,
                &mut || Ok(()),
            )
        } else {
            child.wait(
                Instant::now() + Duration::from_secs(5),
                &stderr,
                None,
                &mut || anyhow::bail!("cancelled"),
            )
        };
        assert!(result.is_err());
        drop(child);
        let mut fds = [PollFd::new(&pidfd, PollFlags::IN)];
        assert_eq!(
            poll(&mut fds, Some(&Timespec::try_from(Duration::ZERO)?))?,
            1
        );
    }
    Ok(())
}

#[tokio::test]
async fn capture_without_resident_headroom_still_has_verified_delivery_bytes() -> Result<()> {
    use std::io::Write as _;
    let dir = crate::store::immediate_allocation_tempdir()?;
    let store = NativeStore::open_managed(
        1,
        &dir.path().join("store"),
        &dir.path().join("store"),
        crate::SpacePolicy {
            min_available_bytes: 1,
            target_available_bytes: 1,
            max_resident_bytes: Some(8),
            target_resident_bytes: Some(8),
            max_evictions_per_pass: 4,
            gc_batch: 16,
        },
    )?;
    let mut capture = Capture {
        files: BTreeMap::new(),
        staged: BTreeMap::new(),
        budget: Some(store.reserve_staging(0)?),
        remaining: 4096,
        scratch: dir.path().to_path_buf(),
    };
    let bytes = b"valid compiler result larger than local resident headroom";
    let mut file = tempfile::tempfile_in(dir.path())?;
    file.write_all(bytes)?;
    let blob = capture.file(file, &mut || Ok(()))?;
    assert_eq!(blob.id, ContentId::of(bytes));
    assert_eq!(blob.size, bytes.len() as u64);
    // Only the measured allocation after fsync decides whether retention fits.
    let staged = capture
        .staged
        .remove(&blob.id)
        .context("missing captured stage")?;
    let staged = staged.seal().await?;
    let mut existing = store.reserve_blobs(&BTreeMap::from([(blob.id, blob.size)]))?;
    assert!(
        matches!(store.admit_verified_group(&mut existing, &mut [staged]), Err(error) if error.is::<crate::StageSpaceTooLarge>())
    );
    assert_eq!(store.space_status()?.reserved_bytes, Some(0));
    assert_eq!(store.space_status()?.forecast_bytes, Some(0));
    let mut reader = crate::BlobReader::open(
        capture.files[&blob.id].try_clone()?,
        BlobEncoding::ZstdChunks,
    )?;
    let mut decoded = Vec::new();
    reader.read_to_end(&mut decoded)?;
    assert_eq!(decoded, bytes);
    Ok(())
}

fn publish_capture_blocker(store: &NativeStore) -> Result<crate::ResultLease> {
    use crate::{ActionFingerprint, ActionMode};
    let blocker = store.stage(&b"blocker"[..])?;
    let blocker_manifest = ResultManifest {
        exit_code: 0,
        outputs: BTreeMap::from([(
            "obj".into(),
            Artifact::File {
                blob: blocker.reference(),
                mode: None,
            },
        )]),
        stdout: None,
        stderr: None,
    };
    store.publish_pinned(
        &ActionFingerprint {
            schema: "blocker".into(),
            components: BTreeMap::new(),
        },
        &blocker_manifest,
        vec![blocker],
        ActionMode::Reuse,
    )
}

#[tokio::test]
async fn captured_group_retries_without_partial_resident_reservations() -> Result<()> {
    use crate::{ActionFingerprint, ActionMode, SpacePolicy};
    use std::io::Write as _;

    let dir = crate::store::immediate_allocation_tempdir()?;
    let probe_dir = tempfile::tempdir_in(dir.path())?;
    let probe = NativeStore::open(probe_dir.path())?;
    let footprint = probe.stage(&b"first"[..])?.allocated_bytes()
        + probe.stage(&b"second"[..])?.allocated_bytes();
    drop(probe);
    probe_dir.close()?;
    let root = dir.path().join("store");
    let store = NativeStore::open_managed(
        1,
        &root,
        &root,
        SpacePolicy {
            min_available_bytes: 1,
            target_available_bytes: 1,
            max_resident_bytes: Some(footprint),
            target_resident_bytes: Some(footprint),
            max_evictions_per_pass: 8,
            gc_batch: 8,
        },
    )?;
    let blocker_lease = publish_capture_blocker(&store)?;
    let mut capture = Capture {
        files: BTreeMap::new(),
        staged: BTreeMap::new(),
        budget: Some(store.reserve_staging(0)?),
        remaining: 4096,
        scratch: dir.path().to_path_buf(),
    };
    let mut outputs = BTreeMap::new();
    for (name, bytes) in [
        ("first", b"first".as_slice()),
        ("second", b"second".as_slice()),
    ] {
        let mut file = tempfile::tempfile_in(dir.path())?;
        file.write_all(bytes)?;
        outputs.insert(
            name.into(),
            Artifact::File {
                blob: capture.file(file, &mut || Ok(()))?,
                mode: None,
            },
        );
    }
    let manifest = ResultManifest {
        exit_code: 0,
        outputs,
        stdout: None,
        stderr: None,
    };
    let mut existing = store.reserve_upload(&manifest)?;
    let mut result = CapturedExecution {
        status: ExitStatus::from_raw(0),
        timings: ExecutionTimings::default(),
        manifest: manifest.clone(),
        files: capture.files,
        staged: capture.staged,
        encoding: BlobEncoding::ZstdChunks,
        incremental: None,
        _early_leases: Vec::new(),
    };
    drop(capture.budget);
    let mut staged = result.seal_staged(existing.missing()).await?;
    assert_eq!(store.space_status()?.staged_bytes, Some(footprint));
    assert!(
        matches!(store.admit_verified_group(&mut existing, &mut staged),
        Err(error) if error.is::<crate::StageSpaceExhausted>())
    );
    assert_eq!(store.space_status()?.reserved_bytes, Some(0));
    drop(blocker_lease);
    store.maintain_space()?;
    store.admit_verified_group(&mut existing, &mut staged)?;
    assert_eq!(store.space_status()?.reserved_bytes, Some(footprint));
    let lease = store
        .publish_pinned_async(
            ActionFingerprint {
                schema: "captured-group".into(),
                components: BTreeMap::new(),
            },
            manifest.clone(),
            staged,
            ActionMode::Reuse,
            existing,
        )
        .await?;
    assert_eq!(lease.manifest(), &manifest);
    assert_eq!(store.stats()?.allocated_bytes, footprint);
    assert_eq!(store.space_status()?.reserved_bytes, Some(0));
    assert_eq!(store.space_status()?.staged_bytes, Some(0));
    Ok(())
}

/// Stage-owned files are inputs to this task's identity, but unlike external
/// inputs may be consumed, replaced, or returned as surviving outputs.
#[test]
#[ignore = "requires Linux Bubblewrap and ldd"]
fn dependent_action_consumes_owned_inputs_and_preserves_immutable_inputs() -> Result<()> {
    use crate::{OutputKind, TreeLayer};
    let temp = tempfile::tempdir()?;
    let store = NativeStore::open(&temp.path().join("store"))?;
    let (immutable, base) =
        shell_with_immutable_file(&store, b"out/library", b"external", &["/bin/sh"])?;
    let (mut codegen, policy) = shell_output_fixture(
        temp.path(),
        base,
        ContentId::of(b"stage tasks"),
        b"printf object > /out/working; printf metadata > /out/metadata",
    )?;
    codegen.outputs = BTreeMap::from([(
        "generated".into(),
        OutputSpec {
            path: BuildPath::new(b"/out".to_vec())?,
            required: true,
            kind: OutputKind::GeneratedTree,
        },
    )]);
    let generated = execute_test(&codegen, &store, &policy, None, || Ok(()))?;
    let manifest = generated
        .successful_result()
        .context("codegen task failed")?;
    let Artifact::GeneratedTree(tree) = &manifest.outputs["generated"] else {
        anyhow::bail!("wrong codegen output");
    };
    let staged = tree
        .blobs()?
        .into_iter()
        .map(|(id, size)| {
            store.stage_expected(crate::BlobRef { id, size }, generated.open_blob(id)?)
        })
        .collect::<Result<Vec<_>>>()?;
    let stage = store.publish_tree(tree, staged)?;
    let mut recipe = codegen.root.recipe.clone();
    recipe.layers.push(TreeLayer {
        kind: crate::TreeLayerKind::Immutable,
        tree: stage,
        source: None,
        destination: Some(TreePath::new(b"out".to_vec())?),
    });
    let mut link = codegen;
    link.root =
        ExecutionRoot::resolve(recipe, &BTreeMap::from([(base, &immutable), (stage, tree)]))?;
    link.working_inputs.insert(TreePath::new(b"out".to_vec())?);
    link.command.arguments[1] = b"IFS= read -r a < /out/working || :; IFS= read -r b < /out/library || :; printf '%s-%s' \"$a\" \"$b\" > /out/working".to_vec();
    let mut no_ownership = link.clone();
    no_ownership.working_inputs.clear();
    assert_ne!(
        link.action_request()?.action_fingerprint()?.key()?,
        no_ownership.action_request()?.action_fingerprint()?.key()?
    );
    assert!(execute_test(&no_ownership, &store, &policy, None, || Ok(())).is_err());
    let result = execute_test(&link, &store, &policy, None, || Ok(()))?;
    let manifest = result
        .successful_result()
        .context("dependent task failed")?;
    let Artifact::GeneratedTree(tree) = &manifest.outputs["generated"] else {
        anyhow::bail!("wrong dependent result");
    };
    assert!(!tree.entries.contains_key(b"library".as_slice()));
    assert!(tree.entries.contains_key(b"metadata".as_slice()));
    let TreeEntry::File { blob, .. } = &tree.entries[b"working".as_slice()] else {
        anyhow::bail!("wrong file");
    };
    assert_eq!(blob.id, ContentId::of(b"object-external"));
    link.command.arguments[1] = b"printf invalid > /out/library".to_vec();
    assert!(execute_test(&link, &store, &policy, None, || Ok(())).is_err());
    Ok(())
}

/// A named file can be both an immutable input and a privately
/// replaced output. Never publish the original inode or a spurious
/// optional artifact merely because it was present before execution.
#[test]
#[ignore = "requires Linux Bubblewrap and ldd"]
fn file_replacement_preserves_read_before_write_and_optional_presence() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let store = NativeStore::open(&temp.path().join("store"))?;
    let (original, base) = shell_with_immutable_file(
        &store,
        b"out/source",
        b"original",
        &["/bin/sh", "/bin/rm", "/bin/mkdir"],
    )?;
    for kind in [OutputKind::GeneratedFiles, OutputKind::GeneratedTree] {
        verify_named_replacement(temp.path(), &store, &original, base, kind)?;
    }
    Ok(())
}

fn verify_named_replacement(
    parent: &Path,
    store: &NativeStore,
    original: &TreeManifest,
    base: crate::TreeId,
    kind: OutputKind,
) -> Result<()> {
    let (mut spec, policy) = shell_output_fixture(
        parent, base, ContentId::of(b"replacement"),
        br#"IFS= read -r old < /out/source || :; printf '%s replaced' "$old" > /out/source; printf object > /out/nested/object; printf extra > /out/pass.001"#,
    )?;
    spec.outputs.insert(
        "replacement".into(),
        OutputSpec {
            path: BuildPath::new(b"/out/source".to_vec())?,
            required: false,
            kind: OutputKind::File,
        },
    );
    spec.outputs.insert(
        "generated".into(),
        OutputSpec {
            path: BuildPath::new(b"/out".to_vec())?,
            required: true,
            kind,
        },
    );
    let result = execute_test(&spec, store, &policy, None, || Ok(()))?;
    let manifest = result.successful_result().context("replacement failed")?;
    spec.action_request()?.validate_result(manifest)?;
    spec.validate_result(manifest, None)?;
    let blob = manifest.outputs["replacement"].test_file_blob();
    assert_eq!(blob.id, ContentId::of(b"original replaced"));
    let tree = match &manifest.outputs["generated"] {
        Artifact::GeneratedFiles(tree) if kind == OutputKind::GeneratedFiles => tree,
        Artifact::GeneratedTree(tree) if kind == OutputKind::GeneratedTree => tree,
        _ => anyhow::bail!("wrong generated output kind"),
    };
    assert!(tree.entries.contains_key(b"pass.001".as_slice()));
    assert!(!tree.entries.contains_key(b"source".as_slice()));
    assert!(!tree.entries.contains_key(b"nested/object".as_slice()));
    assert_eq!(
        store
            .lookup_tree(base)?
            .context("missing input tree")?
            .manifest(),
        original
    );

    // An optional file that is not touched remains an input only, even
    // under the independently generated file-set directory.
    spec.command.arguments[1] = b"printf object > /out/nested/object".to_vec();
    let result = execute_test(&spec, store, &policy, None, || Ok(()))?;
    let manifest = result
        .successful_result()
        .context("optional output action failed")?;
    spec.action_request()?.validate_result(manifest)?;
    spec.validate_result(manifest, None)?;
    assert!(!manifest.outputs.contains_key("replacement"));
    let tree = match &manifest.outputs["generated"] {
        Artifact::GeneratedFiles(tree) if kind == OutputKind::GeneratedFiles => tree,
        Artifact::GeneratedTree(tree) if kind == OutputKind::GeneratedTree => tree,
        _ => anyhow::bail!("wrong generated output kind"),
    };
    assert!(tree.entries.is_empty());

    // A promised file may legitimately retain its original contents.
    spec.outputs
        .get_mut("replacement")
        .context("replacement")?
        .required = true;
    let result = execute_test(&spec, store, &policy, None, || Ok(()))?;
    let manifest = result
        .successful_result()
        .context("unchanged required output failed")?;
    assert_eq!(
        manifest.outputs["replacement"].test_file_blob().id,
        ContentId::of(b"original")
    );

    // An absent artifact leaves the caller's path alone: deletion is not
    // that contract, and append deltas must never include original bytes.
    let replacement = spec.outputs.get_mut("replacement").context("replacement")?;
    replacement.required = false;
    spec.command.arguments[1] = b"printf object > /out/nested/object; : > /out/source".to_vec();
    let result = execute_test(&spec, store, &policy, None, || Ok(()))?;
    let manifest = result
        .successful_result()
        .context("empty replacement failed")?;
    assert_eq!(
        manifest.outputs["replacement"].test_file_blob().id,
        ContentId::of(b"")
    );
    spec.command.arguments[1] = b"printf object > /out/nested/object; /bin/rm /out/source".to_vec();
    assert!(execute_test(&spec, store, &policy, None, || Ok(())).is_err());
    verify_late_named_child(&mut spec, store, &policy)?;

    spec.command.arguments[1] = b"printf object > /out/nested/object; : > /out/source".to_vec();
    spec.outputs
        .get_mut("replacement")
        .context("replacement")?
        .kind = OutputKind::AppendFile;
    assert!(execute_test(&spec, store, &policy, None, || Ok(())).is_err());
    Ok(())
}

fn verify_late_named_child(
    spec: &mut ExecutionSpec,
    store: &NativeStore,
    policy: &ExecutionPolicy,
) -> Result<()> {
    spec.outputs.insert(
        "late-child".into(),
        OutputSpec {
            path: BuildPath::new(b"/out/created/sidecar".to_vec())?,
            required: true,
            kind: OutputKind::File,
        },
    );
    spec.command.arguments[1] =
        b"printf object > /out/nested/object; /bin/mkdir /out/created; printf sidecar > /out/created/sidecar".to_vec();
    let result = execute_test(spec, store, policy, None, || Ok(()))?;
    let manifest = result
        .successful_result()
        .context("generated parent action failed")?;
    spec.validate_result(manifest, None)?;
    assert_eq!(
        manifest.outputs["late-child"].test_file_blob().id,
        ContentId::of(b"sidecar")
    );
    spec.outputs.remove("late-child");

    Ok(())
}

/// Dynamic compiler dumps share a writable directory with source files and
/// independently named output files. The latter must not be captured twice.
#[test]
#[ignore = "requires Linux Bubblewrap and ldd"]
fn generated_files_capture_only_additions_and_preserve_required_files() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let store = NativeStore::open(&temp.path().join("store"))?;
    let (_, base) =
        shell_with_immutable_file(&store, b"out/source", b"immutable source", &["/bin/sh"])?;
    let (mut spec, policy) = shell_output_fixture(temp.path(), base,
        ContentId::of(b"generated files"),
        b"printf object > /out/nested/object; printf dump > /out/pass.001; printf sidecar > /out/aux.txt")?;
    spec.outputs.insert(
        "dump".into(),
        OutputSpec {
            path: BuildPath::new(b"/out".to_vec())?,
            required: true,
            kind: OutputKind::GeneratedFiles,
        },
    );
    spec.outputs.insert(
        "aux".into(),
        OutputSpec {
            path: BuildPath::new(b"/out/aux.txt".to_vec())?,
            required: true,
            kind: OutputKind::File,
        },
    );
    spec.outputs.insert(
        "absent".into(),
        OutputSpec {
            path: BuildPath::new(b"/out/optional".to_vec())?,
            required: false,
            kind: OutputKind::File,
        },
    );
    let result = execute_test(&spec, &store, &policy, None, || Ok(()))?;
    let manifest = result
        .successful_result()
        .context("generated file action failed")?;
    spec.action_request()?.validate_result(manifest)?;
    assert!(!manifest.outputs.contains_key("absent"));
    let Artifact::GeneratedFiles(tree) = &manifest.outputs["dump"] else {
        anyhow::bail!("wrong generated output kind");
    };
    assert_eq!(tree.entries.len(), 1);
    let TreeEntry::File { blob, .. } = &tree.entries[b"pass.001".as_slice()] else {
        anyhow::bail!("missing dump file");
    };
    assert_eq!(blob.id, ContentId::of(b"dump"));
    assert_eq!(
        manifest.outputs["object"].test_file_blob().id,
        ContentId::of(b"object")
    );
    assert_eq!(
        manifest.outputs["aux"].test_file_blob().id,
        ContentId::of(b"sidecar")
    );
    spec.command.arguments[1] = b"printf object > /out/nested/object; printf sidecar > /out/aux.txt; printf changed > /out/source".to_vec();
    assert!(execute_test(&spec, &store, &policy, None, || Ok(())).is_err());
    Ok(())
}

#[test]
fn cancellation_during_capture_discards_partial_cas_and_scratch_frames() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let store_dir = directory.path().join("store");
    let store = NativeStore::open_managed(
        1,
        &store_dir,
        &store_dir,
        crate::SpacePolicy {
            min_available_bytes: 1,
            target_available_bytes: 1,
            max_resident_bytes: None,
            target_resident_bytes: None,
            max_evictions_per_pass: 4,
            gc_batch: 16,
        },
    )?;
    let size = 4 * 1024 * 1024;
    for managed in [true, false] {
        let mut capture = Capture {
            files: BTreeMap::new(),
            staged: BTreeMap::new(),
            budget: managed.then(|| store.reserve_staging(0)).transpose()?,
            remaining: size,
            scratch: directory.path().to_owned(),
        };
        let input = tempfile::tempfile_in(directory.path())?;
        input.set_len(size)?;
        let mut observer = input.try_clone()?;
        let mut calls = 0;
        let error = capture
            .file(input, &mut || {
                calls += 1;
                ensure!(calls < 5, "cancelled during output compression");
                Ok(())
            })
            .expect_err("capture must not return a partial result");
        assert!(format!("{error:#}").contains("cancelled during output compression"));
        let consumed = observer.stream_position()?;
        assert!(consumed > 0 && consumed < size);
        assert!(capture.files.is_empty() && capture.staged.is_empty());
        drop(capture);
        assert_eq!(fs::read_dir(store_dir.join("staging"))?.count(), 0);
        let space = store.space_status()?;
        assert_eq!(space.reserved_bytes, Some(0));
        assert_eq!(space.forecast_bytes, Some(0));
    }
    Ok(())
}

#[test]
fn expired_execution_deadline_rejects_capture_before_any_result() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let store = NativeStore::open(&directory.path().join("store"))?;
    let mut control = ExecutionControl {
        store: &store,
        deadline: Instant::now(),
        last_space: None,
        progress: &mut || Ok(()),
    };
    let mut capture = Capture {
        files: BTreeMap::new(),
        staged: BTreeMap::new(),
        budget: None,
        remaining: 100,
        scratch: directory.path().to_owned(),
    };
    let file = tempfile::tempfile_in(directory.path())?;
    file.set_len(10)?;
    let error = capture
        .file(file, &mut || control.check())
        .expect_err("expired capture");
    assert!(error.to_string().contains("native execution timed out"));
    assert!(capture.files.is_empty());
    Ok(())
}

#[tokio::test]
#[ignore = "requires Linux Bubblewrap and ldd"]
async fn incremental_execution_restores_private_sessions_and_supersedes_previous() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let store = NativeStore::open(&temp.path().join("store"))?;
    let compiler = br#"#!/bin/sh
set -eu
state=${1#-Cincremental=}
IFS= read -r source < /src/source
if test -f "$state/previous"; then
    IFS= read -r previous < "$state/previous"
    printf '%s' "$previous"
fi
printf '%s' "$source" > /out/nested/object
printf '%s\n' "$source" > "$state/previous"
"#;
    let (mut manifest, _) =
        shell_with_immutable_file(&store, b"bin/rustc", compiler, &["/bin/sh"])?;
    let path = TreePath::new(b"bin/rustc".to_vec())?;
    let Some(TreeEntry::File {
        metadata: executable,
        ..
    }) = manifest.entries.get_mut(&path)
    else {
        anyhow::bail!("missing compiler");
    };
    *executable = metadata(0o755);
    let base = store.publish_tree(&manifest, vec![])?;
    let source = temp.path().join("source");
    fs::create_dir(&source)?;
    let (mut spec, policy) =
        shell_output_fixture(temp.path(), base, ContentId::of(b"incremental"), b"")?;
    spec.command.executable = BuildPath::new(b"/bin/rustc".to_vec())?;
    spec.command.arguments = vec![crate::RUST_INCREMENTAL_ARGUMENT.as_bytes().to_vec()];
    let source_mount = BuildPath::new(b"/src".to_vec())?;
    let mut run = |value: &str| -> Result<CapturedExecution> {
        fs::write(source.join("source"), format!("{value}\n"))?;
        let source_tree = store.capture_tree(&source)?;
        spec.mounts.insert(source_mount.clone(), source_tree.id());
        let result = execute_test(&spec, &store, &policy, None, || Ok(()))?;
        let manifest = result.successful_result().context("compiler failed")?;
        assert_eq!(
            manifest.outputs["object"].test_file_blob().id,
            ContentId::of(value.as_bytes())
        );
        Ok(result)
    };
    let mut a = run("a")?;
    assert!(!a.incremental_seed_used());
    assert!(a.diagnostics().0.is_none());
    a.retain_incremental(&store, Duration::from_secs(20), Vec::new())
        .await?
        .context("missing retained incremental successor")?;
    let mut b = run("b")?;
    let mut c = run("c")?;
    for result in [&b, &c] {
        assert!(result.incremental_seed_used());
        assert_eq!(
            result
                .diagnostics()
                .0
                .context("missing previous session")?
                .id,
            ContentId::of(b"a")
        );
    }
    b.retain_incremental(&store, Duration::from_secs(20), Vec::new())
        .await?
        .context("missing retained incremental successor")?;
    c.retain_incremental(&store, Duration::from_secs(20), Vec::new())
        .await?
        .context("missing retained incremental successor")?;
    let again = run("a")?;
    assert!(again.incremental_seed_used());
    assert_eq!(
        again.diagnostics().0.context("missing latest session")?.id,
        ContentId::of(b"c")
    );
    Ok(())
}

/// Supply the actual compiler, loader closure and standard-library inputs to
/// the same native sandbox used for worker compilation. No Cargo compilation
/// or compiler invocation outside that sandbox is needed for the test.
fn incremental_rustc_root(store: &NativeStore, driver: &str) -> Result<TreeId> {
    let query = |arg: &str| -> Result<PathBuf> {
        let output = Command::new("rustc").args(["--print", arg]).output()?;
        ensure!(output.status.success(), "rustc query failed");
        Ok(PathBuf::from(std::str::from_utf8(&output.stdout)?.trim()))
    };
    let sysroot = query("sysroot")?;
    let libdir = query("target-libdir")?;
    let rustc = sysroot.join("bin").join(driver);
    let shell = shell_root(store)?;
    let mut manifest = store
        .lookup_tree(shell)?
        .context("missing base")?
        .manifest()
        .clone();
    let mut files = BTreeMap::from([(PathBuf::from("compiler/bin").join(driver), rustc.clone())]);
    let dependencies = Command::new("ldd").arg(&rustc).output()?;
    ensure!(
        dependencies.status.success(),
        "cannot determine rustc dependencies"
    );
    for line in std::str::from_utf8(&dependencies.stdout)?.lines() {
        if let Some(path) = line.split_whitespace().find(|part| part.starts_with('/')) {
            let path = PathBuf::from(path);
            let target = if path.starts_with(&sysroot) {
                let canonical = path.canonicalize()?;
                PathBuf::from("compiler").join(canonical.strip_prefix(&sysroot)?)
            } else {
                path.strip_prefix("/")?.to_path_buf()
            };
            files.insert(target, path);
        }
    }
    for entry in fs::read_dir(sysroot.join("lib"))? {
        let path = entry?.path();
        if path.is_file()
            && path
                .file_name()
                .and_then(OsStr::to_str)
                .is_some_and(|name| {
                    name.starts_with("libLLVM") || name.starts_with("librustc_driver-")
                })
        {
            files.insert(
                PathBuf::from("compiler/lib")
                    .join(path.file_name().context("missing library basename")?),
                path,
            );
        }
    }
    for entry in fs::read_dir(&libdir)? {
        let path = entry?.path();
        if path
            .file_name()
            .and_then(OsStr::to_str)
            .is_some_and(|name| {
                name.starts_with("libcore-") || name.starts_with("libcompiler_builtins-")
            })
        {
            files.insert(
                PathBuf::from("compiler").join(path.strip_prefix(&sysroot)?),
                path,
            );
        }
    }
    let mut staged = BTreeMap::new();
    for (target, source) in files {
        let path = target.as_os_str().as_bytes();
        add_parents(&mut manifest.entries, path)?;
        let blob = store.stage(File::open(source)?)?;
        let reference = blob.reference();
        staged.entry(reference.id).or_insert(blob);
        manifest.entries.insert(
            TreePath::new(path.to_vec())?,
            TreeEntry::File {
                blob: reference,
                metadata: metadata(0o755),
            },
        );
    }
    store.publish_tree(&manifest, staged.into_values().collect())
}

fn inspect_incremental_archive(result: &CapturedExecution) -> Result<()> {
    use object::{Object, ObjectSection, read::archive::ArchiveFile};
    let blob = result
        .successful_result()
        .context("missing archive")?
        .outputs["object"]
        .test_file_blob();
    let mut bytes = Vec::new();
    result.open_blob(blob.id)?.read_to_end(&mut bytes)?;
    let archive = ArchiveFile::parse(bytes.as_slice())?;
    for member in archive.members() {
        let member = member?;
        let data = member.data(bytes.as_slice())?;
        eprintln!(
            "member {:?}: {} {}",
            String::from_utf8_lossy(member.name()),
            data.len(),
            blake3::hash(data).to_hex()
        );
        if let Ok(elf) = object::File::parse(data) {
            for section in elf.sections() {
                let data = section.data()?;
                eprintln!(
                    "  section {:?}: {} {}",
                    section.name(),
                    data.len(),
                    blake3::hash(data).to_hex()
                );
                if section.name().is_ok_and(|name| name == ".rmeta-link") {
                    eprintln!("  rmeta-link bytes: {:?}", String::from_utf8_lossy(data));
                }
            }
        }
    }
    Ok(())
}

fn incremental_rustc_fixture(
    temp: &Path,
    store: &NativeStore,
    driver: &str,
    extra: &[&str],
) -> Result<(ExecutionSpec, ExecutionPolicy)> {
    let base = incremental_rustc_root(store, driver)?;
    let (mut spec, mut policy) =
        shell_output_fixture(temp, base, ContentId::of(b"rustc incremental"), b"")?;
    policy.timeout = Duration::from_secs(120);
    policy.max_result_bytes = 16 * 1024 * 1024;
    spec.command.executable = BuildPath::new(format!("/compiler/bin/{driver}").into_bytes())?;
    spec.command.cwd = BuildPath::new(b"/out/nested".to_vec())?;
    // The relocated fixture has no host loader cache.
    spec.command
        .environment
        .insert(b"LD_LIBRARY_PATH".to_vec(), b"/compiler/lib".to_vec());
    spec.command.arguments = [
        crate::RUST_INCREMENTAL_ARGUMENT,
        "--sysroot=/compiler",
        "--crate-type=rlib",
        "--edition=2024",
        "-Zincremental-verify-ich",
        "/src/source.rs",
    ]
    .into_iter()
    .chain(extra.iter().copied())
    .map(|arg| arg.as_bytes().to_vec())
    .collect();
    Ok((spec, policy))
}

fn execute_rustc_test(
    spec: &ExecutionSpec,
    store: &NativeStore,
    policy: &ExecutionPolicy,
) -> Result<CapturedExecution> {
    let mut early_artifacts = BTreeMap::new();
    let mut observe = |early: EarlyArtifact| -> Result<()> {
        assert!(early_artifacts.insert(early.name, early.artifact).is_none());
        Ok(())
    };
    let inputs = acquire_execution_inputs(spec, store)?;
    let result = execute(
        spec,
        store,
        policy,
        &inputs,
        None,
        || Ok(()),
        ExecutionObserver {
            phase: |_| {},
            early: (!spec.early_outputs.is_empty()).then_some(EarlyArtifactObserver {
                outputs: &spec.early_outputs,
                ready: &mut observe,
            }),
        },
    )?;
    if result.successful_result().is_none() {
        let mut diagnostic = String::new();
        if let Some(stderr) = result.diagnostics().1 {
            result
                .open_blob(stderr.id)?
                .read_to_string(&mut diagnostic)?;
        }
        anyhow::bail!("rustc failed: {diagnostic}");
    }
    let completed = result
        .successful_result()
        .context("missing successful result")?;
    for name in &spec.early_outputs {
        assert_eq!(
            early_artifacts.get(name),
            completed.outputs.get(name),
            "metadata must have been published early and remain identical at completion"
        );
        assert!(
            early_artifacts.contains_key(name),
            "missing early metadata delivery"
        );
    }
    Ok(result)
}

fn link_incremental_archive_consumer(
    result: &CapturedExecution,
    spec: &mut ExecutionSpec,
    store: &NativeStore,
    policy: &ExecutionPolicy,
    source: &Path,
) -> Result<()> {
    use object::{Object, ObjectSymbol, read::archive::ArchiveFile};
    let blob = result
        .successful_result()
        .context("missing archive")?
        .outputs["object"]
        .test_file_blob();
    std::io::copy(
        &mut result.open_blob(blob.id)?,
        &mut File::create(source.join("libincremental_probe.rlib"))?,
    )?;
    fs::write(
        source.join("source.rs"),
        r#"#![no_std]
#[panic_handler]
fn panic(_: &core::panic::PanicInfo<'_>) -> ! { loop {} }
#[unsafe(no_mangle)]
pub extern "C" fn invoke() -> u32 { incremental_probe::value() }
"#,
    )?;
    spec.mounts.insert(
        BuildPath::new(b"/src".to_vec())?,
        store.capture_tree(source)?.id(),
    );
    spec.early_outputs.clear();
    spec.outputs.remove("metadata");
    spec.command.arguments = [
        "--sysroot=/compiler",
        "--crate-name=incremental_consumer",
        "--crate-type=staticlib",
        "--edition=2024",
        "-Cpanic=abort",
        "-Clto=fat",
        "--extern=incremental_probe=/src/libincremental_probe.rlib",
        "--emit=link=/out/nested/object",
        "/src/source.rs",
    ]
    .map(|arg| arg.as_bytes().to_vec())
    .to_vec();
    let linked = execute_rustc_test(spec, store, policy)?;
    let artifact = linked
        .successful_result()
        .context("missing linked archive")?
        .outputs["object"]
        .test_file_blob();
    let mut bytes = Vec::new();
    linked.open_blob(artifact.id)?.read_to_end(&mut bytes)?;
    let archive = ArchiveFile::parse(bytes.as_slice())?;
    let mut exported = false;
    for member in archive.members() {
        if let Ok(file) = object::File::parse(member?.data(bytes.as_slice())?) {
            exported |= file
                .symbols()
                .any(|symbol| symbol.is_definition() && symbol.name().ok() == Some("invoke"));
        }
    }
    assert!(
        exported,
        "LTO consumer did not produce its exported function"
    );
    Ok(())
}

#[tokio::test]
#[ignore = "requires nightly Rust, Linux Bubblewrap and ldd"]
async fn incremental_rustc_warm_result_matches_cold_result() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let store = NativeStore::open(&temp.path().join("store"))?;
    let source = temp.path().join("source");
    fs::create_dir(&source)?;
    let (mut spec, mut policy) = incremental_rustc_fixture(
        temp.path(),
        &store,
        "rustc",
        &[
            "--crate-name=incremental_probe",
            "-Ccodegen-units=16",
            "--emit=link=/out/nested/object,metadata=/out/nested/metadata.rmeta",
            "--error-format=json",
            "--json=artifacts",
        ],
    )?;
    spec.rust_argument_offset = Some(0);
    spec.outputs.insert(
        "metadata".into(),
        OutputSpec {
            path: BuildPath::new(b"/out/nested/metadata.rmeta".to_vec())?,
            required: true,
            kind: OutputKind::File,
        },
    );
    spec.early_outputs.insert("metadata".into());
    spec.command
        .arguments
        .extend((0..4096).map(|i| format!("--cfg=fixture_flag_{i}").into_bytes()));
    let source_mount = BuildPath::new(b"/src".to_vec())?;
    let mut run = |value: u32| -> Result<CapturedExecution> {
        fs::write(
            source.join("source.rs"),
            format!(
                "#![no_std]\npub fn value() -> u32 {{ {value} }}\npub fn unchanged() -> u32 {{ 17 }}\n"
            ),
        )?;
        let source_tree = store.capture_tree(&source)?;
        spec.mounts.insert(source_mount.clone(), source_tree.id());
        execute_rustc_test(&spec, &store, &policy)
    };
    let cold = run(43)?;
    assert!(!cold.incremental_seed_used());
    let cold_again = run(43)?;
    assert!(!cold_again.incremental_seed_used());
    let mut first = run(42)?;
    assert!(!first.incremental_seed_used());
    first
        .retain_incremental(&store, Duration::from_secs(60), Vec::new())
        .await?
        .context("missing retained incremental successor")?;
    let warm = run(43)?;
    assert!(warm.incremental_seed_used());
    if warm.successful_result() != cold.successful_result() {
        eprintln!("cold archive:");
        inspect_incremental_archive(&cold)?;
        eprintln!("second cold archive:");
        inspect_incremental_archive(&cold_again)?;
        eprintln!("warm archive:");
        inspect_incremental_archive(&warm)?;
    }
    assert_eq!(warm.successful_result(), cold.successful_result());
    assert_eq!(cold_again.successful_result(), cold.successful_result());
    assert_ne!(warm.successful_result(), first.successful_result());
    policy.max_result_bytes = 128 * 1024 * 1024;
    link_incremental_archive_consumer(&warm, &mut spec, &store, &policy, &source)?;
    Ok(())
}

// The compiler's own codegen-unit decisions establish actual work-product
// reuse, rather than merely showing that a seed was mounted. The diagnostic
// flags are qualification-only; they never alter a production command.
#[tokio::test]
#[ignore = "requires nightly Rust, Linux Bubblewrap and ldd"]
async fn incremental_rustc_reuses_unchanged_codegen_units_after_edit() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let store = NativeStore::open(&temp.path().join("store"))?;
    let source = temp.path().join("source");
    fs::create_dir(&source)?;
    fs::write(
        source.join("source.rs"),
        b"#![no_std]\npub mod changed;\npub mod stable;\n",
    )?;
    fs::write(
        source.join("stable.rs"),
        b"#[inline(never)] pub fn stable() -> u32 { 17 }\n",
    )?;
    let (mut spec, policy) = incremental_rustc_fixture(
        temp.path(),
        &store,
        "rustc",
        &[
            "--crate-name=provenance_cgu",
            "-Ccodegen-units=16",
            "-Clto=off",
            "-Zquery-dep-graph",
            "-Zprint-mono-items",
            "--emit=link=/out/nested/object",
        ],
    )?;
    let mount = BuildPath::new(b"/src".to_vec())?;
    let mut run = |value: u32| -> Result<CapturedExecution> {
        fs::write(
            source.join("changed.rs"),
            format!("#[inline(never)] pub fn changed() -> u32 {{ {value} }}\n"),
        )?;
        spec.mounts
            .insert(mount.clone(), store.capture_tree(&source)?.id());
        execute_rustc_test(&spec, &store, &policy)
    };
    let cold = run(43)?;
    let mut first = run(42)?;
    assert!(!first.incremental_seed_used());
    first
        .retain_incremental(&store, Duration::from_secs(60), Vec::new())
        .await?
        .context("missing retained compiler session")?;
    let warm = run(43)?;
    assert!(warm.incremental_seed_used());
    let mut decisions = String::new();
    warm.open_blob(
        warm.diagnostics()
            .0
            .context("missing codegen decisions")?
            .id,
    )?
    .read_to_string(&mut decisions)?;
    let reuse = decisions
        .lines()
        .filter_map(|line| line.strip_prefix("CGU_REUSE "))
        .collect::<Vec<_>>();
    ensure!(
        reuse.iter().any(|entry| entry.ends_with(" PostLto")),
        "no actual reused CGU: {decisions}"
    );
    ensure!(
        reuse.iter().any(|entry| entry.ends_with(" No")),
        "no changed CGU recompiled: {decisions}"
    );
    assert_eq!(
        warm.successful_result()
            .context("warm compilation")?
            .outputs,
        cold.successful_result()
            .context("cold compilation")?
            .outputs
    );
    assert_ne!(
        warm.successful_result()
            .context("warm compilation")?
            .outputs,
        first
            .successful_result()
            .context("original compilation")?
            .outputs
    );
    eprintln!("actual codegen decisions: {reuse:?}");
    Ok(())
}

#[tokio::test]
#[ignore = "requires nightly Rust, Linux Bubblewrap and ldd"]
async fn incremental_rustc_loads_previous_version_across_source_trees() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let store = NativeStore::open(&temp.path().join("store"))?;
    let (mut spec, policy) = incremental_rustc_fixture(
        temp.path(),
        &store,
        "rustc",
        &[
            "--crate-name=incremental_version",
            "-Cmetadata=stable_version_identity",
            "--emit=metadata=/out/nested/object",
        ],
    )?;
    let source_mount = BuildPath::new(b"/src".to_vec())?;
    let mut run = |checkout: &str, version: &str, loaded: bool| -> Result<CapturedExecution> {
        let source = temp.path().join(checkout);
        fs::create_dir_all(&source)?;
        fs::write(
            source.join("source.rs"),
            "#![no_std]\npub const VERSION: &str = env!(\"CARGO_PKG_VERSION\");\n",
        )?;
        let source_tree = store.capture_tree(&source)?;
        spec.mounts.insert(source_mount.clone(), source_tree.id());
        let mut invocation = spec.clone();
        invocation
            .command
            .environment
            .insert(b"CARGO_PKG_VERSION".to_vec(), version.as_bytes().to_vec());
        invocation.command.arguments.push(if loaded {
            b"-Zassert-incr-state=loaded".to_vec()
        } else {
            b"-Zassert-incr-state=not-loaded".to_vec()
        });
        execute_rustc_test(&invocation, &store, &policy)
    };
    let cold = run("second", "1.1.0", false)?;
    let mut first = run("first", "1.0.0", false)?;
    first
        .retain_incremental(&store, Duration::from_secs(60), Vec::new())
        .await?
        .context("missing retained incremental successor")?;
    let warm = run("second", "1.1.0", true)?;
    assert!(warm.incremental_seed_used());
    assert_eq!(warm.successful_result(), cold.successful_result());
    assert_ne!(warm.successful_result(), first.successful_result());
    Ok(())
}

#[tokio::test]
#[ignore = "requires nightly Clippy, Linux Bubblewrap and ldd"]
async fn incremental_clippy_replays_only_current_diagnostics() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let store = NativeStore::open(&temp.path().join("store"))?;
    let (mut spec, policy) = incremental_rustc_fixture(
        temp.path(),
        &store,
        "clippy-driver",
        &[
            "--crate-name=lint_probe",
            "-Wclippy::needless_return",
            "--emit=metadata=/out/nested/object",
        ],
    )?;
    let source = temp.path().join("source");
    fs::create_dir(&source)?;
    let source_mount = BuildPath::new(b"/src".to_vec())?;
    let mut run = |body: &str, loaded: bool| -> Result<CapturedExecution> {
        fs::write(
            source.join("source.rs"),
            format!(
                "#![no_std]\npub fn value() -> u32 {{ {body} }}\npub fn unchanged() -> u32 {{ return 17; }}\n"
            ),
        )?;
        spec.mounts
            .insert(source_mount.clone(), store.capture_tree(&source)?.id());
        let mut invocation = spec.clone();
        invocation.command.arguments.push(if loaded {
            b"-Zassert-incr-state=loaded".to_vec()
        } else {
            b"-Zassert-incr-state=not-loaded".to_vec()
        });
        execute_rustc_test(&invocation, &store, &policy)
    };
    let cold = run("43", false)?;
    let mut first = run("return 42;", false)?;
    first
        .retain_incremental(&store, Duration::from_secs(60), Vec::new())
        .await?
        .context("missing retained Clippy successor")?;
    let warm = run("43", true)?;
    assert!(warm.incremental_seed_used());
    assert_eq!(warm.successful_result(), cold.successful_result());
    let mut diagnostics = String::new();
    warm.open_blob(warm.diagnostics().1.context("missing lint diagnostics")?.id)?
        .read_to_string(&mut diagnostics)?;
    assert!(
        diagnostics.contains("clippy::needless-return"),
        "{diagnostics}"
    );
    assert!(diagnostics.contains("return 17"));
    assert!(!diagnostics.contains("return 42"));
    assert_ne!(warm.diagnostics(), first.diagnostics());
    Ok(())
}

fn assert_live_link_probes(
    execution: &LinkExecution<'_>,
    check: &mut Checkpoint<'_>,
) -> Result<()> {
    use crate::{
        runtime_receipt::ObservedPath,
        wire::{LinkProbe, LinkProbeKind, LinkProbeOutcome},
    };
    let query = |path: &[u8], kind| -> Result<_> {
        Ok(LinkProbe {
            path: ObservedPath::new(path.to_vec())?,
            kind,
        })
    };
    let mut expected = BTreeMap::new();
    for (path, resolved, contents) in [
        (
            b"/tmp/outer".as_slice(),
            b"/tmp/outer".as_slice(),
            b"@\"/tmp/inner with space\"\n".as_slice(),
        ),
        (
            b"/tmp/alias",
            b"/tmp/inner with space",
            b"argument with spaces\n",
        ),
        (
            b"/tmp/subdir/../alias",
            b"/tmp/inner with space",
            b"argument with spaces\n",
        ),
    ] {
        expected.insert(
            query(path, LinkProbeKind::Contents)?,
            LinkProbeOutcome::Present(crate::wire::LinkResponseSnapshot {
                resolved: BuildPath::new(resolved.to_vec())?,
                modified_input: false,
                bytes: Some(contents.to_vec()),
            }),
        );
    }
    expected.insert(
        query(b"/tmp/alias", LinkProbeKind::RegularFile)?,
        LinkProbeOutcome::Present(crate::wire::LinkResponseSnapshot {
            resolved: BuildPath::new(b"/tmp/inner with space".to_vec())?,
            modified_input: false,
            bytes: None,
        }),
    );
    for absent in [b"/tmp/missing".as_slice(), b"/tmp/outside"] {
        expected.insert(
            query(absent, LinkProbeKind::Contents)?,
            LinkProbeOutcome::Missing,
        );
    }
    for shadowed in [
        b"/tmp/subdir/absent".as_slice(),
        b"/tmp/generated/not-a-directory",
    ] {
        expected.insert(
            query(shadowed, LinkProbeKind::Contents)?,
            if execution.build.observed {
                LinkProbeOutcome::Shadowed
            } else {
                LinkProbeOutcome::Missing
            },
        );
    }
    for kind in [LinkProbeKind::RegularFile, LinkProbeKind::Contents] {
        expected.insert(
            query(b"/tmp/not-regular", kind)?,
            if execution.build.observed {
                LinkProbeOutcome::Shadowed
            } else {
                LinkProbeOutcome::Missing
            },
        );
    }
    assert_eq!(
        execution.snapshot_link_paths(&expected.keys().cloned().collect(), check)?,
        expected
    );
    // Each answer fits independently, but the complete metadata batch must
    // be bounded before it is sent to the origin.
    let oversized = (0..256)
        .map(|index| {
            query(
                format!("/tmp/absent-{index}").as_bytes(),
                LinkProbeKind::RegularFile,
            )
        })
        .collect::<Result<BTreeSet<_>>>()?;
    assert!(execution.snapshot_link_paths(&oversized, check).is_err());
    Ok(())
}

fn live_link_script(after: &[u8]) -> Vec<u8> {
    let mut script = br#"set -eu
printf 'codegen\n' > /tmp/generated
printf '@"/tmp/inner with space"\n' > /tmp/outer
printf 'argument with spaces\n' > '/tmp/inner with space'
/usr/bin/ln -s '/tmp/inner with space' /tmp/alias
/usr/bin/mkdir /tmp/subdir
/usr/bin/ln -s /etc/passwd /tmp/outside
/usr/bin/mkfifo /tmp/not-regular
/usr/bin/mkdir /other/invocation-0
cd /other/invocation-0
printf '2\0/tmp/generated\0/out/nested/object\0' > argv
printf '/src\n' > cwd
: > environment
printf '/tmp/generated\0' > existing-paths
printf '/tmp/generated\0' > resolved-paths
/usr/bin/mkfifo reply
exec 3<>reply
: > complete
printf '0\n' > /other/requests
IFS=' ' read -r kind status <&3
exec 3>&-
/usr/bin/cat stdout
/usr/bin/cat stderr >&2
test "$kind" = exit
test "$status" = 0
"#
    .to_vec();
    script.extend_from_slice(after);
    script
}

const LIVE_LINK_TOOLS: &[&str] = &[
    "/bin/sh",
    "/usr/bin/mkdir",
    "/usr/bin/mkfifo",
    "/usr/bin/cat",
    "/usr/bin/ln",
    "/usr/bin/rm",
];

fn live_link_extension(
    store: &NativeStore,
    root: crate::TreeId,
    inputs: &[Arc<TreeLease>],
) -> Result<(ExecutionRoot, Vec<Arc<TreeLease>>)> {
    let immutable = store.stage(&b"immutable\n"[..])?;
    let writable = store.stage(&b"writable\n"[..])?;
    let mut entries = BTreeMap::new();
    for (name, blob) in [
        (b"src/late.a".as_slice(), immutable.reference()),
        (b"out/nested/late.a".as_slice(), writable.reference()),
    ] {
        add_parents(&mut entries, name)?;
        entries.insert(
            TreePath::new(name.to_vec())?,
            TreeEntry::File {
                blob,
                metadata: metadata(0o644),
            },
        );
    }
    let late = store.publish_tree(
        &TreeManifest {
            root: metadata(0o755),
            entries,
        },
        vec![immutable, writable],
    )?;
    let late_lease = Arc::new(store.lookup_tree(late)?.context("missing late tree")?);
    let mut extended_inputs = inputs.to_vec();
    extended_inputs.push(late_lease);
    let recipe = TreeRecipe::union(metadata(0o755), [root, late]);
    let extended_root = ExecutionRoot {
        id: store.lease_recipe(&recipe)?.id(),
        recipe,
    };
    Ok((extended_root, extended_inputs))
}

#[test]
#[ignore = "requires Linux Bubblewrap and ldd"]
fn live_linker_preserves_codegen_and_post_link_processing() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let store = NativeStore::open(&dir.path().join("store"))?;
    let root = shell_root_with_tools(&store, LIVE_LINK_TOOLS)?;
    let (mut spec, policy) = shell_output_fixture(
        dir.path(),
        root,
        ContentId::of(b"live-link"),
        &live_link_script(
            br"test -f /out/nested/late.a
test ! -e /src/late.a
printf 'post-link\n' >> /out/nested/object
",
        ),
    )?;
    let control = BuildPath::new(b"/other".to_vec())?;
    spec.scratch.insert(control.clone());
    spec.outputs.insert(
        "generated".into(),
        OutputSpec {
            path: BuildPath::new(b"/out/nested".to_vec())?,
            required: true,
            kind: OutputKind::GeneratedFiles,
        },
    );
    let inputs = acquire_execution_inputs(&spec, &store)?;
    let (extended_root, extended_inputs) = live_link_extension(&store, root, &inputs)?;
    let mut count = 0;
    let mut resolve = |request: &LinkRequest,
                       execution: &LinkExecution<'_>,
                       check: &mut Checkpoint<'_>| {
        count += 1;
        assert_live_link_probes(execution, check)?;
        assert_eq!(
            request.arguments,
            [b"/tmp/generated".to_vec(), b"/out/nested/object".to_vec()]
        );
        execution.run_extended(&CommandSpec {
            address_space: crate::AddressSpaceLayout::Inherited,
            argv0: None,
            executable: BuildPath::new(b"/bin/sh".to_vec())?,
            arguments: vec![b"-c".to_vec(), b"/usr/bin/cat /tmp/generated /src/late.a /out/nested/late.a > /out/nested/object; printf 'linked'; printf 'diagnostic' >&2".to_vec()],
            cwd: request.cwd.clone(),
            environment: request.environment.clone(),
            stdin: None,
            umask: 0o022,
        }, &extended_root, &extended_inputs, check)
    };
    let execution = execute_with_linker(
        &spec,
        &store,
        &policy,
        &inputs,
        None,
        || Ok(()),
        ExecutionObserver {
            phase: |_| {},
            early: None,
        },
        &mut LiveLinker {
            control,
            metadata_limit: 4096,
            max_requests: 1,
            resolve: &mut resolve,
        },
    )?;
    assert_eq!(count, 1);
    let result = execution
        .successful_result()
        .context("live compiler failed")?;
    let mut bytes = Vec::new();
    execution
        .open_blob(result.outputs["object"].test_file_blob().id)?
        .read_to_end(&mut bytes)?;
    assert_eq!(bytes, b"codegen\nimmutable\nwritable\npost-link\n");
    let Artifact::GeneratedFiles(generated) = &result.outputs["generated"] else {
        anyhow::bail!("missing generated files");
    };
    assert!(
        generated.entries.is_empty(),
        "late input leaked into generated outputs"
    );
    let (stdout, stderr) = execution.diagnostics();
    for (diagnostic, expected) in [
        (stdout, b"linked".as_slice()),
        (stderr, b"diagnostic".as_slice()),
    ] {
        let mut actual = Vec::new();
        execution
            .open_blob(diagnostic.context("missing linker diagnostic")?.id)?
            .read_to_end(&mut actual)?;
        assert_eq!(actual, expected);
    }
    Ok(())
}

#[cfg(all(
    feature = "normalized-discovery",
    target_env = "gnu",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
fn live_link_mutable_inputs(store: &NativeStore, root: crate::TreeId) -> Result<ExecutionRoot> {
    let blob = store.stage(&b"old.o\n"[..])?;
    let mut entries = BTreeMap::new();
    let original = TreePath::new(b"out/nested/replace.rsp".to_vec())?;
    for name in [
        original.clone(),
        TreePath::new(b"out/nested/unchanged.rsp".to_vec())?,
        TreePath::new(b"out/nested/deleted.rsp".to_vec())?,
    ] {
        add_parents(&mut entries, name.as_bytes())?;
        entries.insert(
            name,
            TreeEntry::File {
                blob: blob.reference(),
                metadata: metadata(0o644),
            },
        );
    }
    entries.insert(
        TreePath::new(b"out/nested/replace_alias.rsp".to_vec())?,
        TreeEntry::Hardlink(original),
    );
    let tree = store.publish_tree(
        &TreeManifest {
            root: metadata(0o755),
            entries,
        },
        vec![blob],
    )?;
    let recipe = TreeRecipe::union(metadata(0o755), [root, tree]);
    Ok(ExecutionRoot {
        id: store.lease_recipe(&recipe)?.id(),
        recipe,
    })
}

#[cfg(all(
    feature = "normalized-discovery",
    target_env = "gnu",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
fn assert_modified_link_probes(
    execution: &LinkExecution<'_>,
    check: &mut Checkpoint<'_>,
) -> Result<()> {
    use crate::{
        runtime_receipt::ObservedPath,
        wire::{LinkProbe, LinkProbeKind, LinkProbeOutcome},
    };
    let mut probes = BTreeSet::new();
    let mut expected = BTreeMap::new();
    for (name, modified, contents) in [
        ("replace.rsp", true, b"new.o\n"),
        ("replace_alias.rsp", true, b"new.o\n"),
        ("unchanged.rsp", false, b"old.o\n"),
    ] {
        let path = ObservedPath::new(format!("/out/nested/{name}").into_bytes())?;
        for kind in [LinkProbeKind::RegularFile, LinkProbeKind::Contents] {
            let probe = LinkProbe {
                path: path.clone(),
                kind,
            };
            probes.insert(probe.clone());
            expected.insert(
                probe,
                (
                    modified,
                    (kind == LinkProbeKind::Contents).then(|| contents.to_vec()),
                ),
            );
        }
    }
    for kind in [LinkProbeKind::RegularFile, LinkProbeKind::Contents] {
        probes.insert(LinkProbe {
            path: ObservedPath::new(b"/out/nested/deleted.rsp".to_vec())?,
            kind,
        });
    }
    let snapshots = execution.snapshot_link_paths(&probes, check)?;
    assert_eq!(snapshots.len(), expected.len() + 2);
    for kind in [LinkProbeKind::RegularFile, LinkProbeKind::Contents] {
        assert_eq!(
            snapshots[&LinkProbe {
                path: ObservedPath::new(b"/out/nested/deleted.rsp".to_vec())?,
                kind,
            }],
            LinkProbeOutcome::Shadowed
        );
    }
    for (probe, (modified, bytes)) in expected {
        let snapshot = snapshots[&probe]
            .present()
            .context("missing admitted linker operand")?;
        assert_eq!(snapshot.modified_input, modified, "{probe:?}");
        assert_eq!(snapshot.bytes, bytes, "{probe:?}");
    }
    Ok(())
}

#[cfg(all(
    feature = "normalized-discovery",
    target_env = "gnu",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
#[test]
#[ignore = "requires Linux Bubblewrap, ptrace and ldd"]
fn observed_linker_probes_share_live_compiler_namespace() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let store = NativeStore::open(&dir.path().join("store"))?;
    let root = shell_root_with_tools(&store, LIVE_LINK_TOOLS)?;
    let mut script = b"set -eu\nprintf 'new.o\\n' > /out/nested/replace.rsp\n/usr/bin/rm /out/nested/deleted.rsp\n".to_vec();
    script.extend(live_link_script(
        b"printf 'post-link\n' >> /out/nested/object\n",
    ));
    let (mut spec, policy) = shell_output_fixture(
        dir.path(),
        root,
        ContentId::of(b"observed live link"),
        &script,
    )?;
    spec.root = live_link_mutable_inputs(&store, root)?;
    let control = BuildPath::new(b"/other".to_vec())?;
    spec.scratch.insert(control.clone());
    spec.runtime_dependencies = crate::wire::RuntimeDependencies::Observe { max_attempts: 2 };
    spec.late_link = Some(crate::wire::LinkContinuation {
        control: control.clone(),
        relay_arguments: spec.command.arguments.clone(),
        max_requests: 1,
    });
    let inputs = acquire_execution_inputs(&spec, &store)?;
    let mut count = 0;
    let mut approved = false;
    let execution = execute_observed(
        &spec, &store, &policy, &inputs, || Ok(()), |_| {},
        ObservationAttempt {
            early: None,
            approve_early: None,
            metadata_limit: 8 << 20,
            incremental_seed: None,
            linker: Some(&mut LiveLinker {
                control, metadata_limit: 4096, max_requests: 1,
                resolve: &mut |request, execution, check| {
                    count += 1;
                    assert_live_link_probes(execution, check)?;
                    assert_modified_link_probes(execution, check)?;
                    execution.run(&CommandSpec {
            address_space: crate::AddressSpaceLayout::Inherited,
            argv0: None,
                        executable: BuildPath::new(b"/bin/sh".to_vec())?,
                        arguments: vec![b"-c".to_vec(), b"/usr/bin/cat /tmp/alias > /out/nested/object; printf 'linked'; printf 'diagnostic' >&2".to_vec()],
                        cwd: request.cwd.clone(),
                        environment: request.environment.clone(),
                        stdin: None, umask: 0o022,
                    }, check)
                },
            }),
            approve: &mut |status, receipt, _| {
                ensure!(status.success(), "observed linker fixture failed");
                receipt.validate()?;
                assert!(receipt.observations.iter().any(|entry| matches!(
                    entry,
                    crate::runtime_receipt::RuntimeObservation::Lookup { path, outcome: crate::runtime_receipt::LookupOutcome::Success { .. }, .. }
                    if path.as_bytes() == b"/tmp/alias"
                )));
                approved = true;
                Ok(Some(ContentId::of(b"observed linker guard")))
            },
        },
    )?.context("observed linker attempt not approved")?;
    assert_eq!(count, 1);
    assert!(approved);
    let result = execution
        .successful_result()
        .context("missing observed linker output")?;
    let mut bytes = Vec::new();
    execution
        .open_blob(result.outputs["object"].test_file_blob().id)?
        .read_to_end(&mut bytes)?;
    assert_eq!(bytes, b"argument with spaces\npost-link\n");
    Ok(())
}

#[cfg(all(
    feature = "normalized-discovery",
    target_env = "gnu",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
#[test]
#[ignore = "requires Linux Bubblewrap, ptrace and ldd"]
fn observed_early_artifact_precedes_final_validation() -> Result<()> {
    use crate::runtime_receipt::{LookupOutcome, RuntimeObservation};
    use std::cell::{Cell, RefCell};
    let dir = tempfile::tempdir()?;
    let store = NativeStore::open(&dir.path().join("store"))?;
    let root = shell_root(&store)?;
    let (mut spec, policy) = shell_output_fixture(
        dir.path(), root, ContentId::of(b"observed early metadata"),
        br#"set -eu
test ! -f /src/missing
printf 'metadata' > /out/nested/metadata.rmeta
printf '%s\n' '{"$message_type":"artifact","emit":"metadata","artifact":"/out/nested/metadata.rmeta"}' >&2
printf 'object' > /out/nested/object"#,
    )?;
    spec.runtime_dependencies = crate::wire::RuntimeDependencies::Observe { max_attempts: 2 };
    spec.outputs.insert(
        "metadata".into(),
        OutputSpec {
            path: BuildPath::new(b"/out/nested/metadata.rmeta".to_vec())?,
            required: true,
            kind: crate::OutputKind::File,
        },
    );
    spec.early_outputs.insert("metadata".into());
    let inputs = acquire_execution_inputs(&spec, &store)?;
    for approved in [false, true] {
        let proof = RefCell::new(None);
        let delivered = Cell::new(false);
        let result = execute_observed(
            &spec, &store, &policy, &inputs, || Ok(()), |_| {},
            ObservationAttempt {
                incremental_seed: None,
                metadata_limit: 8 << 20,
                linker: None,
                early: Some(EarlyArtifactObserver {
                    outputs: &spec.early_outputs,
                    ready: &mut |artifact| {
                        assert!(approved);
                        assert!(proof.borrow().is_some());
                        assert_eq!(artifact.name, "metadata");
                        delivered.set(true);
                        Ok(())
                    },
                }),
                approve_early: Some(&mut |artifact, receipt, _| {
                    receipt.validate()?;
                    assert!(receipt.observations.iter().any(|entry| matches!(
                        entry, RuntimeObservation::Lookup { path, outcome: LookupOutcome::Error(libc::ENOENT), .. }
                        if path.as_bytes() == b"/src/missing"
                    )));
                    assert_eq!(artifact.receipt()?.blob.id, ContentId::of(b"metadata"));
                    assert!(proof.replace(Some(receipt)).is_none());
                    Ok(approved)
                }),
                approve: &mut |status, receipt, _| {
                    ensure!(status.success(), "observed early fixture failed");
                    assert_eq!(delivered.get(), approved);
                    let prefix = proof.borrow();
                    let prefix = prefix.as_ref().context("missing early proof")?;
                    let mut observations = receipt.observations.iter();
                    assert!(prefix.observations.iter().all(|entry| observations.any(|actual| actual == entry)));
                    Ok(Some(ContentId::of(b"final guard")))
                },
            },
        )?.context("missing approved execution")?;
        let manifest = result.successful_result().context("missing result")?;
        assert_eq!(
            manifest.outputs["metadata"].test_file_blob().id,
            ContentId::of(b"metadata")
        );
        assert_eq!(
            manifest.outputs["object"].test_file_blob().id,
            ContentId::of(b"object")
        );
    }
    Ok(())
}

#[cfg(all(
    feature = "normalized-discovery",
    target_env = "gnu",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
struct RuntimeFixtureCaller(bool);

#[cfg(all(
    feature = "normalized-discovery",
    target_env = "gnu",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
impl crate::runtime_receipt::validation::CallerNamespace for RuntimeFixtureCaller {
    fn discover(
        &mut self,
        path: &BuildPath,
    ) -> Result<crate::runtime_receipt::validation::CallerEntry> {
        use crate::runtime_receipt::{overlay::PathKind, validation::CallerEntry};
        Ok(if self.0 && path.as_bytes() == b"/src/selected" {
            CallerEntry::Present(PathKind::File)
        } else {
            CallerEntry::Absent
        })
    }

    fn children(&mut self, _: &BuildPath) -> Result<Vec<Vec<u8>>> {
        Ok(Vec::new())
    }
}

#[cfg(all(
    feature = "normalized-discovery",
    target_env = "gnu",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
#[test]
#[ignore = "requires Linux Bubblewrap, ptrace and ldd"]
fn observed_retry_captures_only_the_approved_attempt() -> Result<()> {
    use crate::runtime_receipt::{
        namespace::ManifestNamespace,
        validation::{Validation, reconcile},
    };
    let dir = tempfile::tempdir()?;
    let store = NativeStore::open(&dir.path().join("store"))?;
    let id = shell_root(&store)?;
    let (mut spec, policy) = shell_output_fixture(
        dir.path(),
        id,
        ContentId::of(b"runtime retry"),
        br#"if test -f selected; then IFS= read -r value < selected; else value=missing; fi; printf '%s' "$value" > /out/nested/object"#,
    )?;
    spec.runtime_dependencies = crate::wire::RuntimeDependencies::Observe { max_attempts: 2 };
    for attempt in 0..2 {
        let leases = acquire_execution_inputs(&spec, &store)?;
        let root = store.resident_recipe(
            &spec.root,
            &leases
                .iter()
                .map(|lease| (lease.id(), Arc::clone(lease)))
                .collect(),
            &mut || Ok(()),
        )?;
        let ns = ManifestNamespace::new(root.manifest(), BTreeMap::new())?;
        let mut caller = RuntimeFixtureCaller(attempt == 0);
        let mut decision = None;
        let result = execute_observed(
            &spec,
            &store,
            &policy,
            &leases,
            || Ok(()),
            |_| {},
            ObservationAttempt {
                early: None,
                approve_early: None,
                incremental_seed: None,
                metadata_limit: 8 << 20,
                linker: None,
                approve: &mut |status, receipt, _| {
                    ensure!(status.success(), "observed fixture failed");
                    // Report exact observations on validation failure.
                    let validated = reconcile(
                        &ns,
                        &mut caller,
                        &receipt,
                        &std::collections::BTreeSet::new(),
                        &std::collections::BTreeSet::new(),
                    )
                    .with_context(|| format!("actual receipt: {receipt:?}"))?;
                    decision = Some(validated);
                    Ok(matches!(validated, Validation::Verified(_))
                        .then_some(ContentId::of(b"test guard")))
                },
            },
        )?;
        if attempt == 0 {
            assert_eq!(decision, Some(Validation::Retry));
            assert!(result.is_none(), "discarded attempt exposed outputs");
            let mut manifest = root.manifest().clone();
            let blob = store.stage(&b"selected\n"[..])?;
            manifest.entries.insert(
                TreePath::new(b"src/selected".to_vec())?,
                TreeEntry::File {
                    blob: blob.reference(),
                    metadata: metadata(0o644),
                },
            );
            let extended = store.publish_tree(&manifest, vec![blob])?;
            spec.root = ExecutionRoot {
                id: extended,
                recipe: TreeRecipe::union(metadata(0o755), [extended]),
            };
        } else {
            assert!(matches!(decision, Some(Validation::Verified(_))));
            let result = result.context("approved attempt lost result")?;
            let manifest = result
                .successful_result()
                .context("missing approved output")?;
            let mut bytes = Vec::new();
            result
                .open_blob(manifest.outputs["object"].test_file_blob().id)?
                .read_to_end(&mut bytes)?;
            assert_eq!(bytes, b"selected");
        }
    }
    Ok(())
}

#[cfg(all(
    feature = "normalized-discovery",
    target_env = "gnu",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
#[test]
#[ignore = "requires Linux Bubblewrap, ptrace and ldd"]
fn concurrent_namespace_operations_preserve_observation_order() -> Result<()> {
    use crate::runtime_receipt::{
        namespace::ManifestNamespace,
        validation::{Validation, reconcile},
    };
    let dir = tempfile::tempdir()?;
    let store = NativeStore::open(&dir.path().join("store"))?;
    let id = shell_root_with_tools(
        &store,
        &[
            "/bin/sh",
            "/usr/bin/mv",
            "/usr/bin/mkdir",
            "/usr/bin/mkfifo",
        ],
    )?;
    let (mut spec, policy) = shell_output_fixture(
        dir.path(),
        id,
        ContentId::of(b"concurrent runtime namespace"),
        br#"set -eu
/usr/bin/mkdir /tmp/race
printf 'payload' > /tmp/race/a
(
    i=0
    while [ "$i" -lt 40 ]; do
        /usr/bin/mv /tmp/race/a /tmp/race/b
        /usr/bin/mv /tmp/race/b /tmp/race/a
        i=$((i + 1))
    done
) &
renamer=$!
(
    i=0
    while [ "$i" -lt 5000 ]; do
        test -f /tmp/race/a || :
        test -f /tmp/race/b || :
        i=$((i + 1))
    done
) &
reader=$!
wait "$renamer"
wait "$reader"
/usr/bin/mkfifo /tmp/race/pipe
(IFS= read -r value < /tmp/race/pipe; test "$value" = "complete") &
consumer=$!
exec 4>/tmp/race/pipe
/usr/bin/mv /tmp/race/pipe /tmp/race/renamed-pipe
printf 'complete\n' >&4
exec 4>&-
wait "$consumer"
printf 'complete' > /out/nested/object"#,
    )?;
    spec.runtime_dependencies = crate::wire::RuntimeDependencies::Observe { max_attempts: 2 };
    let leases = acquire_execution_inputs(&spec, &store)?;
    let root = store.lookup_tree(id)?.context("missing initial tree")?;
    let ns = ManifestNamespace::new(root.manifest(), BTreeMap::new())?;
    let result = execute_observed(
        &spec,
        &store,
        &policy,
        &leases,
        || Ok(()),
        |_| {},
        ObservationAttempt {
            early: None,
            approve_early: None,
            incremental_seed: None,
            metadata_limit: 64 << 20,
            linker: None,
            approve: &mut |status, receipt, _| {
                ensure!(status.success(), "concurrent namespace fixture failed");
                assert!(matches!(
                    reconcile(
                        &ns,
                        &mut RuntimeFixtureCaller(false),
                        &receipt,
                        &BTreeSet::new(),
                        &BTreeSet::new()
                    )?,
                    Validation::Verified(_)
                ));
                Ok(Some(ContentId::of(b"test guard")))
            },
        },
    )?;
    assert!(
        result
            .context("missing result")?
            .successful_result()
            .is_some()
    );
    Ok(())
}

#[cfg(all(
    feature = "normalized-discovery",
    target_env = "gnu",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
fn descriptor_fixture(dir: &Path) -> Result<PathBuf> {
    let source = dir.join("descriptor.c");
    let helper = dir.join("descriptor");
    fs::write(
        &source,
        include_bytes!("../../tests/fixtures/descriptor_alias.c"),
    )?;
    let build = Command::new("/usr/bin/gcc")
        .arg(&source)
        .arg("-o")
        .arg(&helper)
        .output()?;
    ensure!(
        build.status.success(),
        "descriptor fixture compiler: {}",
        String::from_utf8_lossy(&build.stderr)
    );
    Ok(helper)
}

#[cfg(all(
    feature = "normalized-discovery",
    target_env = "gnu",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
fn descriptor_input_manifest(
    store: &NativeStore,
    base: crate::TreeId,
    helper: &Path,
    cross_mount_hardlink: bool,
) -> Result<(TreeManifest, crate::TreeId)> {
    let mut manifest = store
        .lookup_tree(base)?
        .context("missing base")?
        .manifest()
        .clone();
    let executable = manifest
        .entries
        .get(&TreePath::new(helper.as_os_str().as_bytes()[1..].to_vec())?)
        .context("missing caller executable fixture")?
        .clone();
    manifest
        .entries
        .insert(TreePath::new(b"tmp/caller-helper".to_vec())?, executable);
    manifest.entries.insert(
        TreePath::new(b"independent".to_vec())?,
        TreeEntry::Directory(metadata(0o755)),
    );
    let input = store.stage(&b"original"[..])?;
    manifest.entries.insert(
        TreePath::new(b"tmp/caller-input".to_vec())?,
        TreeEntry::File {
            blob: input.reference(),
            metadata: metadata(0o644),
        },
    );
    manifest.entries.insert(
        TreePath::new(b"extent-fixture".to_vec())?,
        TreeEntry::Directory(metadata(0o755)),
    );
    for name in [b"extent-fixture/a".as_slice(), b"extent-fixture/z"] {
        manifest.entries.insert(
            TreePath::new(name.to_vec())?,
            TreeEntry::File {
                blob: input.reference(),
                metadata: metadata(0o644),
            },
        );
    }
    if cross_mount_hardlink {
        manifest.entries.insert(
            TreePath::new(b"tmp/caller-input".to_vec())?,
            TreeEntry::Hardlink(TreePath::new(b"extent-fixture/a".to_vec())?),
        );
    }
    let root = store.publish_tree(&manifest, vec![input])?;
    Ok((manifest, root))
}

#[cfg(all(
    feature = "normalized-discovery",
    target_env = "gnu",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
#[test]
#[ignore = "requires Linux Bubblewrap, ptrace, GCC and ldd"]
fn descriptor_aliases_preserve_unnamed_and_unlinked_inodes() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let helper = descriptor_fixture(dir.path())?;
    let store = NativeStore::open(&dir.path().join("store"))?;
    let helper_name = helper.to_str().context("fixture path is not UTF-8")?;
    let base = shell_root_with_tools(&store, &[helper_name, "/bin/sh"])?;
    let mut previous = None;
    for cross_mount_hardlink in [false, false, true, true] {
        let (manifest, root) =
            descriptor_input_manifest(&store, base, &helper, cross_mount_hardlink)?;
        let numeric = verify_descriptor_fixture(dir.path(), &helper, &store, &manifest, root)
            .with_context(|| format!("cross-mount hardlink: {cross_mount_hardlink}"))?;
        if let Some(previous) = &previous {
            assert_eq!(
                previous, &numeric,
                "materialization changed compiler-visible identities"
            );
        }
        previous = Some(numeric);
    }
    eprintln!(
        "logical filesystem fixture digest: {:?}",
        ContentId::of(&previous.context("missing numeric sample")?)
    );
    Ok(())
}

#[cfg(all(
    feature = "normalized-discovery",
    target_env = "gnu",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
fn verify_descriptor_receipt(
    ns: &crate::runtime_receipt::namespace::ManifestNamespace<'_>,
    receipt: &crate::runtime_receipt::RuntimeReceipt,
) -> Result<()> {
    use crate::runtime_receipt::validation::{CallerEntry, CallerNamespace, Validation, reconcile};
    #[derive(Default)]
    struct Caller {
        used: BTreeSet<BuildPath>,
    }
    impl CallerNamespace for Caller {
        fn used(&mut self, path: &BuildPath, content: bool) {
            if content {
                self.used.insert(path.clone());
            }
        }
        fn discover(&mut self, path: &BuildPath) -> Result<CallerEntry> {
            ensure!(
                !path.within(b"/proc") && !path.within(b"/dev"),
                "kernel descriptor consulted caller"
            );
            Ok(CallerEntry::Absent)
        }
        fn children(&mut self, _: &BuildPath) -> Result<Vec<Vec<u8>>> {
            Ok(Vec::new())
        }
    }
    let mut caller = Caller::default();
    let validation = reconcile(ns, &mut caller, receipt, &BTreeSet::new(), &BTreeSet::new())?;
    assert!(matches!(validation, Validation::Verified(_)));
    assert!(
        caller
            .used
            .contains(&BuildPath::new(b"/tmp/caller-input".to_vec())?)
    );
    assert!(
        caller
            .used
            .contains(&BuildPath::new(b"/tmp/caller-helper".to_vec())?)
    );
    Ok(())
}

#[cfg(all(
    feature = "normalized-discovery",
    target_env = "gnu",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
fn verify_descriptor_fixture(
    dir: &Path,
    helper: &Path,
    store: &NativeStore,
    manifest: &TreeManifest,
    root: crate::TreeId,
) -> Result<Vec<u8>> {
    use crate::runtime_receipt::namespace::ManifestNamespace;
    let (mut spec, policy) =
        shell_output_fixture(dir, root, ContentId::of(b"descriptor provenance"), b"")?;
    spec.command.executable = BuildPath::new(helper.as_os_str().as_bytes().to_vec())?;
    spec.command.arguments.clear();
    if matches!(
        manifest.entries.get(b"tmp/caller-input".as_slice()),
        Some(TreeEntry::Hardlink(_))
    ) {
        spec.command.arguments.push(b"cross-hardlink".to_vec());
    }
    let leaf = manifest
        .entries
        .get(b"extent-fixture/a".as_slice())
        .context("missing mounted leaf")?
        .clone();
    let mounted = TreeManifest {
        root: metadata(0o755),
        entries: BTreeMap::from([(TreePath::new(b"leaf".to_vec())?, leaf)]),
    };
    let mount = BuildPath::new(b"/independent".to_vec())?;
    spec.mounts
        .insert(mount.clone(), store.publish_tree(&mounted, Vec::new())?);

    spec.outputs.insert(
        "numeric".into(),
        OutputSpec {
            path: BuildPath::new(b"/out/nested/numeric".to_vec())?,
            required: true,
            kind: crate::OutputKind::File,
        },
    );
    let static_result = execute_test(&spec, store, &policy, None, || Ok(()))?;
    let static_numeric = descriptor_numeric_output(&static_result)?;
    spec.runtime_dependencies = crate::wire::RuntimeDependencies::Observe { max_attempts: 2 };
    let leases = acquire_execution_inputs(&spec, store)?;
    let ns = ManifestNamespace::new(manifest, BTreeMap::from([(mount, &mounted)]))?
        .with_execution_layout(&spec)?;
    let result = execute_observed(
        &spec,
        store,
        &policy,
        &leases,
        || Ok(()),
        |_| {},
        ObservationAttempt {
            early: None,
            approve_early: None,
            incremental_seed: None,
            metadata_limit: 8 << 20,
            linker: None,
            approve: &mut |status, receipt, _| {
                ensure!(
                    status.success(),
                    "descriptor and mount fixture failed: {status}"
                );
                assert!(receipt.observes_mount_crossing());
                verify_descriptor_receipt(&ns, &receipt)?;
                Ok(Some(ContentId::of(b"verified descriptor fixture")))
            },
        },
    )?
    .context("missing approved descriptor result")?;
    let numeric = descriptor_numeric_output(&result)?;
    assert_eq!(
        static_numeric, numeric,
        "static and observed metadata differ"
    );
    Ok(numeric)
}

#[cfg(all(
    feature = "normalized-discovery",
    target_env = "gnu",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
fn descriptor_numeric_output(result: &CapturedExecution) -> Result<Vec<u8>> {
    let output = result
        .successful_result()
        .context("missing descriptor output")?;
    let mut bytes = Vec::new();
    result
        .open_blob(output.outputs["object"].test_file_blob().id)?
        .read_to_end(&mut bytes)?;
    assert_eq!(bytes, b"verified");
    let mut numeric = Vec::new();
    result
        .open_blob(output.outputs["numeric"].test_file_blob().id)?
        .read_to_end(&mut numeric)?;
    assert_eq!(numeric.len(), 40 * 8);
    Ok(numeric)
}

#[cfg(all(
    feature = "normalized-discovery",
    target_env = "gnu",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
#[test]
#[ignore = "requires Linux Bubblewrap, ptrace and ldd"]
#[expect(
    clippy::too_many_lines,
    reason = "exercise a complete observed attempt and retry with kernel aliases"
)]
fn process_aliases_resolve_through_caller_symlinks_without_importing_procfs() -> Result<()> {
    use crate::runtime_receipt::{
        RuntimeObservation,
        namespace::ManifestNamespace,
        overlay::PathKind,
        validation::{CallerEntry, CallerNamespace, Validation, reconcile},
    };
    struct Caller {
        missing: bool,
    }
    impl CallerNamespace for Caller {
        fn discover(&mut self, path: &BuildPath) -> Result<CallerEntry> {
            ensure!(
                !path.within(b"/proc") && !path.within(b"/dev"),
                "kernel name consulted caller"
            );
            Ok(if self.missing && path.as_bytes() == b"/src/selected" {
                CallerEntry::Present(PathKind::File)
            } else {
                CallerEntry::Absent
            })
        }
        fn children(&mut self, _: &BuildPath) -> Result<Vec<Vec<u8>>> {
            Ok(Vec::new())
        }
    }

    let dir = tempfile::tempdir()?;
    let store = NativeStore::open(&dir.path().join("store"))?;
    let root = shell_root_with_tools(
        &store,
        &["/bin/sh", "/usr/bin/readlink", "/usr/bin/ls", "/usr/bin/mv"],
    )?;
    let mut manifest = store
        .lookup_tree(root)?
        .context("missing initial tree")?
        .manifest()
        .clone();
    manifest.entries.insert(
        TreePath::new(b"src/alias".to_vec())?,
        TreeEntry::Symlink {
            target: b"/proc/self/cwd/selected".to_vec(),
            modified: metadata(0o755).modified,
        },
    );
    let root = store.publish_tree(&manifest, Vec::new())?;
    let (mut spec, policy) = shell_output_fixture(
        dir.path(),
        root,
        ContentId::of(b"process alias"),
        br#"printf 'anonymous-stream\n' | { /usr/bin/readlink /proc/self/fd/0 >/dev/null; IFS= read -r stream </dev/stdin; test "$stream" = anonymous-stream; } || exit 7; test "$(/usr/bin/readlink /proc/self/exe)" = /usr/bin/readlink || exit 4; IFS= read -r mapping < /proc/self/maps || exit 5; /usr/bin/ls -1 /proc/self/fd >/dev/null || exit 6; if test -f alias; then IFS= read -r value < alias; else value=missing; fi; printf '%s' "$value" > /tmp/alias-output; /usr/bin/mv /proc/self/root/tmp/alias-output /proc/self/root/out/nested/object"#,
    )?;
    spec.runtime_dependencies = crate::wire::RuntimeDependencies::Observe { max_attempts: 2 };
    for missing in [true, false] {
        let leases = acquire_execution_inputs(&spec, &store)?;
        let ns = ManifestNamespace::new(&manifest, BTreeMap::new())?;
        let mut caller = Caller { missing };
        let result = execute_observed(
            &spec,
            &store,
            &policy,
            &leases,
            || Ok(()),
            |_| {},
            ObservationAttempt {
                early: None,
                approve_early: None,
                incremental_seed: None,
                metadata_limit: 8 << 20,
                linker: None,
                approve: &mut |status, receipt, _| {
                    ensure!(status.success(), "process alias fixture failed");
                    assert!(receipt.observations.iter().any(|observation| matches!(observation,
                        RuntimeObservation::Lookup { path, kernel_entries, .. }
                        if path.as_bytes() == b"/src/alias" &&
                            kernel_entries.iter().any(|(path, entry)| path.as_bytes().ends_with(b"/cwd") && matches!(entry, PathKind::MagicLink(_)))
                    )));
                    assert!(receipt.observations.iter().any(|observation| matches!(observation,
                        RuntimeObservation::Directory { path, kernel_entries, .. }
                        if path.as_bytes().starts_with(b"/proc/") && path.as_bytes().ends_with(b"/fd") && !kernel_entries.is_empty()
                    )));
                    assert!(receipt.observations.iter().any(|observation| matches!(observation,
                        RuntimeObservation::Lookup { path, kernel_entries, .. }
                        if path.as_bytes() == b"/dev/stdin" && kernel_entries.values().any(|entry| matches!(entry, PathKind::AnonymousLink(_)))
                    )));
                    let decision = reconcile(
                        &ns,
                        &mut caller,
                        &receipt,
                        &std::collections::BTreeSet::new(),
                        &std::collections::BTreeSet::new(),
                    )?;
                    assert_eq!(decision == Validation::Retry, missing);
                    Ok((!missing).then_some(ContentId::of(b"test guard")))
                },
            },
        )?;
        if missing {
            assert!(result.is_none());
            let blob = store.stage(&b"alias-selected\n"[..])?;
            manifest.entries.insert(
                TreePath::new(b"src/selected".to_vec())?,
                TreeEntry::File {
                    blob: blob.reference(),
                    metadata: metadata(0o644),
                },
            );
            let extended = store.publish_tree(&manifest, vec![blob])?;
            spec.root = ExecutionRoot {
                id: extended,
                recipe: TreeRecipe::union(metadata(0o755), [extended]),
            };
        } else {
            let result = result.context("missing verified result")?;
            let manifest = result.successful_result().context("unsuccessful result")?;
            let mut bytes = Vec::new();
            result
                .open_blob(manifest.outputs["object"].test_file_blob().id)?
                .read_to_end(&mut bytes)?;
            assert_eq!(bytes, b"alias-selected");
        }
    }
    Ok(())
}

#[cfg(all(
    feature = "normalized-discovery",
    target_env = "gnu",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
#[test]
#[ignore = "requires Linux Bubblewrap, ptrace, GCC and ldd"]
fn source_loader_and_opaque_reads_of_same_inode_remain_distinct() -> Result<()> {
    use crate::runtime_receipt::namespace::ManifestNamespace;
    let dir = tempfile::tempdir()?;
    let source = dir.path().join("source-provenance.c");
    let helper = dir.path().join("source-provenance");
    fs::write(
        &source,
        include_bytes!("../../tests/fixtures/source_provenance.c"),
    )?;
    let built = Command::new("/usr/bin/gcc")
        .arg(&source)
        .arg("-o")
        .arg(&helper)
        .output()?;
    ensure!(
        built.status.success(),
        "source provenance fixture: {}",
        String::from_utf8_lossy(&built.stderr)
    );
    let store = NativeStore::open(&dir.path().join("store"))?;
    let (mut manifest, _) = shell_with_immutable_file(
        &store,
        b"src/source.rs",
        b"x",
        &[helper.to_str().context("fixture path")?],
    )?;
    let driver = manifest
        .entries
        .get(&TreePath::new(helper.as_os_str().as_bytes()[1..].to_vec())?)
        .context("missing driver")?
        .clone();
    let TreeEntry::File { blob, .. } = driver else {
        anyhow::bail!("fixture is not regular");
    };
    let path = BuildPath::new(b"/bin/source-provenance".to_vec())?;
    manifest
        .entries
        .insert(TreePath::new(b"bin/source-provenance".to_vec())?, driver);
    manifest.entries.insert(
        TreePath::new(b"src/alias".to_vec())?,
        TreeEntry::Hardlink(TreePath::new(b"src/source.rs".to_vec())?),
    );
    let input = manifest.entries[&TreePath::new(b"src/source.rs".to_vec())?].clone();
    for name in [b"src/probe.rs".as_slice(), b"src/named.rs", b"src/plain.rs"] {
        manifest
            .entries
            .insert(TreePath::new(name.to_vec())?, input.clone());
    }
    let root = store.publish_tree(&manifest, Vec::new())?;
    let (mut spec, policy) =
        shell_output_fixture(dir.path(), root, ContentId::of(b"source provenance"), b"")?;
    spec.command.executable = path.clone();
    spec.command.arguments.clear();
    spec.rust_argument_offset = Some(0);
    spec.runtime_dependencies = crate::wire::RuntimeDependencies::Observe { max_attempts: 2 };
    let leases = acquire_execution_inputs(&spec, &store)?;
    for qualified in [false, true] {
        spec.source_driver = qualified.then(|| crate::SourceDriver {
            path: path.clone(),
            content: blob.id,
        });
        let namespace =
            ManifestNamespace::new(&manifest, BTreeMap::new())?.with_execution_layout(&spec)?;
        let result = execute_observed(
            &spec,
            &store,
            &policy,
            &leases,
            || Ok(()),
            |_| {},
            ObservationAttempt {
                early: None,
                approve_early: None,
                metadata_limit: 8 << 20,
                incremental_seed: None,
                linker: None,
                approve: &mut |status, receipt, _| {
                    ensure!(
                        status.success(),
                        "source provenance fixture failed: {status}"
                    );
                    verify_source_roles(&namespace, &receipt, qualified)?;
                    Ok(Some(ContentId::of(b"source provenance fixture")))
                },
            },
        )?
        .context("missing approved source provenance result")?;
        assert_eq!(
            result
                .successful_result()
                .context("missing output")?
                .outputs["object"]
                .test_file_blob()
                .id,
            ContentId::of(b"ok")
        );
    }
    Ok(())
}

#[cfg(all(
    feature = "normalized-discovery",
    target_env = "gnu",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
#[derive(Default)]
struct SourceRoles {
    source: BTreeSet<BuildPath>,
    analyzed: BTreeSet<BuildPath>,
    opaque: BTreeSet<BuildPath>,
    metadata: BTreeSet<BuildPath>,
    opaque_metadata: BTreeSet<BuildPath>,
}
#[cfg(all(
    feature = "normalized-discovery",
    target_env = "gnu",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
impl crate::runtime_receipt::validation::CallerNamespace for SourceRoles {
    fn used(&mut self, path: &BuildPath, content: bool) {
        if content {
            self.opaque.insert(path.clone());
        }
    }
    fn used_compiler_source(&mut self, path: &BuildPath, analyzed: bool) {
        self.source.insert(path.clone());
        if analyzed {
            self.analyzed.insert(path.clone());
        } else {
            self.opaque.insert(path.clone());
        }
    }
    fn used_metadata(&mut self, path: &BuildPath) {
        self.metadata.insert(path.clone());
    }
    fn used_opaque_metadata(&mut self, path: &BuildPath) {
        self.used_metadata(path);
        self.opaque_metadata.insert(path.clone());
    }
    fn discover(
        &mut self,
        _: &BuildPath,
    ) -> Result<crate::runtime_receipt::validation::CallerEntry> {
        Ok(crate::runtime_receipt::validation::CallerEntry::Absent)
    }
    fn children(&mut self, _: &BuildPath) -> Result<Vec<Vec<u8>>> {
        Ok(Vec::new())
    }
}

#[cfg(all(
    feature = "normalized-discovery",
    target_env = "gnu",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
fn verify_source_roles(
    namespace: &crate::runtime_receipt::namespace::ManifestNamespace<'_>,
    receipt: &crate::runtime_receipt::RuntimeReceipt,
    qualified: bool,
) -> Result<()> {
    use crate::runtime_receipt::{
        LookupKind, LookupOutcome, RuntimeObservation,
        source_protocol::SourceAccess,
        validation::{Validation, reconcile},
    };
    let roles: Vec<_> = receipt
        .observations
        .iter()
        .filter_map(|entry| match entry {
            RuntimeObservation::Lookup {
                path,
                kind: LookupKind::Open { .. },
                source_access,
                outcome: LookupOutcome::Success { .. },
                ..
            } if path.as_bytes() == b"/src/source.rs" => Some(*source_access),
            _ => None,
        })
        .collect();
    assert_eq!(
        roles,
        if qualified {
            vec![Some(SourceAccess::Text), None]
        } else {
            vec![None, None]
        }
    );
    assert_eq!(
        receipt.analyzed_sources().map(|paths| paths
            .into_iter()
            .map(crate::runtime_receipt::ObservedPath::as_bytes)
            .collect::<Vec<_>>()),
        qualified.then_some(vec![
            b"/src/named.rs".as_slice(),
            b"/src/plain.rs",
            b"/src/probe.rs",
            b"/src/source.rs"
        ])
    );
    let mut caller = SourceRoles::default();
    assert!(matches!(
        reconcile(
            namespace,
            &mut caller,
            receipt,
            &BTreeSet::new(),
            &BTreeSet::new()
        )?,
        Validation::Verified(_)
    ));
    let source = BuildPath::new(b"/src/source.rs".to_vec())?;
    assert!(caller.opaque.contains(&source));
    assert_eq!(caller.source.contains(&source), qualified);
    assert_eq!(caller.analyzed.contains(&source), qualified);
    let probe = BuildPath::new(b"/src/probe.rs".to_vec())?;
    let named = BuildPath::new(b"/src/named.rs".to_vec())?;
    let plain = BuildPath::new(b"/src/plain.rs".to_vec())?;
    assert!(caller.opaque_metadata.contains(&named));
    if qualified {
        assert!(caller.opaque_metadata.contains(&probe));
        assert!(!caller.opaque_metadata.contains(&plain));
        for path in [&probe, &named, &plain] {
            assert!(caller.analyzed.contains(path));
            assert!(!caller.opaque.contains(path), "opaque contents: {path:?}");
            assert!(caller.metadata.contains(path));
        }
    }
    // Early receipts have not certified a completed compiler inventory.
    let mut prefix = receipt.clone();
    prefix
        .observations
        .retain(|entry| !matches!(entry, RuntimeObservation::CompilationComplete));
    let mut early = SourceRoles::default();
    assert!(matches!(
        reconcile(
            namespace,
            &mut early,
            &prefix,
            &BTreeSet::new(),
            &BTreeSet::new()
        )?,
        Validation::Verified(_)
    ));
    assert!(early.analyzed.is_empty());
    assert!(early.opaque.contains(&source));
    Ok(())
}

#[cfg(all(
    feature = "normalized-discovery",
    target_env = "gnu",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
#[test]
#[ignore = "requires installed pinned source provenance driver, Linux Bubblewrap, ptrace and ldd"]
fn rustc_analysis_inventory_describes_actual_loaded_sources() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let store = NativeStore::open(&temp.path().join("store"))?;
    let (mut spec, policy) = incremental_rustc_fixture(
        temp.path(),
        &store,
        crate::runtime_receipt::SOURCE_COMPANION_NAME,
        &[
            "--crate-name=source_inventory",
            "--emit=link=/out/nested/object",
        ],
    )?;
    let lease = store
        .lookup_tree(spec.root.id)?
        .context("missing driver root")?;
    let path = spec.command.executable.clone();
    let TreeEntry::File { blob, .. } = &lease.manifest().entries[path
        .as_bytes()
        .strip_prefix(b"/")
        .context("driver coordinate")?]
    else {
        anyhow::bail!("missing regular provenance driver");
    };
    spec.source_driver = Some(crate::SourceDriver {
        path,
        content: blob.id,
    });
    spec.rust_argument_offset = Some(0);
    spec.runtime_dependencies = crate::wire::RuntimeDependencies::Observe { max_attempts: 2 };
    let source = temp.path().join("source");
    fs::create_dir(&source)?;
    fs::write(source.join("source.rs"), b"#![no_std]\nmod child;\npub fn value() -> u32 { child::value() }\npub static DATA: &[u8] = include_bytes!(\"data.bin\");\n")?;
    fs::write(source.join("child.rs"), b"pub fn value() -> u32 { 42 }\n")?;
    fs::write(source.join("data.bin"), [0xff, 0x80, 0, 0x42])?;
    fs::write(source.join("unused.rs"), b"compile_error!(\"not loaded\");")?;
    let source_tree = store.capture_tree(&source)?;
    spec.mounts
        .insert(BuildPath::new(b"/src".to_vec())?, source_tree.id());
    let leases = acquire_execution_inputs(&spec, &store)?;
    let result = execute_observed(
        &spec,
        &store,
        &policy,
        &leases,
        || Ok(()),
        |_| {},
        ObservationAttempt {
            early: None,
            approve_early: None,
            metadata_limit: 64 << 20,
            incremental_seed: None,
            linker: None,
            approve: &mut |status, receipt, _| {
                ensure!(status.success(), "observed compiler failed: {status}");
                let paths = receipt
                    .analyzed_sources()
                    .context("missing completed analysis inventory")?
                    .into_iter()
                    .map(crate::runtime_receipt::ObservedPath::as_bytes)
                    .collect::<BTreeSet<_>>();
                assert_eq!(
                    paths,
                    BTreeSet::from([
                        b"/src/source.rs".as_slice(),
                        b"/src/child.rs".as_slice(),
                        b"/src/data.bin".as_slice(),
                    ])
                );
                Ok(Some(ContentId::of(b"compiler analysis fixture")))
            },
        },
    )?
    .context("missing successful compiler result")?;
    assert!(result.successful_result().is_some());
    Ok(())
}
