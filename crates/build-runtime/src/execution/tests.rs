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
) -> Result<(TreeManifest, crate::TreeId)> {
    let shell = shell_root(store)?;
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
        late_link: None,
        early_outputs: std::collections::BTreeSet::new(),
        compiler_result: None,
        working_inputs: std::collections::BTreeSet::new(),
        scratch: std::collections::BTreeSet::new(),
        platform,
        root: ExecutionRoot {
            id: first,
            recipe: TreeRecipe::union(metadata(0o755), [first]),
        },
        mounts: BTreeMap::new(),
        command: CommandSpec {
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
fn command_stdin_is_read_from_its_declared_unmounted_tree() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let store = NativeStore::open(&dir.path().join("store"))?;
    let root = shell_root(&store)?;
    let (mut spec, policy) = shell_output_fixture(
        dir.path(),
        root,
        ContentId::of(b"stdin"),
        br#"test ! -e /stdin; IFS= read -r line; printf '%s' "$line" > /out/nested/object"#,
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
    assert_eq!(run(&spec)?, b"gamma:new");
    let target = store.lookup_tree(second)?.context("target root missing")?;
    let view =
        store.mount_tree_protected(target, parent, &[PathBuf::from("out")], &mut || Ok(()))?;
    let bindings = view.overlay_bindings().collect::<Vec<_>>();
    assert_eq!(bindings.len(), 1);
    assert_eq!(bindings[0].0, &TreePath::new(b"src/work".to_vec())?);
    assert_eq!(
        fs::metadata(bindings[0].1.join("source"))?.ino(),
        fs::metadata(bindings[0].1.join("alias"))?.ino()
    );
    Ok(())
}

#[test]
#[ignore = "requires Linux Bubblewrap and ldd"]
fn distinct_roots_execute_their_own_source_bytes_via_cached_file_overlays() -> Result<()> {
    let temporary = tempfile::tempdir()?;
    let store = NativeStore::open(&temporary.path().join("store"))?;
    let toolchain = shell_root(&store)?;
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
    assert_eq!(output(&spec)?, b"second");
    let target = store.lookup_tree(second)?.context("second input missing")?;
    let view = store.mount_tree_protected(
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
        late_link: None,
        early_outputs: std::collections::BTreeSet::new(),
        compiler_result: None,
        working_inputs: std::collections::BTreeSet::new(),
        scratch: std::collections::BTreeSet::new(),
        platform, root: ExecutionRoot { id: root, recipe: TreeRecipe::union(metadata(0o755), [root]) },
        mounts: BTreeMap::from([(BuildPath::new(b"/src".to_vec())?, src)]),
        command: CommandSpec {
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

    // A preexisting input cannot silently serve as a compiler output.
    spec.outputs.get_mut("object").context("output")?.path =
        BuildPath::new(b"/src/input".to_vec())?;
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
        late_link: None,
        early_outputs: std::collections::BTreeSet::new(),
        compiler_result: None,
        working_inputs: std::collections::BTreeSet::new(),
        scratch: std::collections::BTreeSet::new(),
        platform: ContentId::of(b"platform"),
        root: ExecutionRoot {
            id: crate::TreeId([0; 32]),
            recipe: TreeRecipe::union(metadata(0o755), [crate::TreeId([0; 32])]),
        },
        mounts: BTreeMap::new(),
        command: CommandSpec {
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
        late_link: None,
        early_outputs: std::collections::BTreeSet::new(),
        compiler_result: Some(CompilerResultIdentity {
            semantic: ContentId::of(b"compiler"),
        }),
        working_inputs: std::collections::BTreeSet::new(),
        scratch: std::collections::BTreeSet::new(),
        platform: ContentId::of(b"platform"),
        root: ExecutionRoot {
            id: crate::TreeId([0; 32]),
            recipe: TreeRecipe::union(metadata(0o755), [crate::TreeId([0; 32])]),
        },
        mounts: BTreeMap::new(),
        command: CommandSpec {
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
            },
        )]);
        Ok(ResultManifest {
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
            outputs: BTreeMap::from([("obj".into(), Artifact::File { blob, mode: None })]),
            stdout: None,
            stderr: None,
        },
        files: capture.files,
        staged: capture.staged,
        encoding: BlobEncoding::ZstdChunks,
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
    store.admit_captured_group(&mut existing, &mut staged)?;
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
        matches!(store.admit_captured_group(&mut existing, &mut [staged]), Err(error) if error.is::<crate::StageSpaceTooLarge>())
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
        _early_leases: Vec::new(),
    };
    drop(capture.budget);
    let mut staged = result.seal_staged(existing.missing()).await?;
    assert_eq!(store.space_status()?.staged_bytes, Some(footprint));
    assert!(
        matches!(store.admit_captured_group(&mut existing, &mut staged),
        Err(error) if error.is::<crate::StageSpaceExhausted>())
    );
    assert_eq!(store.space_status()?.reserved_bytes, Some(0));
    drop(blocker_lease);
    store.maintain_space()?;
    store.admit_captured_group(&mut existing, &mut staged)?;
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
    let (immutable, base) = shell_with_immutable_file(&store, b"out/library", b"external")?;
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

/// Dynamic compiler dumps share a writable directory with source files and
/// independently named output files. The latter must not be captured twice.
#[test]
#[ignore = "requires Linux Bubblewrap and ldd"]
fn generated_files_capture_only_additions_and_preserve_required_files() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let store = NativeStore::open(&temp.path().join("store"))?;
    let (_, base) = shell_with_immutable_file(&store, b"out/source", b"immutable source")?;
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

#[test]
#[ignore = "requires Linux Bubblewrap and ldd"]
fn live_linker_preserves_codegen_and_post_link_processing() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let store = NativeStore::open(&dir.path().join("store"))?;
    let root = shell_root_with_tools(
        &store,
        &[
            "/bin/sh",
            "/usr/bin/mkdir",
            "/usr/bin/mkfifo",
            "/usr/bin/cat",
        ],
    )?;
    let (mut spec, policy) = shell_output_fixture(
        dir.path(),
        root,
        ContentId::of(b"live-link"),
        br#"set -eu
printf 'codegen\n' > /tmp/generated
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
test -f /out/nested/late.a
test ! -e /src/late.a
printf 'post-link\n' >> /out/nested/object
"#,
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
    let mut extended_inputs = inputs.clone();
    extended_inputs.push(late_lease);
    let recipe = TreeRecipe::union(metadata(0o755), [root, late]);
    let extended_root = ExecutionRoot {
        id: store.lease_recipe(&recipe)?.id(),
        recipe,
    };
    let mut count = 0;
    let mut resolve = |request: &LinkRequest,
                       execution: &LinkExecution<'_>,
                       check: &mut Checkpoint<'_>| {
        count += 1;
        assert_eq!(
            request.arguments,
            [b"/tmp/generated".to_vec(), b"/out/nested/object".to_vec()]
        );
        execution.run_extended(&CommandSpec {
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
