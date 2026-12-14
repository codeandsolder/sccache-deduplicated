use super::*;
use crate::{
    Artifact, BuildPath, CommandSpec, ExecutionRoot, ExecutionSpec, OutputKind, OutputSpec,
    ResultManifest, TreeManifest, TreeRecipe, provenance::Origin,
};

fn path(value: &str) -> Result<TreePath> {
    TreePath::new(value.as_bytes().to_vec())
}

fn absolute(value: &str) -> Result<BuildPath> {
    BuildPath::new(value.as_bytes().to_vec())
}

fn blob(value: &[u8]) -> Result<BlobRef> {
    Ok(BlobRef {
        id: ContentId::of(value),
        size: u64::try_from(value.len())?,
    })
}

fn tree(files: &[(&str, &[u8])]) -> Result<TreeManifest> {
    let mut entries = BTreeMap::new();
    for (name, value) in files {
        let current = path(name)?;
        entries.insert(
            current.clone(),
            TreeEntry::File {
                blob: blob(value)?,
                metadata: TreeMetadata::compiler_file(0o644),
            },
        );
        for ancestor in current.ancestors() {
            if !entries.contains_key(ancestor) {
                entries.insert(
                    TreePath::new(ancestor.to_vec())?,
                    TreeEntry::Directory(TreeMetadata::COMPILER_DIRECTORY),
                );
            }
        }
    }
    Ok(TreeManifest {
        root: TreeMetadata::COMPILER_DIRECTORY,
        entries,
    })
}

fn add(
    graph: &mut ProvenanceGraph,
    files: &[(&str, &[u8])],
    output: &[u8],
    stage: &[u8],
    origin: Origin,
) -> Result<()> {
    let input = tree(files)?;
    let id = input.id()?;
    let spec = ExecutionSpec {
        unkeyed_environment: std::collections::BTreeSet::new(),
        late_link: None,
        runtime_dependencies: crate::wire::RuntimeDependencies::Static,
        incremental_auxiliary: None,
        rust_argument_offset: None,
        incremental_toolchain: None,
        early_outputs: std::collections::BTreeSet::new(),
        compiler_result: None,
        working_inputs: BTreeSet::new(),
        working_producer: None,
        scratch: BTreeSet::new(),
        platform: ContentId::of(b"linux"),
        root: ExecutionRoot {
            id,
            recipe: TreeRecipe::union(TreeMetadata::COMPILER_DIRECTORY, [id]),
        },
        mounts: BTreeMap::new(),
        command: CommandSpec {
            address_space: crate::AddressSpaceLayout::Inherited,
            argv0: None,
            executable: absolute("/rustc")?,
            cwd: absolute("/build")?,
            umask: 0o022,
            stdin: None,
            arguments: vec![stage.to_vec()],
            environment: BTreeMap::new(),
        },
        outputs: BTreeMap::from([(
            "output".into(),
            OutputSpec {
                path: absolute("/artifact")?,
                required: true,
                kind: OutputKind::File,
            },
        )]),
    };
    let result = ResultManifest {
        exit_code: 0,
        outputs: BTreeMap::from([(
            "output".into(),
            Artifact::File {
                blob: blob(output)?,
                mode: None,
            },
        )]),
        stdout: None,
        stderr: None,
    };
    let mut record = ActionProvenance::new(&spec, &result, origin)?;
    let mut frontend = crate::provenance::FrontendEvidence {
        coordinates: BTreeMap::from([(
            absolute("/build")?,
            BTreeSet::from([absolute("/checkout/repo/nested")?]),
        )]),
        ..Default::default()
    };
    if stage == b"compile" {
        frontend.outputs.insert(
            "output".into(),
            crate::provenance::ArtifactRole::OrdinaryRustLibrary,
        );
    }
    if stage == b"link" {
        frontend.externs.extend([
            absolute("/intermediate/library")?,
            absolute("/intermediate/macro")?,
        ]);
    }
    record.set_frontend(frontend)?;
    graph.insert(&record, &BTreeMap::from([(id, &input)]), &result)
}

fn mapping() -> Result<WorkspaceMapping> {
    let mut map = WorkspaceMapping::default();
    map.insert(absolute("/build")?, Some(path("nested")?))?;
    Ok(map)
}

fn compile(
    source: &SourceSnapshot<'_>,
    code: &[u8],
    library: &[u8],
    binary: &[u8],
    macro_code: &[u8],
    origin: Origin,
) -> Result<CompilerDependencies> {
    let mut graph = ProvenanceGraph::default();
    add(
        &mut graph,
        &[("build/lib.rs", code)],
        library,
        b"compile",
        origin,
    )?;
    add(
        &mut graph,
        &[
            ("intermediate/library", library),
            ("intermediate/macro", macro_code),
        ],
        binary,
        b"link",
        origin,
    )?;
    CompilerDependencies::from_compiler(
        &graph,
        source,
        blob(binary)?,
        &absolute("/checkout/repo")?,
        &BTreeSet::from([path("nested/lib.rs")?]),
    )
}

#[test]
fn source_and_generated_content_changes_preserve_contract_but_macro_changes_do_not() -> Result<()> {
    let before = tree(&[("nested/lib.rs", b"before"), ("fixture", b"data")])?;
    let after = tree(&[("nested/lib.rs", b"after"), ("fixture", b"data")])?;
    let before = SourceSnapshot::new(&before)?;
    let after = SourceSnapshot::new(&after)?;
    let a = compile(
        &before,
        b"before",
        b"lib one",
        b"test one",
        b"macro",
        Origin::Executed,
    )?;
    let b = compile(
        &after,
        b"after",
        b"lib two",
        b"test two",
        b"macro",
        Origin::CacheHit,
    )?;
    assert_eq!(a.context, b.context);
    assert_eq!(a.paths, b.paths);
    let changed = compile(
        &after,
        b"after",
        b"lib two",
        b"test two",
        b"changed macro",
        Origin::Executed,
    )?;
    assert_ne!(a.context, changed.context);
    let inputs = runtime_inputs(
        &after,
        &b,
        b"test two",
        &[("build/lib.rs", b"after"), ("fixtures/fixture", b"data")],
    )?;
    assert_eq!(
        inputs.paths.get(&path("nested/lib.rs")?),
        Some(&InputKind::Whole)
    );
    assert_eq!(inputs.paths.get(&path("fixture")?), Some(&InputKind::Whole));
    assert!(runtime_inputs(&before, &changed, b"test two", &[]).is_err());
    Ok(())
}

#[test]
fn missing_generated_producer_and_source_mismatch_fail_projection() -> Result<()> {
    let source_tree = tree(&[("nested/lib.rs", b"expected")])?;
    let source = SourceSnapshot::new(&source_tree)?;
    assert!(
        compile(
            &source,
            b"stale",
            b"lib",
            b"binary",
            b"macro",
            Origin::Executed
        )
        .is_err()
    );
    let mut graph = ProvenanceGraph::default();
    add(
        &mut graph,
        &[("intermediate/library", b"missing")],
        b"binary",
        b"link",
        Origin::Executed,
    )?;
    assert!(
        CompilerDependencies::project(
            &graph,
            &source,
            blob(b"binary")?,
            &absolute("/checkout/repo")?,
            |_, _, input| {
                Ok(if input.blob.is_some() {
                    Role::Generated
                } else {
                    Role::Opaque
                })
            }
        )
        .is_err()
    );
    Ok(())
}

#[test]
fn workspace_coordinates_respect_nested_prefixes_and_boundaries() -> Result<()> {
    let mut map = mapping()?;
    map.insert(absolute("/build/other")?, Some(path("sibling")?))?;
    map.insert(absolute("/remapped")?, Some(path("nested")?))?;
    for (logical, expected) in [
        ("build/lib.rs", Some("nested/lib.rs")),
        ("build/other/lib.rs", Some("sibling/lib.rs")),
        ("build-other/lib.rs", None),
        ("remapped/lib.rs", Some("nested/lib.rs")),
    ] {
        assert_eq!(
            map.resolve(&InputLocation::Root(path(logical)?))?,
            expected.map(path).transpose()?
        );
    }
    let mounted = InputLocation::Mount {
        at: absolute("/build/other")?,
        path: path("x.rs")?,
    };
    assert_eq!(map.resolve(&mounted)?, Some(path("sibling/x.rs")?));
    Ok(())
}

#[test]
fn recorded_coordinates_include_nested_and_ancestor_roots() -> Result<()> {
    use crate::provenance::CoordinateMappings;
    let repository = absolute("/checkout/repo")?;
    let mut mappings = CoordinateMappings::from([
        (
            absolute("/build")?,
            BTreeSet::from([absolute("/checkout/repo/nested")?]),
        ),
        (
            absolute("/parent")?,
            BTreeSet::from([absolute("/checkout")?]),
        ),
    ]);
    mappings.insert(
        absolute("/build/target")?,
        BTreeSet::from([absolute("/external/target")?]),
    );
    let map = WorkspaceMapping::from_coordinates(&repository, &mappings)?;
    for (native, expected) in [
        ("/build/lib.rs", Some("nested/lib.rs")),
        ("/build/target/lib.rs", None),
        ("/parent/repo/lib.rs", Some("lib.rs")),
        ("/parent/other/lib.rs", None),
        ("/checkout/repo/lib.rs", Some("lib.rs")),
    ] {
        assert_eq!(
            map.resolve_absolute(&absolute(native)?)?,
            expected.map(path).transpose()?
        );
    }
    mappings
        .get_mut(&absolute("/build")?)
        .context("missing mapping")?
        .insert(absolute("/checkout/repo/other")?);
    assert!(WorkspaceMapping::from_coordinates(&repository, &mappings).is_err());
    Ok(())
}

#[test]
fn projected_parent_presence_does_not_observe_unrelated_children() -> Result<()> {
    let snapshot = tree(&[("nested/lib.rs", b"before"), ("nested/other.rs", b"other")])?;
    let snapshot = SourceSnapshot::new(&snapshot)?;
    let compiled = compile(
        &snapshot,
        b"before",
        b"library",
        b"binary",
        b"macro",
        Origin::Executed,
    )?;
    let inputs = runtime_inputs(&snapshot, &compiled, b"binary", &[])?;
    assert_eq!(
        inputs.paths.get(&path("nested")?),
        Some(&InputKind::DirectoryPresence)
    );
    assert_eq!(
        inputs.kind(&path("nested")?),
        Some(InputKind::DirectoryPresence)
    );
    assert_eq!(inputs.kind(&path("nested/other.rs")?), None);
    Ok(())
}

#[test]
fn cyclic_generated_dependencies_are_not_complete_provenance() -> Result<()> {
    let snapshot = tree(&[("nested/lib.rs", b"source")])?;
    let snapshot = SourceSnapshot::new(&snapshot)?;
    let mut graph = ProvenanceGraph::default();
    add(
        &mut graph,
        &[("intermediate/b", b"B")],
        b"A",
        b"a",
        Origin::Executed,
    )?;
    add(
        &mut graph,
        &[("intermediate/a", b"A")],
        b"B",
        b"b",
        Origin::Executed,
    )?;
    assert!(
        CompilerDependencies::project(
            &graph,
            &snapshot,
            blob(b"A")?,
            &absolute("/checkout/repo")?,
            |_, _, input| {
                Ok(if input.blob.is_some() {
                    Role::Generated
                } else {
                    Role::Opaque
                })
            }
        )
        .is_err()
    );
    Ok(())
}

fn runtime_spec(root: &TreeManifest) -> Result<ExecutionSpec> {
    let id = root.id()?;
    Ok(ExecutionSpec {
        unkeyed_environment: std::collections::BTreeSet::new(),
        late_link: None,
        runtime_dependencies: crate::wire::RuntimeDependencies::Static,
        incremental_auxiliary: None,
        rust_argument_offset: None,
        incremental_toolchain: None,
        early_outputs: std::collections::BTreeSet::new(),
        compiler_result: None,
        working_inputs: BTreeSet::new(),
        working_producer: None,
        scratch: BTreeSet::new(),
        platform: ContentId::of(b"runtime"),
        root: ExecutionRoot {
            id,
            recipe: TreeRecipe::union(TreeMetadata::COMPILER_DIRECTORY, [id]),
        },
        mounts: BTreeMap::new(),
        command: CommandSpec {
            address_space: crate::AddressSpaceLayout::Inherited,
            argv0: None,
            executable: absolute("/bin/test")?,
            cwd: absolute("/")?,
            umask: 0o022,
            stdin: None,
            arguments: vec![b"test".to_vec()],
            environment: BTreeMap::new(),
        },
        outputs: BTreeMap::new(),
    })
}

fn runtime_mapping() -> Result<WorkspaceMapping> {
    let mut map = mapping()?;
    map.insert(absolute("/fixtures")?, None)?;
    Ok(map)
}

fn project_runtime(
    source: &SourceSnapshot<'_>,
    spec: &ExecutionSpec,
    trees: &BTreeMap<TreeId, &TreeManifest>,
    mapping: &WorkspaceMapping,
    images: &BTreeMap<BuildPath, &CompilerDependencies>,
) -> Result<crate::test_runtime::impact::TestInputs> {
    RuntimeInputs::new(source, spec, trees, mapping, images)?.bind(spec)
}

fn runtime_inputs(
    source: &SourceSnapshot<'_>,
    compiler: &CompilerDependencies,
    binary: &[u8],
    extras: &[(&str, &[u8])],
) -> Result<crate::test_runtime::impact::TestInputs> {
    let mut files = vec![("bin/test", binary)];
    files.extend_from_slice(extras);
    let root = tree(&files)?;
    let spec = runtime_spec(&root)?;
    project_runtime(
        source,
        &spec,
        &BTreeMap::from([(root.id()?, &root)]),
        &runtime_mapping()?,
        &BTreeMap::from([(absolute("/bin/test")?, compiler)]),
    )
}

#[test]
fn runtime_rebuilt_image_is_projected_but_unclassified_alias_is_exact() -> Result<()> {
    let before = tree(&[("nested/lib.rs", b"before")])?;
    let after = tree(&[("nested/lib.rs", b"after")])?;
    let before = SourceSnapshot::new(&before)?;
    let after = SourceSnapshot::new(&after)?;
    let a = compile(
        &before,
        b"before",
        b"lib one",
        b"test one",
        b"macro",
        Origin::Executed,
    )?;
    let b = compile(
        &after,
        b"after",
        b"lib two",
        b"test two",
        b"macro",
        Origin::CacheHit,
    )?;
    let old = runtime_inputs(&before, &a, b"test one", &[])?;
    let new = runtime_inputs(&after, &b, b"test two", &[])?;
    assert!(old.same_contract(&new));
    let old_alias = runtime_inputs(&before, &a, b"test one", &[("bin/alias", b"test one")])?;
    let new_alias = runtime_inputs(&after, &b, b"test two", &[("bin/alias", b"test two")])?;
    assert!(!old_alias.same_contract(&new_alias));
    assert!(runtime_inputs(&after, &b, b"wrong artifact", &[]).is_err());
    Ok(())
}

#[test]
fn runtime_mounted_fixture_and_environment_invalidate_contract() -> Result<()> {
    let source_tree = tree(&[("nested/lib.rs", b"source"), ("fixture", b"one")])?;
    let source = SourceSnapshot::new(&source_tree)?;
    let compiled = compile(
        &source,
        b"source",
        b"library",
        b"binary",
        b"macro",
        Origin::Executed,
    )?;
    let root = tree(&[("bin/test", b"binary"), ("fixtures/hidden", b"hidden")])?;
    let mounted = tree(&[("fixture", b"one")])?;
    let changed = tree(&[("fixture", b"two")])?;
    let images = BTreeMap::from([(absolute("/bin/test")?, &compiled)]);
    let mapping = runtime_mapping()?;
    let mut spec = runtime_spec(&root)?;
    let mount = absolute("/fixtures")?;
    spec.mounts.insert(mount.clone(), mounted.id()?);
    let trees = BTreeMap::from([
        (root.id()?, &root),
        (mounted.id()?, &mounted),
        (changed.id()?, &changed),
    ]);
    let first = project_runtime(&source, &spec, &trees, &mapping, &images)?;
    assert_eq!(first.paths.get(&path("fixture")?), Some(&InputKind::Whole));
    spec.mounts.insert(mount, changed.id()?);
    let second = project_runtime(&source, &spec, &trees, &mapping, &images)?;
    assert!(!first.same_contract(&second));
    spec.command
        .environment
        .insert(b"MODE".to_vec(), b"changed".to_vec());
    let third = project_runtime(&source, &spec, &trees, &mapping, &images)?;
    assert!(!second.same_contract(&third));
    assert!(
        project_runtime(
            &source,
            &spec,
            &BTreeMap::from([(root.id()?, &root)]),
            &mapping,
            &images
        )
        .is_err()
    );
    Ok(())
}

#[test]
fn runtime_requires_every_declared_child_image() -> Result<()> {
    let source_tree = tree(&[("nested/lib.rs", b"source")])?;
    let source = SourceSnapshot::new(&source_tree)?;
    let parent = compile(
        &source,
        b"source",
        b"lib",
        b"parent",
        b"macro",
        Origin::Executed,
    )?;
    let child = compile(
        &source,
        b"source",
        b"lib",
        b"child",
        b"macro",
        Origin::Executed,
    )?;
    let root = tree(&[("bin/test", b"parent"), ("bin/child", b"child")])?;
    let spec = runtime_spec(&root)?;
    let trees = BTreeMap::from([(root.id()?, &root)]);
    let mut images = BTreeMap::from([
        (absolute("/bin/test")?, &parent),
        (absolute("/bin/child")?, &child),
    ]);
    let map = runtime_mapping()?;
    project_runtime(&source, &spec, &trees, &map, &images)?;
    images.insert(absolute("/bin/absent")?, &child);
    assert!(project_runtime(&source, &spec, &trees, &map, &images).is_err());
    Ok(())
}

#[test]
fn runtime_stdin_is_exact_and_hidden_root_content_is_not_visible() -> Result<()> {
    use crate::CommandInput;

    let source_tree = tree(&[("nested/lib.rs", b"source")])?;
    let source = SourceSnapshot::new(&source_tree)?;
    let compiled = compile(
        &source,
        b"source",
        b"library",
        b"binary",
        b"macro",
        Origin::Executed,
    )?;
    let root_a = tree(&[("bin/test", b"binary"), ("fixtures/hidden", b"one")])?;
    let root_b = tree(&[("bin/test", b"binary"), ("fixtures/hidden", b"two")])?;
    let mounted = tree(&[("visible", b"constant")])?;
    let stdin = tree(&[("stream", b"input")])?;
    let mapping = runtime_mapping()?;
    let images = BTreeMap::from([(absolute("/bin/test")?, &compiled)]);
    let trees = BTreeMap::from([
        (root_a.id()?, &root_a),
        (root_b.id()?, &root_b),
        (mounted.id()?, &mounted),
        (stdin.id()?, &stdin),
    ]);
    let project = |root: &TreeManifest, input: Option<CommandInput>| -> Result<_> {
        let mut spec = runtime_spec(root)?;
        spec.mounts.insert(absolute("/fixtures")?, mounted.id()?);
        spec.command.stdin = input;
        project_runtime(&source, &spec, &trees, &mapping, &images)
    };
    let a = project(&root_a, None)?;
    let b = project(&root_b, None)?;
    assert!(a.same_contract(&b));
    let input = CommandInput {
        tree: stdin.id()?,
        blob: blob(b"input")?,
    };
    assert!(!b.same_contract(&project(&root_b, Some(input))?));
    assert!(
        project(
            &root_b,
            Some(CommandInput {
                blob: blob(b"missing")?,
                ..input
            })
        )
        .is_err()
    );
    Ok(())
}

#[test]
fn shared_namespace_binds_distinct_commands_without_copying_dependency_paths() -> Result<()> {
    let source_tree = tree(&[("nested/lib.rs", b"source")])?;
    let source = SourceSnapshot::new(&source_tree)?;
    let compiled = compile(
        &source,
        b"source",
        b"library",
        b"binary",
        b"macro",
        Origin::Executed,
    )?;
    let root = tree(&[("bin/test", b"binary")])?;
    let trees = BTreeMap::from([(root.id()?, &root)]);
    let images = BTreeMap::from([(absolute("/bin/test")?, &compiled)]);
    let mut spec = runtime_spec(&root)?;
    let namespace = RuntimeInputs::new(&source, &spec, &trees, &runtime_mapping()?, &images)?;
    let first = namespace.bind(&spec)?;
    spec.command.arguments.push(b"other test".to_vec());
    let second = namespace.bind(&spec)?;
    assert!(!first.same_contract(&second));
    assert_eq!(first.paths, second.paths);
    assert_eq!(
        first.kind(&TreePath::new(b"nested/lib.rs".to_vec())?),
        Some(InputKind::Code)
    );
    assert_eq!(namespace.source(), source.id());
    spec.root.id = TreeId(ContentId::of(b"wrong root").0);
    assert!(namespace.bind(&spec).is_err());
    Ok(())
}
