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
        let mut current = path(name)?;
        entries.insert(
            current.clone(),
            TreeEntry::File {
                blob: blob(value)?,
                metadata: TreeMetadata::compiler_file(0o644),
            },
        );
        while let Some(parent) = current.parent() {
            entries
                .entry(parent.clone())
                .or_insert(TreeEntry::Directory(TreeMetadata::COMPILER_DIRECTORY));
            current = parent;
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
        compiler_result: None,
        working_inputs: BTreeSet::new(),
        scratch: BTreeSet::new(),
        platform: ContentId::of(b"linux"),
        root: ExecutionRoot {
            id,
            recipe: TreeRecipe::union(TreeMetadata::COMPILER_DIRECTORY, [id]),
        },
        mounts: BTreeMap::new(),
        command: CommandSpec {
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
    record.set_coordinates(BTreeMap::from([(
        absolute("/build")?,
        BTreeSet::from([absolute("/checkout/repo/nested")?]),
    )]))?;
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
    CompilerDependencies::project(
        &graph,
        source,
        blob(binary)?,
        &absolute("/checkout/repo")?,
        |_, map, input| {
            if let Some(role) = map.source_role(source, input, |_| true)? {
                return Ok(role);
            }
            Ok(
                if matches!(&input.location, InputLocation::Root(path) if path.as_bytes() == b"intermediate/library")
                {
                    Role::Generated
                } else {
                    Role::Opaque
                },
            )
        },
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
    let runtime = RuntimeDependencies::new(
        &after,
        ContentId::of(b"runner"),
        BTreeSet::from([path("nested/lib.rs")?, path("fixture")?]),
    )?;
    let inputs = b.with_runtime(&after, runtime)?;
    assert_eq!(
        inputs.paths.get(&path("nested/lib.rs")?),
        Some(&InputKind::Whole)
    );
    assert_eq!(inputs.paths.get(&path("fixture")?), Some(&InputKind::Whole));
    let wrong = RuntimeDependencies::new(&before, ContentId::of(b"runner"), BTreeSet::new())?;
    assert!(changed.with_runtime(&after, wrong).is_err());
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
    let inputs = compile(
        &snapshot,
        b"before",
        b"library",
        b"binary",
        b"macro",
        Origin::Executed,
    )?
    .with_runtime(
        &snapshot,
        RuntimeDependencies::new(&snapshot, ContentId::of(b"runner"), BTreeSet::new())?,
    )?;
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
