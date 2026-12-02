use super::*;
use crate::{
    Artifact, BlobRef, CommandSpec, CompilerResultIdentity, ExecutionRoot, OutputKind, TreeEntry,
    TreeMetadata, TreePath, TreeRecipe,
};

fn blob(bytes: &[u8]) -> Result<BlobRef> {
    Ok(BlobRef {
        id: ContentId::of(bytes),
        size: u64::try_from(bytes.len())?,
    })
}

fn tree(name: &[u8], bytes: &[u8]) -> Result<TreeManifest> {
    Ok(TreeManifest {
        root: TreeMetadata::COMPILER_DIRECTORY,
        entries: BTreeMap::from([(
            TreePath::new(name.to_vec())?,
            TreeEntry::File {
                blob: blob(bytes)?,
                metadata: TreeMetadata::compiler_file(0o644),
            },
        )]),
    })
}

fn spec(tree: &TreeManifest, identity: &[u8]) -> Result<ExecutionSpec> {
    let id = tree.id()?;
    Ok(ExecutionSpec {
        compiler_result: Some(CompilerResultIdentity {
            semantic: ContentId::of(identity),
        }),
        working_inputs: BTreeSet::new(),
        scratch: BTreeSet::new(),
        platform: ContentId::of(b"linux"),
        root: ExecutionRoot {
            id,
            recipe: TreeRecipe::union(TreeMetadata::COMPILER_DIRECTORY, [id]),
        },
        mounts: BTreeMap::new(),
        command: CommandSpec {
            executable: BuildPath::new(b"/rustc".to_vec())?,
            cwd: BuildPath::new(b"/".to_vec())?,
            umask: 0o022,
            stdin: None,
            arguments: vec![b"source".to_vec()],
            environment: BTreeMap::from([(
                b"PRIVATE_VALUE".to_vec(),
                b"private-example-value".to_vec(),
            )]),
        },
        outputs: BTreeMap::from([(
            "artifact".into(),
            OutputSpec {
                path: BuildPath::new(b"/artifact".to_vec())?,
                required: true,
                kind: OutputKind::File,
            },
        )]),
    })
}

fn result(bytes: &[u8]) -> Result<ResultManifest> {
    Ok(ResultManifest {
        outputs: BTreeMap::from([(
            "artifact".into(),
            Artifact::File {
                blob: blob(bytes)?,
                mode: None,
            },
        )]),
        stdout: None,
        stderr: None,
    })
}

#[test]
fn same_semantic_key_does_not_replace_exact_admitted_provenance() -> Result<()> {
    let first = tree(b"source", b"first")?;
    let second = tree(b"source", b"second")?;
    let output = result(b"same output")?;
    let a = ActionProvenance::new(&spec(&first, b"semantic")?, &output, Origin::Executed)?;
    let b = ActionProvenance::new(&spec(&second, b"semantic")?, &output, Origin::CacheHit)?;
    assert_eq!(a.action(), b.action());
    assert_eq!(a.result(), b.result());
    assert_ne!(a.id()?, b.id()?);
    assert_eq!(b.origin(), Origin::CacheHit);
    assert_eq!(
        a.verify(&BTreeMap::from([(first.id()?, &first)]), &output)?,
        first
    );
    assert!(
        a.verify(&BTreeMap::from([(first.id()?, &second)]), &output)
            .is_err()
    );
    assert!(
        a.verify(&BTreeMap::from([(first.id()?, &first)]), &result(b"wrong")?)
            .is_err()
    );
    let bytes = bincode::serialize(&a)?;
    assert!(
        !bytes
            .windows(b"private-example-value".len())
            .any(|window| window == b"private-example-value")
    );
    Ok(())
}

#[test]
fn all_matching_producers_and_transitive_sources_are_retained() -> Result<()> {
    let mut graph = ProvenanceGraph::default();
    let mut records = Vec::new();
    for (name, input, output) in [
        (
            b"source-a".as_slice(),
            b"a".as_slice(),
            b"library".as_slice(),
        ),
        (
            b"source-b".as_slice(),
            b"b".as_slice(),
            b"library".as_slice(),
        ),
        (
            b"intermediate".as_slice(),
            b"library".as_slice(),
            b"binary".as_slice(),
        ),
    ] {
        let tree = tree(name, input)?;
        let result = result(output)?;
        let record = ActionProvenance::new(&spec(&tree, name)?, &result, Origin::CacheHit)?;
        graph.insert(&record, &BTreeMap::from([(tree.id()?, &tree)]), &result)?;
        records.push(record.id()?);
    }
    let closure = graph.closure(blob(b"binary")?, |_, input| {
        matches!(&input.location, InputLocation::Root(path) if path.as_bytes() == b"intermediate")
    })?;
    assert_eq!(closure.actions, records.into_iter().collect());
    assert!(
        graph
            .closure(blob(b"binary")?, |_, input| input.blob.is_some())
            .is_err()
    );
    assert!(graph.closure(blob(b"absent")?, |_, _| false).is_err());
    Ok(())
}

#[test]
fn self_output_is_not_independent_producer_evidence() -> Result<()> {
    let input = tree(b"intermediate", b"same")?;
    let output = result(b"same")?;
    let record = ActionProvenance::new(&spec(&input, b"self")?, &output, Origin::Executed)?;
    let mut graph = ProvenanceGraph::default();
    graph.insert(&record, &BTreeMap::from([(input.id()?, &input)]), &output)?;
    assert!(
        graph
            .closure(blob(b"same")?, |_, input| input.blob.is_some())
            .is_err()
    );
    assert_eq!(
        graph.closure(blob(b"same")?, |_, _| false)?.actions.len(),
        1
    );
    Ok(())
}

#[test]
fn altered_output_contract_is_not_valid_provenance() -> Result<()> {
    let input = tree(b"source", b"input")?;
    let output = result(b"output")?;
    let mut record = ActionProvenance::new(&spec(&input, b"test")?, &output, Origin::Executed)?;
    record
        .outputs
        .get_mut("artifact")
        .context("missing output")?
        .path = BuildPath::new(b"/different".to_vec())?;
    assert!(
        record
            .verify(&BTreeMap::from([(input.id()?, &input)]), &output)
            .is_err()
    );
    Ok(())
}

#[cfg(all(target_os = "linux", feature = "mapping"))]
#[test]
fn journal_deduplicates_metadata_and_rejects_missing_or_corrupt_objects() -> Result<()> {
    use crate::{MappedTree, PreparedTree, ReferenceBlobProvider};
    let temp = tempfile::tempdir()?;
    let journal = ProvenanceJournal::open(temp.path().join("evidence"), 1024 * 1024)?;
    let mut mapped = MappedTree::new(TreeMetadata::COMPILER_DIRECTORY);
    mapped.add_bytes(
        TreePath::new(b"source".to_vec())?,
        b"input".to_vec(),
        TreeMetadata::compiler_file(0o644),
    )?;
    let input = mapped.prepare()?;
    let action = spec(input.manifest(), b"test")?;
    let result = result(b"output")?;
    let executed = journal.record(
        &action,
        std::slice::from_ref(&input),
        &result,
        Origin::Executed,
        CoordinateMappings::new(),
    )?;
    let provider = ReferenceBlobProvider::new(|_| {
        anyhow::bail!("metadata capture must never read leased bytes")
    });
    let referenced = PreparedTree::from_references(input.manifest().clone(), &provider)?;
    let hit = journal.record(
        &action,
        &[referenced],
        &result,
        Origin::CacheHit,
        CoordinateMappings::new(),
    )?;
    assert_ne!(executed, hit);
    let graph = journal.graph()?;
    assert_eq!(
        graph.closure(blob(b"output")?, |_, _| false)?.actions,
        BTreeSet::from([executed, hit])
    );
    let record = graph.action(hit).context("missing hit evidence")?;
    assert_eq!(
        record
            .references()
            .get(&input.id())
            .and_then(|refs| refs.get(&ContentId::of(b"input"))),
        Some(&5)
    );
    let root = temp.path().join("evidence");
    assert_eq!(std::fs::read_dir(root.join("trees"))?.count(), 1);
    assert_eq!(std::fs::read_dir(root.join("results"))?.count(), 1);
    assert_eq!(std::fs::read_dir(root.join("actions"))?.count(), 2);
    let tree_path = root
        .join("trees")
        .join(blake3::Hash::from_bytes(input.id().0).to_hex().as_str());
    std::fs::write(&tree_path, b"invalid")?;
    assert!(journal.graph().is_err());
    std::fs::remove_file(tree_path)?;
    assert!(journal.graph().is_err());
    assert!(
        journal
            .record(
                &action,
                &[],
                &result,
                Origin::Executed,
                CoordinateMappings::new()
            )
            .is_err()
    );
    Ok(())
}

#[test]
fn actual_mount_and_hardlink_topology_controls_observations() -> Result<()> {
    let path = |bytes: &[u8]| TreePath::new(bytes.to_vec());
    let mut root = tree(b"source", b"root source")?;
    root.entries.insert(
        path(b"mounted")?,
        TreeEntry::Directory(TreeMetadata::COMPILER_DIRECTORY),
    );
    root.entries.insert(
        path(b"mounted/hidden")?,
        TreeEntry::File {
            blob: blob(b"hidden")?,
            metadata: TreeMetadata::compiler_file(0o644),
        },
    );
    let mut mount = tree(b"file", b"mounted bytes")?;
    mount
        .entries
        .insert(path(b"alias")?, TreeEntry::Hardlink(path(b"file")?));
    let mut spec = spec(&root, b"mount test")?;
    spec.mounts
        .insert(BuildPath::new(b"/mounted".to_vec())?, mount.id()?);
    let output = result(b"artifact")?;
    let record = ActionProvenance::new(&spec, &output, Origin::Executed)?;
    let mut graph = ProvenanceGraph::default();
    graph.insert(
        &record,
        &BTreeMap::from([(root.id()?, &root), (mount.id()?, &mount)]),
        &output,
    )?;
    let mut observations = BTreeMap::new();
    graph.visit_inputs(record.id()?, |input| {
        observations.insert(input.location, input.blob);
        Ok(())
    })?;
    assert!(!observations.contains_key(&InputLocation::Root(path(b"mounted/hidden")?)));
    let mounted = |name| -> Result<_> {
        Ok(InputLocation::Mount {
            at: BuildPath::new(b"/mounted".to_vec())?,
            path: path(name)?,
        })
    };
    for name in [b"file".as_slice(), b"alias".as_slice()] {
        assert_eq!(
            observations.get(&mounted(name)?),
            Some(&Some(blob(b"mounted bytes")?))
        );
    }
    assert!(observations.contains_key(&InputLocation::RootDirectory));
    assert!(
        observations.contains_key(&InputLocation::MountRoot(BuildPath::new(
            b"/mounted".to_vec()
        )?))
    );
    Ok(())
}

#[test]
fn append_deltas_and_diagnostics_are_not_artifact_producers() -> Result<()> {
    let input = tree(b"source", b"input")?;
    let mut spec = spec(&input, b"test")?;
    spec.outputs
        .get_mut("artifact")
        .context("missing output")?
        .kind = OutputKind::AppendFile;
    let output = ResultManifest {
        outputs: BTreeMap::from([(
            "artifact".into(),
            Artifact::AppendFile {
                blob: blob(b"delta")?,
                mode: None,
            },
        )]),
        stdout: Some(blob(b"diagnostic")?),
        stderr: None,
    };
    let record = ActionProvenance::new(&spec, &output, Origin::Executed)?;
    let mut graph = ProvenanceGraph::default();
    graph.insert(&record, &BTreeMap::from([(input.id()?, &input)]), &output)?;
    for bytes in [b"delta".as_slice(), b"diagnostic".as_slice()] {
        assert!(graph.closure(blob(bytes)?, |_, _| false).is_err());
    }
    Ok(())
}
