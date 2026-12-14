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
        unkeyed_environment: std::collections::BTreeSet::new(),
        late_link: None,
        runtime_dependencies: crate::wire::RuntimeDependencies::Static,
        incremental_auxiliary: None,
        rust_argument_offset: None,
        incremental_toolchain: None,
        early_outputs: std::collections::BTreeSet::new(),
        compiler_result: Some(CompilerResultIdentity {
            semantic: ContentId::of(identity),
        }),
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
        exit_code: 0,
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
    let bytes = sccache_binary_codec::encoding().encode(&a)?;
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
        FrontendEvidence::default(),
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
        FrontendEvidence::default(),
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
                FrontendEvidence::default()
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
    mount.entries.insert(
        path(b"symlink")?,
        TreeEntry::Symlink {
            target: b"missing".to_vec(),
            modified: TreeMetadata::COMPILER_DIRECTORY.modified,
        },
    );
    mount.entries.insert(
        path(b"symlink-alias")?,
        TreeEntry::Hardlink(path(b"symlink")?),
    );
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
    for name in [b"symlink".as_slice(), b"symlink-alias".as_slice()] {
        assert_eq!(observations.get(&mounted(name)?), Some(&None));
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
        exit_code: 0,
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

#[test]
fn ordinary_artifact_requires_consumer_role_and_unanimous_producer_role() -> Result<()> {
    let source = tree(b"source", b"source")?;
    let output = result(b"ordinary library")?;
    let producer_spec = spec(&source, b"producer")?;
    let mut producer = ActionProvenance::new(&producer_spec, &output, Origin::Executed)?;
    producer.set_frontend(FrontendEvidence {
        outputs: BTreeMap::from([("artifact".into(), ArtifactRole::OrdinaryRustLibrary)]),
        ..Default::default()
    })?;
    let mut graph = ProvenanceGraph::default();
    graph.insert(
        &producer,
        &BTreeMap::from([(source.id()?, &source)]),
        &output,
    )?;
    let input_tree = tree(b"library", b"ordinary library")?;
    let input = ObservedInput {
        location: InputLocation::Root(TreePath::new(b"library".to_vec())?),
        entry: input_tree
            .entries
            .values()
            .next()
            .context("missing input")?
            .clone(),
        blob: Some(blob(b"ordinary library")?),
    };
    let mut consumer = ActionProvenance::new(
        &spec(&input_tree, b"consumer")?,
        &result(b"binary")?,
        Origin::Executed,
    )?;
    assert!(!graph.is_generated_input(&consumer, &input)?);
    consumer.set_frontend(FrontendEvidence {
        externs: BTreeSet::from([BuildPath::new(b"/library".to_vec())?]),
        ..Default::default()
    })?;
    assert!(graph.is_generated_input(&consumer, &input)?);
    let alias = ObservedInput {
        location: InputLocation::Root(TreePath::new(b"unrelated".to_vec())?),
        ..input.clone()
    };
    assert!(!graph.is_generated_input(&consumer, &alias)?);
    let opaque = ActionProvenance::new(&producer_spec, &output, Origin::CacheHit)?;
    graph.insert(&opaque, &BTreeMap::from([(source.id()?, &source)]), &output)?;
    assert!(!graph.is_generated_input(&consumer, &input)?);
    assert_eq!(
        graph
            .producers(blob(b"ordinary library")?)
            .context("missing producers")?
            .len(),
        2
    );
    Ok(())
}

#[test]
fn frontend_output_roles_must_match_declared_artifact_kind() -> Result<()> {
    let tree = tree(b"source", b"source")?;
    let mut record = ActionProvenance::new(
        &spec(&tree, b"producer")?,
        &result(b"output")?,
        Origin::Executed,
    )?;
    for (name, role) in [
        ("unknown", ArtifactRole::OrdinaryRustLibrary),
        ("artifact", ArtifactRole::RustCodegen),
    ] {
        assert!(
            record
                .set_frontend(FrontendEvidence {
                    outputs: BTreeMap::from([(name.into(), role)]),
                    ..Default::default()
                })
                .is_err()
        );
    }
    assert!(record.output_role("artifact").is_none());
    Ok(())
}

#[test]
fn codegen_role_requires_the_actual_admitted_output_tree() -> Result<()> {
    use crate::TreeLayer;
    let source = tree(b"source", b"source")?;
    let generated = tree(b"stage", b"object")?;
    let mut producer_spec = spec(&source, b"producer")?;
    producer_spec.compiler_result = None;
    producer_spec
        .outputs
        .get_mut("artifact")
        .context("missing output")?
        .kind = OutputKind::GeneratedTree;
    let result = ResultManifest {
        exit_code: 0,
        outputs: BTreeMap::from([(
            "artifact".into(),
            Artifact::GeneratedTree(generated.clone()),
        )]),
        stdout: None,
        stderr: None,
    };
    let mut producer = ActionProvenance::new(&producer_spec, &result, Origin::Executed)?;
    producer.set_frontend(FrontendEvidence {
        outputs: BTreeMap::from([("artifact".into(), ArtifactRole::RustCodegen)]),
        ..Default::default()
    })?;
    let mut graph = ProvenanceGraph::default();
    graph.insert(
        &producer,
        &BTreeMap::from([(source.id()?, &source)]),
        &result,
    )?;
    let mut consumer_spec = spec(&source, b"consumer")?;
    consumer_spec.compiler_result = None;
    let working = TreePath::new(b"artifact".to_vec())?;
    consumer_spec
        .outputs
        .get_mut("artifact")
        .context("missing output")?
        .kind = OutputKind::GeneratedTree;
    consumer_spec.working_inputs.insert(working.clone());
    let mut recipe = consumer_spec.root.recipe.clone();
    recipe.layers.push(TreeLayer {
        kind: crate::TreeLayerKind::Immutable,
        tree: generated.id()?,
        source: None,
        destination: Some(working),
    });
    consumer_spec.root = ExecutionRoot::resolve(
        recipe,
        &BTreeMap::from([(source.id()?, &source), (generated.id()?, &generated)]),
    )?;
    let consumer = ActionProvenance::new(&consumer_spec, &result, Origin::Executed)?;
    let input = ObservedInput {
        location: InputLocation::Root(TreePath::new(b"artifact/stage".to_vec())?),
        entry: generated
            .entries
            .values()
            .next()
            .context("missing stage")?
            .clone(),
        blob: Some(blob(b"object")?),
    };
    assert!(graph.is_generated_input(&consumer, &input)?);
    let unrelated = tree(b"different", b"object")?;
    let mut recipe = consumer_spec.root.recipe.clone();
    recipe
        .layers
        .last_mut()
        .context("missing working layer")?
        .tree = unrelated.id()?;
    consumer_spec.root = ExecutionRoot::resolve(
        recipe,
        &BTreeMap::from([(source.id()?, &source), (unrelated.id()?, &unrelated)]),
    )?;
    let other = ActionProvenance::new(&consumer_spec, &result, Origin::Executed)?;
    let alias = ObservedInput {
        location: InputLocation::Root(TreePath::new(b"artifact/different".to_vec())?),
        ..input
    };
    assert!(!graph.is_generated_input(&other, &alias)?);
    Ok(())
}

#[test]
fn opaque_working_set_traces_producer_across_physical_variants() -> Result<()> {
    use crate::TreeLayer;
    let source = tree(b"source", b"source")?;
    let generated = tree(b"new-nonce.rcgu.o", b"current object")?;
    let historical = tree(b"old-nonce.rcgu.o", b"historical object")?;
    let mut producer_spec = spec(&source, b"producer")?;
    producer_spec
        .outputs
        .get_mut("artifact")
        .context("missing output")?
        .kind = OutputKind::GeneratedTree;
    let generated_result = ResultManifest {
        exit_code: 0,
        outputs: BTreeMap::from([("artifact".into(), Artifact::GeneratedTree(generated))]),
        stdout: None,
        stderr: None,
    };
    let mut producer = ActionProvenance::new(&producer_spec, &generated_result, Origin::Executed)?;
    producer.set_frontend(FrontendEvidence {
        outputs: BTreeMap::from([("artifact".into(), ArtifactRole::RustCodegen)]),
        ..Default::default()
    })?;
    let mut consumer = spec(&source, b"consumer")?;
    consumer.compiler_result = None;
    consumer.runtime_dependencies = crate::wire::RuntimeDependencies::Verified {
        evidence: ContentId::of(b"external observations"),
    };
    consumer.scratch.insert(BuildPath::new(b"/work".to_vec())?);
    let placement = TreePath::new(b"work".to_vec())?;
    consumer.working_inputs.insert(placement.clone());
    consumer.working_producer = Some(producer.action());
    let mut recipe = consumer.root.recipe.clone();
    recipe.layers.push(TreeLayer {
        kind: crate::TreeLayerKind::Immutable,
        tree: historical.id()?,
        source: None,
        destination: Some(placement),
    });
    let trees = BTreeMap::from([(source.id()?, &source), (historical.id()?, &historical)]);
    consumer.root = ExecutionRoot::resolve(recipe, &trees)?;
    let linked = result(b"linked binary")?;
    let consumer = ActionProvenance::new(&consumer, &linked, Origin::CacheHit)?;
    let mut graph = ProvenanceGraph::default();
    graph.insert(
        &producer,
        &BTreeMap::from([(source.id()?, &source)]),
        &generated_result,
    )?;
    graph.insert(&consumer, &trees, &linked)?;
    let closure = graph.closure(blob(b"linked binary")?, |_, _| false)?;
    assert_eq!(
        closure.actions,
        BTreeSet::from([producer.id()?, consumer.id()?])
    );
    Ok(())
}

#[test]
fn projected_archive_edges_retain_original_producer_without_aliasing_equal_bytes() -> Result<()> {
    let source = tree(b"source", b"source")?;
    let original = result(b"ordinary library")?;
    let mut producer =
        ActionProvenance::new(&spec(&source, b"producer")?, &original, Origin::Executed)?;
    producer.set_frontend(FrontendEvidence {
        outputs: BTreeMap::from([("artifact".into(), ArtifactRole::OrdinaryRustLibrary)]),
        ..Default::default()
    })?;
    let mut graph = ProvenanceGraph::default();
    graph.insert(
        &producer,
        &BTreeMap::from([(source.id()?, &source)]),
        &original,
    )?;
    let mut input = tree(b"library", b"projected library")?;
    let path = TreePath::new(b"library".to_vec())?;
    let alias = TreePath::new(b"unrelated".to_vec())?;
    input
        .entries
        .insert(alias.clone(), input.entries[&path].clone());
    let projected = blob(b"projected library")?;
    let derivation = ArchiveInputProjection {
        original: blob(b"ordinary library")?,
        projected,
    };
    let output = result(b"binary")?;
    let mut consumer =
        ActionProvenance::new(&spec(&input, b"consumer")?, &output, Origin::Executed)?;
    consumer.set_frontend(FrontendEvidence {
        archive_projections: BTreeMap::from([(path.clone(), derivation)]),
        ..Default::default()
    })?;
    let trees = BTreeMap::from([(input.id()?, &input)]);
    assert!(consumer.verify(&trees, &output).is_err());
    consumer.references.insert(
        input.id()?,
        BTreeMap::from([(projected.id, projected.size)]),
    );
    consumer.verify(&trees, &output)?;
    graph.insert(&consumer, &trees, &output)?;
    let closure = graph.closure(blob(b"binary")?, |action, input| {
        action.archive_projection(input).is_some()
    })?;
    assert_eq!(
        closure.actions,
        BTreeSet::from([consumer.id()?, producer.id()?])
    );
    graph.visit_inputs(consumer.id()?, |observed| {
        if observed.location == InputLocation::Root(path.clone()) {
            assert_eq!(consumer.producer_blob(&observed), Some(derivation.original));
            assert!(graph.is_generated_input(&consumer, &observed)?);
        } else if observed.location == InputLocation::Root(alias.clone()) {
            assert_eq!(consumer.producer_blob(&observed), Some(projected));
            assert!(!graph.is_generated_input(&consumer, &observed)?);
        }
        Ok(())
    })?;
    let mut invalid = consumer;
    invalid
        .frontend
        .archive_projections
        .get_mut(&path)
        .context("missing projection")?
        .projected = blob(b"wrong")?;
    assert!(invalid.verify(&trees, &output).is_err());
    Ok(())
}

#[cfg(all(target_os = "linux", feature = "mapping"))]
#[test]
fn journal_rejects_an_unversioned_nonempty_directory() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let root = temp.path().join("journal");
    std::fs::create_dir_all(root.join("actions"))?;
    std::fs::write(root.join("actions/previous"), b"old format")?;
    assert!(ProvenanceJournal::open(root.clone(), 1024).is_err());
    std::fs::remove_file(root.join("actions/previous"))?;
    ProvenanceJournal::open(root.clone(), 1024)?;
    ProvenanceJournal::open(root, 1024)?;
    Ok(())
}
