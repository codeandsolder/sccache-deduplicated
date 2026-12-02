//! Derive runtime dependencies from the admitted immutable test namespace,
//! rather than accepting a caller-provided digest of unknown completeness.

use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};

use anyhow::{Context, Result, ensure};
use serde::Serialize;

use super::{CompilerDependencies, InputKind, SourceSnapshot, WorkspaceMapping};
use crate::{
    BuildPath, CommandInput, ContentId, ExecutionRoot, ExecutionSpec, TreeEntry, TreeId,
    TreeManifest, TreeMetadata, TreePath,
    identity::typed_digest,
    provenance::{InputLocation, ObservedInput, visit_execution_inputs},
    test_runtime::impact::TestInputs,
};

#[derive(Serialize)]
enum RuntimeIdentity<'a> {
    /// Only an explicitly admitted regular image may use its compiler closure.
    Image(ContentId, TreeMetadata),
    Exact(&'a TreeEntry, Option<crate::BlobRef>),
}

/// A verified immutable runtime namespace shared by all tests using it.
///
/// The expensive tree composition, source-path validation, image projection
/// and dependency-path hashing are performed once. Each test binds its own
/// command and execution policy without rescanning the namespace.
pub struct RuntimeInputs {
    root: ExecutionRoot,
    mounts: BTreeMap<BuildPath, TreeId>,
    stdin: Option<CommandInput>,
    inputs: TestInputs,
}

impl RuntimeInputs {
    /// Combine compiler closures with a verified test execution namespace.
    ///
    /// Explicit image paths may use source-aware compiler contracts only
    /// after matching the admitted blob and snapshot. Other files retain
    /// exact content and metadata. The scope must still identify external
    /// execution policy and nondeterminism.
    ///
    /// # Errors
    /// Missing images, wrong snapshots, incomplete trees or invalid
    /// declarations prevent a dependency contract.
    pub fn new(
        source: &SourceSnapshot<'_>,
        spec: &ExecutionSpec,
        trees: &BTreeMap<TreeId, &TreeManifest>,
        mapping: &WorkspaceMapping,
        images: &BTreeMap<BuildPath, &CompilerDependencies>,
    ) -> Result<Self> {
        ensure!(
            spec.compiler_result.is_none(),
            "test runtime requires exact execution identity"
        );
        ensure!(
            !images.is_empty(),
            "test runtime has no admitted compiler images"
        );
        let mut projection = RuntimeProjection {
            source,
            mapping,
            images,
            seen: BTreeSet::new(),
            paths: BTreeMap::new(),
            entries: BTreeMap::new(),
        };
        visit_execution_inputs(spec, trees, |input| projection.observe(input))?;
        ensure!(
            projection.seen.len() == images.len(),
            "admitted runtime image is absent from execution namespace"
        );
        let namespace = ContentId(typed_digest(
            b"native-test-runtime-namespace-v1\0",
            &projection.entries,
        )?);
        Ok(Self {
            root: spec.root.clone(),
            mounts: spec.mounts.clone(),
            stdin: spec.command.stdin,
            inputs: TestInputs::new(source, namespace, projection.paths)?,
        })
    }

    #[must_use = "the namespace belongs to this exact source snapshot"]
    pub const fn source(&self) -> TreeId {
        self.inputs.source
    }

    /// Bind one exact test command to this already verified namespace.
    ///
    /// # Errors
    /// Changed root recipes, mounts, stdin, or invalid commands are rejected.
    pub fn bind(&self, spec: &ExecutionSpec) -> Result<TestInputs> {
        ensure!(
            spec.compiler_result.is_none(),
            "test runtime requires exact execution identity"
        );
        ensure!(
            spec.root == self.root
                && spec.mounts == self.mounts
                && spec.command.stdin == self.stdin,
            "test runtime namespace differs from the verified projection"
        );
        // Preserve the actual command, platform, working layer and scratch
        // policies. Mounted contents were accounted for by the namespace.
        let mut request = spec.action_request()?.fingerprint;
        for mount in spec.mounts.keys() {
            request
                .components
                .remove(&format!("mount/{}", mount.as_bytes().escape_ascii()));
        }
        let contract = ContentId(typed_digest(
            b"native-test-runtime-contract-v2\0",
            &(self.inputs.contract, request, &spec.outputs),
        )?);
        Ok(TestInputs {
            source: self.inputs.source,
            contract,
            paths: Arc::clone(&self.inputs.paths),
        })
    }
}

struct RuntimeProjection<'a, 'source> {
    source: &'a SourceSnapshot<'source>,
    mapping: &'a WorkspaceMapping,
    images: &'a BTreeMap<BuildPath, &'a CompilerDependencies>,
    seen: BTreeSet<BuildPath>,
    paths: BTreeMap<TreePath, InputKind>,
    entries: BTreeMap<InputLocation, ContentId>,
}

impl RuntimeProjection<'_, '_> {
    fn observe(&mut self, input: ObservedInput) -> Result<()> {
        let absolute = input.location.absolute()?;
        let image = absolute.as_ref().and_then(|path| self.images.get(path));
        let identity = if let Some(image) = image {
            let path = absolute.context("missing runtime image coordinate")?;
            ensure!(
                image.source == self.source.id(),
                "runtime image belongs to a different source snapshot"
            );
            let TreeEntry::File { blob, metadata } = input.entry else {
                anyhow::bail!("runtime image must be an admitted regular file");
            };
            ensure!(
                blob == image.binary,
                "runtime image differs from compiled artifact"
            );
            ensure!(self.seen.insert(path), "duplicate admitted runtime image");
            for (path, kind) in &image.paths {
                merge_path(&mut self.paths, path.clone(), *kind);
            }
            RuntimeIdentity::Image(image.context, metadata)
        } else {
            if let Some(path) = self.mapping.resolve(&input.location)?
                && let Some(entry) = self.source.tree.entries.get(&path)
            {
                let kind = if matches!(
                    (&input.entry, entry),
                    (TreeEntry::Directory(_), TreeEntry::Directory(_))
                ) {
                    InputKind::DirectoryPresence
                } else {
                    InputKind::Whole
                };
                merge_path(&mut self.paths, path, kind);
            }
            RuntimeIdentity::Exact(&input.entry, input.blob)
        };
        let digest = ContentId(typed_digest(b"native-test-runtime-input-v1\0", &identity)?);
        ensure!(
            self.entries.insert(input.location, digest).is_none(),
            "duplicate runtime input coordinate"
        );
        Ok(())
    }
}

fn merge_path(paths: &mut BTreeMap<TreePath, InputKind>, path: TreePath, kind: InputKind) {
    let entry = paths.entry(path).or_insert(kind);
    if kind == InputKind::Whole {
        *entry = InputKind::Whole;
    }
}
