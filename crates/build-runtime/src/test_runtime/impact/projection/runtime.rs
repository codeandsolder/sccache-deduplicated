//! Derive runtime dependencies from the admitted immutable test namespace,
//! rather than accepting a caller-provided digest of unknown completeness.

use std::collections::{BTreeMap, BTreeSet};

use anyhow::{Context, Result, ensure};
use serde::Serialize;

use super::{CompilerDependencies, InputKind, SourceSnapshot, WorkspaceMapping};
use crate::{
    BuildPath, ContentId, ExecutionSpec, TreeEntry, TreeId, TreeManifest, TreeMetadata, TreePath,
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

/// Combine verified compiler closures with the actual test action declaration.
///
/// Every visible immutable file and stdin stream is accounted for. Explicit
/// image paths use source-aware compiler contracts only after matching the
/// admitted blob and source snapshot. All other entries retain exact content
/// and metadata. Repository files exposed at runtime are whole-file inputs.
/// The scope must still identify external execution policy and nondeterminism.
///
/// # Errors
/// Missing images, wrong snapshots, incomplete trees or invalid declarations
/// prevent a dependency contract.
pub fn project_runtime(
    source: &SourceSnapshot<'_>,
    spec: &ExecutionSpec,
    trees: &BTreeMap<TreeId, &TreeManifest>,
    mapping: &WorkspaceMapping,
    images: &BTreeMap<BuildPath, &CompilerDependencies>,
) -> Result<TestInputs> {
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

    // The fingerprint contains all exact command and platform components.
    // Replace mounted tree digests only after visiting their actual entries.
    let mut request = spec.action_request()?.fingerprint;
    for mount in spec.mounts.keys() {
        request
            .components
            .remove(&format!("mount/{}", mount.as_bytes().escape_ascii()));
    }
    // Preserve working-input identities: these describe a writable overlay,
    // not merely visible immutable code. No relaxation for these inputs.
    let context = ContentId(typed_digest(
        b"native-test-runtime-contract-v1\0",
        &(request, &spec.outputs, projection.entries),
    )?);
    TestInputs::new(source, context, projection.paths)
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
