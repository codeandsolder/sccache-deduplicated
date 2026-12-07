//! Successful native action provenance.
//!
//! Evidence describes the admitted
//! request, not the original execution of a semantic compiler cache hit.
//! No argument bytes, environment values or compiler stdout are recorded.

use std::collections::{BTreeMap, BTreeSet};

use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};

use crate::{
    ActionFingerprint, ActionKey, BlobRef, BuildPath, CommandInput, ContentId, ExecutionSpec,
    OutputSpec, ResultId, ResultManifest, TreeId, TreeManifest, identity::typed_digest,
    wire::ActionRequest,
};

mod graph;
#[cfg(all(target_os = "linux", feature = "mapping"))]
mod journal;
pub use graph::{
    ArtifactClosure, InputLocation, ObservedInput, ProvenanceGraph, visit_execution_inputs,
};
#[cfg(all(target_os = "linux", feature = "mapping"))]
pub use journal::ProvenanceJournal;

/// Evidence from the trusted native executor, after successful delivery.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Origin {
    CacheHit,
    Executed,
}

/// Actual logical-to-physical root mappings from the compiler frontend.
/// Multiple physical aliases may realize the same logical root.
pub type CoordinateMappings = BTreeMap<BuildPath, BTreeSet<BuildPath>>;

/// Compiler-recognized artifact roles, not guesses from blob contents.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ArtifactRole {
    OrdinaryRustLibrary,
    RustCodegen,
}

/// The actual native-link archive view is derived from one exact original
/// artifact. This is path-scoped frontend evidence, never a global digest
/// alias or a substitution of the admitted execution tree.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArchiveInputProjection {
    pub original: BlobRef,
    pub projected: BlobRef,
}

/// Frontend observations made at the actual native compiler boundary.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FrontendEvidence {
    pub coordinates: CoordinateMappings,
    pub externs: BTreeSet<BuildPath>,
    pub outputs: BTreeMap<String, ArtifactRole>,
    pub archive_projections: BTreeMap<crate::TreePath, ArchiveInputProjection>,
}

/// Immutable declaration of the exact admitted input and output contracts.
/// The `ActionRequest` also retains semantic and exact fingerprints separately.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActionProvenance {
    request: ActionRequest,
    action: ActionKey,
    result: ResultId,
    origin: Origin,
    mounts: BTreeMap<BuildPath, TreeId>,
    working_inputs: BTreeSet<crate::TreePath>,
    frontend: FrontendEvidence,
    stdin: Option<CommandInput>,
    outputs: BTreeMap<String, OutputSpec>,
    references: BTreeMap<TreeId, BTreeMap<ContentId, u64>>,
}

impl ActionProvenance {
    /// Bind an admitted specification to its verified successful result.
    ///
    /// # Errors
    /// Invalid declarations or incompatible result contracts are rejected.
    pub fn new(spec: &ExecutionSpec, result: &ResultManifest, origin: Origin) -> Result<Self> {
        let request = spec.action_request()?;
        request.validate_result(result)?;
        Ok(Self {
            action: request.action_fingerprint()?.key()?,
            request,
            result: result.id()?,
            origin,
            mounts: spec.mounts.clone(),
            working_inputs: spec.working_inputs.clone(),
            frontend: FrontendEvidence::default(),
            stdin: spec.command.stdin,
            outputs: spec.outputs.clone(),
            references: BTreeMap::new(),
        })
    }

    /// The record identity includes exact input trees, so different admitted
    /// requests for the same semantic result never overwrite one another.
    ///
    /// # Errors
    /// Returns an error if serialization fails.
    pub fn id(&self) -> Result<ContentId> {
        Ok(ContentId(typed_digest(
            b"sccache-action-provenance-v4\0",
            self,
        )?))
    }

    #[must_use = "this is the actual admitted action identity"]
    pub const fn action(&self) -> ActionKey {
        self.action
    }

    #[must_use = "this is the identity of the verified delivered result"]
    pub const fn result(&self) -> ResultId {
        self.result
    }

    #[must_use = "these identities describe all declared input trees"]
    pub const fn input_trees(&self) -> &BTreeSet<TreeId> {
        &self.request.input_trees
    }

    #[must_use = "a cache hit is not a new process execution"]
    pub const fn origin(&self) -> Origin {
        self.origin
    }

    #[must_use = "use exact command and platform components for dependency contracts"]
    pub const fn exact_fingerprint(&self) -> &ActionFingerprint {
        &self.request.fingerprint
    }

    #[must_use = "the output declarations retain actual logical output paths"]
    pub const fn outputs(&self) -> &BTreeMap<String, OutputSpec> {
        &self.outputs
    }

    #[must_use = "these are the actual frontend namespace aliases"]
    pub const fn coordinates(&self) -> &CoordinateMappings {
        &self.frontend.coordinates
    }

    /// Admit compiler-recognized paths and output roles alongside coordinates.
    ///
    /// # Errors
    /// Malformed frontend paths or roles inconsistent with output kinds fail.
    pub fn set_frontend(&mut self, evidence: FrontendEvidence) -> Result<()> {
        self.verify_frontend(&evidence)?;
        self.frontend = evidence;
        Ok(())
    }

    fn verify_frontend(&self, evidence: &FrontendEvidence) -> Result<()> {
        verify_coordinates(&evidence.coordinates)?;
        for path in &evidence.externs {
            BuildPath::new(path.as_bytes().to_vec())?;
        }
        for (name, role) in &evidence.outputs {
            let output = self
                .outputs
                .get(name)
                .context("frontend role for unknown output")?;
            ensure!(
                match role {
                    ArtifactRole::OrdinaryRustLibrary => output.kind == crate::OutputKind::File,
                    ArtifactRole::RustCodegen => output.kind == crate::OutputKind::GeneratedTree,
                },
                "frontend output role disagrees with output contract"
            );
        }
        Ok(())
    }

    /// Return the frontend's archive derivation only at the actual observed
    /// root path and for the exact admitted projected content.
    #[must_use = "projection evidence belongs to a particular input placement"]
    pub fn archive_projection(&self, input: &ObservedInput) -> Option<ArchiveInputProjection> {
        let InputLocation::Root(path) = &input.location else {
            return None;
        };
        let projection = self.frontend.archive_projections.get(path)?;
        (input.blob == Some(projection.projected)).then_some(*projection)
    }

    /// The original producer identity of an actual observed input. The
    /// execution input identity itself remains unchanged.
    #[must_use = "trace producer edges through the original exact artifact"]
    pub fn producer_blob(&self, input: &ObservedInput) -> Option<BlobRef> {
        self.archive_projection(input)
            .map_or(input.blob, |projection| Some(projection.original))
    }

    fn verify_archive_projections(&self, root: &TreeManifest) -> Result<()> {
        for (path, projection) in &self.frontend.archive_projections {
            ensure!(
                projection.original != projection.projected,
                "unchanged archive projection"
            );
            let absolute = BuildPath::new([b"/", path.as_bytes()].concat())?;
            ensure!(
                !self
                    .mounts
                    .keys()
                    .any(|mount| absolute.within(mount.as_bytes())),
                "projected archive hidden by mount"
            );
            let entry = match root.entries.get(path) {
                Some(crate::TreeEntry::Hardlink(target)) => root.entries.get(target),
                entry => entry,
            };
            ensure!(
                matches!(entry, Some(crate::TreeEntry::File { blob, .. }) if *blob == projection.projected),
                "archive projection differs from admitted input"
            );
            ensure!(
                self.references_blob(projection.projected),
                "archive projection lacks immutable source reference"
            );
        }
        Ok(())
    }

    #[must_use = "unclassified compiler artifacts must retain exact content"]
    pub fn output_role(&self, name: &str) -> Option<ArtifactRole> {
        self.frontend.outputs.get(name).copied()
    }

    #[must_use = "only actual compiler extern operands establish this role"]
    pub fn is_extern(&self, path: &BuildPath) -> bool {
        self.frontend.externs.contains(path)
    }

    #[must_use = "codegen intermediates must belong to the verified working-layer tree"]
    pub fn working_input_tree(&self, path: &BuildPath) -> Option<TreeId> {
        let relative = path.as_bytes().strip_prefix(b"/")?;
        self.request
            .root
            .recipe
            .layers
            .iter()
            .filter_map(|layer| {
                let root = layer.destination.as_ref()?;
                (self.working_inputs.contains(root)
                    && (relative == root.as_bytes()
                        || relative
                            .strip_prefix(root.as_bytes())
                            .is_some_and(|suffix| suffix.starts_with(b"/"))))
                .then_some((root.as_bytes().len(), layer.tree))
            })
            .max_by_key(|(length, _)| *length)
            .map(|(_, tree)| tree)
    }

    /// Stable non-content execution contract for dependency projection.
    ///
    /// The caller must separately account for every composed input entry,
    /// including mounted and writable input trees. This replaces only the
    /// tree digests whose content the projection handles; command, platform,
    /// output kinds and scratch policy remain exact.
    ///
    /// # Errors
    /// An invalid working layer or unencodable contract fails.
    pub fn projected_contract(&self) -> Result<ContentId> {
        let mut fingerprint = self.exact_fingerprint().clone();
        for path in self.mounts.keys() {
            fingerprint
                .components
                .remove(&format!("mount/{}", path.as_bytes().escape_ascii()));
        }
        fingerprint.components.remove("output/working-inputs");
        let layers = self.working_layers()?;
        let layout = layers
            .iter()
            .map(|layer| (&layer.source, &layer.destination))
            .collect::<Vec<_>>();
        Ok(ContentId(typed_digest(
            b"native-projected-action-contract-v1\0",
            &(
                fingerprint,
                self.mounts.keys().collect::<Vec<_>>(),
                layout,
                &self.outputs,
            ),
        )?))
    }

    fn working_layers(&self) -> Result<Vec<&crate::TreeLayer>> {
        self.working_inputs
            .iter()
            .map(|path| {
                self.request
                    .root
                    .recipe
                    .layers
                    .iter()
                    .find(|layer| layer.destination.as_ref() == Some(path))
                    .context("missing provenance working layer")
            })
            .collect()
    }

    /// Content references observed in the admitted delivery trees.
    #[must_use = "these references identify candidate leased-artifact dependencies"]
    pub const fn references(&self) -> &BTreeMap<TreeId, BTreeMap<ContentId, u64>> {
        &self.references
    }

    /// Test whether a blob was supplied by any admitted immutable reference.
    /// This does not establish which path or producer supplied identical bytes.
    #[must_use = "reference evidence identifies candidate artifact dependencies"]
    pub fn references_blob(&self, blob: crate::BlobRef) -> bool {
        self.references
            .values()
            .any(|references| references.get(&blob.id) == Some(&blob.size))
    }

    /// Verify the record and reconstruct the actual declared root, not an
    /// overapproximation obtained from all files of all delivery packages.
    ///
    /// # Errors
    /// Mismatched action/result/trees or invalid declarations are rejected.
    pub fn verify(
        &self,
        trees: &BTreeMap<TreeId, &TreeManifest>,
        result: &ResultManifest,
    ) -> Result<TreeManifest> {
        for id in self.input_trees() {
            let tree = trees.get(id).context("missing provenance input tree")?;
            ensure!(tree.id()? == *id, "provenance input tree mismatch");
        }
        self.verify_known(trees, result)
    }

    fn verify_known(
        &self,
        trees: &BTreeMap<TreeId, &TreeManifest>,
        result: &ResultManifest,
    ) -> Result<TreeManifest> {
        ensure!(
            self.request.action_fingerprint()?.key()? == self.action,
            "provenance action mismatch"
        );
        ensure!(result.id()? == self.result, "provenance result mismatch");
        self.request.validate_result(result)?;
        let required = self
            .request
            .root
            .recipe
            .layers
            .iter()
            .map(|layer| layer.tree)
            .chain(self.mounts.values().copied())
            .chain(self.stdin.map(|stdin| stdin.tree))
            .collect::<BTreeSet<_>>();
        ensure!(
            required == self.request.input_trees,
            "provenance input declaration mismatch"
        );
        let root = self.request.root.recipe.compose_verified(trees)?;
        self.request.root.verify(root.id()?)?;
        self.verify_contract(trees)?;
        self.verify_frontend(&self.frontend)?;
        self.verify_archive_projections(&root)?;
        Ok(root)
    }

    fn verify_contract(&self, trees: &BTreeMap<TreeId, &TreeManifest>) -> Result<()> {
        let components = &self.request.fingerprint.components;
        let output_count =
            self.request.required_outputs.len() + self.request.optional_outputs.len();
        ensure!(
            self.outputs.len() == output_count,
            "provenance output declaration mismatch"
        );
        for (name, spec) in &self.outputs {
            let contract = if spec.required {
                &self.request.required_outputs
            } else {
                &self.request.optional_outputs
            };
            ensure!(
                contract.get(name) == Some(&spec.kind),
                "provenance output kind mismatch"
            );
            BuildPath::new(spec.path.as_bytes().to_vec())?;
            ensure!(
                components.get(&format!("output/path/{name}"))
                    == Some(&ContentId::of(spec.path.as_bytes())),
                "provenance output path mismatch"
            );
        }
        let mount_count = components
            .keys()
            .filter(|name| name.starts_with("mount/"))
            .count();
        ensure!(
            mount_count == self.mounts.len(),
            "provenance mount count mismatch"
        );
        for (path, id) in &self.mounts {
            BuildPath::new(path.as_bytes().to_vec())?;
            ensure!(
                components.get(&format!("mount/{}", path.as_bytes().escape_ascii()))
                    == Some(&ContentId(id.0)),
                "provenance mount mismatch"
            );
        }
        for (tree, references) in &self.references {
            ensure!(
                self.request.input_trees.contains(tree),
                "reference tree not admitted"
            );
            let manifest = trees.get(tree).context("missing reference tree")?;
            let blobs = manifest.blobs()?;
            ensure!(
                !references.is_empty()
                    && references
                        .iter()
                        .all(|(id, size)| blobs.get(id) == Some(size)),
                "reference blob not in admitted tree"
            );
        }
        let layers = self.working_layers()?;
        let working = if layers.is_empty() {
            None
        } else {
            Some(ContentId(typed_digest(
                b"native-working-inputs-v1\0",
                &layers,
            )?))
        };
        ensure!(
            components.get("output/working-inputs").copied() == working,
            "provenance working layer mismatch"
        );
        let stdin = self
            .stdin
            .map(|stdin| -> Result<_> {
                let tree = trees
                    .get(&stdin.tree)
                    .context("missing provenance stdin tree")?;
                ensure!(
                    tree.blobs()?.get(&stdin.blob.id) == Some(&stdin.blob.size),
                    "provenance stdin blob mismatch"
                );
                Ok(ContentId(typed_digest(b"sccache-stdin-v1\0", &stdin.blob)?))
            })
            .transpose()?;
        ensure!(
            components.get("command/stdin").copied() == stdin,
            "provenance stdin mismatch"
        );
        Ok(())
    }
}

fn verify_coordinates(coordinates: &CoordinateMappings) -> Result<()> {
    for (logical, physical) in coordinates {
        BuildPath::new(logical.as_bytes().to_vec())?;
        ensure!(
            !physical.is_empty(),
            "empty provenance coordinate alias set"
        );
        for alias in physical {
            BuildPath::new(alias.as_bytes().to_vec())?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests;
