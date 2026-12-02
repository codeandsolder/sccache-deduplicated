//! Content-addressed artifact closure. Identical output bytes may have
//! multiple producers. Retain all candidates, and retain every observed
//! input independently: a content match alone never classifies an input as
//! a generated artifact or permits discarding its source dependency.

use std::collections::{BTreeMap, BTreeSet};

use anyhow::{Context, Result, ensure};
use serde::Serialize;

use super::ActionProvenance;
use crate::{
    Artifact, BlobRef, BuildPath, CommandInput, ContentId, ExecutionSpec, ResultManifest,
    TreeEntry, TreeId, TreeManifest, TreePath,
};

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub enum InputLocation {
    RootDirectory,
    Root(TreePath),
    MountRoot(BuildPath),
    Mount { at: BuildPath, path: TreePath },
    Stdin,
}

impl InputLocation {
    /// The absolute namespace coordinate, except for the independent stdin stream.
    ///
    /// # Errors
    /// Malformed path coordinates are rejected.
    pub fn absolute(&self) -> Result<Option<BuildPath>> {
        let bytes = match self {
            Self::RootDirectory => b"/".to_vec(),
            Self::Root(path) => [b"/", path.as_bytes()].concat(),
            Self::MountRoot(at) => at.as_bytes().to_vec(),
            Self::Mount { at, path } => {
                let separator = if at.as_bytes() == b"/" {
                    b"".as_slice()
                } else {
                    b"/".as_slice()
                };
                [at.as_bytes(), separator, path.as_bytes()].concat()
            }
            Self::Stdin => return Ok(None),
        };
        BuildPath::new(bytes).map(Some)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObservedInput {
    pub location: InputLocation,
    pub entry: TreeEntry,
    /// Hardlinks retain their topology but also name the actual file blob.
    pub blob: Option<BlobRef>,
}

/// Every reachable producer, including alternatives.
///
/// Use `visit_inputs` to
/// stream the actual observations of these actions without retaining copies
/// of the same large toolchain tree for every compiler invocation.
#[derive(Debug, Default)]
pub struct ArtifactClosure {
    pub actions: BTreeSet<ContentId>,
}

/// Reconstruct edges from verified output blobs and actual input manifests.
/// Diagnostics and append deltas are not standalone produced artifacts.
#[derive(Default)]
pub struct ProvenanceGraph {
    nodes: BTreeMap<ContentId, ActionProvenance>,
    trees: BTreeMap<TreeId, TreeManifest>,
    producers: BTreeMap<(ContentId, u64), BTreeSet<ContentId>>,
}

impl ProvenanceGraph {
    /// Insert verified action evidence. A failed or partial verification
    /// never publishes a partial action (verified trees may be retained).
    ///
    /// # Errors
    /// Invalid records, inconsistent manifests or duplicate records fail.
    pub fn insert(
        &mut self,
        record: &ActionProvenance,
        trees: &BTreeMap<TreeId, &TreeManifest>,
        result: &ResultManifest,
    ) -> Result<()> {
        self.insert_loaded(record, result, |id| {
            trees
                .get(&id)
                .map(|manifest| (*manifest).clone())
                .context("missing provenance tree")
        })
    }

    pub(super) fn insert_loaded(
        &mut self,
        record: &ActionProvenance,
        result: &ResultManifest,
        mut load: impl FnMut(TreeId) -> Result<TreeManifest>,
    ) -> Result<()> {
        let id = record.id()?;
        ensure!(!self.nodes.contains_key(&id), "duplicate provenance action");
        for tree in record.input_trees() {
            if let std::collections::btree_map::Entry::Vacant(slot) = self.trees.entry(*tree) {
                let manifest = load(*tree)?;
                ensure!(manifest.id()? == *tree, "provenance tree identity mismatch");
                slot.insert(manifest);
            }
        }
        let trees = self.action_trees(record)?;
        record.verify_known(&trees, result)?;
        let produced = output_blobs(result);
        self.nodes.insert(id, record.clone());
        for blob in produced {
            self.producers.entry(blob).or_default().insert(id);
        }
        Ok(())
    }

    #[must_use = "the record contains the admitted execution contract"]
    pub fn action(&self, id: ContentId) -> Option<&ActionProvenance> {
        self.nodes.get(&id)
    }

    /// All verified candidate producers of these exact bytes.
    #[must_use = "missing producers cannot establish a generated dependency"]
    pub fn producers(&self, blob: BlobRef) -> Option<&BTreeSet<ContentId>> {
        self.producers.get(&(blob.id, blob.size))
    }

    fn action_trees(&self, record: &ActionProvenance) -> Result<BTreeMap<TreeId, &TreeManifest>> {
        record
            .input_trees()
            .iter()
            .map(|id| Ok((*id, self.trees.get(id).context("missing verified tree")?)))
            .collect()
    }

    /// Stream one verified action's declared input observations. Mount
    /// content hides underlying root entries; stdin is a distinct stream.
    ///
    /// # Errors
    /// Unknown actions and invalid internal tree topology fail.
    pub fn visit_inputs(
        &self,
        id: ContentId,
        mut visit: impl FnMut(ObservedInput) -> Result<()>,
    ) -> Result<()> {
        let record = self.nodes.get(&id).context("missing provenance node")?;
        let trees = self.action_trees(record)?;
        let root = record.request.root.recipe.compose_verified(&trees)?;
        visit_declared_inputs(&root, &record.mounts, record.stdin, &trees, &mut visit)
    }

    /// Trace all content-matching producer candidates transitively.
    ///
    /// The caller identifies which observed inputs can be generated artifacts
    /// rather than source or external inputs. Missing required producers
    /// are errors; repeated content and cycles terminate without recursion.
    /// The resulting candidate graph is not proof of causal execution order.
    ///
    /// # Errors
    /// Unknown output or missing producer evidence is rejected.
    pub fn closure(
        &self,
        output: BlobRef,
        mut produced_input: impl FnMut(&ActionProvenance, &ObservedInput) -> bool,
    ) -> Result<ArtifactClosure> {
        let mut pending = self
            .producers
            .get(&(output.id, output.size))
            .context("missing artifact producer")?
            .iter()
            .copied()
            .collect::<BTreeSet<_>>();
        let mut closure = ArtifactClosure::default();
        while let Some(id) = pending.pop_first() {
            if !closure.actions.insert(id) {
                continue;
            }
            let record = self.nodes.get(&id).context("missing provenance action")?;
            self.visit_inputs(id, |input| {
                if !produced_input(record, &input) {
                    return Ok(());
                }
                let blob = input
                    .blob
                    .context("generated input role requires a regular blob")?;
                let producers = self
                    .producers
                    .get(&(blob.id, blob.size))
                    .context("missing generated input producer")?;
                ensure!(
                    producers.iter().any(|producer| *producer != id),
                    "self-produced input lacks independent provenance"
                );
                pending.extend(
                    producers
                        .iter()
                        .copied()
                        .filter(|producer| !closure.actions.contains(producer)),
                );
                Ok(())
            })?;
        }
        Ok(closure)
    }
}

/// Stream a native action's verified namespace before it executes.
///
/// This uses the same visibility rules as successful compiler provenance.
/// Every referenced manifest is checked against its identity and the
/// composed root. No successful result is synthesized.
///
/// # Errors
/// Missing or altered manifests, invalid stdin and invalid declarations fail.
pub fn visit_execution_inputs(
    spec: &ExecutionSpec,
    trees: &BTreeMap<TreeId, &TreeManifest>,
    mut visit: impl FnMut(ObservedInput) -> Result<()>,
) -> Result<()> {
    spec.validate()?;
    for id in spec.input_trees() {
        let tree = trees.get(&id).context("missing execution input tree")?;
        ensure!(tree.id()? == id, "execution input tree identity mismatch");
    }
    let root = spec.root.recipe.compose_verified(trees)?;
    spec.root.verify(root.id()?)?;
    if let Some(stdin) = spec.command.stdin {
        let tree = trees.get(&stdin.tree).context("missing stdin tree")?;
        ensure!(
            tree.blobs()?.get(&stdin.blob.id) == Some(&stdin.blob.size),
            "stdin blob not admitted"
        );
    }
    visit_declared_inputs(&root, &spec.mounts, spec.command.stdin, trees, &mut visit)
}

fn visit_declared_inputs(
    root: &TreeManifest,
    mounts: &BTreeMap<BuildPath, TreeId>,
    stdin: Option<CommandInput>,
    trees: &BTreeMap<TreeId, &TreeManifest>,
    visit: &mut impl FnMut(ObservedInput) -> Result<()>,
) -> Result<()> {
    visit(ObservedInput {
        location: InputLocation::RootDirectory,
        entry: TreeEntry::Directory(root.root),
        blob: None,
    })?;
    for (path, entry) in &root.entries {
        let absolute = BuildPath::new([b"/", path.as_bytes()].concat())?;
        if !mounts.keys().any(|mount| absolute.within(mount.as_bytes())) {
            visit(observation(InputLocation::Root(path.clone()), entry, root)?)?;
        }
    }
    for (at, tree) in mounts {
        let manifest = trees.get(tree).context("missing provenance mount")?;
        visit(ObservedInput {
            location: InputLocation::MountRoot(at.clone()),
            entry: TreeEntry::Directory(manifest.root),
            blob: None,
        })?;
        for (path, entry) in &manifest.entries {
            visit(observation(
                InputLocation::Mount {
                    at: at.clone(),
                    path: path.clone(),
                },
                entry,
                manifest,
            )?)?;
        }
    }
    if let Some(stdin) = stdin {
        visit(ObservedInput {
            location: InputLocation::Stdin,
            entry: TreeEntry::File {
                blob: stdin.blob,
                metadata: crate::TreeMetadata::compiler_file(0o644),
            },
            blob: Some(stdin.blob),
        })?;
    }
    Ok(())
}

fn observation(
    location: InputLocation,
    entry: &TreeEntry,
    tree: &TreeManifest,
) -> Result<ObservedInput> {
    let blob = match entry {
        TreeEntry::File { blob, .. } => Some(*blob),
        TreeEntry::Hardlink(target) => {
            let Some(TreeEntry::File { blob, .. }) = tree.entries.get(target) else {
                anyhow::bail!("invalid observed hardlink");
            };
            Some(*blob)
        }
        _ => None,
    };
    Ok(ObservedInput {
        location,
        entry: entry.clone(),
        blob,
    })
}

fn output_blobs(result: &ResultManifest) -> BTreeSet<(ContentId, u64)> {
    let mut blobs = BTreeSet::new();
    for artifact in result.outputs.values() {
        match artifact {
            Artifact::File { blob, .. } => {
                blobs.insert((blob.id, blob.size));
            }
            Artifact::Tree(tree)
            | Artifact::GeneratedTree(tree)
            | Artifact::GeneratedFiles(tree) => {
                blobs.extend(tree.entries.values().filter_map(|entry| match entry {
                    TreeEntry::File { blob, .. } => Some((blob.id, blob.size)),
                    _ => None,
                }));
            }
            Artifact::AppendFile { .. } => {}
        }
    }
    blobs
}
