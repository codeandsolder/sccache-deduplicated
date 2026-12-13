//! Content-addressed artifact closure. Identical output bytes may have
//! multiple producers. Retain all candidates, and retain every observed
//! input independently: a content match alone never classifies an input as
//! a generated artifact or permits discarding its source dependency.

use std::collections::{BTreeMap, BTreeSet};

use anyhow::{Context, Result, ensure};
use serde::Serialize;

use super::{ActionProvenance, ArtifactRole};
use crate::{
    ActionKey, Artifact, BlobRef, BuildPath, CommandInput, ContentId, ExecutionSpec,
    ResultManifest, TreeEntry, TreeId, TreeManifest, TreePath,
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
    roles: BTreeMap<(ContentId, u64), Option<ArtifactRole>>,
    codegen_trees: BTreeSet<TreeId>,
    codegen_actions: BTreeMap<ActionKey, BTreeSet<ContentId>>,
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
        let mut codegen_trees = BTreeSet::new();
        for (name, artifact) in &result.outputs {
            if record.output_role(name) == Some(ArtifactRole::RustCodegen) {
                let Artifact::GeneratedTree(tree) = artifact else {
                    anyhow::bail!("codegen output is not a generated tree");
                };
                codegen_trees.insert(tree.id()?);
            }
        }
        let produced = output_blobs(record, result);
        self.nodes.insert(id, record.clone());
        if !codegen_trees.is_empty() {
            self.codegen_actions
                .entry(record.action())
                .or_default()
                .insert(id);
        }
        self.codegen_trees.extend(codegen_trees);
        for (blob, role) in produced {
            self.producers.entry(blob).or_default().insert(id);
            self.roles
                .entry(blob)
                .and_modify(|previous| {
                    if *previous != role {
                        *previous = None;
                    }
                })
                .or_insert(role);
        }
        Ok(())
    }

    #[must_use = "the record contains the admitted execution contract"]
    pub fn action(&self, id: ContentId) -> Option<&ActionProvenance> {
        self.nodes.get(&id)
    }

    /// Iterate over verified action records, including cache deliveries.
    pub fn records(&self) -> impl Iterator<Item = &ActionProvenance> {
        self.nodes.values()
    }

    /// All verified candidate producers of these exact bytes.
    #[must_use = "missing producers cannot establish a generated dependency"]
    pub fn producers(&self, blob: BlobRef) -> Option<&BTreeSet<ContentId>> {
        self.producers.get(&(blob.id, blob.size))
    }

    /// Only unanimous verified producer roles can refine an input. An
    /// actual extern operand or a declared codegen working layer must also
    /// establish how the consumer uses these bytes.
    ///
    /// # Errors
    /// Invalid input coordinates fail classification.
    pub fn is_generated_input(
        &self,
        action: &ActionProvenance,
        input: &ObservedInput,
    ) -> Result<bool> {
        if self.opaque_working_set(action, input)?.is_some() {
            return Ok(matches!(input.entry, TreeEntry::File { .. }));
        }
        let Some(blob) = action.producer_blob(input) else {
            return Ok(false);
        };
        let Some(path) = input.location.absolute()? else {
            return Ok(false);
        };
        if !matches!(input.entry, TreeEntry::File { .. }) {
            return Ok(false);
        }
        Ok(
            match self.roles.get(&(blob.id, blob.size)).copied().flatten() {
                Some(ArtifactRole::OrdinaryRustLibrary) => {
                    action.is_extern(&path) || action.archive_projection(input).is_some()
                }
                Some(ArtifactRole::RustCodegen) => action
                    .working_input_tree(&path)
                    .is_some_and(|tree| self.codegen_trees.contains(&tree)),
                None => false,
            },
        )
    }

    /// Identify an actual member of an explicitly bound opaque producer set.
    /// The observed variant may differ from the producer's recorded bytes;
    /// its dependency is the verified producer action, not individual files.
    /// # Errors
    /// Missing producer evidence or invalid tree coordinates.
    pub fn opaque_working_set(
        &self,
        action: &ActionProvenance,
        input: &ObservedInput,
    ) -> Result<Option<(TreePath, &BTreeSet<ContentId>)>> {
        let Some(producer) = &action.request.working_producer else {
            return Ok(None);
        };
        let InputLocation::Root(path) = &input.location else {
            return Ok(None);
        };
        for layer in producer.layers(&action.request.root)? {
            let root = layer
                .destination
                .as_ref()
                .context("missing working placement")?;
            let tree = self
                .trees
                .get(&layer.tree)
                .context("missing working tree")?;
            let member = if path == root {
                true
            } else {
                path.as_bytes()
                    .strip_prefix(root.as_bytes())
                    .and_then(|suffix| suffix.strip_prefix(b"/"))
                    .is_some_and(|relative| tree.entries.contains_key(relative))
            };
            if member {
                return Ok(Some((
                    root.clone(),
                    self.codegen_actions
                        .get(&producer.action)
                        .context("missing opaque codegen producer action")?,
                )));
            }
        }
        Ok(None)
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
                if let Some((_, producers)) = self.opaque_working_set(record, &input)? {
                    ensure!(!producers.contains(&id), "self-produced working set");
                    pending.extend(
                        producers
                            .iter()
                            .copied()
                            .filter(|producer| !closure.actions.contains(producer)),
                    );
                    return Ok(());
                }
                if !produced_input(record, &input) {
                    return Ok(());
                }
                let blob = record
                    .producer_blob(&input)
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
        TreeEntry::Hardlink(target) => match tree.entries.get(target) {
            Some(TreeEntry::File { blob, .. }) => Some(*blob),
            Some(TreeEntry::Symlink { .. }) => None,
            _ => anyhow::bail!("invalid observed hardlink"),
        },
        _ => None,
    };
    Ok(ObservedInput {
        location,
        entry: entry.clone(),
        blob,
    })
}

fn output_blobs(
    record: &ActionProvenance,
    result: &ResultManifest,
) -> BTreeMap<(ContentId, u64), Option<ArtifactRole>> {
    let mut blobs = BTreeMap::new();
    for (name, artifact) in &result.outputs {
        let role = record.output_role(name);
        let mut insert = |blob: BlobRef| {
            blobs
                .entry((blob.id, blob.size))
                .and_modify(|previous| {
                    if *previous != role {
                        *previous = None;
                    }
                })
                .or_insert(role);
        };
        match artifact {
            Artifact::File { blob, .. } => insert(*blob),
            Artifact::Tree(tree)
            | Artifact::GeneratedTree(tree)
            | Artifact::GeneratedFiles(tree) => {
                for entry in tree.entries.values() {
                    if let TreeEntry::File { blob, .. } = entry {
                        insert(*blob);
                    }
                }
            }
            Artifact::AppendFile { .. } => {}
        }
    }
    blobs
}
