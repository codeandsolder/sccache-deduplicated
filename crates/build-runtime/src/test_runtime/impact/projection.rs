//! Project verified compiler dependencies into source-relative contracts.
//!
//! Compiler evidence alone is insufficient to admit a test: the runner
//! also has to supply its complete runtime dependency contract.

use std::collections::{BTreeMap, BTreeSet};

use anyhow::{Context, Result, ensure};
use serde::Serialize;

use super::{InputKind, SourceSnapshot, TestInputs};
use crate::{
    BlobRef, BuildPath, ContentId, TreeEntry, TreeId, TreeMetadata, TreePath,
    identity::typed_digest,
    provenance::{ActionProvenance, InputLocation, ObservedInput, ProvenanceGraph},
};

mod workspace;
pub use workspace::WorkspaceMapping;

/// Classification established by compiler/runner input provenance.
/// A filename extension or content match is not a sufficient classifier.
#[derive(Debug, Clone)]
pub enum Role {
    Source {
        path: TreePath,
        kind: InputKind,
    },
    /// A compiler's projected directory presence, not a recursive runtime read.
    SourceDirectory {
        path: TreePath,
    },
    /// A generated ordinary code artifact whose producer dependencies replace
    /// its changing bytes. Compile-time executable inputs (proc macros,
    /// build scripts) must remain opaque unless separately accounted for.
    Generated,
    /// Preserve the exact entry including bytes and metadata.
    Opaque,
}

#[derive(Serialize)]
enum EntryIdentity<'a> {
    Source(&'a TreePath, InputKind, TreeMetadata),
    Directory(&'a TreePath, TreeMetadata),
    Generated(TreeMetadata),
    Opaque(&'a TreeEntry, Option<BlobRef>),
}

#[derive(Debug, Clone)]
pub struct CompilerDependencies {
    source: TreeId,
    context: ContentId,
    paths: BTreeMap<TreePath, InputKind>,
}

impl CompilerDependencies {
    /// Trace verified artifact producers, preserving all candidate branches.
    ///
    /// Each action supplies its recorded namespace mapping. The classifier
    /// establishes generated-input roles and source line sensitivity. Unknown external files can remain opaque. Missing
    /// generated producer evidence or a cyclic candidate graph fails.
    ///
    /// # Errors
    /// Invalid source coordinates, missing producers or cycles are rejected.
    pub fn project(
        graph: &ProvenanceGraph,
        source: &SourceSnapshot<'_>,
        binary: BlobRef,
        repository: &BuildPath,
        mut classify: impl FnMut(&ActionProvenance, &WorkspaceMapping, &ObservedInput) -> Result<Role>,
    ) -> Result<Self> {
        let roots = graph
            .producers(binary)
            .context("missing test executable provenance")?;
        let mut pending = roots.clone();
        let mut nodes = BTreeMap::new();
        let mut paths = BTreeMap::new();
        while let Some(id) = pending.pop_first() {
            if nodes.contains_key(&id) {
                continue;
            }
            let action = graph.action(id).context("missing compiler action")?;
            let node = project_node(
                graph,
                source,
                repository,
                id,
                action,
                &mut paths,
                &mut classify,
            )?;
            for producers in node.edges.values() {
                pending.extend(
                    producers
                        .iter()
                        .filter(|producer| !nodes.contains_key(*producer))
                        .copied(),
                );
            }
            nodes.insert(id, node);
        }
        let context = graph_identity(&nodes, roots)?;
        Ok(Self {
            source: source.id(),
            context,
            paths,
        })
    }

    /// Combine compile dependencies with complete runtime evidence.
    ///
    /// The runner supplies a source-bound contract covering fixtures,
    /// subprocesses, runtime environment and any other observable inputs.
    /// Source dependencies observed at runtime override line sensitivity.
    ///
    /// # Errors
    /// Cross-snapshot evidence and invalid runtime dependencies fail.
    pub fn with_runtime(
        &self,
        source: &SourceSnapshot<'_>,
        runtime: RuntimeDependencies,
    ) -> Result<TestInputs> {
        ensure!(
            self.source == source.id() && runtime.source == source.id(),
            "dependency projection snapshot mismatch"
        );
        let mut paths = self.paths.clone();
        for path in runtime.paths {
            paths.insert(path, InputKind::Whole);
        }
        let context = ContentId(typed_digest(
            b"native-test-combined-dependencies-v1\0",
            &(self.context, runtime.context),
        )?);
        TestInputs::new(source, context, paths)
    }
}

/// Complete runtime evidence supplied by the trusted runner, not inferred
/// from the compiler graph or from sampled coverage.
pub struct RuntimeDependencies {
    source: TreeId,
    context: ContentId,
    paths: BTreeSet<TreePath>,
}

impl RuntimeDependencies {
    /// Admit runner-provided runtime inputs and the opaque runtime contract.
    ///
    /// # Errors
    /// Every declared runtime path must exist in the source snapshot.
    pub fn new(
        source: &SourceSnapshot<'_>,
        context: ContentId,
        paths: BTreeSet<TreePath>,
    ) -> Result<Self> {
        for path in &paths {
            ensure!(
                source.tree.entries.contains_key(path),
                "runtime path absent from source snapshot"
            );
        }
        Ok(Self {
            source: source.id(),
            context,
            paths,
        })
    }
}

struct Node {
    local: ContentId,
    edges: BTreeMap<InputLocation, BTreeSet<ContentId>>,
}

fn project_node(
    graph: &ProvenanceGraph,
    source: &SourceSnapshot<'_>,
    repository: &BuildPath,
    id: ContentId,
    action: &ActionProvenance,
    paths: &mut BTreeMap<TreePath, InputKind>,
    classify: &mut impl FnMut(&ActionProvenance, &WorkspaceMapping, &ObservedInput) -> Result<Role>,
) -> Result<Node> {
    let mut identities = BTreeMap::new();
    let mut edges = BTreeMap::new();
    let coordinates = WorkspaceMapping::from_coordinates(repository, action.coordinates())?;
    graph.visit_inputs(id, |input| {
        let role = classify(action, &coordinates, &input)?;
        let identity = match &role {
            Role::Source { path, kind } => {
                ensure!(
                    *kind != InputKind::DirectoryPresence,
                    "file cannot have directory-presence role"
                );
                let metadata = verify_source(source, &input, path)?;
                let prior = paths.entry(path.clone()).or_insert(*kind);
                if *kind == InputKind::Whole {
                    *prior = InputKind::Whole;
                }
                EntryIdentity::Source(path, *kind, metadata)
            }
            Role::SourceDirectory { path } => {
                let TreeEntry::Directory(metadata) = input.entry else {
                    anyhow::bail!("source directory role requires a directory");
                };
                ensure!(
                    matches!(source.tree.entries.get(path), Some(TreeEntry::Directory(_))),
                    "source directory absent from snapshot"
                );
                paths
                    .entry(path.clone())
                    .or_insert(InputKind::DirectoryPresence);
                EntryIdentity::Directory(path, metadata)
            }
            Role::Generated => {
                let TreeEntry::File { blob, metadata } = input.entry else {
                    anyhow::bail!("generated role requires a regular file");
                };
                let producers = graph
                    .producers(blob)
                    .context("missing generated input producer")?;
                let candidates = producers
                    .iter()
                    .copied()
                    .filter(|producer| *producer != id)
                    .collect::<BTreeSet<_>>();
                ensure!(
                    !candidates.is_empty(),
                    "generated input lacks independent producer"
                );
                edges.insert(input.location.clone(), candidates);
                EntryIdentity::Generated(metadata)
            }
            Role::Opaque => EntryIdentity::Opaque(&input.entry, input.blob),
        };
        let digest = ContentId(typed_digest(b"native-projected-input-v1\0", &identity)?);
        ensure!(
            identities.insert(input.location, digest).is_none(),
            "duplicate observed input location"
        );
        Ok(())
    })?;
    let local = ContentId(typed_digest(
        b"native-projected-node-v1\0",
        &(action.projected_contract()?, identities),
    )?);
    Ok(Node { local, edges })
}

fn verify_source(
    source: &SourceSnapshot<'_>,
    input: &ObservedInput,
    path: &TreePath,
) -> Result<TreeMetadata> {
    let TreeEntry::File { blob, metadata } = input.entry else {
        anyhow::bail!("source projection requires a regular file");
    };
    let Some(TreeEntry::File { blob: expected, .. }) = source.tree.entries.get(path) else {
        anyhow::bail!("projected source path is not a regular snapshot file");
    };
    ensure!(blob == *expected, "projected source content mismatch");
    Ok(metadata)
}

// Hash the DAG bottom-up. Producer identities are independent of action/result
// content and execution/cache-hit origin, but preserve graph connectivity and
// candidate alternatives. No recursive traversal or repeated full closures.
fn graph_identity(
    nodes: &BTreeMap<ContentId, Node>,
    roots: &BTreeSet<ContentId>,
) -> Result<ContentId> {
    let mut waiting = BTreeMap::new();
    let mut consumers = BTreeMap::<ContentId, BTreeSet<ContentId>>::new();
    let mut ready = BTreeSet::new();
    for (id, node) in nodes {
        let dependencies = node
            .edges
            .values()
            .flatten()
            .copied()
            .collect::<BTreeSet<_>>();
        for dependency in &dependencies {
            ensure!(nodes.contains_key(dependency), "missing projected producer");
            consumers.entry(*dependency).or_default().insert(*id);
        }
        if dependencies.is_empty() {
            ready.insert(*id);
        }
        waiting.insert(*id, dependencies.len());
    }
    let mut digests = BTreeMap::new();
    while let Some(id) = ready.pop_first() {
        let node = nodes.get(&id).context("missing projected node")?;
        let edges = node
            .edges
            .iter()
            .map(|(location, producers)| {
                let producers = producers
                    .iter()
                    .map(|producer| {
                        digests
                            .get(producer)
                            .copied()
                            .context("missing producer digest")
                    })
                    .collect::<Result<BTreeSet<_>>>()?;
                Ok((location, producers))
            })
            .collect::<Result<BTreeMap<_, _>>>()?;
        let digest = ContentId(typed_digest(
            b"native-projected-closure-v1\0",
            &(node.local, edges),
        )?);
        digests.insert(id, digest);
        for consumer in consumers.get(&id).into_iter().flatten() {
            let count = waiting
                .get_mut(consumer)
                .context("missing projected consumer")?;
            *count = count.checked_sub(1).context("invalid producer count")?;
            if *count == 0 {
                ready.insert(*consumer);
            }
        }
    }
    ensure!(
        digests.len() == nodes.len(),
        "cyclic candidate producer closure"
    );
    let roots = roots
        .iter()
        .map(|root| digests.get(root).copied().context("missing projected root"))
        .collect::<Result<BTreeSet<_>>>()?;
    Ok(ContentId(typed_digest(
        b"native-projected-executable-v1\0",
        &roots,
    )?))
}

#[cfg(test)]
mod tests;
