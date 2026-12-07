//! Validate mutable path manifests against the selected lock graph without
//! acquiring registry or Git packages. Feature requests from mutable parents
//! are propagated to a fixed point. Immutable parents' feature requests are
//! not available until their manifests are acquired, so their path patches
//! are checked conservatively for declared rather than exact optional edges.
use super::{LockMismatch, LockedPackage, Sources};
use crate::{
    Dependency, DependencyKind, Manifest,
    resolve::{all_features, default_feature, feature_request},
};
use anyhow::{Context, Result};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};

struct Node {
    manifest: Arc<Manifest>,
    requested: BTreeSet<String>,
    member: bool,
    opaque: bool,
    complete: bool,
}

struct Activation {
    manifest: Arc<Manifest>,
    requested: BTreeSet<String>,
    opaque: bool,
}

struct MutableGraph<'a, 'w> {
    sources: &'a Sources<'w>,
    nodes: BTreeMap<usize, Node>,
    pending: BTreeSet<usize>,
    opaque_incoming: BTreeSet<usize>,
}

impl MutableGraph<'_, '_> {
    fn activate(&mut self, activation: Activation) -> Result<()> {
        let Activation {
            manifest,
            mut requested,
            opaque,
        } = activation;
        let id = self
            .sources
            .local_package_index(&manifest)?
            .ok_or_else(|| {
                LockMismatch(format!("path package {} is absent", manifest.package.name))
            })?;
        let member = self.sources.workspace.members.contains(&manifest.root);
        if member {
            all_features(&manifest, &mut requested);
        }
        let opaque = !member && (opaque || self.opaque_incoming.contains(&id));
        match self.nodes.entry(id) {
            std::collections::btree_map::Entry::Vacant(slot) => {
                slot.insert(Node {
                    manifest,
                    requested,
                    member,
                    opaque,
                    complete: false,
                });
                self.pending.insert(id);
            }
            std::collections::btree_map::Entry::Occupied(mut slot) => {
                let node = slot.get_mut();
                if node.manifest.root != manifest.root {
                    return Err(LockMismatch(format!(
                        "different paths share locked identity {} {}",
                        manifest.package.name, manifest.package.version
                    ))
                    .into());
                }
                let previous = node.requested.len();
                node.requested.extend(requested);
                if node.requested.len() != previous || (opaque && !node.opaque) {
                    node.opaque |= opaque;
                    self.pending.insert(id);
                }
            }
        }
        Ok(())
    }

    fn path_child(&self, dep: &Dependency, child: &LockedPackage) -> Result<Option<Arc<Manifest>>> {
        if let Some(path) = &dep.path {
            if child.source.is_some() {
                return Ok(None);
            }
            let actual = self.sources.manifest(path)?;
            return Ok((actual.package.name == child.name
                && actual.package.version == child.version)
                .then_some(actual));
        }
        if child.source.is_none() && self.sources.matches_source(dep, child)? {
            let path = self.sources.patched_path(dep, child)?;
            return Ok(Some(self.sources.manifest(&path)?));
        }
        Ok(None)
    }

    fn edges(&self, id: usize, node: &Node) -> Result<(Vec<Activation>, bool)> {
        let children = self
            .sources
            .lock_index
            .children_at(&self.sources.lock, id)?;
        let features = feature_request(&node.manifest, &node.requested)?;
        let mut covered = BTreeSet::new();
        let mut activations = Vec::new();
        for dep in &node.manifest.dependencies {
            if dep.kind == DependencyKind::Dev && !node.member {
                continue;
            }
            let required = !dep.optional || features.optional.contains(&dep.alias);
            if !required && !node.opaque {
                continue;
            }
            let mut found = false;
            for (index, child) in children.named(&dep.name).indexed() {
                if !dep.requirement.matches(&child.version) {
                    continue;
                }
                if let Some(manifest) = self.path_child(dep, child)? {
                    // A locked path identity is insufficient: bind the
                    // actual selected manifest and propagate its features.
                    let mut requested = dep.features.clone();
                    if let Some(forwards) = features.forwards.get(&dep.alias) {
                        requested.extend(forwards.iter().cloned());
                    }
                    default_feature(&manifest, dep.default_features, &mut requested);
                    activations.push(Activation {
                        manifest,
                        requested,
                        opaque: node.opaque,
                    });
                } else if dep.path.is_some()
                    || child.source.is_none()
                    || !self.sources.matches_source(dep, child)?
                {
                    continue;
                }
                covered.insert(index);
                found = true;
            }
            if required && !found {
                return Err(LockMismatch(format!(
                    "missing declaration {} -> {}",
                    node.manifest.package.name, dep.alias
                ))
                .into());
            }
        }
        Ok((activations, covered.len() == children.len()))
    }

    fn seed_opaque_patches(&mut self) -> Result<()> {
        // A registry or Git package may depend on a workspace path patch.
        // Locate those mutable packages directly from patch declarations
        // without materializing the immutable parents.
        let Some(patches) = self
            .sources
            .workspace
            .document
            .get("patch")
            .and_then(toml::Value::as_table)
        else {
            return Ok(());
        };
        for values in patches.values() {
            let values = values.as_table().context("patch source must be a table")?;
            for (alias, value) in values {
                let dep = crate::manifest::dependency(
                    alias,
                    value,
                    DependencyKind::Normal,
                    None,
                    &self.sources.workspace.root,
                    Some(self.sources.workspace),
                )?;
                let Some(path) = &dep.path else {
                    continue;
                };
                if !self
                    .sources
                    .lock_index
                    .named(&dep.name)
                    .iter()
                    .any(|&index| {
                        let package = &self.sources.lock.packages[index];
                        package.source.is_none()
                            && dep.requirement.matches(&package.version)
                            && self.opaque_incoming.contains(&index)
                    })
                {
                    continue;
                }
                let manifest = self.sources.manifest(path)?;
                let Some(index) = self.sources.local_package_index(&manifest)? else {
                    continue;
                };
                if self.opaque_incoming.contains(&index) {
                    self.activate(Activation {
                        manifest,
                        requested: BTreeSet::new(),
                        opaque: true,
                    })?;
                }
            }
        }
        Ok(())
    }
}

pub(super) fn validate(sources: &Sources<'_>) -> Result<()> {
    if sources.lock.version.is_none() {
        return Ok(());
    }

    let mut pending = Vec::new();
    for root in &sources.workspace.members {
        let manifest = sources.manifest(root)?;
        pending.push(sources.local_package_index(&manifest)?.ok_or_else(|| {
            LockMismatch(format!(
                "workspace member {} is absent",
                manifest.package.name
            ))
        })?);
    }
    let mut seen = BTreeSet::new();
    let mut paths = BTreeSet::new();
    let mut opaque_incoming = BTreeSet::new();
    while let Some(id) = pending.pop() {
        if !seen.insert(id) {
            continue;
        }
        let package = &sources.lock.packages[id];
        if package.source.is_none() {
            paths.insert(id);
        }
        for (child_index, child) in sources.lock_index.children_at(&sources.lock, id)?.indexed() {
            if package.source.is_some() && child.source.is_none() {
                opaque_incoming.insert(child_index);
            }
            pending.push(child_index);
        }
    }
    if seen.len() != sources.lock.packages.len() {
        return Err(LockMismatch("unreachable or duplicate locked packages".into()).into());
    }
    let mut graph = MutableGraph {
        sources,
        nodes: BTreeMap::new(),
        pending: BTreeSet::new(),
        opaque_incoming,
    };
    for root in &sources.workspace.members {
        graph.activate(Activation {
            manifest: sources.manifest(root)?,
            requested: BTreeSet::new(),
            opaque: false,
        })?;
    }
    graph.seed_opaque_patches()?;
    while let Some(id) = graph.pending.pop_first() {
        let (activations, complete) = graph.edges(id, &graph.nodes[&id])?;
        graph
            .nodes
            .get_mut(&id)
            .context("missing pending path package")?
            .complete = complete;
        for activation in activations {
            graph.activate(activation)?;
        }
    }
    // Only check obsolete edges once all known feature requests have
    // reached a fixed point; another parent may activate an optional edge.
    if let Some(node) = graph.nodes.values().find(|node| !node.complete) {
        return Err(LockMismatch(format!(
            "obsolete dependency of {}",
            node.manifest.package.name
        ))
        .into());
    }
    if graph.nodes.keys().ne(paths.iter()) {
        return Err(LockMismatch("unlocated or obsolete mutable path packages".into()).into());
    }
    Ok(())
}
