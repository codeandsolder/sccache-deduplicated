//! Compose already imported package trees by metadata, without reading,
//! copying, extracting or repacking their file contents.

use std::collections::{BTreeMap, BTreeSet, btree_map::Entry};

use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};

use crate::{
    ContentId, TreeEntry, TreeId, TreeManifest, TreeMetadata, TreePath, identity::typed_digest,
};

/// Mount a source package (or its selected directory) into the result tree.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TreeLayer {
    pub tree: TreeId,
    /// None selects the entire tree.
    pub source: Option<TreePath>,
    /// None places the selected directory at the root.
    pub destination: Option<TreePath>,
}

impl TreeLayer {
    /// Whether this layer contributes the complete tree at the root.
    #[must_use = "identifies a complete immutable base"]
    pub fn is_complete_base(&self, id: TreeId) -> bool {
        self.tree == id && self.source.is_none() && self.destination.is_none()
    }
}

/// Explicit toolchain or dependency-tree composition.
///
/// Directory metadata is normalized by the recipe; file and symlink metadata
/// remain intact. Overlapping entries must agree exactly. No implicit
/// last-writer precedence can hide a conflicting package.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TreeRecipe {
    pub directories: TreeMetadata,
    pub layers: Vec<TreeLayer>,
    /// Additional inode equivalences established by actual caller
    /// provenance across separately captured packages. Endpoints are
    /// root-relative and must resolve to identical immutable entries.
    pub hardlinks: BTreeSet<(TreePath, TreePath)>,
}

impl TreeRecipe {
    /// Combine complete trees at the same root. Directory metadata is
    /// explicitly normalized; conflicting file entries are rejected.
    #[must_use = "the recipe describes the combined build filesystem"]
    pub fn union(directories: TreeMetadata, trees: impl IntoIterator<Item = TreeId>) -> Self {
        Self {
            directories,
            hardlinks: BTreeSet::new(),
            layers: trees
                .into_iter()
                .map(|tree| TreeLayer {
                    tree,
                    source: None,
                    destination: None,
                })
                .collect(),
        }
    }

    /// Validate metadata and paths without loading package contents.
    ///
    /// # Errors
    /// Returns an error for an empty recipe or invalid entries.
    pub fn validate(&self) -> Result<()> {
        self.directories.validate()?;
        ensure!(!self.layers.is_empty(), "empty build tree recipe");
        for layer in &self.layers {
            for path in layer.source.iter().chain(&layer.destination) {
                path.validate()?;
            }
        }
        for (first, second) in &self.hardlinks {
            first.validate()?;
            second.validate()?;
            ensure!(first < second, "invalid composed hardlink pair");
        }
        Ok(())
    }

    /// Stable fingerprint of the package selection and placement instructions.
    ///
    /// # Errors
    /// Returns an error if serialization fails.
    pub fn fingerprint(&self) -> Result<ContentId> {
        self.validate()?;
        Ok(ContentId(typed_digest(b"sccache-tree-recipe-v2\0", self)?))
    }

    /// Compose verified trees without reading any of their underlying files.
    ///
    /// # Errors
    /// Returns an error for unavailable packages, invalid paths or conflicting
    /// entries, including incompatible hardlink topology.
    pub fn compose(&self, packages: &BTreeMap<TreeId, &TreeManifest>) -> Result<TreeManifest> {
        let manifest = self.compose_checked_inputs(packages)?;
        manifest.validate()?;
        Ok(manifest)
    }

    /// Check untrusted input identities; the caller checks the composed root.
    pub(crate) fn compose_checked_inputs(
        &self,
        packages: &BTreeMap<TreeId, &TreeManifest>,
    ) -> Result<TreeManifest> {
        let mut verified = std::collections::BTreeSet::new();
        for layer in &self.layers {
            if verified.insert(layer.tree) {
                let package = packages
                    .get(&layer.tree)
                    .context("recipe package unavailable")?;
                ensure!(
                    package.id()? == layer.tree,
                    "recipe package digest mismatch"
                );
            }
        }
        self.compose_verified(packages)
    }

    /// Compose immutable locally prepared trees, without rehashing their
    /// already validated identities. Cross-layer conflicts are still checked.
    ///
    /// # Errors
    /// Missing trees, conflicting paths or invalid composed topology.
    #[cfg(all(target_os = "linux", feature = "mapping"))]
    pub fn compose_prepared(&self, packages: &[crate::PreparedTree]) -> Result<TreeManifest> {
        let manifest = self.compose_prepared_inputs(packages)?;
        manifest.validate()?;
        Ok(manifest)
    }

    #[cfg(all(target_os = "linux", feature = "mapping"))]
    fn compose_prepared_inputs(&self, packages: &[crate::PreparedTree]) -> Result<TreeManifest> {
        let packages = packages
            .iter()
            .map(|tree| (tree.id(), tree.manifest()))
            .collect();
        self.compose_verified(&packages)
    }

    // Only previously verified immutable input identities may enter this path.
    // The caller must validate the composed manifest before accepting it.
    pub(crate) fn compose_verified(
        &self,
        packages: &BTreeMap<TreeId, &TreeManifest>,
    ) -> Result<TreeManifest> {
        let mut manifest = self.compose_layers(packages)?;
        self.apply_hardlinks(&mut manifest)?;
        Ok(manifest)
    }

    fn compose_layers(&self, packages: &BTreeMap<TreeId, &TreeManifest>) -> Result<TreeManifest> {
        self.validate()?;
        let mut manifest = TreeManifest {
            root: self.directories,
            entries: BTreeMap::new(),
        };
        let mut layers = self
            .layers
            .iter()
            .map(|layer| {
                Ok((
                    layer,
                    *packages
                        .get(&layer.tree)
                        .context("recipe package unavailable")?,
                ))
            })
            .collect::<Result<Vec<_>>>()?;
        // Immutable layers form a conflict-checked union, so choose the
        // largest complete tree as the linear-copy base without changing
        // the declared recipe or its identity.
        if let Some((largest, _)) = layers
            .iter()
            .enumerate()
            .filter(|(_, (layer, _))| layer.source.is_none() && layer.destination.is_none())
            .max_by_key(|(_, (_, package))| package.entries.len())
        {
            layers.swap(0, largest);
        }
        for (layer, package) in layers {
            self.compose_layer(layer, package, &mut manifest)?;
        }
        Ok(manifest)
    }

    /// Reconcile actual locally captured inode provenance across the
    /// root-relative immutable packages. Neither equal content nor a
    /// generated/projection-only entry establishes a caller hardlink.
    ///
    /// # Errors
    /// A captured inode changed version, or a required package is missing.
    #[cfg(all(target_os = "linux", feature = "mapping"))]
    pub fn capture_hardlinks<'a>(
        &mut self,
        packages: impl IntoIterator<Item = &'a crate::PreparedTree>,
    ) -> Result<()> {
        let selected = self
            .layers
            .iter()
            .filter(|layer| layer.source.is_none() && layer.destination.is_none())
            .map(|layer| layer.tree)
            .collect::<BTreeSet<_>>();
        let mut available = BTreeSet::new();
        let mut provenance = BTreeMap::<TreePath, crate::FileVersion>::new();
        let mut inodes = BTreeMap::<_, (crate::FileVersion, BTreeSet<TreePath>)>::new();
        for package in packages {
            // Generated working trees and relocated subtree selections
            // have their own intrinsic topology. Caller capture adds
            // ordinary root-relative layers.
            if !selected.contains(&package.id()) {
                continue;
            }
            available.insert(package.id());
            for (path, &version) in package.hardlink_sources() {
                if let Some(previous) = provenance.insert(path.clone(), version) {
                    ensure!(
                        previous == version,
                        "ambiguous caller hardlink provenance at {path:?}"
                    );
                }
                let (previous, paths) = inodes
                    .entry(version.inode_identity())
                    .or_insert_with(|| (version, BTreeSet::new()));
                ensure!(
                    *previous == version,
                    "caller hardlink inode changed during capture"
                );
                paths.insert(path.clone());
            }
        }
        ensure!(available == selected, "hardlink capture package missing");
        for (_, paths) in inodes.values() {
            if let Some(first) = paths.first() {
                self.hardlinks.extend(
                    paths
                        .iter()
                        .skip(1)
                        .map(|path| (first.clone(), path.clone())),
                );
            }
        }
        Ok(())
    }

    fn apply_hardlinks(&self, manifest: &mut TreeManifest) -> Result<()> {
        let changes = self.hardlink_changes(manifest)?;
        manifest.entries.extend(changes);
        Ok(())
    }

    fn hardlink_changes(&self, manifest: &TreeManifest) -> Result<BTreeMap<TreePath, TreeEntry>> {
        if self.hardlinks.is_empty() {
            return Ok(BTreeMap::new());
        }
        let mut groups = InodeGroups::default();
        for (first, second) in &self.hardlinks {
            ensure!(
                inode_entry(manifest, first)? == inode_entry(manifest, second)?,
                "composed hardlink aliases have different immutable contents or metadata"
            );
            groups.join(first, second);
            // Existing links are direct. Bring each endpoint's original
            // inode into the class before collecting its other aliases.
            for path in [first, second] {
                if let Some(TreeEntry::Hardlink(target)) = manifest.entries.get(path) {
                    groups.join(path, target);
                }
            }
        }
        // Only canonicalize classes affected by these explicit aliases.
        // Leave unrelated preexisting topology exactly as supplied.
        for (path, entry) in &manifest.entries {
            if let TreeEntry::Hardlink(target) = entry
                && groups.indices.contains_key(target)
            {
                groups.join(path, target);
            }
        }
        groups.into_entries(manifest)
    }

    fn compose_layer(
        &self,
        layer: &TreeLayer,
        package: &TreeManifest,
        output: &mut TreeManifest,
    ) -> Result<()> {
        // A complete first immutable layer can be cloned in linear time.
        // Subsequent layers still use ordinary conflict handling. This is
        // especially important for an environment containing an entire SDK.
        if layer.source.is_none() && layer.destination.is_none() && output.entries.is_empty() {
            output.entries.clone_from(&package.entries);
            for entry in output.entries.values_mut() {
                if let TreeEntry::Directory(metadata) = entry {
                    *metadata = output.root;
                }
            }
            return Ok(());
        }
        if layer.source.is_none() && layer.destination.is_none() {
            for (path, entry) in &package.entries {
                let entry = match entry {
                    TreeEntry::Directory(_) => TreeEntry::Directory(output.root),
                    other => other.clone(),
                };
                insert(&mut output.entries, path.clone(), entry)?;
            }
            return Ok(());
        }
        if let Some(source) = &layer.source {
            ensure!(
                matches!(package.entries.get(source), Some(TreeEntry::Directory(_))),
                "recipe source is not a declared directory"
            );
        }
        if let Some(destination) = &layer.destination {
            self.add_directories(&mut output.entries, destination)?;
        }
        // Select path mappings first, so forward hardlinks are handled just
        // like backward ones. A selected subtree can reference an inode whose
        // original regular-file entry is outside that subtree.
        let place = |relative: &[u8]| {
            layer.destination.as_ref().map_or_else(
                || TreePath::new(relative.to_vec()),
                |destination| destination.join(relative),
            )
        };
        let mut selected = BTreeMap::new();
        if let Some(source) = &layer.source {
            for (path, _, relative) in source.descendants(&package.entries) {
                selected.insert(path, place(relative)?);
            }
        } else {
            for path in package.entries.keys() {
                selected.insert(path, place(path.as_bytes())?);
            }
        }
        project_entries(package, &selected, output)
    }

    fn add_directories(
        &self,
        entries: &mut BTreeMap<TreePath, TreeEntry>,
        destination: &TreePath,
    ) -> Result<()> {
        let mut prefix = Vec::new();
        for part in destination.as_bytes().split(|&byte| byte == b'/') {
            if !prefix.is_empty() {
                prefix.push(b'/');
            }
            prefix.extend_from_slice(part);
            insert(
                entries,
                TreePath::new(prefix.clone())?,
                TreeEntry::Directory(self.directories),
            )?;
        }
        Ok(())
    }
}

/// Membership lookup over immutable prepared input layers.
///
/// A validated recipe's path set is their union, including synthesized destination
/// directories. This is not a new composition proof or root identity.
#[cfg(all(target_os = "linux", feature = "mapping"))]
pub struct PreparedPathLookup<'a> {
    layers: Vec<(&'a TreeLayer, &'a TreeManifest)>,
}

#[cfg(all(target_os = "linux", feature = "mapping"))]
impl<'a> PreparedPathLookup<'a> {
    /// Resolve the participating layers without materializing their entries.
    ///
    /// # Errors
    /// Invalid recipe, missing package or invalid selected directory.
    pub fn new(recipe: &'a TreeRecipe, packages: &'a [crate::PreparedTree]) -> Result<Self> {
        recipe.validate()?;
        let packages = packages
            .iter()
            .map(|tree| (tree.id(), tree.manifest()))
            .collect::<BTreeMap<_, _>>();
        let layers = recipe
            .layers
            .iter()
            .map(|layer| {
                let manifest = *packages
                    .get(&layer.tree)
                    .context("recipe package unavailable")?;
                if let Some(source) = &layer.source {
                    ensure!(
                        matches!(manifest.entries.get(source), Some(TreeEntry::Directory(_))),
                        "recipe source is not a declared directory"
                    );
                }
                Ok((layer, manifest))
            })
            .collect::<Result<Vec<_>>>()?;
        Ok(Self { layers })
    }

    /// Check whether a path is present in any selected layer, without
    /// cloning a manifest or visiting unrelated entries.
    ///
    /// # Errors
    /// Invalid mapped source path.
    pub fn contains(&self, path: &TreePath) -> Result<bool> {
        for (layer, manifest) in &self.layers {
            let relative = match &layer.destination {
                Some(destination) => {
                    // The destination and all its ancestors are directories.
                    if destination == path || destination.relative_to(path).is_some() {
                        return Ok(true);
                    }
                    let Some(relative) = path.relative_to(destination) else {
                        continue;
                    };
                    relative
                }
                None => path.as_bytes(),
            };
            let present = if let Some(source) = &layer.source {
                let source = source.join(relative)?;
                manifest.entries.contains_key(&source)
            } else {
                manifest.entries.contains_key(relative)
            };
            if present {
                return Ok(true);
            }
        }
        Ok(false)
    }
}

/// Verified immutable origin namespace.
///
/// The sparse undo records preserve the
/// pre-binding representation needed by the authoritative layer composer
/// when actual inputs are appended.
#[cfg(all(target_os = "linux", feature = "mapping"))]
pub struct PreparedNamespace {
    root: crate::ExecutionRoot,
    manifest: std::sync::Arc<TreeManifest>,
    hardlinks: BTreeMap<TreePath, Vec<TreePath>>,
    unbound: BTreeMap<TreePath, TreeEntry>,
    blobs: BTreeMap<ContentId, u64>,
}

#[cfg(all(target_os = "linux", feature = "mapping"))]
impl PreparedNamespace {
    /// The verified immutable declaration.
    #[must_use = "the verified root declaration must be used"]
    pub const fn root(&self) -> &crate::ExecutionRoot {
        &self.root
    }

    /// The final manifest with composed inode equivalences.
    #[must_use = "the verified manifest must be used"]
    pub fn manifest(&self) -> &TreeManifest {
        &self.manifest
    }

    /// Share the finalized root with other consumers of the same namespace.
    #[must_use = "the immutable manifest is shared by the action"]
    pub fn shared_manifest(&self) -> std::sync::Arc<TreeManifest> {
        std::sync::Arc::clone(&self.manifest)
    }

    /// Hardlink equivalences indexed during finalization.
    #[must_use = "the index retains all admitted inode aliases"]
    pub const fn hardlinks(&self) -> &BTreeMap<TreePath, Vec<TreePath>> {
        &self.hardlinks
    }

    /// The same pre-binding entry used by incremental layer composition.
    #[must_use = "the pre-binding entry must be inspected"]
    pub fn entry(&self, path: &TreePath) -> Option<&TreeEntry> {
        self.unbound
            .get(path)
            .or_else(|| self.manifest.entries.get(path))
    }

    /// Check independently generated root-level files against the already
    /// verified namespace, including the combined content-length contract.
    pub(crate) fn validate_root_files(&self, files: &TreeManifest) -> Result<()> {
        ensure!(
            files.root == self.manifest.root,
            "generated root metadata differs"
        );
        for (path, entry) in &files.entries {
            ensure!(
                !path.as_bytes().contains(&b'/') && matches!(entry, TreeEntry::File { .. }),
                "generated root overlay must contain only regular root files"
            );
            ensure!(
                !self.manifest.entries.contains_key(path),
                "generated response file shadows immutable input"
            );
        }
        for (id, size) in files.blobs()? {
            ensure!(
                self.blobs.get(&id).is_none_or(|previous| *previous == size),
                "inconsistent tree content length"
            );
        }
        Ok(())
    }

    /// Reopen the root with a different declaration of cross-layer aliases.
    /// The new binding is checked when the composition is finalized.
    ///
    /// # Errors
    /// Invalid alias declaration.
    pub fn rebind(&self, hardlinks: BTreeSet<(TreePath, TreePath)>) -> Result<PreparedComposition> {
        let mut composition = self.composition();
        composition.recipe.hardlinks = hardlinks;
        composition.recipe.validate()?;
        Ok(composition)
    }

    /// Reopen the verified namespace for actual layer changes. Restore only
    /// entries rewritten by cross-layer hardlink canonicalization.
    #[must_use = "the reopened composition must be used"]
    pub fn composition(&self) -> PreparedComposition {
        log::trace!(target: "sccache_namespace", "reopen entries={} unbound={}", self.manifest.entries.len(), self.unbound.len());
        let mut manifest = self.manifest.as_ref().clone();
        manifest.entries.extend(self.unbound.clone());
        PreparedComposition {
            recipe: self.root.recipe.clone(),
            manifest,
        }
    }
}

/// Incrementally compose locally prepared input layers.
///
/// A partially composed root is available only for entry lookup; finishing checks the complete
/// topology and cross-layer content lengths before assigning an identity.
#[cfg(all(target_os = "linux", feature = "mapping"))]
pub struct PreparedComposition {
    recipe: TreeRecipe,
    manifest: TreeManifest,
}

#[cfg(all(target_os = "linux", feature = "mapping"))]
impl PreparedComposition {
    /// Start with the existing ordered recipe and immutable prepared inputs.
    ///
    /// # Errors
    /// Missing inputs, invalid recipe or conflicting entries.
    pub fn new(recipe: TreeRecipe, packages: &[crate::PreparedTree]) -> Result<Self> {
        let packages = packages
            .iter()
            .map(|tree| (tree.id(), tree.manifest()))
            .collect();
        let manifest = recipe.compose_layers(&packages)?;
        log::trace!(target: "sccache_namespace", "compose layers={} entries={}", recipe.layers.len(), manifest.entries.len());
        Ok(Self { recipe, manifest })
    }

    /// Inspect a planned entry without claiming a verified root identity.
    #[must_use = "the entry describes the current composition"]
    pub fn entry(&self, path: &TreePath) -> Option<&TreeEntry> {
        self.manifest.entries.get(path)
    }

    /// Add another immutable input at its declared placement. Consuming the
    /// composition prevents reuse of a partially modified root on error.
    ///
    /// # Errors
    /// Invalid placement, mismatched tree ID or conflicting paths.
    pub fn append(mut self, layer: TreeLayer, package: &crate::PreparedTree) -> Result<Self> {
        ensure!(layer.tree == package.id(), "recipe package digest mismatch");
        for path in layer.source.iter().chain(&layer.destination) {
            path.validate()?;
        }
        self.recipe
            .compose_layer(&layer, package.manifest(), &mut self.manifest)?;
        self.recipe.layers.push(layer);
        Ok(self)
    }

    /// Extend the composed caller inode equivalences before finalization.
    /// # Errors
    /// Missing capture provenance or an inode changed during capture.
    pub fn capture_hardlinks<'a>(
        &mut self,
        packages: impl IntoIterator<Item = &'a crate::PreparedTree>,
    ) -> Result<()> {
        self.recipe.capture_hardlinks(packages)
    }

    /// Validate and hash the final composition once, independently of the
    /// number of incremental additions.
    ///
    /// # Errors
    /// Invalid composed topology or inconsistent content lengths.
    pub fn finish(mut self) -> Result<crate::ExecutionRoot> {
        self.recipe.apply_hardlinks(&mut self.manifest)?;
        Ok(crate::ExecutionRoot {
            id: self.manifest.id()?,
            recipe: self.recipe,
        })
    }

    /// Finalize once and retain the verified immutable namespace for replay.
    ///
    /// # Errors
    /// Invalid composed topology or inconsistent content lengths.
    pub fn finish_namespace(mut self) -> Result<PreparedNamespace> {
        let changes = self.recipe.hardlink_changes(&self.manifest)?;
        let mut unbound = BTreeMap::new();
        for (path, entry) in changes {
            let previous = self
                .manifest
                .entries
                .get_mut(&path)
                .context("composed hardlink endpoint missing")?;
            if *previous != entry {
                unbound.insert(path, std::mem::replace(previous, entry));
            }
        }
        let mut hardlinks = BTreeMap::new();
        let (id, blobs) = self
            .manifest
            .identity_and_blobs_with_links(&mut hardlinks)?;
        log::trace!(target: "sccache_namespace", "verify namespace entries={} blobs={}", self.manifest.entries.len(), blobs.len());
        Ok(PreparedNamespace {
            root: crate::ExecutionRoot {
                id,
                recipe: self.recipe,
            },
            manifest: std::sync::Arc::new(self.manifest),
            hardlinks,
            unbound,
            blobs,
        })
    }
}

fn inode_entry<'a>(manifest: &'a TreeManifest, path: &TreePath) -> Result<&'a TreeEntry> {
    let entry = manifest
        .entries
        .get(path)
        .context("composed hardlink endpoint missing")?;
    let entry = if let TreeEntry::Hardlink(target) = entry {
        manifest
            .entries
            .get(target)
            .context("composed hardlink target missing")?
    } else {
        entry
    };
    ensure!(
        matches!(entry, TreeEntry::File { .. } | TreeEntry::Symlink { .. }),
        "composed hardlink endpoint is not a regular file or symlink"
    );
    Ok(entry)
}

#[derive(Default)]
struct InodeGroups {
    indices: BTreeMap<TreePath, usize>,
    names: Vec<TreePath>,
    parents: Vec<usize>,
}

impl InodeGroups {
    fn index(&mut self, path: &TreePath) -> usize {
        *self.indices.entry(path.clone()).or_insert_with(|| {
            let index = self.names.len();
            self.names.push(path.clone());
            self.parents.push(index);
            index
        })
    }

    const fn root(parents: &mut [usize], mut index: usize) -> usize {
        while parents[index] != index {
            parents[index] = parents[parents[index]];
            index = parents[index];
        }
        index
    }

    fn join(&mut self, first: &TreePath, second: &TreePath) {
        let first = self.index(first);
        let second = self.index(second);
        let first = Self::root(&mut self.parents, first);
        let second = Self::root(&mut self.parents, second);
        let (root, alias) = if self.names[first] <= self.names[second] {
            (first, second)
        } else {
            (second, first)
        };
        self.parents[alias] = root;
    }

    fn into_entries(mut self, manifest: &TreeManifest) -> Result<BTreeMap<TreePath, TreeEntry>> {
        self.indices
            .into_iter()
            .map(|(path, index)| {
                let root = Self::root(&mut self.parents, index);
                let representative = &self.names[root];
                let entry = if &path == representative {
                    inode_entry(manifest, &path)?.clone()
                } else {
                    TreeEntry::Hardlink(representative.clone())
                };
                Ok((path, entry))
            })
            .collect()
    }
}

/// Project selected archive entries into their destination paths, retaining
/// hardlink topology even when the original file is outside the selection.
pub fn project_entries(
    package: &TreeManifest,
    selected: &BTreeMap<&TreePath, TreePath>,
    output: &mut TreeManifest,
) -> Result<()> {
    let mut external_hardlinks = BTreeMap::<&TreePath, TreePath>::new();
    for (&path, mapped) in selected {
        let entry = package.entries.get(path).context("recipe entry missing")?;
        let entry = match entry {
            TreeEntry::Directory(_) => TreeEntry::Directory(output.root),
            TreeEntry::Hardlink(target) => {
                if let Some(target) = selected.get(target) {
                    TreeEntry::Hardlink(target.clone())
                } else {
                    match external_hardlinks.entry(target) {
                        Entry::Occupied(previous) => TreeEntry::Hardlink(previous.get().clone()),
                        Entry::Vacant(first) => {
                            first.insert(mapped.clone());
                            package
                                .entries
                                .get(target)
                                .context("recipe external hardlink missing")?
                                .clone()
                        }
                    }
                }
            }
            other => other.clone(),
        };
        insert(&mut output.entries, mapped.clone(), entry)?;
    }
    Ok(())
}

fn insert(
    entries: &mut BTreeMap<TreePath, TreeEntry>,
    path: TreePath,
    value: TreeEntry,
) -> Result<()> {
    match entries.entry(path) {
        Entry::Vacant(entry) => {
            entry.insert(value);
        }
        Entry::Occupied(entry) => ensure!(
            *entry.get() == value,
            "recipe package entries conflict at {}: existing {:?}, incoming {value:?}",
            String::from_utf8_lossy(entry.key().as_bytes()),
            entry.get()
        ),
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{BlobRef, TreeTimestamp};

    fn path(bytes: &[u8]) -> Result<TreePath> {
        TreePath::new(bytes.to_vec())
    }

    fn sample() -> Result<TreeManifest> {
        let metadata = TreeMetadata {
            mode: 0o755,
            modified: TreeTimestamp {
                seconds: 42,
                nanoseconds: 0,
            },
        };
        let blob = BlobRef {
            id: ContentId::of(b"compiler"),
            size: 8,
        };
        let external = path(b"original")?;
        Ok(TreeManifest {
            root: metadata,
            entries: BTreeMap::from([
                (external.clone(), TreeEntry::File { blob, metadata }),
                (path(b"component")?, TreeEntry::Directory(metadata)),
                (path(b"component/a")?, TreeEntry::Hardlink(external.clone())),
                (path(b"component/b")?, TreeEntry::Hardlink(external)),
                (path(b"component/file")?, TreeEntry::File { blob, metadata }),
            ]),
        })
    }

    #[cfg(all(target_os = "linux", feature = "mapping"))]
    #[test]
    fn caller_hardlinks_cross_late_packages_without_conflating_equal_bytes() -> Result<()> {
        use crate::{MappedMetadata, MappedTree};
        use std::{fs, os::unix::fs::symlink};
        let directory = tempfile::tempdir()?;
        let source = directory.path().join("source");
        let alias = directory.path().join("alias");
        let independent = directory.path().join("independent");
        fs::write(&source, b"same bytes")?;
        fs::write(&independent, b"same bytes")?;
        fs::hard_link(&source, &alias)?;
        let link = directory.path().join("link");
        let link_alias = directory.path().join("link-alias");
        symlink("source", &link)?;
        fs::hard_link(&link, &link_alias)?;
        let metadata = TreeMetadata::COMPILER_DIRECTORY;
        let capture = |files: &[(&[u8], &std::path::Path)],
                       symlinks: &[(&[u8], &std::path::Path)]|
         -> Result<_> {
            let mut mapping = MappedTree::new(metadata);
            for (logical, physical) in files {
                mapping.add_file(
                    path(logical)?,
                    physical.to_path_buf(),
                    MappedMetadata::Normalize(metadata.modified),
                )?;
            }
            for (logical, physical) in symlinks {
                mapping.add_observed_symlink(
                    path(logical)?,
                    physical,
                    b"source".to_vec(),
                    metadata.modified,
                )?;
            }
            mapping.prepare()
        };
        let first = capture(
            &[(b"source", &source), (b"independent", &independent)],
            &[(b"link", &link)],
        )?;
        let second = capture(&[(b"alias", &alias)], &[(b"link-alias", &link_alias)])?;
        let mut initial = TreeRecipe::union(metadata, [first.id()]);
        initial.capture_hardlinks([&first])?;
        assert!(initial.hardlinks.is_empty());
        let mut composed = PreparedComposition::new(initial, std::slice::from_ref(&first))?
            .append(
                TreeLayer {
                    tree: second.id(),

                    source: None,
                    destination: None,
                },
                &second,
            )?;
        composed.capture_hardlinks([&first, &second])?;
        let root = composed.finish()?;
        let tree = root
            .recipe
            .compose_prepared(&[first.clone(), second.clone()])?;
        assert_eq!(tree.id()?, root.id);
        assert!(
            matches!(tree.entries.get(&path(b"source")?), Some(TreeEntry::Hardlink(target)) if target == &path(b"alias")?)
        );
        assert!(
            matches!(tree.entries.get(&path(b"link-alias")?), Some(TreeEntry::Hardlink(target)) if target == &path(b"link")?)
        );
        assert!(matches!(
            tree.entries.get(&path(b"independent")?),
            Some(TreeEntry::File { .. })
        ));
        // A new physical inode with exactly the same bytes must produce
        // a different worker namespace and action identity.
        fs::remove_file(&alias)?;
        fs::write(&alias, b"same bytes")?;
        let first = capture(
            &[(b"source", &source), (b"independent", &independent)],
            &[(b"link", &link)],
        )?;
        let second = capture(&[(b"alias", &alias)], &[(b"link-alias", &link_alias)])?;
        let mut recipe = TreeRecipe::union(metadata, [first.id(), second.id()]);
        recipe.capture_hardlinks([&first, &second])?;
        let separate = recipe.compose_prepared(&[first, second])?;
        assert_ne!(separate.id()?, root.id);
        assert!(matches!(
            separate.entries.get(&path(b"source")?),
            Some(TreeEntry::File { .. })
        ));
        Ok(())
    }

    #[test]
    fn composed_hardlinks_merge_existing_inode_groups_and_reject_mismatch() -> Result<()> {
        let metadata = TreeMetadata::COMPILER_DIRECTORY;
        let entry = TreeEntry::File {
            blob: BlobRef {
                id: ContentId::of(b"same"),
                size: 4,
            },
            metadata: TreeMetadata::compiler_file(0o644),
        };
        let first = TreeManifest {
            root: metadata,
            entries: BTreeMap::from([
                (path(b"z")?, entry.clone()),
                (path(b"x")?, TreeEntry::Hardlink(path(b"z")?)),
                (path(b"q")?, entry.clone()),
                (path(b"p")?, TreeEntry::Hardlink(path(b"q")?)),
            ]),
        };
        let second = TreeManifest {
            root: metadata,
            entries: BTreeMap::from([
                (path(b"a")?, entry),
                (path(b"b")?, TreeEntry::Hardlink(path(b"a")?)),
                (
                    path(b"different")?,
                    TreeEntry::File {
                        blob: BlobRef {
                            id: ContentId::of(b"other"),
                            size: 5,
                        },
                        metadata: TreeMetadata::compiler_file(0o644),
                    },
                ),
            ]),
        };
        let packages = BTreeMap::from([(first.id()?, &first), (second.id()?, &second)]);
        let mut recipe = TreeRecipe::union(metadata, [first.id()?, second.id()?]);
        recipe.hardlinks.insert((path(b"b")?, path(b"x")?));
        let tree = recipe.compose(&packages)?;
        for alias in [b"b", b"x", b"z"] {
            assert_eq!(
                tree.entries.get(&path(alias)?),
                Some(&TreeEntry::Hardlink(path(b"a")?))
            );
        }
        assert_eq!(
            tree.entries.get(&path(b"p")?),
            Some(&TreeEntry::Hardlink(path(b"q")?))
        );
        recipe.hardlinks.insert((path(b"a")?, path(b"different")?));
        assert!(recipe.compose(&packages).is_err());
        Ok(())
    }

    #[test]
    fn subtree_rebasing_preserves_selected_hardlink_groups() -> Result<()> {
        let package = sample()?;
        let id = package.id()?;
        let recipe = TreeRecipe {
            hardlinks: BTreeSet::new(),
            directories: TreeMetadata {
                mode: 0o555,
                ..package.root
            },
            layers: vec![TreeLayer {
                tree: id,
                source: Some(path(b"component")?),
                destination: Some(path(b"toolchain/bin")?),
            }],
        };
        let tree = recipe.compose(&BTreeMap::from([(id, &package)]))?;
        assert_eq!(tree.root.mode, 0o555);
        assert!(matches!(
            tree.entries.get(&path(b"toolchain/bin/a")?),
            Some(TreeEntry::File { .. })
        ));
        assert_eq!(
            tree.entries.get(&path(b"toolchain/bin/b")?),
            Some(&TreeEntry::Hardlink(path(b"toolchain/bin/a")?))
        );
        assert_eq!(tree.blobs()?.len(), 1);
        Ok(())
    }

    #[cfg(all(target_os = "linux", feature = "mapping"))]
    fn prepared(manifest: TreeManifest) -> Result<crate::PreparedTree> {
        crate::PreparedTree::from_references(
            manifest,
            &crate::ReferenceBlobProvider::new(|_| {
                anyhow::bail!("metadata composition must not read content")
            }),
        )
    }

    #[cfg(all(target_os = "linux", feature = "mapping"))]
    #[test]
    fn prepared_namespace_reopens_declared_inputs_and_canonical_aliases() -> Result<()> {
        let metadata = TreeMetadata::COMPILER_DIRECTORY;
        let file = TreeEntry::File {
            blob: BlobRef {
                id: ContentId::of(b"data"),
                size: 4,
            },
            metadata: TreeMetadata::compiler_file(0o644),
        };
        let symlink = TreeEntry::Symlink {
            target: b"b".to_vec(),
            modified: TreeTimestamp::COMPILER,
        };
        let base = prepared(TreeManifest {
            root: metadata,
            entries: BTreeMap::from([
                (path(b"b")?, file.clone()),
                (path(b"c")?, file.clone()),
                (path(b"link")?, symlink.clone()),
                (path(b"link-alias")?, symlink.clone()),
            ]),
        })?;
        let layer = |tree| TreeLayer {
            tree,
            source: None,
            destination: None,
        };
        let mut recipe = TreeRecipe::union(metadata, [base.id()]);
        recipe.hardlinks = BTreeSet::from([
            (path(b"b")?, path(b"c")?),
            (path(b"link")?, path(b"link-alias")?),
        ]);
        let packages = vec![base];
        let snapshot = PreparedComposition::new(recipe.clone(), &packages)?.finish_namespace()?;
        let expected = recipe.compose_prepared(&packages)?;
        assert_eq!(snapshot.manifest(), &expected);
        assert_eq!(snapshot.root().id, expected.id()?);
        assert_eq!(snapshot.entry(&path(b"c")?), Some(&file));
        assert_eq!(snapshot.entry(&path(b"link-alias")?), Some(&symlink));

        let extension = prepared(TreeManifest {
            root: metadata,
            entries: BTreeMap::from([(path(b"a")?, file.clone()), (path(b"promote")?, file)]),
        })?;
        let additional = layer(extension.id());
        let mut hardlinks = recipe.hardlinks.clone();
        hardlinks.insert((path(b"a")?, path(b"b")?));
        let next = snapshot
            .rebind(hardlinks.clone())?
            .append(additional.clone(), &extension)?
            .finish_namespace()?;
        recipe.layers.push(additional);
        recipe.hardlinks = hardlinks;
        let mut packages = packages;
        packages.push(extension);
        let expected = recipe.compose_prepared(&packages)?;
        assert_eq!(next.manifest(), &expected);
        assert_eq!(next.root().id, expected.id()?);
        assert_ne!(next.root().id, snapshot.root().id);
        assert_eq!(
            next.manifest().entries[&path(b"b")?],
            TreeEntry::Hardlink(path(b"a")?)
        );
        assert_eq!(
            next.manifest().entries[&path(b"c")?],
            TreeEntry::Hardlink(path(b"a")?)
        );
        assert_eq!(
            next.manifest().entries[&path(b"link-alias")?],
            TreeEntry::Hardlink(path(b"link")?)
        );
        assert!(
            snapshot
                .rebind(BTreeSet::from([(path(b"b")?, path(b"b")?)]))
                .is_err()
        );

        Ok(())
    }

    #[cfg(all(target_os = "linux", feature = "mapping"))]
    #[test]
    fn prepared_composition_matches_checked_recipe_and_incremental_projection() -> Result<()> {
        let first = prepared(sample()?)?;
        let second = prepared(sample()?)?;
        let initial = TreeRecipe::union(first.manifest().root, [first.id()]);
        let layer = TreeLayer {
            tree: second.id(),
            source: Some(path(b"component")?),
            destination: Some(path(b"toolchain/bin")?),
        };
        let incremental = PreparedComposition::new(initial.clone(), std::slice::from_ref(&first))?
            .append(layer.clone(), &second)?;
        assert_eq!(
            incremental.entry(&path(b"toolchain/bin/b")?),
            Some(&TreeEntry::Hardlink(path(b"toolchain/bin/a")?)),
        );
        let mut recipe = initial;
        recipe.layers.push(layer);
        let packages = BTreeMap::from([(first.id(), first.manifest())]);
        let expected = crate::ExecutionRoot::resolve(recipe.clone(), &packages)?;
        let manifest = recipe.compose(&packages)?;
        assert_eq!(
            recipe.compose_prepared(&[first.clone(), second.clone()])?,
            manifest
        );
        assert_eq!(
            crate::ExecutionRoot::resolve_prepared(recipe, &[first, second])?,
            expected
        );
        assert_eq!(incremental.finish()?, expected);
        Ok(())
    }

    #[cfg(all(target_os = "linux", feature = "mapping"))]
    #[test]
    fn prepared_lookup_respects_selected_subtrees_and_destination_directories() -> Result<()> {
        let package = prepared(sample()?)?;
        let recipe = TreeRecipe {
            hardlinks: BTreeSet::new(),
            directories: package.manifest().root,
            layers: vec![TreeLayer {
                tree: package.id(),
                source: Some(path(b"component")?),
                destination: Some(path(b"toolchain/bin")?),
            }],
        };
        let lookup = PreparedPathLookup::new(&recipe, std::slice::from_ref(&package))?;
        for present in [
            b"toolchain".as_slice(),
            b"toolchain/bin",
            b"toolchain/bin/a",
            b"toolchain/bin/b",
            b"toolchain/bin/file",
        ] {
            assert!(lookup.contains(&path(present)?)?);
        }
        for absent in [
            b"original".as_slice(),
            b"component",
            b"toolchain/binary",
            b"toolchain/bin/original",
            b"toolchain/bin/a/sub",
            b"toolchain/bin/file2",
        ] {
            assert!(!lookup.contains(&path(absent)?)?);
        }
        let root = recipe.compose_prepared(std::slice::from_ref(&package))?;
        assert_eq!(root.entries.len(), 5);
        assert!(matches!(
            root.entries.get(&path(b"toolchain/bin/a")?),
            Some(TreeEntry::File { .. })
        ));
        assert_eq!(
            root.entries.get(&path(b"toolchain/bin/b")?),
            Some(&TreeEntry::Hardlink(path(b"toolchain/bin/a")?))
        );
        Ok(())
    }

    #[cfg(all(target_os = "linux", feature = "mapping"))]
    #[test]
    fn prepared_composition_rejects_missing_inputs_and_cross_layer_conflicts() -> Result<()> {
        let first = prepared(sample()?)?;
        let metadata = first.manifest().root;
        let initial = TreeRecipe::union(metadata, [first.id()]);
        assert!(crate::ExecutionRoot::resolve_prepared(initial.clone(), &[]).is_err());
        let mut second = sample()?;
        second
            .entries
            .insert(path(b"component/file")?, TreeEntry::Directory(metadata));
        let second = prepared(second)?;
        let layer = |tree| TreeLayer {
            tree,
            source: None,
            destination: None,
        };
        assert!(
            PreparedComposition::new(initial.clone(), std::slice::from_ref(&first))?
                .append(layer(second.id()), &second)
                .is_err()
        );
        assert!(
            PreparedComposition::new(initial.clone(), std::slice::from_ref(&first))?
                .append(layer(second.id()), &first)
                .is_err()
        );
        let inconsistent = prepared(TreeManifest {
            root: metadata,
            entries: BTreeMap::from([(
                path(b"new")?,
                TreeEntry::File {
                    blob: BlobRef {
                        id: ContentId::of(b"compiler"),
                        size: 9,
                    },
                    metadata,
                },
            )]),
        })?;
        let mut combined = initial.clone();
        combined.layers.push(layer(inconsistent.id()));
        let root = PreparedComposition::new(initial, std::slice::from_ref(&first))?
            .append(layer(inconsistent.id()), &inconsistent)?;
        assert!(root.finish().is_err());
        assert!(crate::ExecutionRoot::resolve_prepared(combined, &[first, inconsistent]).is_err());
        Ok(())
    }

    #[cfg(all(target_os = "linux", feature = "mapping"))]
    fn benchmark_tree(prefix: &str, count: usize) -> Result<crate::PreparedTree> {
        let metadata = TreeMetadata::COMPILER_DIRECTORY;
        let mut entries = BTreeMap::new();
        entries.insert(path(prefix.as_bytes())?, TreeEntry::Directory(metadata));
        for index in 0..count {
            let name = format!("{prefix}/{index:06}");
            entries.insert(
                path(name.as_bytes())?,
                TreeEntry::File {
                    blob: BlobRef {
                        id: ContentId::of(name.as_bytes()),
                        size: 1024,
                    },
                    metadata,
                },
            );
        }
        prepared(TreeManifest {
            root: metadata,
            entries,
        })
    }

    #[cfg(all(target_os = "linux", feature = "mapping"))]
    fn repeated_root_time(
        mut resolve: impl FnMut() -> Result<crate::ExecutionRoot>,
        expected: &crate::ExecutionRoot,
    ) -> Result<std::time::Duration> {
        assert_eq!(&resolve()?, expected);
        let start = std::time::Instant::now();
        for _ in 0..8 {
            std::hint::black_box(resolve()?);
        }
        Ok(start.elapsed() / 8)
    }

    #[cfg(all(target_os = "linux", feature = "mapping"))]
    #[test]
    #[ignore = "controlled prepared root composition benchmark"]
    fn prepared_composition_benchmark() -> Result<()> {
        let base = benchmark_tree("toolchain", 20_000)?;
        let sources = benchmark_tree("sources", 2_000)?;
        let inputs = vec![base, sources];
        let recipe = TreeRecipe::union(
            TreeMetadata::COMPILER_DIRECTORY,
            inputs.iter().map(crate::PreparedTree::id),
        );
        let checked = || -> Result<crate::ExecutionRoot> {
            let id = recipe
                .compose(
                    &inputs
                        .iter()
                        .map(|tree| (tree.id(), tree.manifest()))
                        .collect(),
                )?
                .id()?;
            Ok(crate::ExecutionRoot {
                id,
                recipe: recipe.clone(),
            })
        };
        let expected = checked()?;
        let old = repeated_root_time(checked, &expected)?;
        let new = repeated_root_time(
            || crate::ExecutionRoot::resolve_prepared(recipe.clone(), &inputs),
            &expected,
        )?;
        println!("22,002 entries: checked+double-validation {old:?}, prepared {new:?}");

        let additional = (0..8)
            .map(|index| benchmark_tree(&format!("link-{index}"), 500))
            .collect::<Result<Vec<_>>>()?;
        let layers = additional
            .iter()
            .map(|tree| TreeLayer {
                tree: tree.id(),
                source: None,
                destination: None,
            })
            .collect::<Vec<_>>();
        let mut full = inputs.clone();
        let mut complete = recipe.clone();
        full.extend(additional.iter().cloned());
        complete.layers.extend(layers.iter().cloned());
        let expected = crate::ExecutionRoot::resolve_prepared(complete, &full)?;
        let old = repeated_root_time(
            || {
                let mut active = inputs.clone();
                let mut current = recipe.clone();
                let mut manifest = current.compose(
                    &active
                        .iter()
                        .map(|tree| (tree.id(), tree.manifest()))
                        .collect(),
                )?;
                for (tree, layer) in additional.iter().zip(&layers) {
                    active.push(tree.clone());
                    current.layers.push(layer.clone());
                    manifest = current.compose(
                        &active
                            .iter()
                            .map(|tree| (tree.id(), tree.manifest()))
                            .collect(),
                    )?;
                }
                Ok(crate::ExecutionRoot {
                    id: manifest.id()?,
                    recipe: current,
                })
            },
            &expected,
        )?;
        let new = repeated_root_time(
            || {
                let mut current = PreparedComposition::new(recipe.clone(), &inputs)?;
                for (tree, layer) in additional.iter().zip(&layers) {
                    current = current.append(layer.clone(), tree)?;
                }
                current.finish()
            },
            &expected,
        )?;
        println!("eight 501-entry additions: full recomposition {old:?}, incremental {new:?}");
        Ok(())
    }

    #[test]
    fn immutable_union_with_large_late_base_preserves_placement() -> Result<()> {
        let base = sample()?;
        let directories = TreeMetadata::COMPILER_DIRECTORY;
        let new_path = path(b"generated/member")?;
        let small = TreeManifest {
            root: directories,
            entries: BTreeMap::from([(path(b"component")?, TreeEntry::Directory(directories))]),
        };
        let actual = TreeEntry::File {
            blob: BlobRef {
                id: ContentId::of(b"new"),
                size: 3,
            },
            metadata: TreeMetadata::compiler_file(0o644),
        };
        let content = TreeManifest {
            root: directories,
            entries: BTreeMap::from([
                (path(b"generated")?, TreeEntry::Directory(directories)),
                (new_path.clone(), actual.clone()),
            ]),
        };
        let (small_id, base_id, content_id) = (small.id()?, base.id()?, content.id()?);
        let packages =
            BTreeMap::from([(small_id, &small), (base_id, &base), (content_id, &content)]);
        let mut recipe = TreeRecipe::union(directories, [small_id, base_id, base_id, content_id]);
        recipe.layers[1].source = Some(path(b"component")?);
        recipe.layers[1].destination = Some(path(b"placed")?);
        let actual_manifest = recipe.compose(&packages)?;
        assert_eq!(actual_manifest.entries.get(&new_path), Some(&actual));
        assert_eq!(
            actual_manifest.entries.get(&path(b"placed/b")?),
            Some(&TreeEntry::Hardlink(path(b"placed/a")?))
        );
        assert_eq!(
            actual_manifest.entries.get(&path(b"component/b")?),
            Some(&TreeEntry::Hardlink(path(b"original")?))
        );
        assert_eq!(
            actual_manifest.entries.get(&path(b"component")?),
            Some(&TreeEntry::Directory(directories))
        );
        let mut reordered = recipe.clone();
        reordered.layers.swap(0, 2);
        assert_eq!(actual_manifest.id()?, reordered.compose(&packages)?.id()?);
        Ok(())
    }

    #[test]
    fn incompatible_package_entries_are_not_silently_overwritten() -> Result<()> {
        let first = sample()?;
        let mut second = first.clone();
        second
            .entries
            .insert(path(b"component/file")?, TreeEntry::Directory(first.root));
        let first_id = first.id()?;
        let second_id = second.id()?;
        let recipe = TreeRecipe {
            hardlinks: BTreeSet::new(),
            directories: first.root,
            layers: vec![
                TreeLayer {
                    tree: first_id,
                    source: None,
                    destination: None,
                },
                TreeLayer {
                    tree: second_id,
                    source: None,
                    destination: None,
                },
            ],
        };
        assert!(
            recipe
                .compose(&BTreeMap::from([(first_id, &first), (second_id, &second)]))
                .is_err()
        );
        Ok(())
    }
}
