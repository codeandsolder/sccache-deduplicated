//! Reuse the exact selected Rust installation tree across crate actions.
//! The mutable host toolchain is not made immutable by a read-only bind.
//! Selection witnesses and mature file versions are checked in the current
//! caller namespace; all other loader and explicit dependencies stay fresh.
use super::{LIBS_DIR, RustToolchainPackager, RustToolchainScope, pkg, rustlib_entries_for_target};
use crate::{
    build_runtime::{InstalledTreeRecord, MappedTree, PreparedTree},
    compiler::{native::NativePreparation, probe_memo::ProbeMemo},
    server::{
        activity::{IntervalKind, TraceInterval},
        shared::{
            probe_artifact::{self, ArtifactUpdate, Offer},
            probe_store::{MAX_ENTRY_BYTES, Update},
        },
    },
};
use anyhow::{Context, Result};
use serde::Deserialize;
use serde::Serialize;
use std::{
    collections::BTreeSet,
    ffi::OsStr,
    path::{Path, PathBuf},
};

// The inline encoding always starts with the IPC frame tag. A separate
// marker selects the scoped CAS observation protocol for larger inventories.
const CAS_RECORD: &[u8] = b"installed-tree-cas-v1";

#[derive(Serialize, Deserialize)]
struct Record {
    witness: pkg::InventoryWitness,
    tree: InstalledTreeRecord,
    files: pkg::InstalledFiles,
    other_targets: BTreeSet<String>,
}

struct Layer {
    tree: PreparedTree,
    files: pkg::InstalledFiles,
    other_targets: BTreeSet<String>,
}

impl Record {
    fn restore(self) -> Option<Layer> {
        if !self.witness.current() {
            return None;
        }
        let tree = self.tree.restore().ok()??;
        self.witness.current().then_some(Layer {
            tree,
            files: self.files,
            other_targets: self.other_targets,
        })
    }

    fn inline(&self) -> Option<Vec<u8>> {
        // Check the bound before allocating the encoded record.
        let codec = sccache_binary_codec::encoding().with_limit(MAX_ENTRY_BYTES as u64);
        codec.encoded_size(self).ok()?;
        let bytes = crate::ipc::encode(self).ok()?;
        (bytes.len() <= MAX_ENTRY_BYTES).then_some(bytes)
    }

    fn publish_artifact(&self, available: bool) -> (Update, ArtifactUpdate) {
        if available && let Ok(file) = probe_artifact::encode(self) {
            (
                Update::Publish(CAS_RECORD.to_vec()),
                ArtifactUpdate::Publish(file),
            )
        } else {
            (Update::Discard, ArtifactUpdate::Discard)
        }
    }
}

impl RustToolchainPackager {
    fn installed_key(
        &self,
        scope: RustToolchainScope,
        alias: Option<&Path>,
        target_layer: Option<&str>,
    ) -> Result<[u8; 32]> {
        let resolved = self.sysroot.canonicalize()?;
        Ok(sccache_binary_codec::encoding().digest(
            b"sccache-selected-rust-installation-v5\0",
            &(
                self.sysroot.as_os_str().as_encoded_bytes(),
                resolved.as_os_str().as_encoded_bytes(),
                self.canonical,
                alias.map(|path| path.as_os_str().as_encoded_bytes()),
                &self.host,
                self.virtual_source_locations && scope == RustToolchainScope::Compiler,
                target_layer,
            ),
        )?)
    }

    pub(super) fn installed_libraries(
        &self,
        scope: RustToolchainScope,
        alias: Option<&Path>,
        native: &NativePreparation,
    ) -> Result<(Vec<PreparedTree>, pkg::InstalledFiles)> {
        self.memo_libraries(scope, alias, &native.installed_tree_memo(), |mapping| {
            native.prepare_toolchain_mapping(mapping)
        })
    }

    fn memo_libraries(
        &self,
        scope: RustToolchainScope,
        alias: Option<&Path>,
        memo: &ProbeMemo,
        mut prepare: impl FnMut(MappedTree) -> Result<PreparedTree>,
    ) -> Result<(Vec<PreparedTree>, pkg::InstalledFiles)> {
        let _memo = TraceInterval::new(IntervalKind::InstalledToolchainMemo);
        // All actions share the host libraries and target-independent
        // extensions. Only an independently identified cross std component
        // needs its own inventory. Unknown target-like directories are common.
        let common = self.memo_layer(scope, alias, memo, None, &mut prepare)?;
        let mut files = common.files;
        let mut trees = vec![common.tree];
        if common.other_targets.contains(&self.target) {
            let target = self.memo_layer(scope, alias, memo, Some(&self.target), &mut prepare)?;
            trees[0].validate_installation_overlap(&target.tree)?;
            files.merge(target.files)?;
            trees.push(target.tree);
        }
        Ok((trees, files))
    }

    fn memo_layer(
        &self,
        scope: RustToolchainScope,
        alias: Option<&Path>,
        memo: &ProbeMemo,
        target_layer: Option<&str>,
        prepare: &mut impl FnMut(MappedTree) -> Result<PreparedTree>,
    ) -> Result<Layer> {
        let key = self.installed_key(scope, alias, target_layer)?;
        memo.installed_tree(key, |previous| {
            crate::compiler::preparation::checkpoint()?;
            if previous == Some(CAS_RECORD) {
                return memo.artifact(key, |offer| {
                    let available = matches!(&offer, Offer::Retained(_));
                    if let Offer::Retained(Some(candidate)) = offer {
                        let _validation =
                            TraceInterval::new(IntervalKind::InstalledToolchainValidation);
                        if let Ok(record) = candidate
                            .decode::<Record>(&mut crate::compiler::preparation::checkpoint)
                            && let Some(layer) = record.restore()
                        {
                            return Ok(((layer, Update::Keep), ArtifactUpdate::Keep));
                        }
                    }
                    // Ordinary CAS eviction or a changed installation
                    // invalidates the observation, not the compiler request.
                    let (layer, record) =
                        self.capture_layer(scope, alias, target_layer, prepare)?;
                    let (inline, artifact) = record.map_or_else(
                        || (Update::Discard, ArtifactUpdate::Discard),
                        |record| {
                            record.inline().map_or_else(
                                || record.publish_artifact(available),
                                |bytes| (Update::Publish(bytes), ArtifactUpdate::Discard),
                            )
                        },
                    );
                    Ok(((layer, inline), artifact))
                });
            }
            if let Some(previous) = previous {
                let _validation = TraceInterval::new(IntervalKind::InstalledToolchainValidation);
                if let Ok(record) = crate::ipc::decode::<Record>(previous)
                    && let Some(layer) = record.restore()
                {
                    return Ok((layer, Update::Keep));
                }
            }
            let (layer, record) = self.capture_layer(scope, alias, target_layer, prepare)?;
            let Some(record) = record else {
                return Ok((layer, Update::Discard));
            };
            let update = if let Some(bytes) = record.inline() {
                Update::Publish(bytes)
            } else {
                memo.artifact(key, |offer| {
                    Ok(record.publish_artifact(matches!(offer, Offer::Retained(_))))
                })?
            };
            Ok((layer, update))
        })
    }

    fn capture_layer(
        &self,
        scope: RustToolchainScope,
        alias: Option<&Path>,
        target_layer: Option<&str>,
        prepare: &mut impl FnMut(MappedTree) -> Result<PreparedTree>,
    ) -> Result<(Layer, Option<Record>)> {
        let mut witness = pkg::InventoryWitness::default();
        let (mapping, files, other_targets) = {
            let _inventory = TraceInterval::new(IntervalKind::InstalledToolchainInventory);
            let mut builder = self.base_builder(alias);
            let other_targets = if let Some(target) = target_layer {
                let path = self.sysroot.join(LIBS_DIR).join("rustlib").join(target);
                witness.observe(&path);
                builder.add_dir_contents_observed(&path, |path, kind| {
                    witness.observe_entry(path, kind);
                })?;
                BTreeSet::new()
            } else {
                self.add_libraries(scope, &self.host, &mut builder, |path, kind| {
                    witness.observe_entry(path, kind);
                })?
            };
            builder.witness_inventory(&mut witness);
            let files = builder.installed_files();
            (builder.into_native_mapping()?, files, other_targets)
        };
        let tree = {
            let _digest = TraceInterval::new(IntervalKind::ToolchainDigestCapture);
            prepare(mapping)?
        };
        let record = if witness.current() {
            InstalledTreeRecord::from_prepared(&tree).map(|record| Record {
                witness,
                tree: record,
                files: files.clone(),
                other_targets: other_targets.clone(),
            })
        } else {
            None
        };
        Ok((
            Layer {
                tree,
                files,
                other_targets,
            },
            record,
        ))
    }
}

#[cfg(test)]
mod tests;

impl RustToolchainPackager {
    /// Recognize only a live managed generation in this executor's namespace.
    /// A read-only bind of an ordinary installation supplies no such proof.
    pub(super) fn verified_installation(
        &self,
        native: &NativePreparation,
    ) -> Result<Option<crate::server::shared::installations::VerifiedRoot>> {
        use crate::server::shared::installations::{VerifiedRoot, unobscured};
        let root = self.sysroot.canonicalize()?;
        // Avoid an RPC for ordinary filesystem installations.
        let descriptor = std::fs::File::open(&root)?;
        if rustix::fs::fstatfs(&descriptor)?.f_type != libc::FUSE_SUPER_MAGIC {
            return Ok(None);
        }
        if !unobscured(&root)? {
            return Ok(None);
        }
        native
            .installed_tree_memo()
            .installation(&descriptor)?
            .map(|proof| VerifiedRoot::new(root, descriptor, proof))
            .transpose()
    }

    /// The common and target-specific inventories are separate CAS layers.
    /// Enumerate verified metadata rather than opening every installed file.
    pub(super) fn managed_libraries(
        &self,
        scope: RustToolchainScope,
        alias: Option<&Path>,
        root: &crate::server::shared::installations::VerifiedRoot,
        mut prepare: impl FnMut(MappedTree) -> Result<PreparedTree>,
    ) -> Result<Vec<PreparedTree>> {
        let _memo = TraceInterval::new(IntervalKind::InstalledToolchainMemo);
        let mut common = ManagedLibrarySelection::new(self.base_builder(alias), root);
        let mut target = ManagedLibrarySelection::new(self.base_builder(alias), root);
        let lexical_lib = self.sysroot.join(LIBS_DIR);
        let lib = lexical_lib.canonicalize()?;
        if lib.starts_with(root.path()) {
            for path in common.children(&lib)? {
                if path.file_name() == Some(OsStr::new("rustlib")) && path.is_dir() {
                    let rustlib = path.canonicalize()?;
                    let common_before = common.selection_count();
                    if !rustlib.starts_with(root.path()) {
                        let (entries, _) = rustlib_entries_for_target(
                            &rustlib,
                            &self.host,
                            &self.target,
                            self.virtual_source_locations && scope == RustToolchainScope::Compiler,
                            |_| {},
                        )?;
                        for entry in entries {
                            common.select_root(&entry)?;
                        }
                        if common.selection_count() != common_before {
                            common.builder.add_dir(&path)?;
                        }
                        continue;
                    }
                    for entry in common.children(&rustlib)? {
                        let name = entry.file_name().context("missing rustlib entry name")?;
                        if pkg::rustlib_ignored_entry(name)
                            || (self.virtual_source_locations
                                && scope == RustToolchainScope::Compiler
                                && name == "rustc-src")
                        {
                            continue;
                        }
                        if name.to_str().is_some_and(|name| {
                            root.proof.manifest.targets.contains(name)
                                || rustlib.join(format!("manifest-rust-std-{name}")).is_file()
                        }) && entry.is_dir()
                            && name != self.host.as_str()
                        {
                            if name == self.target.as_str() {
                                target.select_root(&entry)?;
                                if target.selected() {
                                    target.builder.add_dir(&path)?;
                                }
                            }
                        } else {
                            common.select_root(&entry)?;
                        }
                    }
                    if common.selection_count() != common_before {
                        common.builder.add_dir(&path)?;
                    }
                } else {
                    common.select_root(&path)?;
                }
            }
        } else {
            // A symlink out of the installation is not an immutable input.
            // Keep its ordinary dependency semantics.
            self.add_libraries(scope, &self.target, &mut common.builder, |_, _| {})?;
        }
        if common.selected() {
            common.builder.add_dir(&lexical_lib)?;
        }
        if target.selected() {
            target.builder.add_dir(&lexical_lib)?;
        }
        let mut trees = common.prepare(&mut prepare)?;
        if target.selected() {
            trees.extend(target.prepare(&mut prepare)?);
        }
        // Component projections can share synthesized parent directories
        // and link-sensitive dependencies. Reconcile any overlapping file
        // or hardlink provenance before the final namespace composition.
        for (index, tree) in trees.iter().enumerate() {
            for other in &trees[..index] {
                tree.validate_installation_overlap(other)?;
            }
        }
        root.validate()?;
        Ok(trees)
    }
}

/// A selected regular file from the manifest never needs a local descriptor.
/// Only selected symlink topology (and any external target) is discovered
/// through the same physical resolver as an ordinary toolchain.
struct ManagedLibrarySelection<'a> {
    builder: pkg::ToolchainPackageBuilder,
    root: &'a crate::server::shared::installations::VerifiedRoot,
    files: BTreeSet<PathBuf>,
    trees: BTreeSet<crate::build_runtime::TreeId>,
    special: usize,
}

impl<'a> ManagedLibrarySelection<'a> {
    const fn new(
        builder: pkg::ToolchainPackageBuilder,
        root: &'a crate::server::shared::installations::VerifiedRoot,
    ) -> Self {
        Self {
            builder,
            root,
            files: BTreeSet::new(),
            trees: BTreeSet::new(),
            special: 0,
        }
    }

    fn entries_below(
        root: &'a crate::server::shared::installations::VerifiedRoot,
        path: &Path,
    ) -> Result<impl Iterator<Item = (PathBuf, &'a crate::build_runtime::TreeEntry)>> {
        use std::{ops::Bound, os::unix::ffi::OsStrExt};
        let relative = path.strip_prefix(root.path())?;
        let mut prefix = relative.as_os_str().as_bytes().to_vec();
        if !prefix.is_empty() {
            prefix.push(b'/');
        }
        let entries = &root.proof.manifest.tree.entries;
        Ok(entries
            .range::<[u8], _>((Bound::Included(prefix.as_slice()), Bound::Unbounded))
            .map_while(move |(path, entry)| {
                path.as_bytes()
                    .starts_with(&prefix)
                    .then(|| (root.path().join(OsStr::from_bytes(path.as_bytes())), entry))
            }))
    }

    fn children(&self, path: &Path) -> Result<Vec<PathBuf>> {
        use std::{ops::Bound, os::unix::ffi::OsStrExt};
        let relative = path.strip_prefix(self.root.path())?;
        let mut prefix = relative.as_os_str().as_bytes().to_vec();
        if !prefix.is_empty() {
            prefix.push(b'/');
        }
        let entries = &self.root.proof.manifest.tree.entries;
        let mut cursor = prefix.clone();
        let mut children = Vec::new();
        // Direct children and their subtrees are not necessarily adjacent:
        // "custom-extra" sorts before "custom/file". Seek over a subtree
        // only after encountering its first descendant.
        while let Some((key, _)) = entries
            .range::<[u8], _>((Bound::Included(cursor.as_slice()), Bound::Unbounded))
            .next()
        {
            let Some(name) = key.as_bytes().strip_prefix(prefix.as_slice()) else {
                break;
            };
            if let Some(slash) = name.iter().position(|byte| *byte == b'/') {
                cursor.clear();
                cursor.extend_from_slice(&prefix);
                cursor.extend_from_slice(&name[..slash]);
                cursor.push(b'/' + 1);
            } else {
                children.push(self.root.path().join(OsStr::from_bytes(key.as_bytes())));
                cursor.clear();
                cursor.extend_from_slice(key.as_bytes());
                // NUL is excluded by TreePath; this is the next lower bound.
                cursor.push(0);
            }
        }
        Ok(children)
    }

    fn entry(&self, path: &Path) -> Option<&crate::build_runtime::TreeEntry> {
        use std::os::unix::ffi::OsStrExt;
        self.root.proof.manifest.tree.entries.get(
            path.strip_prefix(self.root.path())
                .ok()?
                .as_os_str()
                .as_bytes(),
        )
    }

    fn select_root(&mut self, path: &Path) -> Result<()> {
        use crate::build_runtime::TreeEntry;
        use std::os::unix::ffi::OsStrExt;
        // The supervisor preprojects the ordinary file part of each
        // component once. Only hardlink provenance and resolution-dependent
        // entries need individual processing in the caller's namespace.
        if let Ok(relative) = path.strip_prefix(self.root.path())
            && let Some(group) = self
                .root
                .proof
                .manifest
                .libraries
                .get(relative.as_os_str().as_bytes())
        {
            if let Some(tree) = group.tree {
                self.trees.insert(tree);
            }
            for linked in &group.linked {
                self.files
                    .insert(self.root.path().join(OsStr::from_bytes(linked.as_bytes())));
            }
            for symlink in &group.symlinks {
                let file = self.root.path().join(OsStr::from_bytes(symlink.as_bytes()));
                if std::fs::metadata(&file)?.is_file() {
                    self.builder.add_file(file)?;
                    self.special += 1;
                }
            }
            return Ok(());
        }
        let entries = &self.root.proof.manifest.tree.entries;
        match self.entry(path) {
            Some(TreeEntry::File { .. }) => {
                self.files.insert(path.to_owned());
            }
            Some(TreeEntry::Hardlink(target))
                if matches!(entries.get(target), Some(TreeEntry::File { .. })) =>
            {
                self.files.insert(path.to_owned());
            }
            Some(TreeEntry::Directory(_)) => {
                for (file, entry) in Self::entries_below(self.root, path)? {
                    match entry {
                        TreeEntry::Directory(_) => {}
                        TreeEntry::File { .. } => {
                            self.files.insert(file);
                        }
                        TreeEntry::Hardlink(target)
                            if matches!(entries.get(target), Some(TreeEntry::File { .. })) =>
                        {
                            self.files.insert(file);
                        }
                        TreeEntry::Hardlink(_) | TreeEntry::Symlink { .. } => {
                            // Match WalkDir's non-following nested links.
                            // Broken targets remain errors, not omitted inputs.
                            if std::fs::metadata(&file)?.is_file() {
                                self.builder.add_file(file)?;
                                self.special += 1;
                            }
                        }
                    }
                }
            }
            _ => {
                // A symlink at the walk root or an external directory needs
                // ordinary path resolution and traversal. Regular files
                // resolved inside the managed root still use CAS references.
                if path.is_dir() {
                    let mut selected = 0;
                    self.builder.add_dir_contents_observed(path, |path, kind| {
                        if kind == pkg::InventoryObservation::File
                            || (kind == pkg::InventoryObservation::Symlink && path.is_file())
                        {
                            selected += 1;
                        }
                    })?;
                    self.special += selected;
                } else if path.is_file() {
                    self.builder.add_file(path.to_owned())?;
                    self.special += 1;
                }
            }
        }
        Ok(())
    }

    const fn selection_count(&self) -> usize {
        self.files.len() + self.trees.len() + self.special
    }

    const fn selected(&self) -> bool {
        self.selection_count() != 0
    }

    fn prepare(
        self,
        prepare: &mut impl FnMut(MappedTree) -> Result<PreparedTree>,
    ) -> Result<Vec<PreparedTree>> {
        use crate::build_runtime::{TreeMetadata, TreePath, TreeRecipe};
        let destination_root = self.builder.native_path(self.root.path())?;
        let canonical_root = TreePath::new(b"rust".to_vec())?;
        let placements = self
            .files
            .iter()
            .map(|file| Ok((file, self.builder.native_path(file)?)))
            .collect::<Result<Vec<_>>>()?;
        let mut mapping = self
            .builder
            .into_native_mapping_with(|file, mapping, destination| {
                self.root.add_reference(file, mapping, destination)
            })?;
        for (file, destination) in placements {
            anyhow::ensure!(
                self.root.add_reference(file, &mut mapping, destination)?,
                "verified installed file escaped its generation"
            );
        }
        let mut prepared = vec![prepare(mapping)?];
        let ids = self.trees.into_iter().collect::<Vec<_>>();
        let manifests = (self.root.proof.libraries)(&ids)?;
        anyhow::ensure!(
            manifests.len() == ids.len(),
            "installation library count mismatch"
        );
        for (id, manifest) in ids.into_iter().zip(manifests) {
            let tree = PreparedTree::from_references(manifest, &self.root.proof.provider)?;
            anyhow::ensure!(tree.id() == id, "installation library identity mismatch");
            if destination_root == canonical_root {
                // Use the precomputed CAS tree itself, not another mapped
                // inventory of its individual file identities.
                prepared.push(tree);
            } else {
                // Literal compiler coordinates still preserve their exact
                // spelling. Relocation operates on the verified component
                // manifest, without rediscovering its physical files.
                let mut recipe = TreeRecipe::union(TreeMetadata::COMPILER_DIRECTORY, [id]);
                recipe.layers[0].source = Some(canonical_root.clone());
                recipe.layers[0].destination = Some(destination_root.clone());
                let manifest = recipe.compose_prepared(&[tree])?;
                prepared.push(PreparedTree::from_references(
                    manifest,
                    &self.root.proof.provider,
                )?);
            }
        }
        Ok(prepared)
    }
}
