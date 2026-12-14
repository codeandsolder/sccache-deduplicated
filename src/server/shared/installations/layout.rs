//! Image generation components use the existing independent mount contract.
//! Build the cut once at admission, never by walking an installed filesystem
//! or by recomposing the static environment during each compiler invocation.
use crate::build_runtime::{
    BuildPath, PreparedTree, TreeEntry, TreeId, TreeLayer, TreeLayerKind, TreePath,
};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

use super::Proof;

#[derive(Clone, Serialize, Deserialize)]
pub(super) struct ImageLayout {
    residual: TreeId,
    components: BTreeMap<TreePath, TreeId>,
}

pub struct PreparedImageLayout {
    generation: TreeId,
    residual: PreparedTree,
    components: BTreeMap<TreePath, PreparedTree>,
}

impl ImageLayout {
    #[cfg(any(feature = "dist-server", test))]
    pub(super) fn publish(
        image: &crate::build_runtime::TreeManifest,
        groups: &mut super::libraries::Groups,
    ) -> Result<Self> {
        let partition = crate::build_runtime::TreePartition::new(image, sealed_directory, 128)?;
        Ok(Self {
            residual: groups.insert_tree(partition.residual)?,
            components: partition
                .components
                .into_iter()
                .map(|(path, tree)| Ok((path, groups.insert_tree(tree)?)))
                .collect::<Result<_>>()?,
        })
    }

    pub(super) fn prepare(&self, proof: &Proof) -> Result<PreparedImageLayout> {
        let ids = std::iter::once(self.residual)
            .chain(self.components.values().copied())
            .collect::<Vec<_>>();
        let metadata = (proof.libraries)(&ids)?;
        ensure!(
            metadata.len() == ids.len(),
            "invalid image component response"
        );
        let mut trees = metadata
            .into_iter()
            .zip(&ids)
            .map(|(metadata, &id)| {
                ensure!(metadata.id() == id, "image component identity mismatch");
                Ok(metadata.prepare(&proof.provider))
            })
            .collect::<Result<Vec<_>>>()?
            .into_iter();
        let residual = trees.next().context("missing image residual")?;
        let components = self
            .components
            .keys()
            .cloned()
            .zip(trees)
            .collect::<BTreeMap<_, _>>();
        ensure!(
            components.len() == self.components.len(),
            "missing image components"
        );
        Ok(PreparedImageLayout {
            generation: proof.index.tree,
            residual,
            components,
        })
    }
}

// These are image-owned immutable regions, not launcher-provided site
// wrappers, account files or project bind directories. A parent of a mutable
// region cannot become an independent immutable mount.
#[cfg(any(feature = "dist-server", test))]
fn sealed_directory(path: &TreePath) -> bool {
    use std::{ffi::OsStr, os::unix::ffi::OsStrExt, path::Path};
    let path = Path::new(OsStr::from_bytes(path.as_bytes()));
    let local = Path::new("usr/local");
    if path.starts_with(local) || local.starts_with(path) {
        return false;
    }
    ["usr", "bin", "sbin", "lib", "lib64", "opt/sccache-rustup"]
        .iter()
        .any(|root| path.starts_with(root))
}

impl PreparedImageLayout {
    /// Replace the selected full generation with its small residual. Mount
    /// independent components directly; compose only components intersecting
    /// actual dynamic inputs or private output/scratch coordinates.
    pub fn apply(
        self,
        inputs: &mut Vec<PreparedTree>,
        private: &BTreeSet<BuildPath>,
    ) -> Result<(Vec<TreeLayer>, BTreeMap<BuildPath, TreeId>)> {
        let selected = inputs
            .iter()
            .position(|tree| tree.id() == self.generation)
            .context("selected image generation is not an input")?;
        inputs[selected] = self.residual.clone();
        for tree in inputs
            .iter_mut()
            .filter(|tree| tree.id() == self.generation)
        {
            *tree = self.residual.clone();
        }
        let root_inputs = inputs.len();
        let mut layers = inputs
            .iter()
            .map(|tree| TreeLayer {
                tree: tree.id(),
                kind: TreeLayerKind::Immutable,
                source: None,
                destination: None,
            })
            .collect::<Vec<_>>();
        let mut mounts = BTreeMap::new();
        for (path, component) in self.components {
            let absolute = BuildPath::new([b"/", path.as_bytes()].concat())?;
            let overlaps = private.iter().any(|other| {
                other.within(absolute.as_bytes()) || absolute.within(other.as_bytes())
            }) || inputs[..root_inputs].iter().any(|tree| {
                let entries = &tree.manifest().entries;
                // Identical mount-point directories are harmless. All
                // actual dynamic descendants need the ordinary root union.
                entries
                    .get(&path)
                    .is_some_and(|entry| !matches!(entry, TreeEntry::Directory(_)))
                    || tree.manifest().contains_descendant(&path)
            });
            if overlaps {
                layers.push(TreeLayer {
                    tree: component.id(),
                    kind: TreeLayerKind::Immutable,
                    source: None,
                    destination: Some(path),
                });
            } else {
                mounts.insert(absolute, component.id());
            }
            inputs.push(component);
        }
        Ok((layers, mounts))
    }
}
