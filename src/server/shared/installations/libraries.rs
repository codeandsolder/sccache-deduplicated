//! Precompute the ordinary file part of each selectable library component
//! once per live installation generation. Link-sensitive entries are
//! intentionally separate: their topology (or external resolution) belongs
//! to the actual compiler invocation.
use crate::build_runtime::{RetainedTreeMetadata, TreeId, TreePath};
#[cfg(any(feature = "dist-server", test))]
use crate::build_runtime::{TreeEntry, TreeManifest, TreeMetadata};
#[cfg(any(feature = "dist-server", test))]
use anyhow::ensure;
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, fs::File};

#[derive(Clone, Serialize, Deserialize)]
pub struct LibraryGroup {
    pub tree: Option<TreeId>,
    pub linked: Vec<TreePath>,
    pub symlinks: Vec<TreePath>,
}

pub(super) struct GroupTree {
    pub manifest: RetainedTreeMetadata,
    pub encoded: File,
}

#[derive(Default)]
pub(super) struct Groups {
    #[cfg(any(feature = "dist-server", test))]
    pub selections: BTreeMap<TreePath, LibraryGroup>,
    pub trees: BTreeMap<TreeId, GroupTree>,
}

impl Groups {
    #[cfg(any(feature = "dist-server", test))]
    pub fn new(installation: &TreeManifest) -> Result<Self> {
        use std::collections::BTreeSet;

        struct Pending {
            manifest: TreeManifest,
            linked: Vec<TreePath>,
            symlinks: Vec<TreePath>,
        }

        let entries = &installation.entries;
        let linked = entries
            .values()
            .filter_map(|entry| match entry {
                TreeEntry::Hardlink(target) => Some(target),
                _ => None,
            })
            .collect::<BTreeSet<_>>();
        let mut pending = BTreeMap::new();
        // A direct lib child or rustlib child is the unit of selection. Do
        // not descend through an installation symlink here: its interpretation
        // can depend on the caller's namespace and is resolved there.
        let rustlib_directory = matches!(
            entries.get(b"lib/rustlib".as_slice()),
            Some(TreeEntry::Directory(_))
        );
        for (path, entry) in entries {
            let Some(group) = group_path(entries, path, rustlib_directory)? else {
                continue;
            };
            let group = pending.entry(group).or_insert_with(|| Pending {
                manifest: TreeManifest {
                    root: TreeMetadata::COMPILER_DIRECTORY,
                    entries: BTreeMap::new(),
                },
                linked: Vec::new(),
                symlinks: Vec::new(),
            });
            match entry {
                TreeEntry::Directory(_) => {}
                TreeEntry::File { .. } if linked.contains(path) => group.linked.push(path.clone()),
                TreeEntry::Hardlink(target)
                    if matches!(entries.get(target), Some(TreeEntry::File { .. })) =>
                {
                    group.linked.push(path.clone());
                }
                TreeEntry::Hardlink(_) | TreeEntry::Symlink { .. } => {
                    group.symlinks.push(path.clone());
                }
                TreeEntry::File { blob, metadata } => {
                    let placed = [b"rust/".as_slice(), path.as_bytes()].concat();
                    // Only parents of selected regular files are included;
                    // empty directories are not captured by the ordinary walker.
                    for (index, _) in placed.iter().enumerate().filter(|(_, byte)| **byte == b'/') {
                        group
                            .manifest
                            .entries
                            .entry(TreePath::new(placed[..index].to_vec())?)
                            .or_insert(TreeEntry::Directory(TreeMetadata::COMPILER_DIRECTORY));
                    }
                    group.manifest.entries.insert(
                        TreePath::new(placed)?,
                        TreeEntry::File {
                            blob: *blob,
                            metadata: TreeMetadata::compiler_file(metadata.mode),
                        },
                    );
                }
            }
        }
        let mut groups = Self::default();
        for (root, group) in pending {
            let tree = if group.manifest.entries.is_empty() {
                None
            } else {
                Some(groups.insert_tree(group.manifest)?)
            };
            groups.selections.insert(
                root,
                LibraryGroup {
                    tree,
                    linked: group.linked,
                    symlinks: group.symlinks,
                },
            );
        }
        Ok(groups)
    }

    #[cfg(any(feature = "dist-server", test))]
    pub(super) fn insert_tree(&mut self, tree: TreeManifest) -> Result<TreeId> {
        let manifest = RetainedTreeMetadata::new(tree)?;
        let id = manifest.id();
        if let Some(previous) = self.trees.get(&id) {
            ensure!(
                previous.manifest.manifest() == manifest.manifest(),
                "installation component identity collision"
            );
        } else {
            let encoded = super::super::probe_artifact::encode(&manifest)?;
            self.trees.insert(id, GroupTree { manifest, encoded });
        }
        Ok(id)
    }

    pub fn get(&self, id: &TreeId) -> Result<&GroupTree> {
        self.trees
            .get(id)
            .context("tree is outside installation library selection")
    }
}

#[cfg(any(feature = "dist-server", test))]
fn group_path(
    entries: &BTreeMap<TreePath, TreeEntry>,
    path: &TreePath,
    rustlib_directory: bool,
) -> Result<Option<TreePath>> {
    use std::os::unix::ffi::OsStrExt;
    let bytes = path.as_bytes();
    let Some(tail) = bytes.strip_prefix(b"lib/") else {
        return Ok(None);
    };
    let group_prefix = if rustlib_directory {
        if tail == b"rustlib" {
            return Ok(None);
        }
        tail.strip_prefix(b"rustlib/")
            .map_or(b"lib/".len(), |_| b"lib/rustlib/".len())
    } else {
        b"lib/".len()
    };
    let group_end = bytes[group_prefix..]
        .iter()
        .position(|&byte| byte == b'/')
        .map_or(bytes.len(), |index| group_prefix + index);
    let group = &bytes[..group_end];
    if group_prefix == b"lib/rustlib/".len()
        && crate::dist::pkg::rustlib_ignored_entry(std::ffi::OsStr::from_bytes(
            &bytes[group_prefix..group_end],
        ))
    {
        return Ok(None);
    }
    let root = entries.get(group).context("missing library group root")?;
    if !matches!(root, TreeEntry::Directory(_) | TreeEntry::File { .. })
        && !matches!(root, TreeEntry::Hardlink(target)
            if matches!(entries.get(target), Some(TreeEntry::File { .. })))
    {
        return Ok(None);
    }
    Ok(Some(TreePath::new(group.to_vec())?))
}
