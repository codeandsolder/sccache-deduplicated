//! Role-selected replacement of immutable file references. A selection is
//! path-specific, not a global substitution of a content digest.
use super::{BlobRef, PreparedTree, ReferenceBlobProvider, TreeEntry, TreePath};
use anyhow::{Context, Result, ensure};
use std::collections::BTreeMap;

/// An explicitly authorized replacement of one selected input file.
/// The caller establishes the semantic role and authorizes the new provider.
pub struct ReferenceReplacement {
    pub original: BlobRef,
    pub projected: BlobRef,
    pub provider: ReferenceBlobProvider,
}

impl PreparedTree {
    /// Replace selected file contents while preserving every other path,
    /// directory, permission, and link entry. All hardlinks of a changed inode
    /// must be explicitly selected with the same original and projected
    /// identity. Identical contents at independent inodes are not rewritten.
    /// Symbolic-link consumer roles are the responsibility of the caller.
    ///
    /// # Errors
    /// Invalid or undeclared path, inconsistent original, partial hardlink
    /// selection, or invalid resulting content identity/topology.
    pub fn replace_file_references(
        &self,
        replacements: BTreeMap<TreePath, ReferenceReplacement>,
    ) -> Result<Self> {
        if replacements.is_empty() {
            return Ok(self.clone());
        }
        let mut targets = BTreeMap::new();
        for (path, replacement) in &replacements {
            let target = match self.manifest.entries.get(path) {
                Some(TreeEntry::File { .. }) => path,
                Some(TreeEntry::Hardlink(target)) => target,
                _ => anyhow::bail!("replacement is not a declared regular file: {path:?}"),
            };
            let Some(TreeEntry::File { blob, .. }) = self.manifest.entries.get(target) else {
                anyhow::bail!("invalid replacement hardlink target");
            };
            ensure!(
                *blob == replacement.original,
                "replacement original mismatch: {path:?}"
            );
            if let Some(previous) = targets.insert(target.clone(), replacement.projected) {
                ensure!(
                    previous == replacement.projected,
                    "conflicting hardlink replacements"
                );
            }
        }
        // Check the whole inode class, including aliases ordered before
        // their regular-file entry. Never change an unselected alias.
        for (path, entry) in &self.manifest.entries {
            let target = match entry {
                TreeEntry::File { .. } => path,
                TreeEntry::Hardlink(target) => target,
                _ => continue,
            };
            if targets.contains_key(target) {
                ensure!(
                    replacements.contains_key(path),
                    "partial hardlink replacement: {path:?}"
                );
            }
        }
        let mut manifest = self.manifest.as_ref().clone();
        for (target, projected) in targets {
            let TreeEntry::File { blob, .. } = manifest
                .entries
                .get_mut(&target)
                .context("missing replacement target")?
            else {
                anyhow::bail!("replacement target is not a file");
            };
            *blob = projected;
        }
        self.with_manifest(
            manifest,
            replacements
                .into_values()
                .map(|replacement| (replacement.projected, replacement.provider)),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ContentId, MappedTree, TreeManifest, TreeMetadata, wire::Ticket};
    use std::io::{Cursor, Read};

    fn blob(bytes: &[u8]) -> BlobRef {
        BlobRef {
            id: ContentId::of(bytes),
            size: bytes.len() as u64,
        }
    }

    fn path(name: &str) -> Result<TreePath> {
        TreePath::new(name.as_bytes().to_vec())
    }

    fn retained(session: Ticket, bytes: &'static [u8]) -> ReferenceBlobProvider {
        ReferenceBlobProvider::retained(session, move |requested| {
            ensure!(requested == blob(bytes), "wrong retained identity");
            Ok(Box::new(Cursor::new(bytes)))
        })
    }

    #[test]
    fn exact_retention_provenance_survives_selection_and_is_not_tree_identity() -> Result<()> {
        let original = blob(b"original");
        let other = blob(b"other");
        let a = Ticket([1; 32]);
        let b = Ticket([2; 32]);
        let meta = TreeMetadata::compiler_file(0o644);
        let mut mapping = MappedTree::new(TreeMetadata::COMPILER_DIRECTORY);
        mapping.add_reference(path("one")?, original, meta, retained(a, b"original"))?;
        mapping.add_reference(path("two")?, original, meta, retained(b, b"original"))?;
        mapping.add_reference(
            path("three")?,
            other,
            meta,
            ReferenceBlobProvider::new(|_| anyhow::bail!("generic provider")),
        )?;
        mapping.add_bytes(path("local")?, b"original".to_vec(), meta)?;
        let prepared = mapping.prepare()?;
        assert_eq!(
            prepared.retained_sessions(original).collect::<Vec<_>>(),
            [a, b]
        );
        assert_eq!(prepared.retained_sessions(other).count(), 0);
        assert_eq!(
            prepared
                .retained_sessions(BlobRef {
                    size: 9,
                    ..original
                })
                .count(),
            0
        );
        let generic = PreparedTree::from_references(
            prepared.manifest().clone(),
            &ReferenceBlobProvider::new(|_| anyhow::bail!("not opened")),
        )?;
        assert_eq!(prepared.id(), generic.id());
        let selected = prepared.select_paths([path("two")?])?;
        assert_eq!(
            selected.retained_sessions(original).collect::<Vec<_>>(),
            [a, b]
        );
        assert_eq!(selected.retained_sessions(other).count(), 0);
        Ok(())
    }

    #[test]
    fn replacements_preserve_independent_equal_contents_and_exact_inode_topology() -> Result<()> {
        let original = blob(b"original");
        let projected = blob(b"projected");
        let old = Ticket([1; 32]);
        let new = Ticket([2; 32]);
        let meta = TreeMetadata::compiler_file(0o755);
        let root = path("root")?;
        let alias = path("alias")?;
        let same = path("same")?;
        let manifest = TreeManifest {
            root: TreeMetadata::COMPILER_DIRECTORY,
            entries: BTreeMap::from([
                (
                    root.clone(),
                    TreeEntry::File {
                        blob: original,
                        metadata: meta,
                    },
                ),
                (alias.clone(), TreeEntry::Hardlink(root.clone())),
                (
                    same.clone(),
                    TreeEntry::File {
                        blob: original,
                        metadata: meta,
                    },
                ),
            ]),
        };
        let prepared = PreparedTree::from_references(manifest, &retained(old, b"original"))?;
        let replacement = || ReferenceReplacement {
            original,
            projected,
            provider: retained(new, b"projected"),
        };
        assert!(
            prepared
                .replace_file_references(BTreeMap::from([(root.clone(), replacement())]))
                .is_err()
        );
        assert!(
            prepared
                .replace_file_references(BTreeMap::from([(alias.clone(), replacement())]))
                .is_err()
        );
        let changed = prepared.replace_file_references(BTreeMap::from([
            (root.clone(), replacement()),
            (alias.clone(), replacement()),
        ]))?;
        assert_eq!(
            changed.manifest().entries[&root],
            TreeEntry::File {
                blob: projected,
                metadata: meta
            }
        );
        assert_eq!(
            changed.manifest().entries[&alias],
            TreeEntry::Hardlink(root.clone())
        );
        assert_eq!(
            changed.manifest().entries[&same],
            TreeEntry::File {
                blob: original,
                metadata: meta
            }
        );
        assert_eq!(
            prepared.manifest().entries[&root],
            TreeEntry::File {
                blob: original,
                metadata: meta
            }
        );
        let mut bytes = Vec::new();
        changed.open_blob(projected.id)?.read_to_end(&mut bytes)?;
        assert_eq!(bytes, b"projected");
        assert_eq!(
            changed.retained_sessions(original).collect::<Vec<_>>(),
            [old]
        );
        assert!(
            changed
                .retained_sessions(projected)
                .all(|session| session == new)
        );
        let selected = changed.select_paths([alias])?;
        assert!(selected.open_blob(original.id).is_err());
        assert_eq!(selected.retained_sessions(original).count(), 0);
        assert_eq!(selected.manifest().entries.len(), 1);
        Ok(())
    }
}
