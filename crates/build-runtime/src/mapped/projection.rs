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

#[cfg(feature = "archive")]
fn local_replacement<R: std::io::Read + std::io::Seek + Send + 'static>(
    projection: crate::archive::ArchiveProjection,
    open: impl Fn() -> Result<R> + Send + Sync + 'static,
) -> ReferenceReplacement {
    let original = projection.original();
    let projected = projection.projected();
    let provider = ReferenceBlobProvider::new(move |requested| {
        ensure!(requested == projected, "undeclared projected archive");
        Ok(Box::new(projection.reader(original, open()?)?))
    });
    ReferenceReplacement {
        original,
        projected,
        provider,
    }
}

impl PreparedTree {
    /// Derive a link-only archive representation from already-local prepared
    /// content. The caller must establish the exclusive linker role first.
    /// No retained provider is opened, and original object ranges are streamed
    /// from the verified source instead of retaining a second complete archive.
    ///
    /// # Errors
    /// The prepared source changed, its content identity does not match, or
    /// archive parsing or reading failed.
    #[cfg(feature = "archive")]
    pub fn project_local_archive(&self, original: BlobRef) -> Result<Option<ReferenceReplacement>> {
        use super::{PreparedSource, hash_open_source, open_prepared_file};
        use crate::archive::ArchiveProjection;
        use std::{io::Cursor, sync::Arc};

        let Some(source) = self.content.sources.get(&original.id) else {
            return Ok(None);
        };
        match source {
            PreparedSource::File {
                primary,
                alternatives,
            } => {
                let mut file = open_prepared_file(primary, alternatives)?;
                let version = rustix::fs::fstat(&file)?;
                // Projection omits bytes, so verify the entire original, not
                // merely the ranges that are subsequently delivered.
                ensure!(
                    hash_open_source(&file, &version)? == original,
                    "archive projection source identity mismatch"
                );
                let projection = ArchiveProjection::derive_verified(original, &mut file)?;
                crate::source::unchanged(&version, &rustix::fs::fstat(&file)?)?;
                let primary = primary.clone();
                let alternatives = alternatives.clone();
                Ok(projection.map(|projection| {
                    local_replacement(projection, move || {
                        open_prepared_file(&primary, &alternatives)
                    })
                }))
            }
            PreparedSource::Bytes(bytes) => {
                let projection = ArchiveProjection::derive(original, bytes)?;
                let bytes = Arc::clone(bytes);
                Ok(projection.map(|projection| {
                    local_replacement(projection, move || Ok(Cursor::new(Arc::clone(&bytes))))
                }))
            }
        }
    }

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

    #[cfg(feature = "store")]
    #[test]
    fn local_link_projection_converges_metadata_only_changes_and_verifies_originals() -> Result<()>
    {
        use crate::{MappedMetadata, NativeStore, archive::small_test_archive};
        use std::fs;

        let temp = tempfile::tempdir()?;
        let physical = temp.path().canonicalize()?.join("dependency.rlib");
        let first = small_test_archive(b"first metadata")?;
        let second = small_test_archive(b"different metadata of another length")?;
        let first_blob = blob(&first);
        let second_blob = blob(&second);
        assert_ne!(first_blob, second_blob);
        fs::write(&physical, &first)?;

        let logical = path("deps/dependency.rlib")?;
        let directories = TreeMetadata::COMPILER_DIRECTORY;
        let mut files = MappedTree::new(directories);
        files.add_file(
            logical.clone(),
            physical.clone(),
            MappedMetadata::Normalize(directories.modified),
        )?;
        let files = files.prepare()?;
        let mut generated = MappedTree::new(directories);
        generated.add_bytes(
            logical.clone(),
            second.clone(),
            TreeMetadata::compiler_file(0o644),
        )?;
        let generated = generated.prepare()?;
        assert_ne!(files.id(), generated.id());

        let a = files
            .project_local_archive(first_blob)?
            .context("file projection missing")?;
        let b = generated
            .project_local_archive(second_blob)?
            .context("generated projection missing")?;
        assert_eq!(a.projected, b.projected);
        assert_ne!(a.projected, first_blob);
        let projected = a.projected;
        let a = files.replace_file_references(BTreeMap::from([(logical.clone(), a)]))?;
        let b = generated.replace_file_references(BTreeMap::from([(logical, b)]))?;
        assert_eq!(a.id(), b.id());
        let store = NativeStore::open(&temp.path().join("store"))?;
        let lease = a.import(&store)?;
        let mut actual = Vec::new();
        lease.open_blob(projected.id)?.read_to_end(&mut actual)?;
        assert_eq!(blob(&actual), projected);
        let mut expected = Vec::new();
        b.open_blob(projected.id)?.read_to_end(&mut expected)?;
        assert_eq!(actual, expected);
        assert_eq!(fs::read(&physical)?, first);
        fs::write(&physical, &second)?;
        assert!(files.project_local_archive(first_blob).is_err());
        assert!(a.open_blob(projected.id).is_err());

        let lazy = PreparedTree::from_references(
            generated.manifest().clone(),
            &ReferenceBlobProvider::new(|_| panic!("projection hydrated a lazy source")),
        )?;
        assert!(lazy.project_local_archive(second_blob)?.is_none());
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
