//! One action-scoped source catalog for exact input delivery and local
//! result reuse. Tree identity is independent of where its bytes are held.
use std::collections::{BTreeMap, BTreeSet};

use crate::build_runtime::{BlobRef, OpenedBlob, PreparedTree, TreeId};
use anyhow::{Context, Result, ensure};

#[derive(Default)]
pub(super) struct InputSources {
    // Each prepared tree already owns its verified content index. Admission
    // only registers roots; look up the requested digest when needed.
    trees: BTreeMap<TreeId, Vec<PreparedTree>>,
    initial: BTreeMap<TreeId, usize>,
}

impl InputSources {
    pub(super) fn new(inputs: &[PreparedTree], expected: &BTreeSet<TreeId>) -> Result<Self> {
        let mut sources = Self::default();
        for tree in inputs {
            sources.insert(tree.clone())?;
        }
        ensure!(
            sources.trees.keys().copied().eq(expected.iter().copied()),
            "prepared native inputs differ from the action declaration"
        );
        sources.initial = sources
            .trees
            .iter()
            .map(|(&id, variants)| (id, variants.len()))
            .collect();
        Ok(sources)
    }

    /// The origin resolver also resets its plan on sequence zero. Drop
    /// snapshots from rejected receipt replays rather than accumulating
    /// file descriptors and source variants over historical candidates.
    pub(super) fn reset_dependencies(&mut self) {
        self.trees.retain(|id, variants| {
            if let Some(&count) = self.initial.get(id) {
                variants.truncate(count);
                true
            } else {
                false
            }
        });
    }

    pub(super) fn insert(&mut self, tree: PreparedTree) -> Result<()> {
        let variants = self.trees.entry(tree.id()).or_default();
        if let Some(first) = variants.first() {
            ensure!(
                first.manifest() == tree.manifest(),
                "conflicting prepared tree identity"
            );
        }
        variants.push(tree);
        Ok(())
    }

    pub(super) fn tree(&self, id: TreeId) -> Result<&PreparedTree> {
        self.trees
            .get(&id)
            .and_then(|variants| variants.first())
            .context("scheduler requested undeclared input tree")
    }

    fn candidates(
        &self,
        blob: BlobRef,
        preferred: Option<TreeId>,
    ) -> impl Iterator<Item = &PreparedTree> {
        preferred
            .and_then(|id| self.trees.get(&id))
            .into_iter()
            .chain(
                self.trees
                    .iter()
                    .filter(move |(id, _)| Some(**id) != preferred)
                    .map(|(_, variants)| variants),
            )
            .flatten()
            .filter(move |tree| tree.contains_blob(blob))
    }

    pub(super) fn local(&self, blob: BlobRef) -> impl Iterator<Item = OpenedBlob> + '_ {
        self.candidates(blob, None)
            .filter_map(move |tree| tree.open_local_source(blob.id).ok())
    }

    pub(super) fn open(&self, tree: TreeId, blob: BlobRef) -> Result<Option<OpenedBlob>> {
        ensure!(
            self.tree(tree)?.contains_blob(blob),
            "undeclared native input blob"
        );
        // Prefer the requested tree, but don't fetch remote bytes when an
        // independently declared input already has the exact local content.
        for candidate in self.candidates(blob, Some(tree)) {
            if let Ok(reader) = candidate.open_local_source(blob.id) {
                return Ok(Some(reader));
            }
        }
        for candidate in self.candidates(blob, Some(tree)) {
            match candidate.open_reference_source(blob.id) {
                Ok(Some(reader)) => return Ok(Some(reader)),
                Ok(None) => (),
                Err(error) => debug!("native origin cannot supply {blob:?}: {error:#}"),
            }
        }
        Ok(None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::build_runtime::{
        ContentId, MappedMetadata, MappedTree, ReferenceBlobProvider, TreeMetadata, TreePath,
    };
    use std::{
        io::Read,
        sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        },
    };

    #[test]
    fn exact_sources_survive_duplicate_tree_ids_and_cross_tree_requests() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let file = dir.path().join("input");
        let bytes = b"same content";
        std::fs::write(&file, bytes)?;
        let blob = BlobRef {
            id: ContentId::of(bytes),
            size: bytes.len() as u64,
        };
        let path = TreePath::new(b"input".to_vec())?;
        let metadata = TreeMetadata::compiler_file(0o644);
        let mut physical = MappedTree::new(TreeMetadata::COMPILER_DIRECTORY);
        physical.add_file(
            path.clone(),
            file.clone(),
            MappedMetadata::Normalize(TreeMetadata::COMPILER_DIRECTORY.modified),
        )?;
        let physical = physical.prepare()?;
        let calls = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&calls);
        let provider = ReferenceBlobProvider::new(move |_| {
            counter.fetch_add(1, Ordering::Relaxed);
            anyhow::bail!("unavailable remote provider")
        });
        let mut retained = MappedTree::new(TreeMetadata::COMPILER_DIRECTORY);
        retained.add_reference(path, blob, metadata, provider)?;
        let retained = retained.prepare()?;
        assert_eq!(physical.id(), retained.id());
        let mut alternative = MappedTree::new(TreeMetadata::COMPILER_DIRECTORY);
        alternative.add_bytes(TreePath::new(b"other".to_vec())?, bytes.to_vec(), metadata)?;
        let alternative = alternative.prepare()?;
        let mut unrelated = MappedTree::new(TreeMetadata::COMPILER_DIRECTORY);
        unrelated.add_bytes(
            TreePath::new(b"unrelated".to_vec())?,
            b"different".to_vec(),
            metadata,
        )?;
        let unrelated = unrelated.prepare()?;
        let id = physical.id();
        let other_id = alternative.id();
        let unrelated_id = unrelated.id();
        let mut sources = InputSources::new(
            &[physical, retained, unrelated],
            &BTreeSet::from([id, unrelated_id]),
        )?;
        let mut actual = Vec::new();
        sources
            .open(id, blob)?
            .context("missing local duplicate source")?
            .into_reader()
            .read_to_end(&mut actual)?;
        assert_eq!(actual, bytes);
        // Losing the requested tree's local inode must not cause a network
        // fetch when a newly declared linker tree carries the same digest.
        std::fs::remove_file(file)?;
        sources.insert(alternative)?;
        actual.clear();
        sources
            .open(id, blob)?
            .context("missing cross-tree source")?
            .into_reader()
            .read_to_end(&mut actual)?;
        assert_eq!(actual, bytes);
        assert!(sources.open(unrelated_id, blob).is_err());
        assert!(
            sources
                .open(
                    other_id,
                    BlobRef {
                        size: blob.size + 1,
                        ..blob
                    }
                )
                .is_err()
        );
        assert_eq!(sources.local(blob).count(), 1);
        assert_eq!(calls.load(Ordering::Relaxed), 0);
        sources.reset_dependencies();
        assert!(sources.tree(other_id).is_err());
        assert!(sources.tree(id).is_ok());
        assert!(sources.tree(unrelated_id).is_ok());
        Ok(())
    }
}
