//! Bounded, advisory index over ordinary worker-owned CAS trees.
//! A candidate can be evicted exactly like any other tree.
use anyhow::{Context, Result, ensure};
use bincode::Options;
use redb::{ReadableDatabase, ReadableTable, TableDefinition, WriteTransaction};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

use super::{NativeStore, encoding};
use crate::{ActionKey, ContentId, TreeEntry, TreeId, TreeLease, TreeManifest};

const FAMILIES: TableDefinition<'static, &[u8; 32], &[u8]> =
    TableDefinition::new("rust_incremental_families_v1");
const TREE_FAMILY: TableDefinition<'static, &[u8; 32], &[u8; 32]> =
    TableDefinition::new("rust_incremental_tree_family_v1");
// Keep branch alternatives without pinning old snapshots or requiring an
// unbounded scan of the compiler's history on every miss.
const CANDIDATES_PER_FAMILY: usize = 8;
const SKETCH_SIZE: usize = 64;

/// Bottom-k sample of actual input contents. This is used only to rank
/// candidate sessions; rustc independently validates every reused query.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct InputSketch(Vec<u64>);

impl InputSketch {
    pub(crate) fn from_trees<'a>(trees: impl IntoIterator<Item = &'a TreeManifest>) -> Self {
        let mut sample = BTreeSet::new();
        for entry in trees.into_iter().flat_map(|tree| tree.entries.values()) {
            if let TreeEntry::File { blob, .. } = entry {
                let mut bytes = [0; 8];
                bytes.copy_from_slice(&blob.id.0[..8]);
                sample.insert(u64::from_le_bytes(bytes));
                if sample.len() > SKETCH_SIZE {
                    sample.pop_last();
                }
            }
        }
        Self(sample.into_iter().collect())
    }

    fn overlap(&self, other: &Self) -> usize {
        self.0
            .iter()
            .filter(|digest| other.0.binary_search(digest).is_ok())
            .count()
    }
}

#[derive(Clone, Serialize, Deserialize)]
struct Candidate {
    origin: ActionKey,
    tree: TreeId,
    inputs: InputSketch,
}

pub(super) fn initialize(write: &WriteTransaction) -> Result<()> {
    write.open_table(FAMILIES)?;
    write.open_table(TREE_FAMILY)?;
    Ok(())
}

pub(super) fn forget_tree(write: &WriteTransaction, tree: TreeId) -> Result<()> {
    let Some(family) = write
        .open_table(TREE_FAMILY)?
        .remove(&tree.0)?
        .map(|value| *value.value())
    else {
        return Ok(());
    };
    let mut families = write.open_table(FAMILIES)?;
    let mut candidates: Vec<Candidate> = encoding().deserialize(
        families
            .get(&family)?
            .context("missing incremental candidate family")?
            .value(),
    )?;
    let previous = candidates.len();
    candidates.retain(|candidate| candidate.tree != tree);
    ensure!(
        candidates.len() + 1 == previous,
        "inconsistent incremental candidate index"
    );
    if candidates.is_empty() {
        families.remove(&family)?;
    } else {
        families.insert(&family, encoding().serialize(&candidates)?.as_slice())?;
    }
    Ok(())
}

impl NativeStore {
    pub(crate) fn incremental_seed(
        &self,
        family: ContentId,
        origin: ActionKey,
        inputs: &InputSketch,
    ) -> Result<Option<TreeLease>> {
        let candidates = {
            let read = self.inner.db.begin_read()?;
            let families = read.open_table(FAMILIES)?;
            let Some(value) = families.get(&family.0)? else {
                return Ok(None);
            };
            encoding().deserialize::<Vec<Candidate>>(value.value())?
        };
        // Most recent candidate wins ties. A candidate may have been evicted
        // since this read: only a subsequently acquired exact tree lease
        // authorizes consuming its content.
        let mut ranked = candidates.into_iter().enumerate().collect::<Vec<_>>();
        ranked.sort_by_cached_key(|(index, candidate)| {
            std::cmp::Reverse((
                candidate.origin == origin,
                candidate.inputs.overlap(inputs),
                *index,
            ))
        });
        for (_, candidate) in ranked {
            if let Some(lease) = self.lookup_tree(candidate.tree)? {
                return Ok(Some(lease));
            }
        }
        Ok(None)
    }

    pub(crate) fn remember_incremental(
        &self,
        family: ContentId,
        origin: ActionKey,
        inputs: InputSketch,
        tree: &TreeLease,
    ) -> Result<()> {
        ensure!(
            tree.belongs_to(self) && tree.is_indexed(),
            "incremental candidate requires an indexed local tree"
        );
        // A snapshot has one owning family. This bounds the index by the
        // number of live CAS tree roots even if unrelated requests produce
        // identical snapshots; the payload itself remains freely deduplicated.
        let id = tree.id();
        let write = self.inner.db.begin_write()?;
        forget_tree(&write, id)?;
        {
            let mut families = write.open_table(FAMILIES)?;
            let mut reverse = write.open_table(TREE_FAMILY)?;
            let mut candidates = families
                .get(&family.0)?
                .map(|value| encoding().deserialize::<Vec<Candidate>>(value.value()))
                .transpose()?
                .unwrap_or_default();
            if let Some(index) = candidates
                .iter()
                .position(|candidate| candidate.origin == origin)
            {
                let previous = candidates.remove(index);
                reverse.remove(&previous.tree.0)?;
            }
            if candidates.len() == CANDIDATES_PER_FAMILY {
                let previous = candidates.remove(0);
                reverse.remove(&previous.tree.0)?;
            }
            candidates.push(Candidate {
                origin,
                tree: id,
                inputs,
            });
            families.insert(&family.0, encoding().serialize(&candidates)?.as_slice())?;
            reverse.insert(&id.0, &family.0)?;
        }
        write.commit()?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{fs, path::Path};

    fn snapshot(store: &NativeStore, root: &Path, name: &str) -> Result<TreeLease> {
        fs::write(root.join("query-cache"), name)?;
        store.capture_tree(root)
    }

    #[test]
    fn branch_candidates_survive_restart_and_follow_cas_eviction() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let root = temp.path().join("session");
        fs::create_dir(&root)?;
        let location = temp.path().join("cas");
        let store = NativeStore::open(&location)?;
        let family = ContentId::of(b"compiler and crate");
        let other_family = ContentId::of(b"different crate");
        let first = snapshot(&store, &root, "branch-a")?;
        let second = snapshot(&store, &root, "branch-b")?;
        let a = ActionKey([1; 32]);
        let b = ActionKey([2; 32]);
        let a_inputs = InputSketch(vec![1, 2, 3]);
        let b_inputs = InputSketch(vec![4, 5, 6]);
        store.remember_incremental(family, a, a_inputs.clone(), &first)?;
        store.remember_incremental(family, b, b_inputs, &second)?;
        let first_id = first.id();
        let second_id = second.id();
        drop(first);
        drop(second);
        drop(store);

        let store = NativeStore::open(&location)?;
        let seed = store
            .incremental_seed(family, ActionKey([3; 32]), &a_inputs)?
            .context("similar branch lost its session")?;
        assert_eq!(seed.id(), first_id);
        assert!(
            store
                .incremental_seed(other_family, a, &a_inputs)?
                .is_none()
        );
        assert_eq!(store.evict_tree(first_id)?, crate::Eviction::Pinned);
        drop(seed);
        assert!(matches!(
            store.evict_tree(first_id)?,
            crate::Eviction::Removed { .. }
        ));
        let fallback = store
            .incremental_seed(family, a, &a_inputs)?
            .context("other branch lost")?;
        assert_eq!(fallback.id(), second_id);
        drop(fallback);
        assert!(matches!(
            store.evict_tree(second_id)?,
            crate::Eviction::Removed { .. }
        ));
        assert!(store.incremental_seed(family, a, &a_inputs)?.is_none());
        Ok(())
    }
}
