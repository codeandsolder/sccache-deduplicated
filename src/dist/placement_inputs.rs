//! Scheduler-owned references to immutable verified input-tree closures.
//! Placement consumes these layers directly and materializes only misses.

use std::{collections::HashSet, sync::Arc};

use crate::build_runtime::ContentId;

use super::NativeInputBlobs;

/// The exact input union of an admitted action, sharing each tree's blob map
/// with other actions. The admission path already checks duplicate lengths.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NativeInputClosure {
    trees: Arc<[Arc<NativeInputBlobs>]>,
}

impl NativeInputClosure {
    /// Retain the verified immutable tree maps, without materializing a union.
    #[must_use = "the closure shares the supplied immutable tree maps"]
    pub fn from_trees(trees: impl Into<Arc<[Arc<NativeInputBlobs>]>>) -> Self {
        Self {
            trees: trees.into(),
        }
    }

    /// Borrow the immutable tree maps retained by this action.
    #[must_use = "tree maps are shared across scheduler snapshots"]
    pub fn trees(&self) -> &[Arc<NativeInputBlobs>] {
        &self.trees
    }

    /// Share the tree reference array with the admitted placement.
    #[must_use = "the shared array retains all immutable input maps"]
    pub const fn shared_trees(&self) -> &Arc<[Arc<NativeInputBlobs>]> {
        &self.trees
    }

    /// Find a declared blob in the shared closure without allocating a union.
    #[must_use = "the returned extent is the verified content length"]
    pub fn get(&self, id: &ContentId) -> Option<&u64> {
        self.trees.iter().find_map(|tree| tree.get(id))
    }

    /// Merge sorted immutable trees, visiting each digest exactly once.
    pub fn iter(&self) -> impl Iterator<Item = (&ContentId, &u64)> {
        crate::build_runtime::merge_blob_maps(self.trees.iter().map(AsRef::as_ref))
    }

    /// Traverse each shared tree map once across a set of assignments.
    /// The caller accumulates the logical union, since different tree maps
    /// can still contain the same digest.
    pub fn distinct_trees<'a>(
        closures: impl IntoIterator<Item = &'a Self>,
    ) -> impl Iterator<Item = &'a NativeInputBlobs> {
        let mut seen = HashSet::new();
        closures
            .into_iter()
            .flat_map(|closure| closure.trees.iter())
            .filter_map(move |tree| seen.insert(Arc::as_ptr(tree)).then_some(tree.as_ref()))
    }
}

impl From<NativeInputBlobs> for NativeInputClosure {
    fn from(blobs: NativeInputBlobs) -> Self {
        Self::from_trees(vec![Arc::new(blobs)])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fleet_queue_retains_common_tree_once() {
        let base = Arc::new(
            (0_u32..8192)
                .map(|index| (ContentId::of(&index.to_le_bytes()), 1))
                .collect::<NativeInputBlobs>(),
        );
        let closures = (0_u32..144)
            .map(|index| {
                let unique = Arc::new(NativeInputBlobs::from([(
                    ContentId::of(&[b"job".as_slice(), &index.to_le_bytes()].concat()),
                    2,
                )]));
                NativeInputClosure::from_trees(vec![Arc::clone(&base), unique])
            })
            .collect::<Vec<_>>();
        let logical_entries: usize = closures.iter().map(|closure| closure.iter().count()).sum();
        let retained_entries: usize = NativeInputClosure::distinct_trees(&closures)
            .map(NativeInputBlobs::len)
            .sum();
        assert_eq!(logical_entries, 144 * 8193);
        assert_eq!(retained_entries, 8192 + 144);
    }

    #[test]
    fn overlapping_input_trees_share_storage_and_merge_exactly() {
        let first = Arc::new(NativeInputBlobs::from([
            (ContentId([1; 32]), 10),
            (ContentId([3; 32]), 30),
        ]));
        let second = Arc::new(NativeInputBlobs::from([
            (ContentId([2; 32]), 20),
            (ContentId([3; 32]), 30),
        ]));
        let third = Arc::new(NativeInputBlobs::from([
            (ContentId([3; 32]), 30),
            (ContentId([4; 32]), 40),
        ]));
        let closure = NativeInputClosure::from_trees(vec![
            Arc::clone(&first),
            Arc::clone(&second),
            Arc::clone(&third),
        ]);
        let expected = NativeInputBlobs::from([
            (ContentId([1; 32]), 10),
            (ContentId([2; 32]), 20),
            (ContentId([3; 32]), 30),
            (ContentId([4; 32]), 40),
        ]);
        assert_eq!(
            closure
                .iter()
                .map(|(&id, &size)| (id, size))
                .collect::<NativeInputBlobs>(),
            expected
        );
        assert_eq!(closure.get(&ContentId([3; 32])), Some(&30));
        assert_eq!(closure.get(&ContentId([5; 32])), None);
        let another = closure.clone();
        assert_eq!(
            NativeInputClosure::distinct_trees([&closure, &another]).count(),
            3
        );
        assert_eq!(another, closure);
        let another = NativeInputClosure::from_trees(vec![Arc::clone(&first)]);
        assert_eq!(
            NativeInputClosure::distinct_trees([&closure, &another]).count(),
            3
        );
    }
}
