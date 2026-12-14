//! Streaming distinct-content union of immutable sorted blob maps.

use std::{
    cmp::Reverse,
    collections::{BTreeMap, BinaryHeap, btree_map},
};

use crate::ContentId;

/// Merge already verified immutable closures without allocating an additional
/// map or set of content IDs. Shared digests have the same verified length.
pub fn merge_blob_maps<'a>(
    maps: impl IntoIterator<Item = &'a BTreeMap<ContentId, u64>>,
) -> impl Iterator<Item = (&'a ContentId, &'a u64)> {
    let sources = maps.into_iter().map(BTreeMap::iter).collect::<Vec<_>>();
    let mut iter = ClosureIter {
        heads: BinaryHeap::with_capacity(sources.len()),
        sources,
    };
    for source in 0..iter.sources.len() {
        iter.advance(source);
    }
    iter
}

struct ClosureIter<'a> {
    sources: Vec<btree_map::Iter<'a, ContentId, u64>>,
    heads: BinaryHeap<Reverse<(&'a ContentId, usize, &'a u64)>>,
}

impl ClosureIter<'_> {
    fn advance(&mut self, source: usize) {
        if let Some((id, size)) = self.sources[source].next() {
            self.heads.push(Reverse((id, source, size)));
        }
    }
}

impl<'a> Iterator for ClosureIter<'a> {
    type Item = (&'a ContentId, &'a u64);

    fn next(&mut self) -> Option<Self::Item> {
        let Reverse((id, source, size)) = self.heads.pop()?;
        self.advance(source);
        while self.heads.peek().is_some_and(|head| head.0.0 == id) {
            let Reverse((_, source, _)) = self.heads.pop()?;
            self.advance(source);
        }
        Some((id, size))
    }
}
