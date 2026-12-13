//! Bounded immutable receipt metadata, never action aliases or owner leases.
use std::{
    num::NonZeroUsize,
    sync::{Arc, Mutex},
};

use anyhow::{Result, ensure};
use lru::LruCache;

use super::super::memo::Slots;
use super::encoding;
use crate::{
    Artifact, ContentId, ResultId, ResultManifest, TreeEntry, TreePath, VerifiedOwnerManifest,
};

const MAX_BYTES: usize = 32 * 1024 * 1024;
const MAX_ENTRIES: NonZeroUsize = NonZeroUsize::new(4096).unwrap();

type Manifest = VerifiedOwnerManifest<ResultManifest>;

struct Entry {
    // Exact bytes are compared against the current authoritative record,
    // even on a hit: an ID alone cannot hide damaged catalog payloads.
    payload: Box<[u8]>,
    manifest: Arc<Manifest>,
    weight: usize,
}

struct Cache {
    entries: LruCache<ResultId, Arc<Entry>>,
    bytes: usize,
}

impl Default for Cache {
    fn default() -> Self {
        Self {
            entries: LruCache::new(MAX_ENTRIES),
            bytes: 0,
        }
    }
}

#[derive(Default)]
pub(super) struct VerifiedReceipts {
    cache: Mutex<Cache>,
    flights: Slots<ResultId, Mutex<()>>,
    #[cfg(test)]
    pub(super) loads: std::sync::atomic::AtomicUsize,
}

impl VerifiedReceipts {
    fn cached(&self, id: ResultId, payload: &[u8]) -> Result<Option<Arc<Manifest>>> {
        let entry = self
            .cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .entries
            .get(&id)
            .cloned();
        if let Some(entry) = entry {
            ensure!(
                entry.payload.as_ref() == payload,
                "conflicting exact receipt payload"
            );
            Ok(Some(Arc::clone(&entry.manifest)))
        } else {
            Ok(None)
        }
    }

    pub(super) fn load(&self, id: ResultId, payload: &[u8]) -> Result<Arc<Manifest>> {
        if let Some(manifest) = self.cached(id, payload)? {
            return Ok(manifest);
        }
        // Only concurrent loads of the same identity share a preparation
        // lock. Other identities and hot hits do not wait for verification.
        let slot = self.flights.slot(id, |_| false)?;
        let _flight = slot
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(manifest) = self.cached(id, payload)? {
            return Ok(manifest);
        }
        #[cfg(test)]
        self.loads
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let manifest = Manifest::new(encoding().decode(payload)?)?;
        ensure!(manifest.id() == id, "invalid receipt result identity");
        ensure!(
            encoding().encode(manifest.manifest())? == payload,
            "noncanonical receipt manifest"
        );
        let weight = weight(payload.len(), &manifest);
        if weight <= MAX_BYTES {
            let entry = Arc::new(Entry {
                payload: payload.into(),
                manifest: Arc::clone(&manifest),
                weight,
            });
            let mut cache = self
                .cache
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            while cache.bytes > MAX_BYTES - weight || cache.entries.len() >= MAX_ENTRIES.get() {
                let (_, removed) = cache.entries.pop_lru().expect("nonempty receipt cache");
                cache.bytes -= removed.weight;
            }
            cache.entries.put(id, entry);
            cache.bytes += weight;
        }
        Ok(manifest)
    }
}

// Include the encoded witness, decoded strings and paths, tree and output
// B-tree nodes (including slack), the verified closure and fixed cache overhead.
fn weight(payload: usize, verified: &Manifest) -> usize {
    let manifest = verified.manifest();
    let tree_entries = manifest
        .outputs
        .values()
        .map(|artifact| match artifact {
            Artifact::Tree(tree)
            | Artifact::GeneratedTree(tree)
            | Artifact::GeneratedFiles(tree) => tree.entries.len(),
            _ => 0,
        })
        .fold(0_usize, usize::saturating_add);
    payload
        .saturating_mul(4)
        .saturating_add(1024)
        .saturating_add(
            manifest
                .outputs
                .len()
                .saturating_mul(3 * size_of::<(String, Artifact)>()),
        )
        .saturating_add(tree_entries.saturating_mul(3 * size_of::<(TreePath, TreeEntry)>()))
        .saturating_add(
            verified
                .blobs()
                .len()
                .saturating_mul(3 * size_of::<(ContentId, u64)>()),
        )
}
