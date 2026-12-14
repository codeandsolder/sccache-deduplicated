//! Bounded immutable receipt metadata, never action aliases or owner leases.
use std::{
    num::NonZeroUsize,
    sync::{Arc, Mutex},
};

use anyhow::{Context, Result, ensure};
use lru::LruCache;

use super::super::memo::Slots;
use super::encoding;
use crate::{
    Artifact, ContentId, ResultId, ResultManifest, TreeEntry, TreePath, VerifiedOwnerManifest,
};

const MAX_BYTES: usize = 32 * 1024 * 1024;
const MAX_ENTRIES: NonZeroUsize = NonZeroUsize::MIN.saturating_add(4095);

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
    limit: usize,
}

impl Default for Cache {
    fn default() -> Self {
        Self {
            entries: LruCache::new(MAX_ENTRIES),
            bytes: 0,
            limit: MAX_BYTES,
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
        let mut retired = Vec::new();
        {
            let mut cache = self
                .cache
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if weight <= cache.limit {
                let entry = Arc::new(Entry {
                    payload: payload.into(),
                    manifest: Arc::clone(&manifest),
                    weight,
                });
                while cache.bytes > cache.limit - weight
                    || cache.entries.len() >= cache.entries.cap().get()
                {
                    let (_, removed) = cache
                        .entries
                        .pop_lru()
                        .context("missing receipt cache eviction candidate")?;
                    cache.bytes -= removed.weight;
                    retired.push(removed);
                }
                cache.entries.put(id, entry);
                cache.bytes += weight;
            }
        }
        // Large manifest/closure destruction must not hold the shared LRU lock.
        drop(retired);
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::BlobRef;
    use std::{collections::BTreeMap, sync::atomic::Ordering};

    fn result(byte: u8) -> Result<Arc<Manifest>> {
        Manifest::new(ResultManifest {
            exit_code: 0,
            outputs: BTreeMap::from([(
                "obj".into(),
                Artifact::File {
                    blob: BlobRef {
                        id: ContentId::of(&[byte]),
                        size: 1,
                    },
                    mode: None,
                },
            )]),
            stdout: None,
            stderr: None,
        })
    }

    #[test]
    fn bounded_cache_evicts_idle_metadata_and_does_not_retain_oversize_entries() -> Result<()> {
        let first = result(1)?;
        let second = result(2)?;
        let bytes = encoding().encode(first.manifest())?;
        let other = encoding().encode(second.manifest())?;
        let limit = weight(bytes.len(), &first);
        let cache = VerifiedReceipts {
            cache: Mutex::new(Cache {
                limit,
                ..Cache::default()
            }),
            ..VerifiedReceipts::default()
        };
        let live = cache.load(first.id(), &bytes)?;
        assert!(Arc::ptr_eq(&live, &cache.load(first.id(), &bytes)?));
        cache.load(second.id(), &other)?;
        let reloaded = cache.load(first.id(), &bytes)?;
        assert!(!Arc::ptr_eq(&live, &reloaded));
        assert_eq!(live, reloaded);
        assert_eq!(cache.loads.load(Ordering::Relaxed), 3);
        assert!(
            cache
                .cache
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .bytes
                <= limit
        );

        let cache = VerifiedReceipts {
            cache: Mutex::new(Cache {
                limit: 1,
                ..Cache::default()
            }),
            ..VerifiedReceipts::default()
        };
        let one = cache.load(first.id(), &bytes)?;
        let two = cache.load(first.id(), &bytes)?;
        assert_eq!(one, two);
        assert!(!Arc::ptr_eq(&one, &two));
        assert_eq!(cache.loads.load(Ordering::Relaxed), 2);
        assert!(
            cache
                .cache
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .entries
                .is_empty()
        );
        Ok(())
    }
}
