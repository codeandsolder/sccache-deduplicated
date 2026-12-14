//! Opportunistic removal of redundant synthetic singleton ownership.
//!
//! The physical blob must remain owned by another durable (non-incremental)
//! tree. Result roots do not count: an identity epoch change can retire all
//! of them. A read scan is bounded, and every candidate is revalidated under
//! the normal mutation/lease claim before one metadata-only transaction.
use std::{
    ops::Bound,
    sync::TryLockError,
    time::{Duration, Instant},
};

use anyhow::{Result, anyhow, ensure};
use redb::{ReadTransaction, ReadableDatabase, ReadableMultimapTable, ReadableTable};

use super::{Root, UsageRoot};
use crate::{
    BlobRef, ContentId, TreeId,
    store::{BLOB_ROOTS, NativeStore, SINGLETON_TREES, TREE_PACKAGES, TREES},
};

const SWEEP_INTERVAL: Duration = Duration::from_secs(300);

#[derive(Default)]
pub(in crate::store) struct RetentionSweep {
    cursor: Option<TreeId>,
    completed: Option<Instant>,
}

struct RetentionIndex {
    trees: redb::ReadOnlyTable<&'static [u8; 32], &'static [u8]>,
    singletons: redb::ReadOnlyTable<&'static [u8; 32], (&'static [u8; 32], u64)>,
    packages: redb::ReadOnlyMultimapTable<&'static [u8; 32], &'static [u8; 32]>,
    owners: redb::ReadOnlyMultimapTable<&'static [u8; 32], &'static [u8; 32]>,
    #[cfg(target_os = "linux")]
    families: redb::ReadOnlyMultimapTable<&'static [u8; 32], &'static [u8; 32]>,
    #[cfg(target_os = "linux")]
    retired: redb::ReadOnlyTable<&'static [u8; 32], ()>,
}

impl RetentionIndex {
    fn new(read: &ReadTransaction) -> Result<Self> {
        Ok(Self {
            trees: read.open_table(TREES)?,
            singletons: read.open_table(SINGLETON_TREES)?,
            packages: read.open_multimap_table(TREE_PACKAGES)?,
            owners: read.open_multimap_table(BLOB_ROOTS)?,
            #[cfg(target_os = "linux")]
            families: read.open_multimap_table(crate::store::incremental::TREE_FAMILIES)?,
            #[cfg(target_os = "linux")]
            retired: read.open_table(crate::store::incremental::RETIRED)?,
        })
    }

    #[cfg(target_os = "linux")]
    fn is_incremental(&self, tree: &[u8; 32]) -> Result<bool> {
        Ok(!self.families.get(tree)?.is_empty() || self.retired.get(tree)?.is_some())
    }

    #[cfg(not(target_os = "linux"))]
    const fn is_incremental(&self, _tree: &[u8; 32]) -> Result<bool> {
        Ok(false)
    }

    fn redundant(&self, blob: BlobRef, singleton: TreeId) -> Result<bool> {
        if self.singletons.get(&singleton.0)?.is_none()
            || !self.packages.get(&singleton.0)?.is_empty()
            || self.is_incremental(&singleton.0)?
        {
            return Ok(false);
        }
        let mut has_singleton = false;
        let mut has_durable = false;
        for owner in self.owners.get(&blob.id.0)? {
            let owner = owner?;
            if owner.value() == &singleton.0 {
                has_singleton = true;
            } else if self.trees.get(owner.value())?.is_some()
                && !self.is_incremental(owner.value())?
            {
                has_durable = true;
            }
            if has_singleton && has_durable {
                return Ok(true);
            }
        }
        Ok(false)
    }
}

impl NativeStore {
    pub(super) fn compact_retention(&self, limit: usize) -> Result<usize> {
        if limit == 0 {
            return Ok(0);
        }
        // No healthy pass should wait for a concurrent publication.
        let mut sweep = self
            .inner
            .retention_sweep
            .lock()
            .map_err(|_| anyhow!("retention sweep lock poisoned"))?;
        if sweep
            .completed
            .is_some_and(|at| at.elapsed() < SWEEP_INTERVAL)
        {
            return Ok(0);
        }
        let scan_limit = limit.saturating_mul(8);
        let read = self.inner.db.begin_read()?;
        let index = RetentionIndex::new(&read)?;
        let lower = sweep
            .cursor
            .as_ref()
            .map_or(Bound::Unbounded, |id| Bound::Excluded(&id.0));
        let mut entries = index.singletons.range((lower, Bound::Unbounded))?;
        let mut next = sweep.cursor;
        let mut completed = false;
        let mut candidates = Vec::new();
        for _ in 0..scan_limit {
            let Some(entry) = entries.next() else {
                completed = true;
                break;
            };
            let (id, reference) = entry?;
            let singleton = TreeId(*id.value());
            let (digest, size) = reference.value();
            let blob = BlobRef {
                id: ContentId(*digest),
                size,
            };
            next = Some(singleton);
            if index.redundant(blob, singleton)? {
                candidates.push((blob, singleton));
                if candidates.len() == limit {
                    break;
                }
            }
        }
        drop(entries);
        drop(index);
        drop(read);
        let mut removed = 0;
        if !candidates.is_empty() {
            let mutation = match self.inner.mutations.try_lock() {
                Ok(mutation) => mutation,
                Err(TryLockError::WouldBlock) => return Ok(0),
                Err(TryLockError::Poisoned(_)) => {
                    return Err(anyhow!("native store mutation lock poisoned"));
                }
            };
            // While the mutation lock is held, no owner can be removed or
            // change into an incremental head between proof and commit.
            let read = self.inner.db.begin_read()?;
            let index = RetentionIndex::new(&read)?;
            let mut valid = Vec::new();
            for (blob, singleton) in candidates {
                if index.redundant(blob, singleton)? {
                    valid.push(singleton);
                }
            }
            drop(index);
            drop(read);
            if let Some(mut claim) = self
                .inner
                .claim_evictions(mutation, valid.iter().copied().map(Root::Tree))?
            {
                let claimed = self.inner.lock_pins()?.evicting.clone();
                let write = self.inner.db.begin_write()?;
                let mut retired = Vec::new();
                for tree in valid {
                    if claimed.contains(&Root::Tree(tree))
                        && let Some(bytes) =
                            Self::retire_tree(&write, tree, &mut claim.reclamation)?
                    {
                        ensure!(bytes == 0, "redundant retention would unreference content");
                        retired.push(UsageRoot::Tree(tree));
                    }
                }
                removed = retired.len();
                claim.commit_retirements(write, retired)?;
            }
        }
        if completed {
            sweep.cursor = None;
            sweep.completed = Some(Instant::now());
        } else {
            sweep.cursor = next;
            sweep.completed = None;
        }
        drop(sweep);
        Ok(removed)
    }
}
