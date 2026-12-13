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
    store::{BLOB_ROOTS, BLOBS, NativeStore, TREE_PACKAGES, TREES},
};

const SWEEP_INTERVAL: Duration = Duration::from_secs(300);

#[derive(Default)]
pub(in crate::store) struct RetentionSweep {
    cursor: Option<ContentId>,
    completed: Option<Instant>,
}

fn redundant(read: &ReadTransaction, blob: BlobRef, singleton: TreeId) -> Result<bool> {
    let trees = read.open_table(TREES)?;
    let packages = read.open_multimap_table(TREE_PACKAGES)?;
    if trees.get(&singleton.0)?.is_none() || !packages.get(&singleton.0)?.is_empty() {
        return Ok(false);
    }
    #[cfg(target_os = "linux")]
    let families = read.open_multimap_table(crate::store::incremental::TREE_FAMILIES)?;
    #[cfg(target_os = "linux")]
    let retired = read.open_table(crate::store::incremental::RETIRED)?;
    #[cfg(target_os = "linux")]
    let is_incremental = |tree: &[u8; 32]| -> Result<bool> {
        Ok(!families.get(tree)?.is_empty() || retired.get(tree)?.is_some())
    };
    #[cfg(not(target_os = "linux"))]
    let is_incremental = |_tree: &[u8; 32]| -> Result<bool> { Ok(false) };

    if is_incremental(&singleton.0)? {
        return Ok(false);
    }
    let owners = read.open_multimap_table(BLOB_ROOTS)?;
    let mut has_singleton = false;
    let mut has_durable = false;
    for owner in owners.get(&blob.id.0)? {
        let owner = owner?;
        if owner.value() == &singleton.0 {
            has_singleton = true;
        } else if trees.get(owner.value())?.is_some() && !is_incremental(owner.value())? {
            has_durable = true;
        }
        if has_singleton && has_durable {
            return Ok(true);
        }
    }
    Ok(false)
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
        let blobs = read.open_table(BLOBS)?;
        let lower = sweep
            .cursor
            .as_ref()
            .map_or(Bound::Unbounded, |id| Bound::Excluded(&id.0));
        let mut entries = blobs.range((lower, Bound::Unbounded))?;
        let mut next = sweep.cursor;
        let mut completed = false;
        let mut candidates = Vec::new();
        for _ in 0..scan_limit {
            let Some(entry) = entries.next() else {
                completed = true;
                break;
            };
            let (id, size) = entry?;
            let blob = BlobRef {
                id: ContentId(*id.value()),
                size: size.value(),
            };
            next = Some(blob.id);
            let singleton = Self::blob_retention_manifest(blob)?.id()?;
            if redundant(&read, blob, singleton)? {
                candidates.push((blob, singleton));
                if candidates.len() == limit {
                    break;
                }
            }
        }
        drop(entries);
        drop(blobs);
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
            let mut valid = Vec::new();
            for (blob, singleton) in candidates {
                if redundant(&read, blob, singleton)? {
                    valid.push(singleton);
                }
            }
            drop(read);
            if let Some(claim) = self
                .inner
                .claim_evictions(mutation, valid.iter().copied().map(Root::Tree))?
            {
                let claimed = self.inner.lock_pins()?.evicting.clone();
                let write = self.inner.db.begin_write()?;
                let mut retired = Vec::new();
                for tree in valid {
                    if claimed.contains(&Root::Tree(tree))
                        && let Some(bytes) = Self::retire_tree(&write, tree)?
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
