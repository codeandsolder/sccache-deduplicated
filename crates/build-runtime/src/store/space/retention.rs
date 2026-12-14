//! Opportunistic removal of redundant synthetic singleton ownership.
//!
//! The physical blob must remain owned by another durable (non-incremental)
//! tree. Result roots do not count: an identity epoch change can retire all
//! of them. A read scan is bounded, and every candidate is revalidated under
//! the normal mutation/lease claim before one metadata-only transaction.
use std::sync::TryLockError;

use anyhow::{Result, anyhow, ensure};
use redb::{ReadTransaction, ReadableDatabase, ReadableMultimapTable, ReadableTable};

use super::{Root, UsageRoot};
use crate::{
    TreeId, TreeManifest,
    store::{BLOB_ROOTS, NativeStore, TREE_PACKAGES, TREES, encoding},
};

pub(super) struct RetentionIndex {
    trees: redb::ReadOnlyTable<&'static [u8; 32], &'static [u8]>,
    packages: redb::ReadOnlyMultimapTable<&'static [u8; 32], &'static [u8; 32]>,
    owners: redb::ReadOnlyMultimapTable<&'static [u8; 32], &'static [u8; 32]>,
    #[cfg(target_os = "linux")]
    families: redb::ReadOnlyMultimapTable<&'static [u8; 32], &'static [u8; 32]>,
    #[cfg(target_os = "linux")]
    retired: redb::ReadOnlyTable<&'static [u8; 32], ()>,
}

impl RetentionIndex {
    pub(super) fn new(read: &ReadTransaction) -> Result<Self> {
        Ok(Self {
            trees: read.open_table(TREES)?,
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

    pub(super) fn redundant(&self, singleton: TreeId) -> Result<bool> {
        if !self.packages.get(&singleton.0)?.is_empty() || self.is_incremental(&singleton.0)? {
            return Ok(false);
        }
        let Some(record) = self.trees.get(&singleton.0)? else {
            return Ok(false);
        };
        // Only graph-identified canonical singleton roots reach this path.
        // Resolve their one immutable direct reference, not the normalized
        // package owner: an archive reference alone is not durable tree coverage.
        let manifest: TreeManifest = encoding().decode(record.value())?;
        let contents = manifest.blobs()?;
        let Some((&blob, _)) = contents.first_key_value() else {
            return Ok(false);
        };
        if contents.len() != 1 {
            return Ok(false);
        }
        let mut has_singleton = false;
        let mut has_durable = false;
        for owner in self.owners.get(&blob.0)? {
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
        let candidates = self.retention_candidates(limit)?;
        if candidates.is_empty() {
            return Ok(0);
        }
        // The graph is advisory. Under the mutation lock, no direct owner
        // can disappear or become incremental between proof and retirement.
        let mutation = match self.inner.mutations.try_lock() {
            Ok(mutation) => mutation,
            Err(TryLockError::WouldBlock) => return Ok(0),
            Err(TryLockError::Poisoned(_)) => {
                return Err(anyhow!("native store mutation lock poisoned"));
            }
        };
        let read = self.inner.db.begin_read()?;
        let index = RetentionIndex::new(&read)?;
        let mut valid = Vec::new();
        for singleton in candidates {
            if index.redundant(singleton)? {
                valid.push(singleton);
            }
        }
        drop(index);
        drop(read);
        let Some(mut claim) = self
            .inner
            .claim_evictions(mutation, valid.iter().copied().map(Root::Tree))?
        else {
            return Ok(0);
        };
        let claimed = self.inner.lock_pins()?.evicting.clone();
        let write = self.inner.db.begin_write()?;
        let mut retired = Vec::new();
        for tree in valid {
            if claimed.contains(&Root::Tree(tree))
                && let Some(bytes) = Self::retire_tree(&write, tree, &mut claim.reclamation)?
            {
                ensure!(bytes == 0, "redundant retention would unreference content");
                retired.push(UsageRoot::Tree(tree));
            }
        }
        let removed = retired.len();
        claim.commit_retirements(write, retired)?;
        Ok(removed)
    }
}
