//! Shared verified tree transfer and physical-capacity admission.

use crate::{
    BlobRef, ContentId, NativeServiceBusy, NativeStore, StagedBlob, TreeLease, TreeManifest,
    UploadReservation,
};
use anyhow::{Context, Result, ensure};
use std::collections::{BTreeMap, BTreeSet};

/// One shared verified transfer state for result and input-tree publication.
pub(crate) struct Transfer {
    reservation: UploadReservation,
    budget: crate::store::StagingReservation,
    missing: BTreeMap<ContentId, BlobRef>,
    staged: BTreeMap<ContentId, StagedBlob>,
    active: BTreeSet<ContentId>,
}

impl Transfer {
    pub(crate) fn new(store: &NativeStore, reservation: UploadReservation) -> Result<Self> {
        // Reserve the entire missing write forecast against filesystem
        // headroom; resident capacity is admitted only after verification.
        let bytes = reservation.missing().iter().try_fold(0_u64, |sum, blob| {
            sum.checked_add(blob.size).context("transfer size overflow")
        })?;
        let budget = store.reserve_transfer(bytes)?;
        Ok(Self {
            budget,
            missing: reservation
                .missing()
                .iter()
                .map(|blob| (blob.id, *blob))
                .collect(),
            reservation,
            staged: BTreeMap::new(),
            active: BTreeSet::new(),
        })
    }

    pub(crate) fn missing(&self) -> Vec<BlobRef> {
        self.missing
            .values()
            .filter(|blob| !self.staged.contains_key(&blob.id))
            .copied()
            .collect()
    }

    pub(crate) fn start(&mut self, blob: BlobRef, limit: usize) -> Result<()> {
        ensure!(
            self.missing.get(&blob.id) == Some(&blob),
            "unexpected content upload"
        );
        ensure!(
            !self.staged.contains_key(&blob.id),
            "content already staged"
        );
        if self.active.len() >= limit {
            return Err(NativeServiceBusy.into());
        }
        ensure!(
            self.active.insert(blob.id),
            "content upload already in flight"
        );
        Ok(())
    }

    pub(crate) fn complete(&self) -> bool {
        self.active.is_empty() && self.staged.len() == self.missing.len()
    }

    pub(crate) fn admit(&mut self, store: &NativeStore) -> Result<()> {
        ensure!(self.complete(), "native upload incomplete");
        // Another action can publish the same immutable bytes between begin
        // and commit. Pin those newly resident members before computing the
        // incremental allocation. Do not retain new pins on a busy reply.
        let candidates = self
            .missing
            .values()
            .map(|blob| (blob.id, blob.size))
            .collect();
        let duplicates = store.reserve_blobs(&candidates)?;
        let existing = self
            .reservation
            .allocated_bytes()?
            .checked_add(duplicates.allocated_bytes()?)
            .context("pinned allocation overflow")?;
        let additional = duplicates.missing().iter().try_fold(0_u64, |sum, blob| {
            let allocation = self
                .staged
                .get(&blob.id)
                .context("missing verified stage")?
                .allocated_bytes()?;
            sum.checked_add(allocation)
                .context("resident admission overflow")
        })?;
        self.budget.admit_delta(store, existing, additional)?;
        self.reservation.merge_pins(duplicates)
    }

    pub(crate) fn publish<T>(self, commit: impl FnOnce(Vec<StagedBlob>) -> Result<T>) -> Result<T> {
        let result = commit(self.staged.into_values().collect());
        // Keep previously present blobs reserved through the durable commit.
        drop(self.reservation);
        result
    }
    pub(crate) fn budget(&self) -> crate::store::StagingReservation {
        self.budget.clone()
    }

    pub(crate) fn cancel(&mut self, id: ContentId) {
        self.active.remove(&id);
    }

    pub(crate) fn attach(&mut self, store: &NativeStore, staged: StagedBlob) -> Result<()> {
        let blob = staged.reference();
        ensure!(
            self.active.contains(&blob.id) && self.missing.get(&blob.id) == Some(&blob),
            "unclaimed staged content"
        );
        staged.reconcile_shared_reservation(store)?;
        self.staged.insert(blob.id, staged);
        self.active.remove(&blob.id);
        Ok(())
    }

    pub(crate) async fn publish_async(
        self,
        store: &NativeStore,
        manifest: TreeManifest,
    ) -> Result<TreeLease> {
        let Self {
            reservation,
            staged,
            ..
        } = self;
        store
            .publish_tree_pinned_async(manifest, staged.into_values().collect(), reservation)
            .await
    }
}
