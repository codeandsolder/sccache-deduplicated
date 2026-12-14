//! Shared acquisition and resident lease ownership for indexed trees.
//! A flight holds its result until its last participant receives it. Outside
//! a flight, only actual consumers own the lease; the index holds weak refs.
use std::{
    sync::{Arc, Mutex, Weak},
    time::Instant,
};

use anyhow::{Context, Result, anyhow, ensure};
use tokio::sync::OnceCell;

use super::TreeState;
use crate::store::{
    memo::{Slots, weak_live},
    space::UsageRoot,
};
use crate::{
    BlobRef, NativeStore, StagedBlob, TreeId, TreeLease, TreeManifest, UploadReservation,
    VerifiedOwnerManifest,
};

type Flight = OnceCell<Arc<TreeLease>>;

#[derive(Default)]
pub(in crate::store) struct TreeSlot {
    lease: Mutex<Weak<TreeState>>,
    flight: Mutex<Weak<Flight>>,
}

pub(in crate::store) type TreeSlots = Slots<TreeId, TreeSlot>;

impl TreeSlot {
    fn is_live(&self) -> bool {
        weak_live(&self.lease) || weak_live(&self.flight)
    }

    fn flight(&self) -> Result<Arc<Flight>> {
        let mut slot = self
            .flight
            .lock()
            .map_err(|_| anyhow!("tree flight lock poisoned"))?;
        if let Some(flight) = slot.upgrade() {
            return Ok(flight);
        }
        let flight = Arc::new(Flight::new());
        *slot = Arc::downgrade(&flight);
        drop(slot);
        Ok(flight)
    }

    fn live(&self) -> Result<Option<TreeLease>> {
        Ok(self
            .lease
            .lock()
            .map_err(|_| anyhow!("tree lease lock poisoned"))?
            .upgrade()
            .map(|state| TreeLease { state }))
    }

    fn lookup_with(
        &self,
        store: &NativeStore,
        id: TreeId,
        load: impl FnOnce() -> Result<Option<TreeLease>>,
    ) -> Result<Option<TreeLease>> {
        let mut slot = self
            .lease
            .lock()
            .map_err(|_| anyhow!("tree lease lock poisoned"))?;
        let lease = if let Some(state) = slot.upgrade() {
            Some(TreeLease { state })
        } else {
            let lease = load()?;
            if let Some(lease) = &lease {
                *slot = Arc::downgrade(&lease.state);
            }
            lease
        };
        drop(slot);
        if lease.is_some() {
            store.inner.lock_pins()?.touch(UsageRoot::Tree(id));
        }
        Ok(lease)
    }

    fn remember(&self, store: &NativeStore, id: TreeId, lease: TreeLease) -> Result<TreeLease> {
        ensure!(
            lease.id() == id && lease.belongs_to(store) && lease.is_indexed(),
            "tree acquisition returned unrelated or unindexed content"
        );
        let mut slot = self
            .lease
            .lock()
            .map_err(|_| anyhow!("tree lease lock poisoned"))?;
        if let Some(state) = slot.upgrade() {
            ensure!(
                Arc::ptr_eq(&state.manifest, &lease.state.manifest)
                    || state.manifest == lease.state.manifest,
                "conflicting native tree"
            );
            return Ok(TreeLease { state });
        }
        *slot = Arc::downgrade(&lease.state);
        drop(slot);
        Ok(lease)
    }
}

/// A missing blob was either staged or acquired from independently
/// published content. Both alternatives retain ownership until publication.
pub enum BlobAcquisition {
    Staged(Box<StagedBlob>),
    Resident(Vec<UploadReservation>),
}

impl BlobAcquisition {
    /// Transfer one verified, not yet resident-admitted blob into the flight.
    #[must_use = "the staged content must be retained through publication"]
    pub fn staged(stage: StagedBlob) -> Self {
        Self::Staged(Box::new(stage))
    }
}

impl NativeStore {
    /// Reuse a verified, pinned input lease across admission and acquisition.
    /// No idle lease is owned by the registry. A cold identity is verified
    /// on the caller's blocking executor.
    ///
    /// # Errors
    /// Returns an error for invalid content or failed store access.
    pub fn lookup_shared_tree(&self, id: TreeId) -> Result<Option<Arc<TreeLease>>> {
        Ok(self.lookup_tree(id)?.map(Arc::new))
    }

    pub(crate) fn lookup_shared_verified_tree(
        &self,
        tree: &VerifiedOwnerManifest<TreeManifest>,
    ) -> Result<Option<Arc<TreeLease>>> {
        Ok(self.lookup_verified_tree(tree)?.map(Arc::new))
    }

    pub(super) fn live_tree_value(&self, id: TreeId) -> Result<Option<TreeLease>> {
        self.inner.tree_slots.slot(id, TreeSlot::is_live)?.live()
    }

    pub(super) fn shared_tree_value(
        &self,
        id: TreeId,
        load: impl FnOnce() -> Result<Option<TreeLease>>,
    ) -> Result<Option<TreeLease>> {
        self.inner
            .tree_slots
            .slot(id, TreeSlot::is_live)?
            .lookup_with(self, id, load)
    }

    pub(super) fn remember_tree_value(&self, lease: TreeLease) -> Result<TreeLease> {
        let id = lease.id();
        self.inner
            .tree_slots
            .slot(id, TreeSlot::is_live)?
            .remember(self, id, lease)
    }

    /// Acquire an exact blob through the shared per-content tree flight.
    ///
    /// The producer is called only if the content is not already resident.
    /// Required input, optional seed and replica callers supply their own
    /// acquisition policy, but use the same pins and durable publication.
    ///
    /// # Errors
    /// Cancellation, timeout, invalid acquisition or storage failure.
    pub async fn acquire_blob<Fut, Cancel>(
        &self,
        blob: BlobRef,
        deadline: Instant,
        cancelled: Cancel,
        fetch: impl FnOnce() -> Fut + Send,
    ) -> Result<Arc<TreeLease>>
    where
        Fut: std::future::Future<Output = Result<BlobAcquisition>> + Send,
        Cancel: std::future::Future<Output = Result<()>> + Send,
    {
        let manifest = Self::blob_retention_manifest(blob)?;
        let id = manifest.id()?;
        let (lease, _) = self
            .acquire_tree(id, deadline, cancelled, || async {
                let store = self.clone();
                let reservation = tokio::task::spawn_blocking(move || {
                    store.reserve_blobs(&std::collections::BTreeMap::from([(blob.id, blob.size)]))
                })
                .await??;
                if reservation.missing().is_empty() {
                    return self
                        .publish_tree_pinned_async(manifest, Vec::new(), reservation)
                        .await;
                }
                match fetch().await? {
                    BlobAcquisition::Staged(stage) => {
                        ensure!(stage.reference() == blob, "acquired unrelated content");
                        let (reservation, staged) = self
                            .admit_verified_group_until(reservation, vec![*stage], deadline, || {
                                Ok(())
                            })
                            .await
                            .context(crate::BlobDestinationError)?;
                        self.publish_tree_pinned_async(manifest, staged, reservation)
                            .await
                    }
                    BlobAcquisition::Resident(pins) => {
                        ensure!(
                            pins.iter().all(|pin| Arc::ptr_eq(&pin.inner, &self.inner))
                                && pins.iter().any(|pin| pin.reserved.contains(&blob.id)),
                            "acquired unrelated or foreign content pins"
                        );
                        self.publish_tree_pinned_async(manifest, Vec::new(), (reservation, pins))
                            .await
                    }
                }
            })
            .await?;
        Ok(lease)
    }

    /// Resolve an indexed tree with one verification and transfer flight per
    /// identity. Failed or cancelled producers release initialization so
    /// another authorized caller can retry with its own deadline and source.
    ///
    /// # Errors
    /// Returns an error for cancellation, timeout, invalid content or failed acquisition.
    pub async fn acquire_tree<Fut, Cancel>(
        &self,
        id: TreeId,
        deadline: Instant,
        cancelled: Cancel,
        fetch: impl FnOnce() -> Fut + Send,
    ) -> Result<(Arc<TreeLease>, bool)>
    where
        Fut: std::future::Future<Output = Result<TreeLease>> + Send,
        Cancel: std::future::Future<Output = Result<()>> + Send,
    {
        ensure!(
            Instant::now() < deadline,
            "native tree acquisition deadline exceeded"
        );
        let acquire = async {
            let slot = self.inner.tree_slots.slot(id, TreeSlot::is_live)?;
            let flight = slot.flight()?;
            let mut reused = true;
            let lease = flight
                .get_or_try_init(|| async {
                    let store = self.clone();
                    if let Some(lease) =
                        tokio::task::spawn_blocking(move || store.lookup_shared_tree(id)).await??
                    {
                        return Ok::<_, anyhow::Error>(lease);
                    }
                    let lease = fetch().await?;
                    ensure!(
                        lease.id() == id && lease.belongs_to(self) && lease.is_indexed(),
                        "tree acquisition returned unrelated or unindexed content"
                    );
                    reused = false;
                    // Every complete indexed lease already registered its
                    // shared state during lookup or durable publication.
                    Ok(Arc::new(lease))
                })
                .await?;
            Ok((Arc::clone(lease), reused))
        };
        tokio::select! {
            biased;
            result = cancelled => {
                result?;
                anyhow::bail!("native tree acquisition cancelled");
            }
            result = tokio::time::timeout_at(deadline.into(), acquire) => {
                result.context("native tree acquisition deadline exceeded")?
            }
        }
    }
}
