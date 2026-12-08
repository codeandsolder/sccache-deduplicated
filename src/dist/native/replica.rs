//! Opportunistic, receiver-priced copies into the ordinary managed CAS.
use std::{
    collections::BTreeMap,
    num::NonZeroU64,
    sync::Arc,
    time::{Duration, Instant},
};

use super::{NativeCacheClient, PackageTransportTracker};
use crate::build_runtime::{
    BlobRef, ContentId, NativeStore, TreeLease, TreeManifest, UploadReservation,
    wire::{BlobSourcePlan, MAX_BLOB_SOURCES, ReplicaPull, ReplicaReply},
};
use anyhow::{Context, Result, ensure};

/// An explicitly enabled persistent receiver.
///
/// The single background lane and the existing shared raw-transfer slots
/// prevent speculative copies from consuming unbounded resources.
pub struct ReplicaReceiver {
    store: NativeStore,
    client: NativeCacheClient,
    transport: PackageTransportTracker,
    max_bytes: NonZeroU64,
    lane: tokio::sync::Semaphore,
}

impl ReplicaReceiver {
    #[must_use = "the receiver owns its managed CAS and admission lane"]
    pub fn new(
        store: NativeStore,
        client: NativeCacheClient,
        transport: PackageTransportTracker,
        max_bytes: NonZeroU64,
    ) -> Self {
        Self {
            store,
            client,
            transport,
            max_bytes,
            lane: tokio::sync::Semaphore::new(1),
        }
    }

    /// Retain the exact complete offered closure if its incremental cost
    /// fits the requested benefit. The scheduler never receives artifact bodies.
    /// # Errors
    /// Malformed metadata, invalid grants or local storage failure.
    pub async fn pull(&self, offer: ReplicaPull) -> Result<ReplicaReply> {
        let closure = validate_offer(&offer, self.max_bytes.get())?;
        let deadline = Instant::now()
            .checked_add(offer.max_cost.min(self.client.timeout))
            .context("replica deadline overflow")?;
        let manifest = NativeStore::replica_retention_manifest(&closure)?;
        let id = manifest.id()?;
        let already_retained = {
            let store = self.store.clone();
            tokio::task::spawn_blocking(move || store.lookup_tree(id)).await??
        };
        if already_retained.is_some() {
            drop(already_retained);
            return Ok(ReplicaReply::Retained);
        }
        if Instant::now() >= deadline {
            return Ok(ReplicaReply::Declined);
        }
        let Ok(_lane) = self.lane.try_acquire() else {
            return Ok(ReplicaReply::Busy);
        };
        let plans = offer
            .plans
            .into_iter()
            .map(|plan| (plan.blob.id, plan))
            .collect::<BTreeMap<_, _>>();
        // Store admission pins all existing content before comparing missing
        // bytes. A duplicate complete closure never needs a network transfer.
        let result =
            tokio::time::timeout_at(deadline.into(), self.retain(manifest, &plans, deadline)).await;
        result.unwrap_or(Ok(ReplicaReply::Unavailable))
    }

    async fn retain(
        &self,
        manifest: TreeManifest,
        plans: &BTreeMap<ContentId, BlobSourcePlan>,
        deadline: Instant,
    ) -> Result<ReplicaReply> {
        let reservation = reserve(&self.store, &manifest).await?;
        let mut predicted = 0_u128;
        for blob in reservation.missing() {
            let Some((route, _)) = self
                .client
                .direct_candidates(&plans[&blob.id])
                .into_iter()
                .next()
            else {
                return Ok(ReplicaReply::Unavailable);
            };
            // This low-priority lane pulls sequentially. Sum actual route
            // setup and loaded service costs rather than treating all small
            // bodies as a single ideal stream.
            predicted = predicted.saturating_add(route.cost);
        }
        if predicted
            >= deadline
                .saturating_duration_since(Instant::now())
                .as_nanos()
        {
            return Ok(ReplicaReply::Declined);
        }
        let mut acquired = Vec::new();
        for blob in reservation.missing() {
            match self.acquire_blob(*blob, &plans[&blob.id], deadline).await {
                Ok(lease) => acquired.push(lease),
                Err(error) => {
                    debug!("opportunistic replica unavailable: {error:#}");
                    return Ok(ReplicaReply::Unavailable);
                }
            }
        }
        let lease = self
            .store
            .publish_tree_pinned_async(manifest, Vec::new(), (reservation, acquired))
            .await?;
        drop(lease);
        Ok(ReplicaReply::Retained)
    }

    async fn acquire_blob(
        &self,
        blob: BlobRef,
        plan: &BlobSourcePlan,
        deadline: Instant,
    ) -> Result<Arc<TreeLease>> {
        let manifest = NativeStore::blob_retention_manifest(blob)?;
        let id = manifest.id()?;
        let (lease, _) = self
            .store
            .acquire_tree_async(id, deadline, std::future::pending(), || async {
                let reservation = reserve(&self.store, &manifest).await?;
                let staged = if reservation.missing().is_empty() {
                    Vec::new()
                } else {
                    // Use exactly the same digest-verified transfer path and
                    // single-flight content root as normal execution inputs.
                    let slot = self
                        .transport
                        .try_raw_slot()
                        .context("foreground raw transfer slots occupied")?;
                    let staged = self
                        .client
                        .fetch_peer_staged(blob, plan, &self.store, &self.transport, deadline)
                        .await?
                        .context("no authorized replica source available")?;
                    drop(slot);
                    vec![staged]
                };
                self.store
                    .publish_tree_pinned_async(manifest, staged, reservation)
                    .await
            })
            .await?;
        Ok(lease)
    }
}

async fn reserve(store: &NativeStore, manifest: &TreeManifest) -> Result<UploadReservation> {
    let store = store.clone();
    let manifest = manifest.clone();
    tokio::task::spawn_blocking(move || store.reserve_tree_upload(&manifest)).await?
}

fn validate_offer(offer: &ReplicaPull, max_bytes: u64) -> Result<BTreeMap<ContentId, u64>> {
    ensure!(!offer.plans.is_empty(), "empty replica closure");
    ensure!(
        !offer.max_cost.is_zero() && offer.max_cost <= Duration::from_secs(3600),
        "invalid replica cost budget"
    );
    let mut closure = BTreeMap::new();
    let mut total = 0_u64;
    for plan in &offer.plans {
        ensure!(
            plan.sources.len() <= MAX_BLOB_SOURCES
                && plan.sources.iter().all(|source| source.routes.valid()),
            "invalid replica source routes"
        );
        ensure!(
            closure.insert(plan.blob.id, plan.blob.size).is_none(),
            "duplicate replica blob"
        );
        total = total
            .checked_add(plan.blob.size)
            .context("replica closure length overflow")?;
    }
    ensure!(
        total <= max_bytes,
        "replica closure exceeds receiver policy"
    );
    Ok(closure)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_replica_closure_is_bounded_and_unique() -> Result<()> {
        let plan = BlobSourcePlan {
            blob: BlobRef {
                id: ContentId::of(b"data"),
                size: 4,
            },
            sources: Vec::new(),
        };
        let mut offer = ReplicaPull {
            plans: vec![plan.clone()],
            max_cost: Duration::from_secs(1),
        };
        assert_eq!(
            validate_offer(&offer, 4)?,
            BTreeMap::from([(plan.blob.id, 4)])
        );
        assert!(validate_offer(&offer, 3).is_err());
        offer.plans.push(plan);
        assert!(validate_offer(&offer, 100).is_err());
        Ok(())
    }
}
