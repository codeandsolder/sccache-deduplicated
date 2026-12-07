//! Coordinate owner-derived archive views without moving archive bytes through
//! the scheduler. Only exact originals already retained by the build qualify.
use super::{
    Arc, BTreeMap, BlobRef, Context, Group, NativeSessions, PeerId, RemoteOwnerGroup, Result,
    RetainedObject, Ticket, ensure,
};
use crate::{
    OwnerProjection,
    wire::{MAX_ARCHIVE_PROJECTION_BATCH, MAX_SOURCE_BATCH},
};

struct WorkerBatch {
    group: Arc<RemoteOwnerGroup>,
    originals: Vec<(usize, BlobRef)>,
}

struct ProjectionBatch {
    outcomes: Vec<OwnerProjection>,
    workers: BTreeMap<PeerId, WorkerBatch>,
}

struct Derived {
    index: usize,
    original: BlobRef,
    worker: PeerId,
    outcome: OwnerProjection,
}

impl Group {
    fn original_source(&self, blob: BlobRef) -> Result<PeerId> {
        let (_, object) = self
            .blobs
            .get(&blob.id)
            .context("undeclared retained archive")?;
        ensure!(
            !matches!(object, RetainedObject::Projection(_)),
            "archive projection requires an original retained blob"
        );
        self.source(blob)
    }

    fn register_projection(
        &mut self,
        original: BlobRef,
        projected: BlobRef,
        worker: PeerId,
        limit: u64,
    ) -> Result<OwnerProjection> {
        ensure!(
            original != projected,
            "worker returned unchanged archive as projection"
        );
        if let Some(&known) = self.projections.get(&original.id) {
            ensure!(
                known == projected,
                "inconsistent projected archive identity"
            );
            return Ok(OwnerProjection::Projected(known));
        }
        if let Some((size, _)) = self.blobs.get(&projected.id) {
            ensure!(
                *size == projected.size,
                "conflicting projected content length"
            );
        }
        // Charge both the original-to-view mapping and a new authorization
        // entry, but not the worker's actual recipe storage.
        let charge = if self.blobs.contains_key(&projected.id) {
            256
        } else {
            384
        };
        let next = self
            .metadata_bytes
            .checked_add(charge)
            .context("retention projection metadata overflow")?;
        if next > limit {
            return Ok(OwnerProjection::Capacity);
        }
        self.projections.insert(original.id, projected);
        self.blobs
            .entry(projected.id)
            .or_insert((projected.size, RetainedObject::Projection(worker)));
        self.metadata_bytes = next;
        Ok(OwnerProjection::Projected(projected))
    }
}

impl ProjectionBatch {
    fn prepare(group: &Group, originals: &[BlobRef]) -> Result<Self> {
        let mut batch = Self {
            outcomes: vec![OwnerProjection::Unchanged; originals.len()],
            workers: BTreeMap::new(),
        };
        for (index, &original) in originals.iter().enumerate() {
            let worker = group.original_source(original)?;
            if let Some(&projected) = group.projections.get(&original.id) {
                batch.outcomes[index] = OwnerProjection::Projected(projected);
                continue;
            }
            let owner = group
                .workers
                .get(&worker)
                .context("archive owner group missing")?;
            batch
                .workers
                .entry(worker)
                .or_insert_with(|| WorkerBatch {
                    group: Arc::clone(owner),
                    originals: Vec::new(),
                })
                .originals
                .push((index, original));
        }
        Ok(batch)
    }

    async fn derive(&mut self) -> Result<Vec<Derived>> {
        let mut tasks = tokio::task::JoinSet::new();
        for (worker, batch) in std::mem::take(&mut self.workers) {
            for originals in batch.originals.chunks(MAX_ARCHIVE_PROJECTION_BATCH) {
                let originals = originals.to_vec();
                let group = Arc::clone(&batch.group);
                tasks.spawn(async move {
                    let references = originals.iter().map(|(_, blob)| *blob).collect();
                    let outcomes = group.project_archives(references).await?;
                    Ok::<_, anyhow::Error>(
                        originals
                            .into_iter()
                            .zip(outcomes)
                            .map(|((index, original), outcome)| Derived {
                                index,
                                original,
                                worker,
                                outcome,
                            })
                            .collect::<Vec<_>>(),
                    )
                });
            }
        }
        let mut derived = Vec::new();
        while let Some(result) = tasks.join_next().await {
            derived.extend(result??);
        }
        Ok(derived)
    }

    fn commit(
        mut self,
        group: &mut Group,
        mut derived: Vec<Derived>,
        limit: u64,
    ) -> Result<Vec<OwnerProjection>> {
        // Capacity decisions must not depend on remote completion order.
        derived.sort_unstable_by_key(|item| item.index);
        for item in derived {
            ensure!(
                group.original_source(item.original)? == item.worker,
                "archive original owner changed"
            );
            self.outcomes[item.index] = match item.outcome {
                OwnerProjection::Projected(blob) => {
                    group.register_projection(item.original, blob, item.worker, limit)?
                }
                outcome => outcome,
            };
        }
        Ok(self.outcomes)
    }
}

impl NativeSessions {
    /// Derive and retain link-facing identities from the existing build's exact
    /// archive originals. One bounded batch per worker, no scheduler-side data.
    /// The caller must establish the compiler/linker role before requesting.
    ///
    /// # Errors
    /// Invalid original, unauthorized group, owner expiry or worker failure.
    pub async fn project_retained_archives(
        &self,
        ticket: Ticket,
        owner: PeerId,
        originals: &[BlobRef],
    ) -> Result<Vec<OwnerProjection>> {
        ensure!(
            !originals.is_empty() && originals.len() <= MAX_SOURCE_BATCH,
            "invalid retained archive batch"
        );
        let (mut batch, gate) = {
            let mut groups = self.retained.lock()?;
            let group = groups
                .groups
                .get_mut(&ticket)
                .context("unknown native retention group")?;
            group.touch(owner, self.deadline())?;
            let prepared = (
                ProjectionBatch::prepare(group, originals)?,
                Arc::clone(&group.add_gate),
            );
            drop(groups);
            prepared
        };
        let derived = batch.derive().await?;
        // Serialize only metadata commitment with result/package additions;
        // the potentially costly owner derivations do not hold this gate.
        let _add = gate.lock().await;
        let mut groups = self.retained.lock()?;
        let group = groups
            .groups
            .get_mut(&ticket)
            .context("unknown or expired native retention group")?;
        group.touch(owner, self.deadline())?;
        let outcomes = batch.commit(
            group,
            derived,
            u64::try_from(self.limits.max_manifest_cache_bytes)?,
        )?;
        drop(groups);
        Ok(outcomes)
    }
}
