use crate::dist::{JobId, NativeJobProgress, NativeQueueSnapshot};
use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, time::Duration};

#[derive(Serialize, Deserialize)]
pub(super) struct QueuePatch {
    pub base: u64,
    elapsed_ns: u64,
    // The queue's independent capacity fields are always authoritative.
    header: NativeQueueSnapshot,
    changed: BTreeMap<JobId, NativeJobProgress>,
    removed: Vec<JobId>,
}

const fn header(queue: &NativeQueueSnapshot) -> NativeQueueSnapshot {
    NativeQueueSnapshot {
        capacity: queue.capacity,
        compiler_slots: queue.compiler_slots,
        compiler_active: queue.compiler_active,
        staging_slots: queue.staging_slots,
        publication_slots: queue.publication_slots,
        receipt_credits: queue.receipt_credits,
        jobs: BTreeMap::new(),
    }
}

impl QueuePatch {
    pub fn between(
        base: u64,
        previous: &NativeQueueSnapshot,
        current: &NativeQueueSnapshot,
        elapsed: Duration,
    ) -> Self {
        let elapsed_ns = u64::try_from(elapsed.as_nanos()).unwrap_or(u64::MAX);
        let changed = current.jobs.iter().filter_map(|(&id, &progress)| {
            let changed = previous.jobs.get(&id).is_none_or(|old| {
                old.phase != progress.phase || old.remaining_input_bytes != progress.remaining_input_bytes
                    || old.remaining_input_blobs != progress.remaining_input_blobs
                    // Snapshot lock acquisition and capture are not simultaneous
                    // across machines. Ages are advisory, not ownership.
                    || old.phase_nanoseconds.saturating_add(elapsed_ns).abs_diff(progress.phase_nanoseconds) > 1_000_000
            });
            changed.then_some((id, progress))
        }).collect();
        let removed = previous
            .jobs
            .keys()
            .filter(|id| !current.jobs.contains_key(id))
            .copied()
            .collect();
        Self {
            base,
            elapsed_ns,
            header: header(current),
            changed,
            removed,
        }
    }

    pub fn empty(&self, previous: &NativeQueueSnapshot) -> bool {
        self.changed.is_empty() && self.removed.is_empty() && self.header == header(previous)
    }

    pub fn apply(self, previous: &NativeQueueSnapshot) -> Result<NativeQueueSnapshot> {
        let Self {
            elapsed_ns,
            mut header,
            changed,
            removed,
            ..
        } = self;
        ensure!(header.jobs.is_empty(), "queue patch header contains jobs");
        header.jobs = previous.jobs.clone();
        for id in removed {
            ensure!(
                !changed.contains_key(&id) && header.jobs.remove(&id).is_some(),
                "invalid removed queue entry"
            );
        }
        for progress in header.jobs.values_mut() {
            progress.phase_nanoseconds = progress.phase_nanoseconds.saturating_add(elapsed_ns);
        }
        header.jobs.extend(changed);
        ensure!(header.valid(), "invalid patched worker queue");
        Ok(header)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::build_runtime::wire::NativeJobPhase;
    use anyhow::Context as _;

    #[test]
    fn queue_patch_preserves_unchanged_jobs_and_releases_completed_credits() -> Result<()> {
        let progress = NativeJobProgress {
            phase: NativeJobPhase::Executing,
            phase_nanoseconds: 20,
            remaining_input_bytes: 0,
            remaining_input_blobs: 0,
        };
        let previous = NativeQueueSnapshot {
            capacity: 4,
            compiler_slots: 2,
            compiler_active: 2,
            staging_slots: 4,
            publication_slots: 4,
            receipt_credits: 4,
            jobs: BTreeMap::from([(JobId(1), progress), (JobId(2), progress)]),
        };
        let mut next = previous.clone();
        next.jobs.remove(&JobId(1));
        next.jobs
            .get_mut(&JobId(2))
            .context("missing test job")?
            .phase_nanoseconds += 1000;
        next.compiler_active = 1;
        next.receipt_credits = 5;
        let patch = QueuePatch::between(1, &previous, &next, Duration::from_nanos(1000));
        assert_eq!(patch.apply(&previous)?, next);
        assert!(next.has_capacity(std::iter::once(JobId(2))));
        Ok(())
    }
}
