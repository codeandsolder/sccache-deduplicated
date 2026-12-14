//! Read-only analytics over the shared reclamation index. No independent
//! reverse-reference walk or repeated inode metadata sampling.
use super::{Duration, NativeStore, Result, now_ms};
use crate::analytics::CacheDistribution;
use anyhow::Context as _;
use redb::ReadableTable;

pub(super) fn start_distribution(
    read: &redb::ReadTransaction,
    demand_generation: u64,
) -> Result<CacheDistribution> {
    Ok(CacheDistribution {
        resident_allocated_bytes: super::super::allocation::totals(read)?.resident()?,
        demand_generation,
        demand_epoch_start_ms: read
            .open_table(super::super::STORE_EPOCH)?
            .get(super::super::DEMAND_EPOCH_START_KEY)?
            .context("missing demand observation epoch")?
            .value(),
        ..Default::default()
    })
}

impl NativeStore {
    /// Summarize committed content and distinct immutable owner touches.
    /// The physical ledger and incremental ownership graph are shared with
    /// reclamation; observations are advisory rather than compiler hit counts.
    ///
    /// # Errors
    /// Returns an error on inconsistent index metadata or a database failure.
    pub fn cache_distribution(&self) -> Result<CacheDistribution> {
        #[cfg(target_os = "linux")]
        self.flush_input_demand()?;
        self.distribution_from_graph()
    }
}

/// Keeps aggregation off scheduler and worker heartbeat paths.
pub struct CacheAnalyticsSampler {
    receiver: std::sync::mpsc::Receiver<crate::analytics::CacheAnalyticsSample>,
    stop: std::sync::mpsc::Sender<()>,
}

impl CacheAnalyticsSampler {
    #[must_use = "the sample contains the latest completed observation"]
    pub fn poll(&self) -> Option<crate::analytics::CacheAnalyticsSample> {
        self.receiver.try_recv().ok()
    }
}

impl Drop for CacheAnalyticsSampler {
    fn drop(&mut self) {
        let _ = self.stop.send(());
    }
}

impl NativeStore {
    /// Start a single independent cache-analytics producer for this daemon.
    ///
    /// # Errors
    /// Returns an error if the sampler thread cannot be created.
    pub fn analytics_sampler(&self) -> Result<CacheAnalyticsSampler> {
        use std::sync::mpsc;
        let store = self.clone();
        let (sender, receiver) = mpsc::sync_channel(1);
        let (stop, stopping) = mpsc::channel();
        std::thread::Builder::new()
            .name("native-cache-analytics".into())
            .spawn(move || {
                loop {
                    let sampled_at = now_ms() / 1000;
                    let maximum_bytes = store
                        .inner
                        .space_policy
                        .and_then(|policy| policy.max_resident_bytes);
                    let (report, error) = match store.cache_distribution() {
                        Ok(report) => (Some(report), None),
                        Err(error) => {
                            log::warn!("native cache analytics snapshot failed: {error:#}");
                            (None, Some("Cache analytics snapshot failed".into()))
                        }
                    };
                    let observation = crate::analytics::CacheAnalyticsSample {
                        sampled_at,
                        report,
                        error,
                        maximum_bytes,
                    };
                    if matches!(
                        sender.try_send(observation),
                        Err(mpsc::TrySendError::Disconnected(_))
                    ) {
                        return;
                    }
                    if !matches!(
                        stopping.recv_timeout(Duration::from_mins(5)),
                        Err(mpsc::RecvTimeoutError::Timeout)
                    ) {
                        return;
                    }
                }
            })?;
        Ok(CacheAnalyticsSampler { receiver, stop })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ActionFingerprint, ActionMode, Artifact, ResultManifest};
    use crate::{ContentId, store::Eviction};
    use anyhow::Context;
    use std::{collections::BTreeMap, io::Cursor};

    #[test]
    fn demand_histograms_follow_observations_and_retirement() -> Result<()> {
        use crate::store::space::DemandKind;
        let temp = crate::store::immediate_allocation_tempdir()?;
        let store = NativeStore::open(temp.path())?;
        let staged = store.stage(Cursor::new(b"observed bytes"))?;
        let blob = staged.reference();
        let stored_bytes = staged.metadata.len();
        let allocated_bytes = staged.allocated_bytes();
        let tree = NativeStore::blob_retention_manifest(blob)?;
        let id = store.publish_tree(&tree, vec![staged])?;
        let initial = store.cache_distribution()?;
        assert_eq!(initial.total.stored_bytes, stored_bytes);
        assert_eq!(initial.total.allocated_bytes, allocated_bytes);
        assert_eq!(initial.input_demand.in_epoch.objects, 0);
        let generation = store.inner.demand_generation;
        {
            let mut pins = store.inner.lock_pins()?;
            pins.touch_blob(
                blob.id,
                DemandKind::Input,
                now_ms().saturating_sub(7_200_000),
                generation,
            );
        }
        let older = store.cache_distribution()?;
        assert_eq!(older.input_demand.in_epoch.objects, 1);
        assert_eq!(older.input_demand.in_epoch.touches, 1);
        assert_eq!(older.input_demand.age_seconds[0].upper, Some(86_400));
        {
            let mut pins = store.inner.lock_pins()?;
            pins.touch_blob(blob.id, DemandKind::Input, now_ms(), generation);
            pins.touch_blob(blob.id, DemandKind::Delivery, now_ms(), generation);
        }
        let latest = store.cache_distribution()?;
        assert_eq!(latest.input_demand.in_epoch.touches, 2);
        assert_eq!(latest.delivery_demand.in_epoch.touches, 1);
        assert_eq!(latest.input_demand.age_seconds.len(), 1);
        assert_eq!(latest.input_demand.age_seconds[0].upper, Some(3600));
        assert_eq!(latest.total, initial.total);
        assert!(matches!(store.evict_tree(id)?, Eviction::Removed { .. }));
        let empty = store.cache_distribution()?;
        assert_eq!(empty.total.objects, 0);
        assert_eq!(empty.input_demand.in_epoch.objects, 0);
        assert_eq!(empty.delivery_demand.in_epoch.objects, 0);
        assert_eq!(
            empty.input_demand.age_seconds,
            [] as [crate::analytics::CacheBucket; 0]
        );
        // Pending bytes remain physically resident until garbage collection.
        assert_eq!(empty.resident_allocated_bytes, allocated_bytes);
        store.collect_garbage(16)?;
        assert_eq!(store.cache_distribution()?.resident_allocated_bytes, 0);
        Ok(())
    }

    fn assert_size_touches(
        size: &[crate::analytics::CacheBucket],
        touches: u128,
        byte_touches: u128,
    ) {
        assert_eq!(
            size.iter()
                .map(|bucket| bucket.weight.touches)
                .sum::<u128>(),
            touches
        );
        assert_eq!(
            size.iter()
                .map(|bucket| bucket.weight.byte_touches)
                .sum::<u128>(),
            byte_touches
        );
    }

    #[test]
    fn shared_result_is_counted_once_with_all_action_touches() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let store = NativeStore::open(temp.path())?;
        let stage = store.stage(Cursor::new(b"same"))?;
        let second = store.stage(Cursor::new(b"another"))?;
        let manifest = ResultManifest {
            exit_code: 0,
            outputs: BTreeMap::from([
                (
                    "out".into(),
                    Artifact::File {
                        blob: stage.reference(),
                        mode: None,
                    },
                ),
                (
                    "second".into(),
                    Artifact::File {
                        blob: second.reference(),
                        mode: None,
                    },
                ),
            ]),
            stdout: None,
            stderr: None,
        };
        let fingerprint = |name: &[u8]| ActionFingerprint {
            schema: "analytics".into(),
            components: BTreeMap::from([("name".into(), ContentId::of(name))]),
        };
        let first = store.publish(
            &fingerprint(b"a"),
            &manifest,
            vec![stage, second],
            ActionMode::Reuse,
        )?;
        let second = store.publish(&fingerprint(b"b"), &manifest, vec![], ActionMode::Reuse)?;
        let lease = store.lookup(first.action)?.context("missing result")?;
        let report = store.cache_distribution()?;
        assert_eq!(report.total.objects, 2);
        assert_eq!(report.total.logical_bytes, 11);
        assert_eq!(report.referenced_bytes, 22);
        assert_eq!(report.total.touches, 6);
        assert_eq!(report.total.byte_touches, 33);
        assert_size_touches(&report.size, 6, 33);
        assert_eq!(report.total.measured_objects, 2);
        assert_eq!(report.eviction.pinned_roots, 1);
        assert_eq!(report.eviction.zero_logical_roots, 0);
        assert_eq!(
            report.eviction.logical,
            [] as [crate::analytics::CacheBucket; 0]
        );
        drop(lease);
        let report = store.cache_distribution()?;
        assert_eq!(report.eviction.pinned_roots, 0);
        assert_eq!(report.eviction.zero_logical_roots, 0);
        assert_eq!(
            report
                .eviction
                .logical
                .iter()
                .map(|bucket| bucket.weight.logical_bytes)
                .sum::<u64>(),
            11
        );
        assert!(matches!(
            store.evict(first.action)?,
            Eviction::Removed { .. }
        ));
        let after = store.cache_distribution()?;
        assert_eq!(after.referenced_bytes, 11);
        assert_eq!(after.total, report.total);
        assert_eq!(after.size, report.size);
        let third = store.publish(&fingerprint(b"c"), &manifest, vec![], ActionMode::Reuse)?;
        let after = store.cache_distribution()?;
        assert_eq!(after.referenced_bytes, 22);
        assert_eq!(after.total.touches, 8);
        assert!(matches!(
            store.evict(third.action)?,
            Eviction::Removed { .. }
        ));
        assert!(matches!(
            store.evict(second.action)?,
            Eviction::Removed { .. }
        ));
        let empty = store.cache_distribution()?;
        assert_eq!(empty.total.objects, 0);
        assert_eq!(empty.size, [] as [crate::analytics::CacheBucket; 0]);
        assert_eq!(empty.referenced_bytes, 0);
        Ok(())
    }
}
