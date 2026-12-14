//! Read-only distinct-blob accounting. Never hold the mutation lock or invoke
//! eviction while inspecting the store.
use super::{
    ActionKey, BLOB_ROOTS, BTreeMap, ContentId, DemandKind, Duration, NativeStore, PACKAGES,
    PackageRecord, RESULT_ACTIONS, RESULTS, ReadableDatabase, ReadableMultimapTable, ReadableTable,
    Result, Root, TREES, TreeId, UsageRecord, UsageRoot, anyhow, encoding, ensure, now_ms,
    reuse_utility,
};
use crate::analytics::{BlobDemandObservation, CacheDistribution, DemandObservation};
use anyhow::Context as _;

#[derive(Default)]
struct RootSummary {
    usage: Option<UsageRecord>,
    bytes: u64,
    logical: u64,
    allocated: u64,
    pinned: bool,
    unmeasured: bool,
}

// Resolve each immutable owner just once per index snapshot. A toolchain
// tree or a shared result can own thousands of blobs; looking up its root
// and aliases for each of those blobs needlessly rereads the same index pages.
#[derive(Default)]
struct OwnerRoots {
    roots: BTreeMap<ContentId, Vec<(UsageRoot, Root)>>,
}

impl OwnerRoots {
    fn extend(
        &mut self,
        owner: ContentId,
        roots: &mut Vec<(UsageRoot, Root)>,
        resolve: impl FnOnce() -> Result<Vec<(UsageRoot, Root)>>,
    ) -> Result<()> {
        use std::collections::btree_map::Entry;
        let resolved = match self.roots.entry(owner) {
            Entry::Occupied(entry) => entry.into_mut(),
            Entry::Vacant(entry) => entry.insert(resolve()?),
        };
        roots.extend_from_slice(resolved);
        Ok(())
    }
}

fn record_eviction_summary(
    report: &mut CacheDistribution,
    root_summaries: &BTreeMap<UsageRoot, RootSummary>,
    observed: u64,
) {
    for summary in root_summaries.values() {
        if summary.pinned {
            report.eviction.pinned_roots += 1;
            continue;
        }
        let utility = reuse_utility(summary.usage.as_ref(), summary.bytes, observed);
        report.eviction.record(
            utility,
            summary.logical,
            (!summary.unmeasured).then_some(summary.allocated),
        );
    }
}

fn observe_roots(
    pins: &super::super::Pins,
    roots: &[(UsageRoot, Root)],
    root_summaries: &mut BTreeMap<UsageRoot, RootSummary>,
    id: ContentId,
    logical: u64,
    physical: Option<(u64, u64)>,
) -> UsageRecord {
    let mut usage = UsageRecord::default();
    let reclaimable = roots
        .first()
        .zip(roots.last())
        .is_some_and(|(first, last)| first.0 == last.0)
        && !pins.blobs.contains_key(&id);
    for group in roots.chunk_by(|first, second| first.0 == second.0) {
        let usage_root = group[0].0;
        let summary = root_summaries
            .entry(usage_root)
            .or_insert_with(|| RootSummary {
                usage: pins.usage.get(&usage_root).copied(),
                pinned: group.iter().any(|(_, root)| match root {
                    Root::Action(action) => pins.actions.contains_key(action),
                    Root::Tree(tree) => pins.trees.contains_key(tree),
                    Root::Result(result) => pins
                        .results
                        .get(result)
                        .is_some_and(|weak| weak.strong_count() != 0),
                }),
                ..Default::default()
            });
        summary.bytes = summary.bytes.saturating_add(logical);
        if reclaimable {
            summary.logical = summary.logical.saturating_add(logical);
            if let Some((_, allocated)) = physical {
                summary.allocated = summary.allocated.saturating_add(allocated);
            } else {
                summary.unmeasured = true;
            }
        }
        if let Some(record) = summary.usage {
            usage.hits = usage.hits.saturating_add(record.hits);
            usage.last_used_ms = usage.last_used_ms.max(record.last_used_ms);
        }
    }
    usage
}

fn content_observations(
    pins: &crate::store::Pins,
    id: ContentId,
) -> [Option<DemandObservation>; 2] {
    DemandKind::ALL.map(|kind| {
        pins.usage
            .get(&UsageRoot::Blob(id, kind))
            .map(|record| DemandObservation {
                hits: record.hits,
                last_used_ms: record.last_used_ms,
                generation: record.demand_generation,
            })
    })
}

fn start_distribution(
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
    /// Summarize live blobs using one index snapshot and current root touches.
    ///
    /// A blob shared by multiple roots occupies storage once. Its observed
    /// reuse is the sum of distinct immutable owner touches, not network
    /// traffic. Publications also touch roots; these are not cache-hit counts.
    /// Filesystem metadata is sampled best-effort because GC can race the read.
    ///
    /// # Errors
    /// Returns an error on inconsistent index metadata or a database failure.
    pub fn cache_distribution(&self) -> Result<CacheDistribution> {
        #[cfg(target_os = "linux")]
        self.flush_input_demand()?;
        let read = self.inner.db.begin_read()?;
        let blobs = read.open_table(super::super::BLOBS)?;
        let layouts = read.open_table(super::super::BLOB_LAYOUTS)?;
        let birth = read.open_table(super::super::BLOB_BIRTH)?;
        let allocations = super::super::allocation::allocated(&read)?;
        let owners = read.open_multimap_table(BLOB_ROOTS)?;
        let results = read.open_table(RESULTS)?;
        let aliases = read.open_multimap_table(RESULT_ACTIONS)?;
        let trees = read.open_table(TREES)?;
        let packages = read.open_table(PACKAGES)?;
        let observed = now_ms();
        let mut report = start_distribution(&read, self.inner.demand_generation)?;
        let mut root_summaries = BTreeMap::<UsageRoot, RootSummary>::new();
        let mut owner_roots = OwnerRoots::default();
        let mut roots = Vec::new();
        for entry in blobs.iter()? {
            let (id, size) = entry?;
            let id = ContentId(*id.value());
            let logical = size.value();
            roots.clear();
            for owner in owners.get(&id.0)? {
                let owner = ContentId(*owner?.value());
                owner_roots.extend(owner, &mut roots, || {
                    if results.get(&owner.0)?.is_some() {
                        return aliases
                            .get(&owner.0)?
                            .map(|action| {
                                Ok((
                                    UsageRoot::Result(crate::ResultId(owner.0)),
                                    Root::Action(ActionKey(*action?.value())),
                                ))
                            })
                            .collect();
                    }
                    if trees.get(&owner.0)?.is_some() {
                        return Ok(vec![(
                            UsageRoot::Tree(TreeId(owner.0)),
                            Root::Tree(TreeId(owner.0)),
                        )]);
                    }
                    if let Some(package) = packages.get(&owner.0)? {
                        let package: PackageRecord = encoding().decode(package.value())?;
                        return Ok(vec![(
                            UsageRoot::Tree(package.tree),
                            Root::Tree(package.tree),
                        )]);
                    }
                    Err(anyhow!("unknown native blob owner"))
                })?;
            }
            // Package records and their expanded tree may refer to the
            // same root. Count distinct roots, not physical owner records.
            roots.sort_unstable();
            roots.dedup();
            ensure!(!roots.is_empty(), "live blob has no referencing root");
            let allocated = allocations
                .get(&id.0)?
                .context("missing indexed allocation")?
                .value();
            let encoding = super::super::Inner::indexed_encoding(&layouts, id)?;
            let physical = std::fs::symlink_metadata(self.inner.physical_blob_path(id, encoding))
                .ok()
                .filter(std::fs::Metadata::is_file)
                .map(|metadata| (metadata.len(), allocated));
            #[cfg(target_os = "linux")]
            let physical = if self.inner.garage.is_some() {
                Some((logical, allocated))
            } else {
                physical
            };
            let (usage, input, delivery) = {
                let pins = self.inner.lock_pins()?;
                let usage =
                    observe_roots(&pins, &roots, &mut root_summaries, id, logical, physical);
                let [input, delivery] = content_observations(&pins, id);
                drop(pins);
                (usage, input, delivery)
            };
            let age = (usage.last_used_ms != 0)
                .then(|| observed.saturating_sub(usage.last_used_ms) / 1000);
            let weight = report.record(
                logical,
                physical,
                u64::try_from(roots.len())?,
                (usage.last_used_ms != 0).then_some(usage.hits),
                age,
            );
            let owner_count = roots.chunk_by(|a, b| a.0 == b.0).count();
            report.record_demand(
                weight,
                u64::try_from(owner_count)?,
                BlobDemandObservation {
                    input,
                    delivery,
                    birth_generation: birth.get(&id.0)?.map_or(0, |value| value.value()),
                    observed_ms: observed,
                },
            );
        }
        record_eviction_summary(&mut report, &root_summaries, observed);
        Ok(report)
    }
}

/// Keeps an expensive analytics scan off scheduler and worker heartbeat paths.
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
    use anyhow::Context;
    use std::io::Cursor;

    #[test]
    fn owner_root_resolution_is_shared_across_blobs_and_deduplicated() -> Result<()> {
        let owner = ContentId::of(b"result");
        let alias = ContentId::of(b"another owner");
        let usage = UsageRoot::Result(crate::ResultId(owner.0));
        let root = (usage, Root::Action(ActionKey(ContentId::of(b"action").0)));
        let other = (
            usage,
            Root::Action(ActionKey(ContentId::of(b"other action").0)),
        );
        let mut cache = OwnerRoots::default();
        let mut roots = Vec::new();
        cache.extend(owner, &mut roots, || Ok(vec![root, other]))?;
        cache.extend(alias, &mut roots, || Ok(vec![root]))?;
        roots.sort_unstable();
        roots.dedup();
        assert_eq!(roots.len(), 2);
        // All remaining blobs of those immutable owners must reuse the
        // exact root expansions, including their overlapping aliases.
        roots.clear();
        cache.extend(owner, &mut roots, || Err(anyhow!("duplicate owner lookup")))?;
        cache.extend(alias, &mut roots, || Err(anyhow!("duplicate owner lookup")))?;
        roots.sort_unstable();
        roots.dedup();
        assert_eq!(roots.len(), 2);
        assert!(roots.contains(&root));
        assert!(roots.contains(&other));
        Ok(())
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
        store.publish(&fingerprint(b"b"), &manifest, vec![], ActionMode::Reuse)?;
        let lease = store.lookup(first.action)?.context("missing result")?;
        let report = store.cache_distribution()?;
        assert_eq!(report.total.objects, 2);
        assert_eq!(report.total.logical_bytes, 11);
        assert_eq!(report.referenced_bytes, 22);
        assert_eq!(report.total.touches, 6);
        assert_eq!(report.total.byte_touches, 33);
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
        Ok(())
    }
}
