//! Incremental analytics over the same immutable ownership graph as eviction.
//! Size and demand histograms are maintained on changed content. Root-use
//! histograms operate on groups, not individual blobs or reverse references.
use std::collections::BTreeMap;

use anyhow::{Context, Result};
use redb::{ReadTransaction, ReadableTable};

use super::{BlobState, Graph};
use crate::{
    ContentId,
    analytics::{
        CacheBucket, CacheDistribution, CacheWeight, DemandCohort, log_bucket, record_age_bucket,
    },
    store::{
        BLOB_BIRTH, BLOB_LAYOUTS, Inner, LayoutRecord,
        space::{UsageRecord, reuse_utility},
    },
};

#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub(super) struct Measurement {
    pub(super) stored: Option<u64>,
    birth: u64,
}

pub(super) struct Measurements {
    birth: redb::ReadOnlyTable<&'static [u8; 32], u64>,
    layouts: redb::ReadOnlyTable<&'static [u8; 32], LayoutRecord>,
}

impl Measurements {
    pub(super) fn new(read: &ReadTransaction) -> Result<Self> {
        Ok(Self {
            birth: read.open_table(BLOB_BIRTH)?,
            layouts: read.open_table(BLOB_LAYOUTS)?,
        })
    }

    pub(super) fn measure(&self, id: ContentId, installed: Option<u64>) -> Result<Measurement> {
        // Committed physical lengths already belong to the immutable index.
        // Reopening every inode on analytics initialization cannot add a
        // useful size measurement; repairs update the same layout transaction.
        let length = match installed {
            Some(length) => length,
            None => Inner::indexed_layout(&self.layouts, id)?.physical_len,
        };
        // Missing files encountered during layout migration have no measured
        // physical length. Do not turn the invalid-record sentinel into bytes.
        let stored = (length != u64::MAX).then_some(length);
        Ok(Measurement {
            stored,
            birth: self.birth.get(&id.0)?.map_or(0, |value| value.value()),
        })
    }
}

pub(super) fn weight(blob: BlobState) -> CacheWeight {
    let stored = blob.measurement.and_then(|measurement| measurement.stored);
    CacheWeight {
        objects: 1,
        logical_bytes: blob.size,
        stored_bytes: stored.unwrap_or_default(),
        allocated_bytes: stored.map_or(0, |_| blob.allocated),
        measured_objects: u64::from(stored.is_some()),
        measured_logical_bytes: stored.map_or(0, |_| blob.size),
        ..Default::default()
    }
}

#[derive(Clone, Copy)]
enum Change {
    Add,
    Remove,
}

impl Change {
    const fn apply(self, target: &mut CacheWeight, weight: &CacheWeight) {
        match self {
            Self::Add => target.add(weight),
            Self::Remove => target.subtract(weight),
        }
    }

    fn bucket<K: Ord + Copy>(
        self,
        buckets: &mut BTreeMap<K, CacheWeight>,
        key: K,
        weight: &CacheWeight,
    ) {
        let target = buckets.entry(key).or_default();
        self.apply(target, weight);
        if target.objects == 0 {
            buckets.remove(&key);
        }
    }
}

// A single size bucket is common for singleton roots. Store it inline
// and allocate a map only for genuinely mixed-size ownership groups.
#[derive(Default)]
pub(super) enum SizeBins {
    #[default]
    Empty,
    One(u64, u64, u64),
    Many(BTreeMap<u64, (u64, u64)>),
}

impl SizeBins {
    pub(super) fn add(&mut self, size: u64) {
        let upper = log_bucket(size);
        match self {
            Self::Empty => *self = Self::One(upper, 1, size),
            Self::One(key, count, bytes) if *key == upper => {
                *count += 1;
                *bytes += size;
            }
            Self::One(key, count, bytes) => {
                *self = Self::Many(BTreeMap::from([
                    (*key, (*count, *bytes)),
                    (upper, (1, size)),
                ]));
            }
            Self::Many(buckets) => {
                let (count, bytes) = buckets.entry(upper).or_default();
                *count += 1;
                *bytes += size;
            }
        }
    }

    pub(super) fn remove(&mut self, size: u64) {
        let upper = log_bucket(size);
        match self {
            Self::Empty => {}
            Self::One(_, count, bytes) => {
                *count -= 1;
                *bytes -= size;
                if *count == 0 {
                    *self = Self::Empty;
                }
            }
            Self::Many(buckets) => {
                if let Some((count, bytes)) = buckets.get_mut(&upper) {
                    *count -= 1;
                    *bytes -= size;
                    if *count == 0 {
                        buckets.remove(&upper);
                    }
                }
                if buckets.len() == 1
                    && let Some((key, (count, bytes))) = buckets.pop_first()
                {
                    *self = Self::One(key, count, bytes);
                }
            }
        }
    }

    pub(super) fn add_touches(&self, report: &mut CacheDistribution, hits: u64) {
        let mut add = |upper, count, bytes| {
            if let Ok(index) = report
                .size
                .binary_search_by_key(&Some(upper), |bucket| bucket.upper)
            {
                let weight = &mut report.size[index].weight;
                weight.touches += u128::from(hits) * u128::from(count);
                weight.byte_touches += u128::from(hits) * u128::from(bytes);
            }
        };
        match self {
            Self::Empty => {}
            Self::One(upper, count, bytes) => add(*upper, *count, *bytes),
            Self::Many(buckets) => {
                for (&upper, &(count, bytes)) in buckets {
                    add(upper, count, bytes);
                }
            }
        }
    }
}

#[derive(Default)]
struct DemandTotals {
    // Use absolute observations, not the age at insertion: a report can
    // move every timestamp cohort to its current age bucket without an
    // expiry timer or per-content rescan.
    observations: BTreeMap<Option<u64>, CacheWeight>,
    in_epoch: CacheWeight,
    retained_in_epoch: CacheWeight,
}

impl DemandTotals {
    fn update(
        &mut self,
        weight: &CacheWeight,
        observation: Option<UsageRecord>,
        retained: bool,
        generation: u64,
        change: Change,
    ) -> bool {
        let mut weight = weight.clone();
        weight.touches = u128::from(observation.map_or(0, |event| event.hits));
        weight.byte_touches = u128::from(weight.logical_bytes) * weight.touches;
        change.bucket(
            &mut self.observations,
            observation.map(|event| event.last_used_ms),
            &weight,
        );
        let current = observation.is_some_and(|event| event.demand_generation == generation);
        if current {
            change.apply(&mut self.in_epoch, &weight);
            if retained {
                change.apply(&mut self.retained_in_epoch, &weight);
            }
        }
        current
    }

    fn report(&self, observed: u64) -> DemandCohort {
        let mut age_seconds = Vec::new();
        for (timestamp, weight) in &self.observations {
            record_age_bucket(
                &mut age_seconds,
                timestamp.map(|time| observed.saturating_sub(time) / 1000),
                weight,
            );
        }
        DemandCohort {
            age_seconds,
            in_epoch: self.in_epoch.clone(),
            retained_in_epoch: self.retained_in_epoch.clone(),
        }
    }
}

const fn demand_key(entry: UsageRecord) -> (u64, u64, u64) {
    (entry.hits, entry.last_used_ms, entry.demand_generation)
}

#[derive(Default)]
pub(super) struct Totals {
    size: BTreeMap<u64, CacheWeight>,
    input: DemandTotals,
    delivery: DemandTotals,
    retained: CacheWeight,
    reused: CacheWeight,
}

impl Totals {
    fn update(&mut self, blob: BlobState, generation: u64, change: Change) {
        let weight = weight(blob);
        change.bucket(&mut self.size, log_bucket(blob.size), &weight);
        let retained = blob
            .measurement
            .is_some_and(|entry| entry.birth < generation);
        let input = self
            .input
            .update(&weight, blob.demand[0], retained, generation, change);
        let delivery = self
            .delivery
            .update(&weight, blob.demand[1], retained, generation, change);
        if retained {
            change.apply(&mut self.retained, &weight);
            if input || delivery {
                change.apply(&mut self.reused, &weight);
            }
        }
    }

    pub(super) fn add(&mut self, blob: BlobState, generation: Option<u64>) {
        self.update(blob, generation.unwrap_or_default(), Change::Add);
    }

    pub(super) fn remove(&mut self, blob: BlobState, generation: Option<u64>) {
        self.update(blob, generation.unwrap_or_default(), Change::Remove);
    }

    pub(super) fn replace(&mut self, old: BlobState, new: BlobState, generation: Option<u64>) {
        if old.size != new.size
            || old.allocated != new.allocated
            || old.measurement != new.measurement
        {
            self.remove(old, generation);
            self.add(new, generation);
            return;
        }
        let generation = generation.unwrap_or_default();
        let retained = old
            .measurement
            .is_some_and(|entry| entry.birth < generation);
        let weight = weight(old);
        // A demand touch does not change size, allocation, or the other
        // population. Update only the changed cohort and union membership.
        for (index, population) in [&mut self.input, &mut self.delivery]
            .into_iter()
            .enumerate()
        {
            if old.demand[index].map(demand_key) != new.demand[index].map(demand_key) {
                population.update(
                    &weight,
                    old.demand[index],
                    retained,
                    generation,
                    Change::Remove,
                );
                population.update(
                    &weight,
                    new.demand[index],
                    retained,
                    generation,
                    Change::Add,
                );
            }
        }
        if retained {
            let current = |blob: BlobState| {
                blob.demand
                    .iter()
                    .flatten()
                    .any(|entry| entry.demand_generation == generation)
            };
            match (current(old), current(new)) {
                (false, true) => self.reused.add(&weight),
                (true, false) => self.reused.subtract(&weight),
                _ => {}
            }
        }
    }

    fn report(&self, report: &mut CacheDistribution, observed: u64) {
        report.size = self
            .size
            .iter()
            .map(|(&upper, weight)| CacheBucket {
                upper: Some(upper),
                weight: weight.clone(),
            })
            .collect();
        report.input_demand = self.input.report(observed);
        report.delivery_demand = self.delivery.report(observed);
        report.retained_at_epoch = self.retained.clone();
        report.retained_reused_in_epoch = self.reused.clone();
    }
}

impl Graph {
    pub(in crate::store::space::eviction) fn enable_analytics(
        &mut self,
        read: &ReadTransaction,
    ) -> Result<()> {
        if self.analytics.is_some() {
            return Ok(());
        }
        let mut totals = Totals::default();
        let measurements = Measurements::new(read)?;
        for (&id, blob) in &mut self.blobs {
            let group = self
                .groups
                .get_mut(&blob.group)
                .context("missing analytics group")?;
            group.stats.remove(*blob, self.generation);
            blob.measurement = Some(measurements.measure(id, None)?);
            group.stats.add(*blob, self.generation);
            totals.add(*blob, self.generation);
        }
        self.analytics = Some(totals);
        Ok(())
    }

    pub(in crate::store::space::eviction) fn distribution(
        &self,
        mut report: CacheDistribution,
        observed: u64,
    ) -> Result<CacheDistribution> {
        self.analytics
            .as_ref()
            .context("analytics not initialized")?
            .report(&mut report, observed);
        for group in self.groups.values() {
            let mut hits = 0_u64;
            let mut last_used = 0;
            let mut references = 0_u64;
            for owner in group.owners.iter() {
                let root = self.roots.get(owner).context("missing analytics root")?;
                references = references.saturating_add(root.references);
                if let Some(usage) = root.usage {
                    hits = hits.saturating_add(usage.hits);
                    last_used = last_used.max(usage.last_used_ms);
                }
            }
            let mut weight = group.stats.weight();
            weight.touches = u128::from(hits) * u128::from(weight.objects);
            weight.byte_touches = u128::from(hits) * u128::from(weight.logical_bytes);
            let owners = group.owners.len() as u64;
            report.owner_references = report
                .owner_references
                .saturating_add(owners.saturating_mul(weight.objects));
            if owners > 1 {
                report.shared_objects = report.shared_objects.saturating_add(weight.objects);
                report.shared_allocated_bytes = report
                    .shared_allocated_bytes
                    .saturating_add(weight.allocated_bytes);
            }
            group.stats.sizes.add_touches(&mut report, hits);
            report.record_group(
                &weight,
                references,
                (last_used != 0).then_some(hits),
                (last_used != 0).then(|| observed.saturating_sub(last_used) / 1000),
            );
        }
        for state in self.roots.values() {
            if state.pinned {
                report.eviction.pinned_roots += 1;
                continue;
            }
            let mut bytes = 0_u64;
            let mut logical = 0_u64;
            let mut allocated = 0_u64;
            let mut unmeasured = false;
            for group in &state.groups {
                let group = self.groups.get(group).context("missing analytics group")?;
                bytes = bytes.saturating_add(group.stats.logical);
                if group.owners.len() == 1 {
                    logical = logical.saturating_add(group.stats.unpinned_logical);
                    allocated = allocated.saturating_add(group.stats.unpinned);
                    unmeasured |= group.stats.unpinned_unmeasured != 0;
                }
            }
            report.eviction.record(
                reuse_utility(state.usage.as_ref(), bytes, observed),
                logical,
                (!unmeasured).then_some(allocated),
            );
        }
        Ok(report)
    }
}
