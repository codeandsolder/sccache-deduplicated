//! Bounded cache-distribution summaries shared by producers and the dashboard.
use serde::{Deserialize, Serialize};

/// Counts successful new-key publications and cross-key matches.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DuplicateTally {
    pub new_keys: u64,
    pub identical_outputs: u64,
    pub identical_results: u64,
}

/// Durable publication counts.
///
/// The total includes earlier observations;
/// the three disjoint classes count publications since classification began.
/// An exact result includes stdout and stderr, independently of output size.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DuplicateMisses {
    pub total: DuplicateTally,
    pub payload: DuplicateTally,
    pub zero_byte: DuplicateTally,
    pub no_artifacts: DuplicateTally,
}

/// Distinguish payload reuse from trivial empty-output equivalence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DuplicateOutputClass {
    Payload,
    ZeroByte,
    NoArtifacts,
}

/// A matching catalog receipt, not a claim that a worker still owns its bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DuplicateReceipt {
    pub action: crate::ActionKey,
    pub generation: u64,
    pub producer: crate::PeerId,
}

/// Bounded evidence from a committed new-key publication.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DuplicatePublication {
    pub action: crate::ActionKey,
    pub result: crate::ResultId,
    pub producer: crate::PeerId,
    pub class: DuplicateOutputClass,
    pub output_match: Option<DuplicateReceipt>,
    pub result_match: Option<DuplicateReceipt>,
}

/// All byte counts refer to distinct content, not references to it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CacheWeight {
    pub objects: u64,
    pub logical_bytes: u64,
    pub stored_bytes: u64,
    pub allocated_bytes: u64,
    pub measured_objects: u64,
    pub measured_logical_bytes: u64,
    pub touches: u128,
    pub byte_touches: u128,
}

impl CacheWeight {
    pub const fn add(&mut self, other: &Self) {
        self.objects = self.objects.saturating_add(other.objects);
        self.logical_bytes = self.logical_bytes.saturating_add(other.logical_bytes);
        self.stored_bytes = self.stored_bytes.saturating_add(other.stored_bytes);
        self.allocated_bytes = self.allocated_bytes.saturating_add(other.allocated_bytes);
        self.measured_objects = self.measured_objects.saturating_add(other.measured_objects);
        self.measured_logical_bytes = self
            .measured_logical_bytes
            .saturating_add(other.measured_logical_bytes);
        self.touches = self.touches.saturating_add(other.touches);
        self.byte_touches = self.byte_touches.saturating_add(other.byte_touches);
    }
}

/// Inclusive upper bound; None is the unknown/unobserved category.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CacheBucket {
    pub upper: Option<u64>,
    pub weight: CacheWeight,
}

/// Distinct content requested by one foreground assignment, before transfer.
/// Includes blobs resident under an unrelated tree or result, not just tree hits.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct InputResidency {
    pub requested_objects: u64,
    pub requested_bytes: u128,
    pub missing_objects: u64,
    pub missing_bytes: u128,
}

/// A distinct content observation population, independent of root accesses.
/// The epoch weights count each currently resident content identity once.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DemandCohort {
    pub age_seconds: Vec<CacheBucket>,
    pub in_epoch: CacheWeight,
    pub retained_in_epoch: CacheWeight,
}

#[cfg(feature = "store")]
#[derive(Debug, Clone, Copy)]
pub(crate) struct DemandObservation {
    pub hits: u64,
    pub last_used_ms: u64,
    pub generation: u64,
}

#[cfg(feature = "store")]
#[derive(Debug, Clone, Copy)]
pub(crate) struct BlobDemandObservation {
    pub input: Option<DemandObservation>,
    pub delivery: Option<DemandObservation>,
    pub birth_generation: u64,
    pub observed_ms: u64,
}

#[cfg(feature = "store")]
impl DemandCohort {
    fn record(
        &mut self,
        weight: &CacheWeight,
        observation: Option<DemandObservation>,
        retained: bool,
        generation: u64,
        observed_ms: u64,
    ) -> bool {
        let mut weight = weight.clone();
        weight.touches = u128::from(observation.map_or(0, |event| event.hits));
        weight.byte_touches = u128::from(weight.logical_bytes) * weight.touches;
        record_age_bucket(
            &mut self.age_seconds,
            observation.map(|event| observed_ms.saturating_sub(event.last_used_ms) / 1000),
            &weight,
        );
        let current = observation.is_some_and(|event| event.generation == generation);
        if current {
            self.in_epoch.add(&weight);
            if retained {
                self.retained_in_epoch.add(&weight);
            }
        }
        current
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CacheDistribution {
    /// Measured live plus pending-GC allocations from the index snapshot.
    pub resident_allocated_bytes: u64,
    pub total: CacheWeight,
    pub referenced_bytes: u128,
    pub size: Vec<CacheBucket>,
    pub age_seconds: Vec<CacheBucket>,
    pub frequency: Vec<CacheBucket>,
    pub eviction: EvictionDistribution,
    /// Local foreground admissions and successful authorized delivery opens
    /// are different evidence, not compiler read counts or transfer completions.
    pub input_demand: DemandCohort,
    pub delivery_demand: DemandCohort,
    pub demand_epoch_start_ms: u64,
    pub demand_generation: u64,
    /// Currently resident content that predates this observation generation.
    /// The pre-installation population has an implicit generation of zero.
    pub retained_at_epoch: CacheWeight,
    /// Retained content observed by either demand population in this generation.
    /// The allocation is counted only once even if both populations used it.
    pub retained_reused_in_epoch: CacheWeight,
    pub shared_objects: u64,
    pub shared_allocated_bytes: u64,
    pub owner_references: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvictionDistribution {
    pub pinned_roots: u64,
    pub zero_logical_roots: u64,
    pub unmeasured_physical_roots: u64,
    pub logical: Vec<CacheBucket>,
    pub physical: Vec<CacheBucket>,
}

impl EvictionDistribution {
    /// Record an independent-root utility diagnostic, not the grouped reclamation plan.
    pub fn record(&mut self, utility: u64, logical: u64, allocated: Option<u64>) {
        let weight = CacheWeight {
            objects: 1,
            logical_bytes: logical,
            allocated_bytes: allocated.unwrap_or(0),
            measured_objects: u64::from(allocated.is_some()),
            ..Default::default()
        };
        if logical == 0 {
            self.zero_logical_roots += 1;
        } else {
            insert(
                &mut self.logical,
                Some(log_bucket(eviction_score(utility, logical))),
                &weight,
            );
        }
        if let Some(allocated) = allocated {
            if allocated != 0 {
                insert(
                    &mut self.physical,
                    Some(log_bucket(eviction_score(utility, allocated))),
                    &weight,
                );
            }
        } else {
            self.unmeasured_physical_roots += 1;
        }
    }
}

fn eviction_score(utility: u64, potential: u64) -> u64 {
    u64::try_from(u128::from(utility) * (1 << 20) / u128::from(potential.max(1)))
        .unwrap_or(u64::MAX)
}

impl CacheDistribution {
    /// Record one distinct live cache object and its observed use.
    pub fn record(
        &mut self,
        logical: u64,
        physical: Option<(u64, u64)>,
        references: u64,
        touches: Option<u64>,
        age: Option<u64>,
    ) -> CacheWeight {
        let (stored, allocated) = physical.unwrap_or_default();
        let weight = CacheWeight {
            objects: 1,
            logical_bytes: logical,
            stored_bytes: stored,
            allocated_bytes: allocated,
            measured_objects: u64::from(physical.is_some()),
            measured_logical_bytes: if physical.is_some() { logical } else { 0 },
            touches: u128::from(touches.unwrap_or_default()),
            byte_touches: u128::from(logical) * u128::from(touches.unwrap_or_default()),
        };
        self.total.add(&weight);
        self.referenced_bytes = self
            .referenced_bytes
            .saturating_add(u128::from(logical) * u128::from(references));
        insert(&mut self.size, Some(log_bucket(logical)), &weight);
        insert(&mut self.frequency, touches.map(log_bucket), &weight);
        record_age_bucket(&mut self.age_seconds, age, &weight);
        weight
    }

    #[cfg(feature = "store")]
    pub(crate) fn record_demand(
        &mut self,
        mut weight: CacheWeight,
        references: u64,
        observation: BlobDemandObservation,
    ) {
        self.owner_references = self.owner_references.saturating_add(references);
        if references > 1 {
            self.shared_objects += 1;
            self.shared_allocated_bytes = self
                .shared_allocated_bytes
                .saturating_add(weight.allocated_bytes);
        }
        let retained = observation.birth_generation < self.demand_generation;
        let input_current = self.input_demand.record(
            &weight,
            observation.input,
            retained,
            self.demand_generation,
            observation.observed_ms,
        );
        let delivery_current = self.delivery_demand.record(
            &weight,
            observation.delivery,
            retained,
            self.demand_generation,
            observation.observed_ms,
        );
        if retained {
            // The union reports distinct bytes rather than multiplying
            // allocation by owner aliases or by demand categories.
            weight.touches = 0;
            weight.byte_touches = 0;
            self.retained_at_epoch.add(&weight);
            if input_current || delivery_current {
                self.retained_reused_in_epoch.add(&weight);
            }
        }
    }
}

const fn log_bucket(value: u64) -> u64 {
    if value == 0 {
        0
    } else {
        u64::MAX >> value.leading_zeros()
    }
}

fn insert(buckets: &mut Vec<CacheBucket>, upper: Option<u64>, weight: &CacheWeight) {
    match buckets.binary_search_by_key(&upper, |bucket| bucket.upper) {
        Ok(index) => buckets[index].weight.add(weight),
        Err(index) => buckets.insert(
            index,
            CacheBucket {
                upper,
                weight: weight.clone(),
            },
        ),
    }
}

/// Independent observation; a failure is not an empty cache.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CacheAnalyticsSample {
    pub sampled_at: u64,
    pub report: Option<CacheDistribution>,
    pub error: Option<String>,
    pub maximum_bytes: Option<u64>,
}

/// Compact fleet heartbeat projection. Full histograms stay local to the
/// scheduler analytics feed; placement never needs to copy them per job.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CacheSiteSummary {
    pub sampled_at: u64,
    pub maximum_bytes: Option<u64>,
    pub resident_allocated_bytes: Option<u64>,
    pub total: Option<CacheWeight>,
    pub referenced_bytes: u128,
    pub older_than_seven_days: u64,
    pub older_than_thirty_days: u64,
    pub older_than_ninety_days: u64,
    pub unknown_age_bytes: u64,
}

impl CacheAnalyticsSample {
    #[must_use = "the summary reports fleet cache usage"]
    pub fn site_summary(self) -> CacheSiteSummary {
        let mut summary = CacheSiteSummary {
            sampled_at: self.sampled_at,
            maximum_bytes: self.maximum_bytes,
            resident_allocated_bytes: None,
            total: None,
            referenced_bytes: 0,
            older_than_seven_days: 0,
            older_than_thirty_days: 0,
            older_than_ninety_days: 0,
            unknown_age_bytes: 0,
        };
        if let Some(report) = self.report {
            for bucket in report.age_seconds {
                let bytes = bucket.weight.allocated_bytes;
                if let Some(upper) = bucket.upper {
                    if upper > 604_800 {
                        summary.older_than_seven_days =
                            summary.older_than_seven_days.saturating_add(bytes);
                    }
                    if upper > 2_592_000 {
                        summary.older_than_thirty_days =
                            summary.older_than_thirty_days.saturating_add(bytes);
                    }
                    if upper > 7_776_000 {
                        summary.older_than_ninety_days =
                            summary.older_than_ninety_days.saturating_add(bytes);
                    }
                } else {
                    summary.unknown_age_bytes = summary.unknown_age_bytes.saturating_add(bytes);
                }
            }
            summary.resident_allocated_bytes = Some(report.resident_allocated_bytes);
            summary.total = Some(report.total);
            summary.referenced_bytes = report.referenced_bytes;
        }
        summary
    }
}

pub const AGE_UPPER_BOUNDS: [u64; 7] = [
    3600,
    86_400,
    604_800,
    2_592_000,
    7_776_000,
    31_536_000,
    u64::MAX,
];

pub fn record_age_bucket(buckets: &mut Vec<CacheBucket>, age: Option<u64>, weight: &CacheWeight) {
    let upper = age.map(|age| {
        AGE_UPPER_BOUNDS
            .into_iter()
            .find(|&bound| age <= bound)
            .unwrap_or(u64::MAX)
    });
    insert(buckets, upper, weight);
}

/// Counts completed admission decisions, not compiler completions.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdmissionStats {
    pub hits: u64,
    pub misses: u64,
    pub refreshes: u64,
    pub in_flight: u64,
    pub missing_inputs: u64,
    pub busy: u64,
    pub errors: u64,
}

impl AdmissionStats {
    #[must_use = "Counter deltas are unavailable if any counter regressed."]
    pub fn since(self, baseline: Self) -> Option<Self> {
        Some(Self {
            hits: self.hits.checked_sub(baseline.hits)?,
            misses: self.misses.checked_sub(baseline.misses)?,
            refreshes: self.refreshes.checked_sub(baseline.refreshes)?,
            in_flight: self.in_flight.checked_sub(baseline.in_flight)?,
            missing_inputs: self.missing_inputs.checked_sub(baseline.missing_inputs)?,
            busy: self.busy.checked_sub(baseline.busy)?,
            errors: self.errors.checked_sub(baseline.errors)?,
        })
    }
}

/// Registered ticket population. Busy tickets remain counted and their phase
/// is explicitly unknown, rather than being attributed to a guessed phase.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TicketStatus {
    pub registered: usize,
    pub action: usize,
    pub tree: usize,
    pub admitting: usize,
    pub pending: usize,
    pub publishing: usize,
    pub ready: usize,
    pub failed: usize,
    pub expired: usize,
    pub busy: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManifestStatus {
    pub entries: usize,
    pub bytes: usize,
}

/// Best-effort observations of the scheduler's existing service resources.
/// An unavailable sub-observation means its lock was contended at sample time.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionStatus {
    pub max_sessions: usize,
    pub admission_in_use: usize,
    pub action_in_use: usize,
    pub required_delivery_in_use: usize,
    pub advisory_delivery_in_use: usize,
    pub manifest_budget_bytes: usize,
    pub tickets: Option<TicketStatus>,
    pub manifests: Option<ManifestStatus>,
}

/// Scheduler metadata allocation is separate from worker CAS residency.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResultCatalogStats {
    pub entries: u64,
    pub metadata_bytes: u64,
    pub allocated_bytes: u64,
    pub metadata_limit: u64,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cold_bytes_and_unknown_usage_are_distinct() {
        let mut report = CacheDistribution::default();
        report.record(10, Some((10, 4)), 1, Some(3), Some(86_400));
        report.record(20, Some((20, 8)), 1, Some(1), Some(604_801));
        report.record(30, Some((30, 12)), 1, Some(0), Some(7_776_001));
        report.record(40, Some((40, 16)), 1, None, None);
        assert_eq!(report.frequency[0].upper, None);
        assert_eq!(report.frequency[0].weight.logical_bytes, 40);
        let sample = CacheAnalyticsSample {
            sampled_at: 42,
            report: Some(report),
            error: None,
            maximum_bytes: Some(1000),
        };
        let bytes = sccache_binary_codec::encoding().encode(&sample).unwrap();
        let restored: CacheAnalyticsSample =
            sccache_binary_codec::encoding().decode(&bytes).unwrap();
        assert_eq!(restored, sample);
        let summary = restored.site_summary();
        assert_eq!(summary.older_than_seven_days, 20);
        assert_eq!(summary.older_than_thirty_days, 12);
        assert_eq!(summary.older_than_ninety_days, 12);
        assert_eq!(summary.unknown_age_bytes, 16);
    }

    #[test]
    fn histogram_weights_are_additive_and_unknown_is_distinct() {
        let mut report = CacheDistribution::default();
        report.record(10, Some((5, 8)), 3, Some(4), Some(100));
        report.record(40, None, 1, Some(0), None);
        assert_eq!(report.total.logical_bytes, 50);
        assert_eq!(report.total.measured_objects, 1);
        assert_eq!(report.referenced_bytes, 70);
        assert_eq!(report.total.byte_touches, 40);
        assert_eq!(report.age_seconds[0].upper, None);
        assert_eq!(report.frequency[0].upper, Some(0));
        for buckets in [&report.age_seconds, &report.size, &report.frequency] {
            let mut total = CacheWeight::default();
            for bucket in buckets {
                total.add(&bucket.weight);
            }
            assert_eq!(total, report.total);
        }
    }
}
