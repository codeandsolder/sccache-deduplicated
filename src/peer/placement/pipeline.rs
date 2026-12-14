//! Forecast a worker's bounded pipeline using relative stage times and the
//! exact input identities already reserved by the scheduler.

use sccache::{
    build_runtime::{
        ContentId, PackageCatalog, PackageDeliveryLimits, PackageTransferCost, wire::NativeJobPhase,
    },
    dist::{JobId, NativeInputBlobs, NativeJobProgress, NativePlacement},
};
use std::{
    cmp::Reverse,
    collections::{BinaryHeap, HashMap, HashSet},
    time::{Duration, Instant},
};

use super::{
    ActionCost, AssignedNative, RecentResidency,
    delivery::{Delivery, DeliveryRates, DirectInputs, InputTraffic},
    duration,
};

pub(super) type Assignments = HashMap<JobId, AssignedNative>;

// A reservation absent from the latest heartbeat remains live until a
// terminal observation or explicit retirement. Every demand calculation
// uses the same assignment snapshot and lifecycle boundary.
fn active_assignments<'a>(
    assigned: &'a Assignments,
    placement: &'a NativePlacement,
) -> impl Iterator<Item = (&'a AssignedNative, Option<&'a NativeJobProgress>)> {
    assigned.iter().filter_map(|(id, job)| {
        let progress = placement.queue.jobs.get(id);
        progress
            .is_none_or(|progress| progress.phase != NativeJobPhase::Terminal)
            .then_some((job, progress))
    })
}

pub(super) fn queued_input_trees<'a>(
    assigned: &'a Assignments,
    placement: &'a NativePlacement,
) -> impl Iterator<Item = &'a NativeInputBlobs> {
    sccache::dist::NativeInputClosure::distinct_trees(
        active_assignments(assigned, placement).map(|(job, _)| &job.inputs),
    )
}

/// Complete active leases are exact residency evidence. Retain the immutable
/// tree maps instead of rebuilding a large SDK digest set for each forecast.
/// Small changing maps share a compact lookup index.
struct ConfirmedInputs<'a> {
    trees: HashSet<*const NativeInputBlobs>,
    small: HashMap<ContentId, u64>,
    large: Vec<&'a NativeInputBlobs>,
}

impl ConfirmedInputs<'_> {
    fn contains(&self, id: ContentId, size: u64) -> bool {
        self.small.get(&id) == Some(&size)
            || self.large.iter().any(|tree| tree.get(&id) == Some(&size))
    }

    fn contains_tree(&self, tree: &NativeInputBlobs) -> bool {
        self.trees.contains(&std::ptr::from_ref(tree))
    }
}

fn confirmed_inputs<'a>(
    assigned: &'a Assignments,
    placement: &'a NativePlacement,
) -> ConfirmedInputs<'a> {
    let closures = active_assignments(assigned, placement)
        .filter(|(_, progress)| progress.is_some_and(|job| job.remaining_input_blobs == 0))
        .map(|(job, _)| &job.inputs);
    let mut result = ConfirmedInputs {
        trees: HashSet::new(),
        small: HashMap::new(),
        large: Vec::new(),
    };
    for tree in sccache::dist::NativeInputClosure::distinct_trees(closures) {
        result.trees.insert(std::ptr::from_ref(tree));
        if tree.len() >= super::retained::SHARED_TREE_MIN_BLOBS {
            result.large.push(tree);
        } else {
            result
                .small
                .extend(tree.iter().map(|(&id, &size)| (id, size)));
        }
    }
    result
}

pub(super) struct WorkerResidency<'a> {
    placement: &'a NativePlacement,
    confirmed: ConfirmedInputs<'a>,
    recent: &'a RecentResidency,
    now: Instant,
}

impl<'a> WorkerResidency<'a> {
    pub(super) fn new(
        assigned: &'a Assignments,
        placement: &'a NativePlacement,
        recent: &'a RecentResidency,
    ) -> Self {
        Self {
            placement,
            confirmed: confirmed_inputs(assigned, placement),
            recent,
            now: Instant::now(),
        }
    }

    pub(super) fn contains(&self, id: ContentId, size: u64) -> bool {
        self.placement
            .residency
            .as_ref()
            .is_some_and(|filter| filter.may_contain(id))
            || self.recent.contains(id, size, self.now)
            || self.confirmed.contains(id, size)
    }

    pub(super) fn contains_tree(&self, tree: &NativeInputBlobs) -> bool {
        self.confirmed.contains_tree(tree) || self.recent.contains_tree(tree, self.now)
    }

    pub(super) fn extend_missing<'tree>(
        &self,
        trees: impl Iterator<Item = &'tree NativeInputBlobs>,
        missing: &mut NativeInputBlobs,
    ) {
        let mut seen = HashSet::new();
        for tree in trees {
            if self.contains_tree(tree) || !seen.insert(std::ptr::from_ref(tree)) {
                continue;
            }
            missing.extend(
                tree.iter()
                    .filter_map(|(&id, &size)| (!self.contains(id, size)).then_some((id, size))),
            );
        }
    }

    fn missing(&self, requested: &sccache::dist::NativeInputClosure) -> NativeInputBlobs {
        let mut missing = NativeInputBlobs::new();
        self.extend_missing(requested.trees().iter().map(AsRef::as_ref), &mut missing);
        missing
    }
}

/// A cold request competes with the live queued content union. A wholly
/// resident request requires no transfer and does not inherit that backlog.
pub(super) fn missing_input_bytes(
    assigned: &Assignments,
    placement: &NativePlacement,
    recent: &RecentResidency,
    requested: &sccache::dist::NativeInputClosure,
) -> u128 {
    let residency = WorkerResidency::new(assigned, placement, recent);
    let mut missing = residency.missing(requested);
    if !missing.is_empty() {
        residency.extend_missing(queued_input_trees(assigned, placement), &mut missing);
    }
    missing.values().map(|&size| u128::from(size)).sum()
}

/// Marginal demand excludes content already requested by another live job,
/// even if that content has not arrived yet.
pub(super) fn additional_inputs(
    assigned: &Assignments,
    placement: &NativePlacement,
    recent: &RecentResidency,
    requested: &sccache::dist::NativeInputClosure,
) -> NativeInputBlobs {
    let residency = WorkerResidency::new(assigned, placement, recent);
    let mut missing = residency.missing(requested);
    if !missing.is_empty() {
        for tree in queued_input_trees(assigned, placement) {
            if missing.len() < tree.len() {
                missing.retain(|id, _| !tree.contains_key(id));
            } else {
                for id in tree.keys() {
                    missing.remove(id);
                }
            }
            if missing.is_empty() {
                break;
            }
        }
    }
    missing
}

struct Slots(BinaryHeap<Reverse<Duration>>);

impl Slots {
    fn new(width: u32, jobs: usize) -> Self {
        let width = usize::try_from(width)
            .unwrap_or(usize::MAX)
            .min(jobs.max(1))
            .max(1);
        Self(std::iter::repeat_n(Reverse(Duration::ZERO), width).collect())
    }

    fn available(&self) -> Duration {
        self.0.peek().map_or(Duration::ZERO, |slot| slot.0)
    }

    fn reserve(&mut self, ready: Duration, service: Duration) -> Duration {
        let finish = self.available().max(ready).saturating_add(service);
        if let Some(mut slot) = self.0.peek_mut() {
            *slot = Reverse(finish);
        }
        finish
    }
}

struct StagingTimeline<'a> {
    slots: Slots,
    // Unique logical bytes consume one aggregate worker delivery resource.
    // Request setup can overlap with the next independent byte transfer.
    wire_free: Duration,
    local_free: Duration,
    rates: DeliveryRates,
    direct: Option<&'a DirectInputs>,
    cost: PackageTransferCost,
    limits: Option<PackageDeliveryLimits>,
    traffic: InputTraffic,
    residency: WorkerResidency<'a>,
    future: HashMap<ContentId, Duration>,
    // A tree's entire missing-content set has a stable availability time
    // within this forecast. Later consumers need only that time, not another
    // walk of the (usually shared SDK) blob map.
    ready_trees: HashMap<*const NativeInputBlobs, Duration>,
}

struct StageDemand {
    dependency: Duration,
    new: NativeInputBlobs,
    trees: Vec<(*const NativeInputBlobs, Option<Duration>)>,
}

impl<'a> StagingTimeline<'a> {
    fn demand(&self, inputs: impl Iterator<Item = &'a NativeInputBlobs>) -> StageDemand {
        let mut demand = StageDemand {
            dependency: self.slots.available(),
            new: NativeInputBlobs::new(),
            trees: Vec::new(),
        };
        for tree in inputs {
            if self.residency.contains_tree(tree) {
                continue;
            }
            // The maps live for the complete forecast, and are immutable.
            let key = std::ptr::from_ref(tree);
            if let Some(&ready) = self.ready_trees.get(&key) {
                demand.dependency = demand.dependency.max(ready);
                continue;
            }
            let mut dependency = Duration::ZERO;
            let mut needs_transfer = false;
            for (&id, &size) in tree {
                if self.residency.contains(id, size) {
                    continue;
                }
                if let Some(&ready) = self.future.get(&id) {
                    dependency = dependency.max(ready);
                } else {
                    demand.new.entry(id).or_insert(size);
                    needs_transfer = true;
                }
            }
            demand.dependency = demand.dependency.max(dependency);
            demand
                .trees
                .push((key, (!needs_transfer).then_some(dependency)));
        }
        demand
    }

    fn stage(
        &mut self,
        inputs: Option<impl Iterator<Item = &'a NativeInputBlobs>>,
        progress: Option<&NativeJobProgress>,
        age: u64,
        catalog: Option<&PackageCatalog>,
        overhead: Duration,
        local_write_rate: Option<u64>,
    ) -> Duration {
        let mut rates = self.rates;
        rates.local = local_write_rate;
        if let Some(rate) = local_write_rate {
            rates.raw = rate;
        }
        let start = self.slots.available();
        let declared = inputs.is_some();
        let StageDemand {
            dependency,
            new,
            trees,
        } = self.demand(inputs.into_iter().flatten());
        let exact_bytes = new.values().map(|&size| u128::from(size)).sum::<u128>();
        let exact_requests = u64::try_from(new.len()).unwrap_or(u64::MAX);
        let mut bytes = exact_bytes;
        let mut requests = exact_requests;
        if let Some(progress) = progress {
            // The last verified remainder can still include blobs supplied by
            // another reservation since it was measured. Never add a second
            // transfer for content already confirmed or forecast on this worker.
            if declared {
                bytes = bytes.min(u128::from(progress.remaining_input_bytes));
                requests = requests.min(progress.remaining_input_blobs);
            } else {
                // A cancelled/orphaned local job may still be draining.
                bytes = u128::from(progress.remaining_input_bytes);
                requests = progress.remaining_input_blobs;
            }
        }
        let delivery = if bytes == exact_bytes && requests == exact_requests {
            Delivery::plan(
                new.clone(),
                catalog,
                self.limits,
                self.cost,
                rates,
                self.direct,
            )
        } else {
            // Progress counts cannot identify which digests remain. Do not
            // invent a smaller package cover for this partial closure.
            Delivery::raw(bytes, requests, self.cost, rates)
        };
        self.traffic.extend(delivery.traffic);
        let wire_done = if delivery.traffic.wire_bytes == 0
            && delivery.traffic.direct_bytes == 0
            && delivery.traffic.archive_bytes == 0
        {
            start
        } else {
            self.wire_free = self
                .wire_free
                .max(start)
                .saturating_add(duration(
                    delivery.traffic.wire_time.as_secs_f64() * self.rates.contention,
                ))
                .saturating_add(delivery.traffic.direct_time);
            self.wire_free
        };
        let local_done = if delivery.traffic.local_bytes == 0 {
            start
        } else {
            self.local_free = self
                .local_free
                .max(start)
                .saturating_add(delivery.traffic.local_time);
            self.local_free
        };
        let setup = if bytes == 0
            && progress.is_some_and(|progress| progress.phase == NativeJobPhase::Staging)
        {
            remaining(overhead, age)
        } else {
            overhead
        };
        let ready = dependency
            .max(
                wire_done
                    .max(local_done)
                    .saturating_add(delivery.processing),
            )
            .saturating_add(setup);
        for id in new.into_keys() {
            self.future.insert(id, ready);
        }
        for (tree, previous) in trees {
            self.ready_trees.insert(tree, previous.unwrap_or(ready));
        }
        self.slots.reserve(ready, Duration::ZERO)
    }
}

#[derive(Clone, Copy)]
struct Pending<'a> {
    id: JobId,
    inputs: Option<&'a AssignedNative>,
    progress: Option<&'a NativeJobProgress>,
    age: u64,
}

impl Pending<'_> {
    fn phase(self) -> NativeJobPhase {
        self.progress
            .map_or(NativeJobPhase::Assigned, |job| job.phase)
    }

    fn priority(self) -> (u8, Reverse<u64>, JobId) {
        let phase = match self.phase() {
            NativeJobPhase::Staging => 0,
            NativeJobPhase::Queued => 1,
            _ => 2,
        };
        (phase, Reverse(self.age), self.id)
    }
}

fn remaining(service: Duration, age: u64) -> Duration {
    // A job that outlived the average is not already finished. Keep a
    // residual service estimate until the worker reports a phase change.
    service
        .saturating_sub(Duration::from_nanos(age))
        .max(service / 4)
}

struct Pipeline {
    compiler: Slots,
    publication: Slots,
    execution: Duration,
    output: Duration,
    scaling: f64,
    ready: Vec<(QueueArrival, Duration, Duration)>,
    publish: Vec<(QueueArrival, Duration)>,
}

/// FIFO order within a phase is determined by arrival, not assignment ID.
/// Already waiting jobs arrived before the forecast origin; retain their
/// relative phase ages even though all are eligible at time zero.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct QueueArrival {
    ready_at: Duration,
    candidate: bool,
    age: Reverse<u64>,
    id: JobId,
}

impl QueueArrival {
    const fn observed(job: Pending<'_>) -> Self {
        Self {
            ready_at: Duration::ZERO,
            candidate: false,
            age: Reverse(job.age),
            id: job.id,
        }
    }

    const fn forecast(ready_at: Duration, candidate: bool, id: JobId) -> Self {
        Self {
            ready_at,
            candidate,
            age: Reverse(0),
            id,
        }
    }
}

impl Pipeline {
    fn new(capacity: f64, placement: &NativePlacement, jobs: usize) -> Self {
        let effective = capacity
            .max(1.0)
            .min(f64::from(placement.queue.compiler_slots));
        let width = (1..=placement.queue.compiler_slots)
            .find(|&width| f64::from(width) >= effective)
            .unwrap_or(1);
        let execution = duration(
            Duration::from_nanos(placement.timing.execution_estimate()).as_secs_f64()
                * f64::from(width)
                / effective,
        );
        Self {
            compiler: Slots::new(width, jobs),
            publication: Slots::new(placement.queue.publication_slots, jobs),
            execution,
            output: Duration::from_nanos(placement.timing.publication_estimate()),
            scaling: f64::from(width) / effective,
            ready: Vec::new(),
            publish: Vec::new(),
        }
    }

    fn service(&self, cost: Option<ActionCost>) -> (Duration, Duration) {
        cost.map_or((self.execution, self.output), |cost| {
            (
                duration(
                    Duration::from_nanos(cost.execution_nanoseconds).as_secs_f64() * self.scaling,
                ),
                cost.phase.publication_slot(),
            )
        })
    }

    fn observe(&mut self, job: Pending<'_>) {
        let (execution, output) = self.service(job.inputs.and_then(|job| job.cost));
        match job.phase() {
            NativeJobPhase::Publishing => {
                self.publication
                    .reserve(Duration::ZERO, remaining(output, job.age));
            }
            NativeJobPhase::AwaitingPublication => {
                self.publish.push((QueueArrival::observed(job), output));
            }
            NativeJobPhase::Executing => {
                let done = self
                    .compiler
                    .reserve(Duration::ZERO, remaining(execution, job.age));
                self.publish
                    .push((QueueArrival::forecast(done, false, job.id), output));
            }
            NativeJobPhase::Ready => {
                self.ready
                    .push((QueueArrival::observed(job), execution, output));
            }
            NativeJobPhase::Assigned
            | NativeJobPhase::Queued
            | NativeJobPhase::Staging
            | NativeJobPhase::Terminal => (),
        }
    }

    fn finish(
        mut self,
        candidate_ready: Duration,
        execution: Duration,
        output: Duration,
    ) -> Duration {
        self.ready.push((
            QueueArrival::forecast(candidate_ready, true, JobId(0)),
            execution,
            output,
        ));
        self.ready.sort_unstable();
        for (arrival, execution, output) in self.ready {
            let done = self.compiler.reserve(arrival.ready_at, execution);
            self.publish.push((
                QueueArrival::forecast(done, arrival.candidate, arrival.id),
                output,
            ));
        }
        self.publish.sort_unstable();
        for (arrival, output) in self.publish {
            if arrival.candidate {
                return self.publication.available().max(arrival.ready_at);
            }
            self.publication.reserve(arrival.ready_at, output);
        }
        candidate_ready.saturating_add(execution)
    }
}

/// Predict when the new action can start publishing, not merely when a
/// nominal count of outstanding jobs would clear a compiler semaphore.
pub(super) struct PipelineForecast {
    pub inputs_ready_at: f64,
    pub ready_at: f64,
    pub traffic: InputTraffic,
}

fn pending_jobs<'a>(
    assigned: &'a Assignments,
    placement: &'a NativePlacement,
    observed: Option<(&super::super::ServerDetails, std::time::Instant)>,
) -> Vec<Pending<'a>> {
    let mut pending: Vec<_> = placement
        .queue
        .jobs
        .iter()
        .map(|(&id, progress)| Pending {
            id,
            inputs: assigned.get(&id),
            progress: Some(progress),
            age: observed.map_or(progress.phase_nanoseconds, |(worker, now)| {
                worker.phase_age(id, progress, now)
            }),
        })
        .collect();
    pending.extend(
        assigned
            .iter()
            .filter(|(id, _)| !placement.queue.jobs.contains_key(id))
            .map(|(&id, inputs)| Pending {
                id,
                inputs: Some(inputs),
                progress: None,
                age: 0,
            }),
    );
    pending
}

pub(super) fn publication_forecast(
    forecast: super::WorkerForecast<'_>,
    requested: &sccache::dist::NativeInputClosure,
    catalog: Option<&PackageCatalog>,
    rates: DeliveryRates,
    direct: Option<&DirectInputs>,
) -> PipelineForecast {
    let super::WorkerForecast {
        capacity,
        assigned,
        placement,
        recent,
        cost,
        observed,
    } = forecast;
    let mut pending = pending_jobs(assigned, placement, observed);
    let native_running = pending
        .iter()
        .filter(|job| job.phase() == NativeJobPhase::Executing)
        .count();
    let other_running = (placement.queue.compiler_active as usize).saturating_sub(native_running);
    // The slot heap must also accommodate occupancy visible only in the
    // aggregate heartbeat. Otherwise a sparse per-job snapshot artificially
    // serializes running work even when the worker has spare compiler slots.
    let jobs = pending
        .len()
        .saturating_add(other_running)
        .saturating_add(1);
    let mut pipeline = Pipeline::new(capacity, placement, jobs);
    let mut staging = Vec::new();
    pending.sort_unstable_by_key(|job| job.id);
    for job in pending {
        match job.phase() {
            NativeJobPhase::Assigned | NativeJobPhase::Queued | NativeJobPhase::Staging => {
                staging.push(job);
            }
            _ => pipeline.observe(job),
        }
    }
    // A non-atomic heartbeat may report occupied compiler slots before the
    // corresponding per-job phase is visible. Account for that excess once.
    for _ in 0..other_running {
        pipeline
            .compiler
            .reserve(Duration::ZERO, pipeline.execution);
    }
    staging.sort_unstable_by_key(|job| job.priority());
    let mut timeline = StagingTimeline {
        slots: Slots::new(placement.queue.staging_slots, jobs),
        wire_free: Duration::ZERO,
        local_free: Duration::ZERO,
        rates,
        direct,
        cost: placement.timing.transfer,
        limits: placement.package_limits,
        traffic: InputTraffic::default(),
        residency: WorkerResidency::new(assigned, placement, recent),
        future: HashMap::new(),
        ready_trees: HashMap::new(),
    };
    for job in staging {
        let ready = timeline.stage(
            job.inputs
                .map(|job| sccache::dist::NativeInputClosure::distinct_trees([&job.inputs])),
            job.progress,
            job.age,
            job.inputs.and_then(|job| job.packages.as_deref()),
            job.inputs
                .and_then(|job| job.cost)
                .unwrap_or(cost)
                .phase
                .staging(),
            job.inputs.and_then(|job| job.local_write_rate),
        );
        let (execution, output) = pipeline.service(job.inputs.and_then(|job| job.cost));
        pipeline.ready.push((
            QueueArrival::forecast(ready, false, job.id),
            execution,
            output,
        ));
    }
    let ready = timeline.stage(
        Some(sccache::dist::NativeInputClosure::distinct_trees([
            requested,
        ])),
        None,
        0,
        catalog,
        cost.phase.staging(),
        rates.local,
    );
    let (execution, output) = pipeline.service(Some(cost));
    PipelineForecast {
        inputs_ready_at: ready.as_secs_f64(),
        ready_at: pipeline.finish(ready, execution, output).as_secs_f64(),
        traffic: timeline.traffic,
    }
}

#[cfg(test)]
mod tests;
