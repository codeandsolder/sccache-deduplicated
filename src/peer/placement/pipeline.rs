//! Forecast a worker's bounded pipeline using relative stage times and the
//! exact input identities already reserved by the scheduler.

use sccache::{
    build_runtime::{ContentId, PackageCatalog, wire::NativeJobPhase},
    dist::{JobId, NativeInputBlobs, NativeJobProgress, NativePlacement},
};
use std::{
    cmp::Reverse,
    collections::{BinaryHeap, HashMap, HashSet},
    sync::Arc,
    time::{Duration, Instant},
};

use super::{
    ActionCost, AssignedNative, RecentResidency,
    delivery::{Delivery, DeliveryRates, DirectInputs, InputTraffic},
    duration,
};

pub(super) type Assignments = sccache::dist::JobMap<AssignedNative>;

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
#[derive(Default)]
pub(in crate::peer) struct ConfirmedInputs {
    trees: HashSet<usize>,
    small: HashMap<ContentId, u64>,
    large: Vec<Arc<NativeInputBlobs>>,
}

impl ConfirmedInputs {
    fn contains(&self, id: ContentId, size: u64) -> bool {
        self.small.get(&id) == Some(&size)
            || self.large.iter().any(|tree| tree.get(&id) == Some(&size))
    }

    fn contains_tree(&self, tree: &NativeInputBlobs) -> bool {
        self.trees.contains(&(std::ptr::from_ref(tree) as usize))
    }
}

fn confirmed_inputs(assigned: &Assignments, placement: &NativePlacement) -> ConfirmedInputs {
    let mut result = ConfirmedInputs::default();
    for (job, _) in active_assignments(assigned, placement)
        .filter(|(_, progress)| progress.is_some_and(|job| job.remaining_input_blobs == 0))
    {
        for tree in job.inputs.trees() {
            if !result.trees.insert(Arc::as_ptr(tree) as usize) {
                continue;
            }
            if tree.len() >= super::retained::SHARED_TREE_MIN_BLOBS {
                result.large.push(Arc::clone(tree));
            } else {
                result
                    .small
                    .extend(tree.iter().map(|(&id, &size)| (id, size)));
            }
        }
    }
    result
}

pub(super) struct WorkerResidency<'a> {
    placement: &'a NativePlacement,
    confirmed: Arc<ConfirmedInputs>,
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
            confirmed: Arc::new(confirmed_inputs(assigned, placement)),
            recent,
            now: Instant::now(),
        }
    }

    pub(super) fn for_worker(worker: &'a super::super::ServerDetails) -> Self {
        let now = Instant::now();
        let placement = &worker.capabilities.native_placement;
        let confirmed = Arc::clone(
            worker
                .confirmed_inputs
                .get_or_init(|| Arc::new(confirmed_inputs(&worker.jobs_assigned, placement))),
        );
        Self {
            placement,
            confirmed,
            recent: &worker.recent_residency,
            now,
        }
    }

    fn for_forecast(forecast: super::WorkerForecast<'a>) -> Self {
        if let Some((worker, now)) = forecast.observed {
            let mut residency = Self::for_worker(worker);
            residency.now = now;
            residency
        } else {
            Self::new(forecast.assigned, forecast.placement, forecast.recent)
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
#[cfg(test)]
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

#[derive(Default)]
struct StageDemand {
    dependencies: Vec<usize>,
    new: NativeInputBlobs,
    bytes: u128,
}

type TreeDependencies = (usize, Arc<[usize]>);

#[derive(Default)]
struct InputGraph {
    blobs: HashMap<ContentId, usize>,
    trees: HashMap<usize, Arc<[usize]>>,
}

impl InputGraph {
    fn demand(
        &self,
        residency: &WorkerResidency<'_>,
        inputs: impl Iterator<Item = Arc<NativeInputBlobs>>,
        index: usize,
    ) -> (StageDemand, Vec<TreeDependencies>) {
        let mut demand = StageDemand::default();
        let mut trees = Vec::new();
        for tree in inputs {
            if residency.contains_tree(&tree) {
                continue;
            }
            let key = Arc::as_ptr(&tree) as usize;
            if let Some(dependencies) = self.trees.get(&key) {
                demand.dependencies.extend_from_slice(dependencies);
                continue;
            }
            let mut dependencies = Vec::new();
            let mut new = false;
            for (&id, &size) in tree.iter() {
                if residency.contains(id, size) {
                    continue;
                }
                if let Some(&owner) = self.blobs.get(&id) {
                    dependencies.push(owner);
                } else {
                    demand.new.entry(id).or_insert(size);
                    new = true;
                }
            }
            dependencies.sort_unstable();
            dependencies.dedup();
            demand.dependencies.extend_from_slice(&dependencies);
            if new {
                dependencies = vec![index];
            }
            trees.push((key, Arc::from(dependencies)));
        }
        demand.dependencies.sort_unstable();
        demand.dependencies.dedup();
        demand.bytes = demand.new.values().map(|&size| u128::from(size)).sum();
        (demand, trees)
    }

    fn append(
        &mut self,
        residency: &WorkerResidency<'_>,
        inputs: impl Iterator<Item = Arc<NativeInputBlobs>>,
        index: usize,
    ) -> StageDemand {
        let (demand, trees) = self.demand(residency, inputs, index);
        self.blobs.extend(demand.new.keys().map(|&id| (id, index)));
        self.trees.extend(trees);
        demand
    }
}

// A revision's exact input dependency graph is reusable across action classes,
// candidate requests, transfer rates and contention passes. Time-dependent
// residency evidence bounds its validity, while phase ages are evaluated live.
pub(in crate::peer) struct WorkerGraph {
    pending: Vec<JobId>,
    staging: Vec<(JobId, StageDemand)>,
    inputs: InputGraph,
    expires: Option<Instant>,
    captured: Instant,
    missing_bytes: u128,
}

impl WorkerGraph {
    fn build(forecast: super::WorkerForecast<'_>) -> Self {
        let residency = WorkerResidency::for_forecast(forecast);
        let mut pending = pending_jobs(forecast.assigned, forecast.placement, forecast.observed);
        pending.sort_unstable_by_key(|job| job.id);
        let mut staging = pending
            .iter()
            .copied()
            .filter(|job| job.staging())
            .collect::<Vec<_>>();
        staging.sort_unstable_by_key(|job| job.priority());
        let mut inputs = InputGraph::default();
        let staging: Vec<_> = staging
            .into_iter()
            .enumerate()
            .map(|(index, job)| {
                let trees = job
                    .inputs
                    .into_iter()
                    .flat_map(|job| job.inputs.trees())
                    .cloned();
                (job.id, inputs.append(&residency, trees, index))
            })
            .collect();
        let missing_bytes = staging.iter().map(|(_, demand)| demand.bytes).sum();
        Self {
            missing_bytes,
            pending: pending
                .into_iter()
                .filter(|job| !job.staging())
                .map(|job| job.id)
                .collect(),
            staging,
            inputs,
            expires: forecast.recent.next_expiry(residency.now),
            captured: residency.now,
        }
    }

    fn for_forecast(forecast: super::WorkerForecast<'_>) -> Arc<Self> {
        if let Some((worker, now)) = forecast.observed {
            let mut cache = worker
                .forecast_graph
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(graph) = cache.as_ref().filter(|graph| {
                now >= graph.captured && graph.expires.is_none_or(|expires| now < expires)
            }) {
                return Arc::clone(graph);
            }
            let graph = Arc::new(Self::build(forecast));
            *cache = Some(Arc::clone(&graph));
            drop(cache);
            graph
        } else {
            Arc::new(Self::build(forecast))
        }
    }
}

#[derive(Clone, Copy)]
struct StageService {
    delivery: Delivery,
    no_bytes: bool,
}

impl StageService {
    fn plan(
        demand: &StageDemand,
        progress: Option<&NativeJobProgress>,
        declared: bool,
        catalog: Option<&PackageCatalog>,
        placement: &NativePlacement,
        mut rates: DeliveryRates,
        direct: Option<&DirectInputs>,
    ) -> Self {
        if let Some(rate) = rates.local {
            rates.raw = rate;
        }
        let exact_bytes = demand.bytes;
        let exact_requests = u64::try_from(demand.new.len()).unwrap_or(u64::MAX);
        let (bytes, requests) = progress.map_or((exact_bytes, exact_requests), |progress| {
            let bytes = u128::from(progress.remaining_input_bytes);
            let requests = progress.remaining_input_blobs;
            if declared {
                (bytes.min(exact_bytes), requests.min(exact_requests))
            } else {
                (bytes, requests)
            }
        });
        let cost = placement.timing.transfer;
        let delivery = if bytes == exact_bytes && requests == exact_requests {
            if let Some((catalog, limits)) = catalog
                .zip(placement.package_limits)
                .filter(|(catalog, limits)| !catalog.is_empty() && limits.valid())
            {
                Delivery::with_packages(demand.new.clone(), catalog, limits, cost, rates, direct)
            } else {
                Delivery::raw_with_peers(&demand.new, bytes, cost, rates, direct)
            }
        } else {
            Delivery::raw(bytes, requests, cost, rates)
        };
        Self {
            delivery,
            no_bytes: bytes == 0,
        }
    }
}

struct StagingTimeline {
    slots: Slots,
    wire_free: Duration,
    local_free: Duration,
    contention: f64,
    ready: Vec<Duration>,
}

impl StagingTimeline {
    fn stage(
        &mut self,
        demand: &StageDemand,
        service: StageService,
        progress: Option<&NativeJobProgress>,
        age: u64,
        overhead: Duration,
    ) -> Duration {
        let start = self.slots.available();
        let dependency = demand
            .dependencies
            .iter()
            .filter_map(|&index| self.ready.get(index))
            .copied()
            .fold(start, Duration::max);
        let delivery = service.delivery;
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
                    delivery.traffic.wire_time.as_secs_f64() * self.contention,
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
        let setup = if service.no_bytes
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
        self.ready.push(ready);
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

impl<'a> Pending<'a> {
    fn phase(self) -> NativeJobPhase {
        self.progress
            .map_or(NativeJobPhase::Assigned, |job| job.phase)
    }

    fn staging(self) -> bool {
        matches!(
            self.phase(),
            NativeJobPhase::Assigned | NativeJobPhase::Queued | NativeJobPhase::Staging
        )
    }

    fn from_forecast(id: JobId, forecast: super::WorkerForecast<'a>) -> Self {
        let progress = forecast.placement.queue.jobs.get(&id);
        let age = progress.map_or(0, |progress| {
            forecast
                .observed
                .map_or(progress.phase_nanoseconds, |(worker, now)| {
                    worker.phase_age(id, progress, now)
                })
        });
        Self {
            id,
            inputs: forecast.assigned.get(&id),
            progress,
            age,
        }
    }

    fn priority(self) -> (u8, bool, Reverse<u64>, JobId) {
        let phase = match self.phase() {
            NativeJobPhase::Staging => 0,
            NativeJobPhase::Queued => 1,
            _ => 2,
        };
        (phase, self.progress.is_none(), Reverse(self.age), self.id)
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

pub(super) struct PreparedPipeline<'a> {
    forecast: super::WorkerForecast<'a>,
    graph: Arc<WorkerGraph>,
    existing: Arc<[StageService]>,
    candidate: StageDemand,
    service: StageService,
    pub traffic: InputTraffic,
}

pub(super) struct ExistingServices {
    graph: Arc<WorkerGraph>,
    services: Arc<[StageService]>,
    pub traffic: InputTraffic,
}

impl ExistingServices {
    pub(super) fn new(
        forecast: super::WorkerForecast<'_>,
        rates: DeliveryRates,
        direct: Option<&DirectInputs>,
    ) -> Self {
        let graph = WorkerGraph::for_forecast(forecast);
        let mut traffic = InputTraffic::default();
        let services = graph
            .staging
            .iter()
            .map(|(id, demand)| {
                let job = Pending::from_forecast(*id, forecast);
                let service = StageService::plan(
                    demand,
                    job.progress,
                    job.inputs.is_some(),
                    job.inputs.and_then(|job| job.packages.as_deref()),
                    forecast.placement,
                    DeliveryRates {
                        local: job.inputs.and_then(|job| job.local_write_rate),
                        ..rates
                    },
                    direct,
                );
                traffic.extend(service.delivery.traffic);
                service
            })
            .collect::<Vec<_>>()
            .into();
        Self {
            graph,
            services,
            traffic,
        }
    }
}

impl<'a> PreparedPipeline<'a> {
    pub(super) fn new(
        forecast: super::WorkerForecast<'a>,
        requested: &sccache::dist::NativeInputClosure,
        catalog: Option<&PackageCatalog>,
        rates: DeliveryRates,
        direct: Option<&DirectInputs>,
        existing: Option<&ExistingServices>,
    ) -> Self {
        let graph = WorkerGraph::for_forecast(forecast);
        let (existing, mut traffic) = existing
            .filter(|existing| Arc::ptr_eq(&existing.graph, &graph))
            .map_or_else(
                || {
                    let built = ExistingServices::new(forecast, rates, direct);
                    (built.services, built.traffic)
                },
                |existing| (Arc::clone(&existing.services), existing.traffic),
            );
        let residency = WorkerResidency::for_forecast(forecast);
        let (candidate, _) = graph.inputs.demand(
            &residency,
            requested.trees().iter().cloned(),
            graph.staging.len(),
        );
        let service = StageService::plan(
            &candidate,
            None,
            true,
            catalog,
            forecast.placement,
            rates,
            direct,
        );
        traffic.extend(service.delivery.traffic);
        Self {
            forecast,
            graph,
            existing,
            candidate,
            service,
            traffic,
        }
    }

    pub(super) fn missing_input_union_bytes(&self) -> u128 {
        if self.candidate.new.is_empty() && self.candidate.dependencies.is_empty() {
            0
        } else {
            self.candidate.bytes + self.graph.missing_bytes
        }
    }

    pub(super) fn simulate(&self, contention: f64) -> PipelineForecast {
        let forecast = self.forecast;
        let placement = forecast.placement;
        let native_running = self
            .graph
            .pending
            .iter()
            .filter(|&&id| {
                Pending::from_forecast(id, forecast).phase() == NativeJobPhase::Executing
            })
            .count();
        let other_running =
            (placement.queue.compiler_active as usize).saturating_sub(native_running);
        let jobs = self
            .graph
            .pending
            .len()
            .saturating_add(self.graph.staging.len())
            .saturating_add(other_running)
            .saturating_add(1);
        let mut pipeline = Pipeline::new(forecast.capacity, placement, jobs);
        for &id in &self.graph.pending {
            pipeline.observe(Pending::from_forecast(id, forecast));
        }
        for _ in 0..other_running {
            pipeline
                .compiler
                .reserve(Duration::ZERO, pipeline.execution);
        }
        let mut timeline = StagingTimeline {
            slots: Slots::new(placement.queue.staging_slots, jobs),
            wire_free: Duration::ZERO,
            local_free: Duration::ZERO,
            contention,
            ready: Vec::with_capacity(self.graph.staging.len() + 1),
        };
        for ((id, demand), &service) in self.graph.staging.iter().zip(self.existing.iter()) {
            let job = Pending::from_forecast(*id, forecast);
            let cost = job.inputs.and_then(|job| job.cost);
            let ready = timeline.stage(
                demand,
                service,
                job.progress,
                job.age,
                cost.unwrap_or_else(|| ActionCost::baseline(placement))
                    .phase
                    .staging(),
            );
            let (execution, output) = pipeline.service(cost);
            pipeline
                .ready
                .push((QueueArrival::forecast(ready, false, *id), execution, output));
        }
        let ready = timeline.stage(
            &self.candidate,
            self.service,
            None,
            0,
            forecast.cost.phase.staging(),
        );
        let (execution, output) = pipeline.service(Some(forecast.cost));
        PipelineForecast {
            inputs_ready_at: ready.as_secs_f64(),
            ready_at: pipeline.finish(ready, execution, output).as_secs_f64(),
            traffic: self.traffic,
        }
    }
}

#[cfg(test)]
pub(super) fn publication_forecast(
    forecast: super::WorkerForecast<'_>,
    requested: &sccache::dist::NativeInputClosure,
    catalog: Option<&PackageCatalog>,
    rates: DeliveryRates,
    direct: Option<&DirectInputs>,
) -> PipelineForecast {
    PreparedPipeline::new(forecast, requested, catalog, rates, direct, None)
        .simulate(rates.contention)
}

#[cfg(test)]
mod tests;
