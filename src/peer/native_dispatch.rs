//! Bounded worker pipeline. A job occupies exactly one reservation across all
//! stages; ready jobs retain their inputs without owning a compiler thread.

use std::{
    collections::{BTreeMap, HashMap, HashSet, hash_map::Entry},
    num::NonZeroUsize,
    sync::{
        Arc, Mutex, PoisonError,
        atomic::{AtomicBool, Ordering},
        mpsc::{self, Receiver, SyncSender},
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

use anyhow::{Context, Result, ensure};
use sccache::{
    build_runtime::{
        BlobRef, CapturedExecution, ContentId, ExecutionPhase, PackageCatalog, TreeIngress,
        wire::{
            NativeJobPhase, NativeRunRequest, NativeRunResult, OwnerLeaseReply, OwnerLeaseRequest,
        },
    },
    dist::{
        AssignJobResult, JobId, JobState, NativeAssignment, NativeJobProgress, NativePlacement,
        NativeQueueSnapshot, ServerIncoming, ServerOutgoing, UpdateJobStateResult,
        WorkerCapabilities,
        execution_queue::ExecutionQueue,
        native::{CompletedWorker, PreparedWorker, WorkerInputProgress, WorkerPreparation},
    },
    latency_trace::{PhaseTrace, enabled},
};

use super::NativeWorker;
use tokio_util::sync::CancellationToken;

mod priority;
use sccache::config::server::ExecutionPriority;

enum Terminal {
    Stored,
    Failed(Box<CapturedExecution>),
    InfrastructureFailure(String),
    LeaseRevoked { message: String, cancelled: bool },
}

impl Terminal {
    fn response(&self) -> Result<NativeRunResult> {
        match self {
            Self::Stored => Ok(NativeRunResult::Stored),
            Self::Failed(captured) => captured.failure_result(),
            Self::InfrastructureFailure(message) | Self::LeaseRevoked { message, .. } => {
                // A still-observing client must receive a terminal failure;
                // it may recover from an already committed scheduler receipt.
                Ok(NativeRunResult::InfrastructureFailure {
                    message: message.clone(),
                })
            }
        }
    }

    fn from_result(job: JobId, result: Result<CapturedExecution>, cancelled: bool) -> Self {
        match result {
            Ok(captured) if captured.successful_result().is_some() => Self::Stored,
            Ok(captured) => Self::Failed(Box::new(captured)),
            Err(error) => {
                let revoked = cancelled || sccache::dist::native::lease_revoked(&error);
                let mut message = if revoked {
                    let reason = if cancelled {
                        "native worker assignment cancelled"
                    } else {
                        "native worker action lease revoked by scheduler"
                    };
                    debug!("Native worker action {job} stopped: {reason}: {error:#}");
                    format!("{reason}: {error:#}")
                } else {
                    warn!("Native worker action {job} failed: {error:#}");
                    format!("{error:#}")
                };
                message.truncate(message.floor_char_boundary(16 * 1024));
                if revoked {
                    Self::LeaseRevoked { message, cancelled }
                } else {
                    Self::InfrastructureFailure(message)
                }
            }
        }
    }
}

enum State {
    Active(NativeJobPhase),
    Terminal {
        result: Arc<Terminal>,
        completed_at: Instant,
    },
}

struct Reservation {
    scheduler_incarnation: u64,
    orphaned: bool,
    declaration: ContentId,
    accepted_at: Instant,
    phase_since: Instant,
    remaining: RemainingInputs,
    cancelled: Arc<AtomicBool>,
    state: State,
    changes: tokio::sync::watch::Sender<NativeJobPhase>,
    trace: Option<PhaseTrace>,
}

#[derive(Clone, Copy, Default)]
struct RemainingInputs {
    bytes: u64,
    blobs: u64,
}

impl RemainingInputs {
    fn from_missing(missing: &[sccache::build_runtime::BlobRef]) -> Self {
        Self {
            bytes: missing
                .iter()
                .map(|blob| blob.size)
                .fold(0, u64::saturating_add),
            blobs: u64::try_from(missing.len()).unwrap_or(u64::MAX),
        }
    }
}

const fn trace_phase(phase: NativeJobPhase) -> &'static str {
    match phase {
        NativeJobPhase::Assigned => "assigned",
        NativeJobPhase::Queued => "staging_queue",
        NativeJobPhase::Staging => "stage_inputs",
        NativeJobPhase::Ready => "compiler_queue",
        NativeJobPhase::Executing => "prepare_sandbox",
        NativeJobPhase::AwaitingPublication => "publication_queue",
        NativeJobPhase::Publishing => "publish_outputs",
        NativeJobPhase::Terminal => "terminal",
    }
}

impl Reservation {
    fn expired(&self) -> bool {
        matches!(&self.state, State::Terminal { completed_at, .. } if completed_at.elapsed() >= sccache_timing::timeouts().worker_result_replay())
    }

    fn progress(&self, now: Instant) -> NativeJobProgress {
        let phase = match self.state {
            State::Active(phase) => phase,
            State::Terminal { .. } => NativeJobPhase::Terminal,
        };
        NativeJobProgress {
            phase,
            phase_nanoseconds: u64::try_from(
                now.saturating_duration_since(self.phase_since).as_nanos(),
            )
            .unwrap_or(u64::MAX),
            remaining_input_bytes: self.remaining.bytes,
            remaining_input_blobs: self.remaining.blobs,
        }
    }
}

struct Job {
    id: JobId,
    requester: Arc<dyn ServerOutgoing>,
    cancelled: Arc<AtomicBool>,
}

struct Staging {
    job: Job,
    assignment: Box<NativeAssignment>,
}

struct Ready {
    job: Job,
    prepared: PreparedWorker,
}

struct Publishing {
    job: Job,
    completed: CompletedWorker,
}

struct Shared {
    worker: NativeWorker,
    queue: Arc<ExecutionQueue>,
    reservations: Mutex<HashMap<JobId, Reservation>>,
    capacity: usize,
}

impl Shared {
    fn reap(reservations: &mut HashMap<JobId, Reservation>) {
        reservations.retain(|_, entry| !entry.expired());
    }

    fn phase(&self, job: JobId, phase: NativeJobPhase) {
        let mut reservations = self
            .reservations
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(entry) = reservations.get_mut(&job) {
            entry.state = State::Active(phase);
            entry.changes.send_if_modified(|previous| {
                if *previous == phase {
                    return false;
                }
                *previous = phase;
                true
            });
            entry.phase_since = Instant::now();
            if let Some(trace) = &mut entry.trace {
                trace.phase(trace_phase(phase));
            }
            if phase.inputs_ready() {
                entry.remaining = RemainingInputs::default();
            }
        }
    }

    fn execution_phase(&self, job: JobId, phase: ExecutionPhase) {
        let name = match phase {
            ExecutionPhase::Preparation => {
                self.phase(job, NativeJobPhase::Executing);
                return;
            }
            ExecutionPhase::Process => "compiler_process",
            ExecutionPhase::Capture => "capture_outputs",
        };
        let mut reservations = self
            .reservations
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(trace) = reservations
            .get_mut(&job)
            .and_then(|entry| entry.trace.as_mut())
        {
            trace.phase(name);
        }
    }

    fn remaining(&self, job: JobId, remaining: RemainingInputs) {
        let mut reservations = self
            .reservations
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(entry) = reservations.get_mut(&job) {
            entry.remaining = remaining;
        }
    }

    fn terminal(&self, job: JobId, result: Terminal) {
        let mut reservations = self
            .reservations
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let (failed, outcome) = match &result {
            Terminal::Stored => (false, "stored"),
            Terminal::Failed(_) => (true, "compiler_failed"),
            Terminal::InfrastructureFailure(_) => (true, "infrastructure_failed"),
            Terminal::LeaseRevoked {
                cancelled: true, ..
            } => (false, "cancelled"),
            Terminal::LeaseRevoked {
                cancelled: false, ..
            } => (false, "lease_revoked"),
        };
        let trace = if let Some(entry) = reservations.get_mut(&job) {
            if entry.orphaned {
                let trace = entry.trace.take();
                reservations.remove(&job);
                drop(reservations);
                if let Some(trace) = trace {
                    trace.finish(failed, outcome);
                }
                return;
            }
            let now = Instant::now();
            entry.state = State::Terminal {
                result: Arc::new(result),
                completed_at: now,
            };
            entry.changes.send_replace(NativeJobPhase::Terminal);
            entry.phase_since = now;
            entry.remaining = RemainingInputs::default();
            entry.trace.take()
        } else {
            None
        };
        drop(reservations);
        if let Some(trace) = trace {
            trace.finish(failed, outcome);
        }
    }

    async fn finish(&self, job: &Job, result: Result<CapturedExecution>) {
        // An orphaned execution cannot acknowledge completion to the new scheduler.
        let orphaned = self
            .reservations
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&job.id)
            .is_some_and(|entry| entry.orphaned);
        if orphaned {
            self.terminal(
                job.id,
                Terminal::from_result(job.id, result, job.cancelled.load(Ordering::Acquire)),
            );
            return;
        }
        // A lost completion acknowledgement must not discard successfully
        // published outputs or the original compiler diagnostics.
        match job
            .requester
            .do_update_job_state(job.id, JobState::Complete)
            .await
        {
            Ok(UpdateJobStateResult::Success) => (),
            Ok(UpdateJobStateResult::Fail { msg }) => {
                warn!("Native job {} completion rejected: {msg}", job.id);
            }
            Err(error) => warn!(
                "Native job {} completion acknowledgement failed: {error:#}",
                job.id
            ),
        }
        self.terminal(
            job.id,
            Terminal::from_result(job.id, result, job.cancelled.load(Ordering::Acquire)),
        );
    }

    fn finish_blocking(&self, job: &Job, result: Result<CapturedExecution>) {
        match sccache::http_client::io_runtime() {
            Ok(runtime) => runtime.block_on(self.finish(job, result)),
            Err(error) => {
                warn!("Native completion runtime unavailable: {error:#}");
                self.terminal(
                    job.id,
                    Terminal::from_result(job.id, result, job.cancelled.load(Ordering::Acquire)),
                );
            }
        }
    }

    async fn stage(&self, staging: Staging, ready: &SyncSender<Ready>) {
        let Staging { job, assignment } = staging;
        let mut remaining = RemainingInputs::default();
        let mut missing = BTreeMap::new();
        let mut on_progress = |progress: WorkerInputProgress<'_>| {
            match progress {
                WorkerInputProgress::Missing(blobs) => {
                    remaining = RemainingInputs::from_missing(blobs);
                    missing = blobs.iter().map(|blob| (blob.id, blob.size)).collect();
                }
                WorkerInputProgress::Tree(tree) => {
                    for id in tree.blobs().keys() {
                        if let Some(bytes) = missing.remove(id) {
                            remaining.bytes = remaining.bytes.saturating_sub(bytes);
                            remaining.blobs = remaining.blobs.saturating_sub(1);
                        }
                    }
                }
            }
            self.remaining(job.id, remaining);
        };
        let result = self
            .worker
            .prepare(
                job.id,
                assignment.ticket,
                &assignment.spec,
                &self.queue,
                WorkerPreparation {
                    cancelled: Arc::clone(&job.cancelled),
                    input_blobs: assignment.input_blobs,
                    on_progress: &mut on_progress,
                    on_authorized: || async {
                        match job
                            .requester
                            .do_update_job_state(job.id, JobState::Started)
                            .await?
                        {
                            UpdateJobStateResult::Success => {
                                self.phase(job.id, NativeJobPhase::Staging);
                                Ok(())
                            }
                            UpdateJobStateResult::Fail { msg } => {
                                anyhow::bail!("scheduler rejected native job start: {msg}")
                            }
                        }
                    },
                },
            )
            .await;
        match result {
            Ok(prepared) => {
                self.phase(job.id, NativeJobPhase::Ready);
                if let Err(error) = ready.try_send(Ready { job, prepared }) {
                    let Ready { job, prepared } = match error {
                        mpsc::TrySendError::Full(task) | mpsc::TrySendError::Disconnected(task) => {
                            task
                        }
                    };
                    drop(prepared);
                    self.finish(&job, Err(anyhow::anyhow!("native compiler pool stopped")))
                        .await;
                }
            }
            Err(error) => {
                self.finish(&job, Err(error)).await;
            }
        }
    }

    fn compile(&self, ready: Ready, publishing: &tokio::sync::mpsc::Sender<Publishing>) {
        let Ready { job, prepared } = ready;
        let completed = match self.worker.execute(prepared, &self.queue, |phase| {
            self.execution_phase(job.id, phase);
        }) {
            Ok(completed) => completed,
            Err(error) => {
                self.finish_blocking(&job, Err(error));
                return;
            }
        };
        self.phase(job.id, NativeJobPhase::AwaitingPublication);
        if let Err(error) = publishing.try_send(Publishing { job, completed }) {
            let Publishing { job, completed } = error.into_inner();
            drop(completed);
            self.finish_blocking(
                &job,
                Err(anyhow::anyhow!("native publication pool stopped")),
            );
        }
    }

    async fn publish(&self, publishing: Publishing) {
        let Publishing { job, completed } = publishing;
        self.phase(job.id, NativeJobPhase::Publishing);
        let result = self.worker.publish(completed).await;
        self.finish(&job, result).await;
    }
}

/// The receiver lock is held only while waiting for a task, never during
/// transfers, compilation, publication or scheduler calls.
fn spawn_pool<T: Send + 'static>(
    name: &str,
    width: usize,
    receiver: Receiver<T>,
    priority: Option<ExecutionPriority>,
    operation: impl Fn(T) + Send + Sync + 'static,
) -> Result<Vec<JoinHandle<()>>> {
    ensure!(width > 0, "native dispatcher pool must be nonempty");
    let receiver = Arc::new(Mutex::new(receiver));
    let operation = Arc::new(operation);
    let mut threads = Vec::with_capacity(width);
    for index in 0..width {
        let receiver = Arc::clone(&receiver);
        let operation = Arc::clone(&operation);
        let (ready, initialized) = mpsc::sync_channel(0);
        threads.push(
            thread::Builder::new()
                .name(format!("{name}-{index}"))
                .spawn(move || {
                    let result = priority.map_or(Ok(()), priority::apply);
                    let failed = result.is_err();
                    if ready.send(result).is_err() || failed {
                        return;
                    }
                    loop {
                        let next = receiver
                            .lock()
                            .unwrap_or_else(PoisonError::into_inner)
                            .recv();
                        let Ok(task) = next else {
                            break;
                        };
                        operation(task);
                    }
                })?,
        );
        initialized
            .recv()
            .context("compiler thread exited during initialization")??;
    }
    Ok(threads)
}

// Own each admitted operation until it completes, including when its
// scheduler/client stops polling. The queue capacity and width are independent.
fn spawn_async_pool<T, F, Fut>(
    runtime: &tokio::runtime::Handle,
    width: usize,
    mut receiver: tokio::sync::mpsc::Receiver<T>,
    operation: F,
) -> tokio::task::JoinHandle<()>
where
    T: Send + 'static,
    F: Fn(T) -> Fut + Send + Sync + 'static,
    Fut: std::future::Future<Output = ()> + Send + 'static,
{
    runtime.spawn(async move {
        let mut active = tokio::task::JoinSet::new();
        let mut closed = false;
        loop {
            if closed && active.is_empty() {
                break;
            }
            tokio::select! {
                task = receiver.recv(), if !closed && active.len() < width => {
                    match task {
                        Some(task) => { active.spawn(operation(task)); }
                        None => closed = true,
                    }
                }
                result = active.join_next(), if !active.is_empty() => {
                    if let Some(Err(error)) = result {
                        error!("Native dispatcher stage operation failed: {error:#}");
                    }
                }
            }
        }
    })
}

// A single producer refreshes advisory telemetry independently of the
// worker heartbeat. Never queue another refresh while one waits on disk.
fn spawn_placement_sampler(
    runtime: &tokio::runtime::Handle,
    shared: &Arc<Shared>,
    stop: CancellationToken,
) -> tokio::task::JoinHandle<()> {
    let shared = Arc::downgrade(shared);
    runtime.spawn(async move {
        while !stop.is_cancelled() {
            let Some(worker) = shared.upgrade() else {
                break;
            };
            if let Err(error) = tokio::task::spawn_blocking(move || {
                worker.worker.refresh_placement();
            })
            .await
            {
                warn!("native worker placement sampler failed: {error:#}");
                break;
            }
            tokio::select! {
                () = stop.cancelled() => break,
                () = tokio::time::sleep(Duration::from_secs(5)) => {}
            }
        }
    })
}

fn spawn_maintenance(
    runtime: &tokio::runtime::Handle,
    shared: &Arc<Shared>,
    stop: CancellationToken,
) -> tokio::task::JoinHandle<()> {
    let shared = Arc::downgrade(shared);
    runtime.spawn(async move {
        let mut previous = None;
        loop {
            let Some(shared) = shared.upgrade() else {
                break;
            };
            tokio::select! {
                biased;
                () = stop.cancelled() => break,
                () = shared.worker.wait_for_local_maintenance(previous) => {}
            }
            previous =
                match tokio::task::spawn_blocking(move || shared.worker.maintain_local_store())
                    .await
                {
                    Ok(Ok(report)) => report,
                    Ok(Err(error)) => {
                        warn!("native worker maintenance failed: {error:#}");
                        None
                    }
                    Err(error) => {
                        error!("native worker maintenance task failed: {error:#}");
                        break;
                    }
                };
        }
    })
}

/// The complete compute pipeline, owned only by a compute-capable worker.
struct ComputePipeline {
    staging: tokio::sync::mpsc::Sender<Staging>,
    staging_task: tokio::task::JoinHandle<()>,
    publication_task: tokio::task::JoinHandle<()>,
    threads: Vec<JoinHandle<()>>,
}

impl ComputePipeline {
    fn new(
        runtime: &tokio::runtime::Handle,
        shared: &Arc<Shared>,
        capacity: NonZeroUsize,
    ) -> Result<Self> {
        let capacity = capacity.get();
        let (staging, staging_rx) = tokio::sync::mpsc::channel(capacity);
        let (ready, ready_rx) = mpsc::sync_channel(capacity);
        let (publishing, publishing_rx) = tokio::sync::mpsc::channel(capacity);
        // Thread creation is the only fallible startup operation here. If it
        // fails, dropping ready closes the partial pool before any async
        // stage or long-lived worker maintenance task has been started.
        let threads = {
            let shared = Arc::clone(shared);
            spawn_pool(
                "native-compile",
                shared.queue.width().get(),
                ready_rx,
                shared.worker.execution_priority(),
                move |task| {
                    shared.compile(task, &publishing);
                },
            )?
        };
        let publication_task = {
            let shared = Arc::clone(shared);
            spawn_async_pool(runtime, capacity, publishing_rx, move |task| {
                let shared = Arc::clone(&shared);
                async move { shared.publish(task).await }
            })
        };
        let staging_task = {
            let shared = Arc::clone(shared);
            spawn_async_pool(runtime, capacity, staging_rx, move |task| {
                let shared = Arc::clone(&shared);
                let ready = ready.clone();
                async move { shared.stage(task, &ready).await }
            })
        };
        Ok(Self {
            staging,
            staging_task,
            publication_task,
            threads,
        })
    }

    fn drain(self) {
        let Self {
            staging,
            staging_task,
            publication_task,
            threads,
        } = self;
        // Each stage owns the downstream sender. Close and join in order
        // so every admitted operation can reach its terminal state.
        drop(staging);
        join_async_stage(staging_task);
        for thread in threads {
            if thread.join().is_err() {
                error!("Native dispatcher compiler thread panicked");
            }
        }
        join_async_stage(publication_task);
    }
}

pub struct NativeDispatcher {
    shared: Arc<Shared>,
    compute: Option<ComputePipeline>,
    maintenance_stop: CancellationToken,
    maintenance_task: tokio::task::JoinHandle<()>,
    placement_task: tokio::task::JoinHandle<()>,
}

impl ServerIncoming for NativeDispatcher {
    fn executing_jobs(&self) -> usize {
        self.shared.queue.active()
    }

    fn handle_reconcile_assignments(
        &self,
        scheduler_incarnation: u64,
        assigned_job_ids: &[JobId],
        heartbeat_started_at: Instant,
    ) -> Result<usize> {
        let known = assigned_job_ids.iter().copied().collect();
        Ok(self.reconcile(scheduler_incarnation, &known, heartbeat_started_at))
    }

    fn capabilities(&self) -> WorkerCapabilities {
        WorkerCapabilities {
            native_platform: self.worker().platform(),
            native_placement: self.placement(),
        }
    }

    fn native_metadata_limit(&self) -> usize {
        self.worker().metadata_limit
    }

    fn handle_native_blob(&self, blob: BlobRef) -> Result<Option<sccache::dist::WorkerBlobSource>> {
        self.worker().open_blob(blob)
    }

    fn handle_owner_lease(&self, request: OwnerLeaseRequest) -> Result<OwnerLeaseReply> {
        self.worker().owner_lease(request)
    }

    fn handle_package_catalog(&self, missing: &[BlobRef]) -> Result<PackageCatalog> {
        self.worker().package_catalog(missing)
    }

    fn package_service(&self) -> Option<Arc<sccache::dist::http::PackageService>> {
        self.worker().package_service()
    }

    #[cfg(target_os = "linux")]
    fn replica_receiver(&self) -> Option<Arc<sccache::dist::native::ReplicaReceiver>> {
        self.worker().replica_receiver()
    }

    fn tree_ingress(&self) -> Arc<TreeIngress> {
        self.worker().tree_ingress()
    }

    fn handle_assign_native_job(
        &self,
        requester: Arc<dyn ServerOutgoing>,
        job_id: JobId,
        assignment: NativeAssignment,
    ) -> Result<AssignJobResult> {
        self.assign(job_id, assignment, requester)?;
        Ok(AssignJobResult {
            state: JobState::Ready,
        })
    }

    #[cfg(feature = "dist-client")]
    fn watch_native_job(
        &self,
        id: JobId,
    ) -> Result<Option<tokio::sync::watch::Receiver<NativeJobPhase>>> {
        Ok(self.subscribe_job(id))
    }

    fn handle_run_native_job(
        &self,
        job_id: JobId,
        request: NativeRunRequest,
    ) -> Result<NativeRunResult> {
        self.poll(job_id, request)
    }
}

impl NativeDispatcher {
    pub(super) fn new(worker: NativeWorker, queue: Arc<ExecutionQueue>) -> Result<Self> {
        let width = queue.width().get();
        // All admitted jobs may advance through async stages independently.
        // Their actual transfers, decoding, storage and compiler operations
        // have separate resource admission. A parked job owns no stage slot.
        // The reservation bound includes assigned, staging, ready, running,
        // publishing and unacknowledged terminal jobs. Each queue can hold
        // that entire bound, so a stage never deadlocks on downstream capacity.
        let capacity = if worker.platform().is_some() {
            worker
                .max_inflight_jobs()
                .unwrap_or_else(|| width.saturating_mul(4))
        } else {
            0
        };
        ensure!(
            capacity <= NativeQueueSnapshot::MAX_CAPACITY as usize
                && (capacity == 0 || width <= NativeQueueSnapshot::MAX_CAPACITY as usize),
            "native dispatcher reservation or compiler limit out of range"
        );
        let shared = Arc::new(Shared {
            worker,
            queue,
            reservations: Mutex::new(HashMap::new()),
            capacity,
        });
        let runtime = sccache::http_client::io_runtime()?;
        let compute = NonZeroUsize::new(capacity)
            .map(|capacity| ComputePipeline::new(runtime, &shared, capacity))
            .transpose()?;
        // Never start persistent maintenance before fallible pool creation.
        let maintenance_stop = CancellationToken::new();
        let maintenance_task = spawn_maintenance(runtime, &shared, maintenance_stop.clone());
        let placement_task = spawn_placement_sampler(runtime, &shared, maintenance_stop.clone());
        Ok(Self {
            shared,
            compute,
            maintenance_stop,
            maintenance_task,
            placement_task,
        })
    }

    pub(super) fn worker(&self) -> &NativeWorker {
        &self.shared.worker
    }

    pub(super) fn assign(
        &self,
        id: JobId,
        spec: NativeAssignment,
        requester: Arc<dyn ServerOutgoing>,
    ) -> Result<()> {
        let compute = self
            .compute
            .as_ref()
            .context("storage-only peer cannot accept assignments")?;
        ensure!(
            spec.trace
                .is_none_or(sccache::latency_trace::TraceContext::valid),
            "invalid worker trace context"
        );
        spec.spec.validate()?;
        ensure!(
            self.shared.worker.platform() == Some(spec.spec.platform),
            "native worker platform unavailable"
        );
        // Exact serialized declaration, without retaining a second copy of
        // the potentially large input map. The authenticated job ID scopes
        // replay; a different declaration can never replace an active job.
        let mut digest = blake3::Hasher::new();
        digest.update(sccache_binary_codec::IDENTITY_DOMAIN);
        sccache_binary_codec::encoding().encode_into(&mut digest, &spec)?;
        let declaration = ContentId(*digest.finalize().as_bytes());
        let remaining = RemainingInputs {
            bytes: spec
                .input_blobs
                .values()
                .copied()
                .fold(0, u64::saturating_add),
            blobs: u64::try_from(spec.input_blobs.len()).unwrap_or(u64::MAX),
        };
        let mut reservations = self
            .shared
            .reservations
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        Shared::reap(&mut reservations);
        if let Some(previous) = reservations.get(&id) {
            ensure!(
                previous.declaration == declaration && !previous.cancelled.load(Ordering::Acquire),
                "conflicting or cancelled native assignment for job {id}"
            );
            return Ok(());
        }
        if reservations.len() >= self.shared.capacity {
            return Err(sccache::build_runtime::NativeServiceBusy.into());
        }
        let Entry::Vacant(entry) = reservations.entry(id) else {
            anyhow::bail!("duplicate native assignment for job {id}");
        };
        let mut trace = spec.trace.filter(|_| enabled()).map(|parent| {
            PhaseTrace::new(
                parent,
                "sccache-worker",
                "worker_job",
                "assignment",
                vec![("sccache.job_id", id.0.to_string())],
            )
        });
        let cancelled = Arc::new(AtomicBool::new(false));
        let now = Instant::now();
        if let Some(trace) = &mut trace {
            trace.phase("staging_queue");
        }
        entry.insert(Reservation {
            scheduler_incarnation: spec.scheduler_incarnation,
            orphaned: false,
            declaration,
            accepted_at: now,
            phase_since: now,
            remaining,
            cancelled: Arc::clone(&cancelled),
            state: State::Active(NativeJobPhase::Queued),
            changes: tokio::sync::watch::channel(NativeJobPhase::Queued).0,
            trace,
        });
        let task = Staging {
            job: Job {
                id,
                requester,
                cancelled,
            },
            assignment: Box::new(spec),
        };
        // No authorization RPC on this request thread: the scheduler has not
        // yet installed the delegated publisher while awaiting our acknowledgement.
        if let Err(error) = compute.staging.try_send(task) {
            reservations.remove(&id);
            drop(reservations);
            drop(error);
            anyhow::bail!("native staging dispatcher unavailable");
        }
        drop(reservations);
        Ok(())
    }

    pub(super) fn snapshot(&self) -> NativeQueueSnapshot {
        if self.shared.capacity == 0 {
            return NativeQueueSnapshot::storage_only();
        }
        let mut reservations = self
            .shared
            .reservations
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        Shared::reap(&mut reservations);
        let now = Instant::now();
        NativeQueueSnapshot {
            capacity: u32::try_from(self.shared.capacity)
                .unwrap_or(NativeQueueSnapshot::MAX_CAPACITY),
            compiler_slots: u32::try_from(self.shared.queue.width().get())
                .unwrap_or(NativeQueueSnapshot::MAX_CAPACITY),
            compiler_active: u32::try_from(self.shared.queue.active())
                .unwrap_or(NativeQueueSnapshot::MAX_CAPACITY),
            staging_slots: u32::try_from(self.shared.capacity)
                .unwrap_or(NativeQueueSnapshot::MAX_CAPACITY),
            publication_slots: u32::try_from(self.shared.capacity)
                .unwrap_or(NativeQueueSnapshot::MAX_CAPACITY),
            jobs: reservations
                .iter()
                .map(|(&id, entry)| (id, entry.progress(now)))
                .collect(),
        }
    }

    pub(super) fn placement(&self) -> NativePlacement {
        self.shared.worker.placement(self.snapshot())
    }

    pub(super) fn reconcile(
        &self,
        scheduler_incarnation: u64,
        known: &HashSet<JobId>,
        cutoff: Instant,
    ) -> usize {
        let mut reservations = self
            .shared
            .reservations
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let mut removed = 0;
        reservations.retain(|id, entry| {
            // A heartbeat response can race a newer assignment. Only reconcile
            // reservations that existed before this heartbeat was issued.
            if entry.accepted_at >= cutoff {
                return true;
            }
            if entry.scheduler_incarnation != scheduler_incarnation {
                if matches!(entry.state, State::Terminal { .. }) {
                    removed += 1;
                    return false;
                }
                if !entry.orphaned {
                    entry.orphaned = true;
                    entry.cancelled.store(true, Ordering::Release);
                    removed += 1;
                }
            } else if !known.contains(id)
                && matches!(entry.state, State::Active(_))
                && !entry.cancelled.swap(true, Ordering::AcqRel)
            {
                removed += 1;
            }
            // Active stages own their reservation until they actually settle.
            // Same-incarnation terminal results remain replayable until ACK.
            true
        });
        removed
    }

    #[cfg(feature = "dist-client")]
    fn subscribe_job(&self, id: JobId) -> Option<tokio::sync::watch::Receiver<NativeJobPhase>> {
        let mut reservations = self
            .shared
            .reservations
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if reservations.get(&id).is_some_and(Reservation::expired) {
            reservations.remove(&id);
        }
        let receiver = reservations.get(&id).map(|entry| entry.changes.subscribe());
        drop(reservations);
        receiver
    }

    /// Polls only observe state; assignment already initiated execution.
    /// Terminal data survives lost responses until explicit acknowledgement.
    pub(super) fn poll(&self, id: JobId, request: NativeRunRequest) -> Result<NativeRunResult> {
        let mut reservations = self
            .shared
            .reservations
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if reservations.get(&id).is_some_and(Reservation::expired) {
            reservations.remove(&id);
        }
        if request == NativeRunRequest::Acknowledge {
            if reservations
                .get(&id)
                .is_none_or(|entry| matches!(entry.state, State::Terminal { .. }))
            {
                reservations.remove(&id);
                return Ok(NativeRunResult::Acknowledged);
            }
            anyhow::bail!("cannot acknowledge an active native job");
        }
        let Some(entry) = reservations.get(&id) else {
            return Ok(NativeRunResult::JobNotFound);
        };
        match &entry.state {
            State::Terminal { result, .. } => {
                let result = Arc::clone(result);
                drop(reservations);
                result.response()
            }
            State::Active(phase) => Ok(NativeRunResult::Pending(*phase)),
        }
    }
}

#[cfg(test)]
mod tests;

impl Drop for NativeDispatcher {
    fn drop(&mut self) {
        self.maintenance_stop.cancel();
        {
            let reservations = self
                .shared
                .reservations
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            for entry in reservations.values() {
                entry.cancelled.store(true, Ordering::Release);
            }
        }
        if let Some(compute) = self.compute.take() {
            compute.drain();
        }
        // An aborted async wrapper can leave its spawn_blocking operation
        // detached. Join the stopped samplers so the store has no background
        // owners when the dispatcher releases it.
        join_async_stage(&mut self.placement_task);
        join_async_stage(&mut self.maintenance_task);
    }
}

fn join_async_stage(task: impl Future<Output = std::result::Result<(), tokio::task::JoinError>>) {
    match sccache::http_client::io_runtime() {
        Ok(runtime) => {
            if let Err(error) = runtime.block_on(task) {
                error!("Native dispatcher stage failed: {error:#}");
            }
        }
        Err(error) => error!("Native dispatcher runtime unavailable: {error:#}"),
    }
}
