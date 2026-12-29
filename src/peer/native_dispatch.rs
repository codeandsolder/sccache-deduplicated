//! Bounded worker pipeline. A job occupies exactly one reservation across all
//! stages; ready jobs retain their inputs without owning a compiler thread.

use std::{
    collections::{HashMap, HashSet, hash_map::Entry},
    num::NonZeroUsize,
    sync::{
        Arc, Mutex, PoisonError,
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
        native::{CompletedWorker, PreparedWorker, WorkerExecutionEvent, WorkerPreparation},
    },
    latency_trace::{PhaseTrace, TraceContext, enabled},
};

use super::NativeWorker;
use tokio_util::sync::CancellationToken;

mod completion;
mod priority;
mod receipt_watch;
mod receipts;
use completion::spawn_completion_reporter;
use receipts::Reservations;
use sccache::config::server::ExecutionPriority;

enum Terminal {
    Stored { failed: bool },
    Failed(Box<CapturedExecution>),
    InfrastructureFailure(String),
    LeaseRevoked { message: String, cancelled: bool },
}

impl Terminal {
    fn response(&self) -> Result<NativeRunResult> {
        match self {
            Self::Stored { .. } => Ok(NativeRunResult::Stored),
            Self::Failed(captured) => captured.failure_result(),
            Self::InfrastructureFailure(message) => Ok(NativeRunResult::InfrastructureFailure {
                message: message.clone(),
            }),
            // Preserve the lease failure as a typed terminal result. The
            // origin may still recover a committed scheduler receipt.
            Self::LeaseRevoked { message, .. } => Ok(NativeRunResult::LeaseLost {
                message: message.clone(),
            }),
        }
    }

    fn charge(&self) -> u64 {
        match self {
            Self::Stored { .. } => 0,
            Self::Failed(captured) => {
                let (stdout, stderr) = captured.diagnostics();
                stdout
                    .into_iter()
                    .chain(stderr)
                    .map(|blob| blob.size)
                    .fold(0, u64::saturating_add)
            }
            Self::InfrastructureFailure(message) | Self::LeaseRevoked { message, .. } => {
                u64::try_from(message.len()).unwrap_or(u64::MAX)
            }
        }
    }

    fn from_result(job: JobId, result: Result<CapturedExecution>, cancelled: bool) -> Self {
        match result {
            Ok(captured) if captured.cacheable_result().is_some() => Self::Stored {
                failed: !captured.status().success(),
            },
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

struct Reservation {
    ticket: sccache::build_runtime::wire::Ticket,
    scheduler_incarnation: u64,
    orphaned: bool,
    declaration: ContentId,
    accepted_at: Instant,
    phase_since: Instant,
    remaining: RemainingInputs,
    cancelled: CancellationToken,
    phase: NativeJobPhase,
    changes: tokio::sync::watch::Sender<NativeJobPhase>,
    trace: Option<PhaseTrace>,
}

type RemainingInputs = sccache::dist::NativeInputTotals;

const fn trace_phase(phase: NativeJobPhase) -> &'static str {
    match phase {
        NativeJobPhase::Assigned => "assigned",
        NativeJobPhase::Queued => "staging_queue",
        NativeJobPhase::Staging => "stage_inputs",
        NativeJobPhase::Ready => "compiler_queue",
        NativeJobPhase::Executing => "execution_setup",
        NativeJobPhase::AwaitingPublication => "publication_queue",
        NativeJobPhase::Publishing => "publish_outputs",
        NativeJobPhase::Terminal => "terminal",
    }
}

impl Reservation {
    /// Advance the reservation clock only at a lifecycle transition.
    fn transition(&mut self, phase: NativeJobPhase, now: Instant) -> bool {
        if self.phase == phase {
            return false;
        }
        self.phase = phase;
        self.phase_since = now;
        self.changes.send_replace(phase);
        if let Some(trace) = &mut self.trace {
            trace.phase(trace_phase(phase));
        }
        if phase.inputs_ready() {
            self.remaining = RemainingInputs::default();
        }
        true
    }

    fn execution_event(&mut self, event: WorkerExecutionEvent, now: Instant) -> bool {
        let phase = match event {
            WorkerExecutionEvent::Admitted => {
                return self.transition(NativeJobPhase::Executing, now);
            }
            WorkerExecutionEvent::Sandbox(ExecutionPhase::Preparation) => "prepare_sandbox",
            WorkerExecutionEvent::Sandbox(ExecutionPhase::PreparationDetail { name, tree }) => {
                if let Some(trace) = &mut self.trace {
                    trace.preparation_detail(name, tree.map(|id| id.0));
                }
                return false;
            }
            WorkerExecutionEvent::Sandbox(ExecutionPhase::Process) => "compiler_process",
            WorkerExecutionEvent::Sandbox(ExecutionPhase::Capture) => "capture_outputs",
        };
        if let Some(trace) = &mut self.trace {
            trace.phase(phase);
        }
        false
    }

    fn progress(&self, now: Instant) -> NativeJobProgress {
        NativeJobProgress {
            phase: self.phase,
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
    cancelled: CancellationToken,
}

struct Staging {
    trace_parent: Option<TraceContext>,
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
    reservations: Mutex<Reservations>,
    completion_changed: tokio::sync::Notify,
    queue_changed: tokio::sync::watch::Sender<()>,
    capacity: usize,
}

impl Shared {
    fn phase(&self, job: JobId, phase: NativeJobPhase) {
        self.update_phase(job, |entry| entry.transition(phase, Instant::now()));
    }

    fn execution_phase(&self, job: JobId, event: WorkerExecutionEvent) {
        if matches!(
            event,
            WorkerExecutionEvent::Sandbox(ExecutionPhase::PreparationDetail { .. })
        ) && !enabled()
        {
            return;
        }
        self.update_phase(job, |entry| entry.execution_event(event, Instant::now()));
    }

    fn update_phase(&self, job: JobId, update: impl FnOnce(&mut Reservation) -> bool) {
        let mut reservations = self
            .reservations
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let changed = reservations.active.get_mut(&job).is_some_and(update);
        if changed {
            reservations.mark_changed(job);
        }
        drop(reservations);
        if changed {
            self.queue_changed.send_replace(());
        }
    }

    fn remaining(&self, job: JobId, remaining: RemainingInputs) {
        let mut reservations = self
            .reservations
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(entry) = reservations.active.get_mut(&job)
            && entry.remaining != remaining
        {
            entry.remaining = remaining;
            reservations.mark_changed(job);
            drop(reservations);
            self.queue_changed.send_replace(());
        }
    }

    fn finish(&self, job: &Job, result: Result<CapturedExecution>) {
        let result = Terminal::from_result(job.id, result, job.cancelled.is_cancelled());
        let (failed, outcome) = match &result {
            Terminal::Stored { failed: false } => (false, "stored"),
            Terminal::Stored { failed: true } | Terminal::Failed(_) => (true, "compiler_failed"),
            Terminal::InfrastructureFailure(_) => (true, "infrastructure_failed"),
            Terminal::LeaseRevoked {
                cancelled: true, ..
            } => (false, "cancelled"),
            Terminal::LeaseRevoked {
                cancelled: false, ..
            } => (false, "lease_revoked"),
        };
        let completed = self
            .reservations
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .complete(job.id, result, Arc::clone(&job.requester));
        if let Some(entry) = completed {
            entry.changes.send_replace(NativeJobPhase::Terminal);
            self.completion_changed.notify_one();
            self.queue_changed.send_replace(());
            if let Some(trace) = entry.trace {
                trace.finish(failed, outcome);
            }
        }
    }

    async fn stage(&self, staging: Staging, ready: &SyncSender<Ready>) {
        let Staging {
            job,
            assignment,
            trace_parent,
        } = staging;
        let mut on_progress = |remaining| self.remaining(job.id, remaining);
        let result = self
            .worker
            .prepare(
                job.id,
                assignment.ticket,
                &assignment.spec,
                &self.queue,
                WorkerPreparation {
                    trace_parent,
                    cancelled: job.cancelled.clone(),
                    input_totals: assignment.input_totals,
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
                    self.finish(&job, Err(anyhow::anyhow!("native compiler pool stopped")));
                }
            }
            Err(error) => {
                self.finish(&job, Err(error));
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
                self.finish(&job, Err(error));
                return;
            }
        };
        self.phase(job.id, NativeJobPhase::AwaitingPublication);
        if let Err(error) = publishing.try_send(Publishing { job, completed }) {
            let Publishing { job, completed } = error.into_inner();
            drop(completed);
            self.finish(
                &job,
                Err(anyhow::anyhow!("native publication pool stopped")),
            );
        }
    }

    async fn publish(&self, publishing: Publishing) {
        let Publishing { job, completed } = publishing;
        self.phase(job.id, NativeJobPhase::Publishing);
        let result = self.worker.publish(completed).await;
        self.finish(&job, result);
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
                () = shared.worker.wait_for_local_maintenance(previous.as_ref()) => {}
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
                shared.queue.width(),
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
                async move { Box::pin(shared.publish(task)).await }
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
    completion_stop: CancellationToken,
    completion_task: tokio::task::JoinHandle<()>,
    receipt_task: tokio::task::JoinHandle<()>,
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
            nonrandomized_address_space: self.worker().nonrandomized_address_space(),
            native_placement: self.placement(),
        }
    }

    fn sample_worker_report(&self) -> WorkerCapabilities {
        WorkerCapabilities {
            native_platform: self.worker().platform(),
            nonrandomized_address_space: self.worker().nonrandomized_address_space(),
            native_placement: self.worker().placement(self.capture_snapshot(true)),
        }
    }

    fn take_worker_queue_delta(&self) -> Option<sccache::dist::NativeQueueDelta> {
        let mut reservations = self
            .shared
            .reservations
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let header = self.queue_header(&reservations);
        let delta = reservations.take_delta(Instant::now(), header);
        drop(reservations);
        delta
    }

    fn handle_reconcile_delta(
        &self,
        scheduler_incarnation: u64,
        forgotten: &[JobId],
        captured: Instant,
    ) -> Result<usize> {
        let mut reservations = self
            .shared
            .reservations
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let mut removed = 0;
        let mut reconciled = false;
        for &id in forgotten {
            if let Some(entry) = reservations.active.get_mut(&id)
                && entry.accepted_at < captured
                && !entry.cancelled.is_cancelled()
            {
                entry.orphaned |= entry.scheduler_incarnation != scheduler_incarnation;
                entry.cancelled.cancel();
                removed += 1;
            }
            if reservations
                .receipts
                .get(&id)
                .is_some_and(|entry| entry.reporter.is_some() && entry.completed_at < captured)
            {
                reservations.reconcile_reporter(id);
                reconciled = true;
            }
        }
        drop(reservations);
        if reconciled {
            self.shared.queue_changed.send_replace(());
        }
        Ok(removed)
    }

    fn subscribe_worker_queue(&self) -> Option<tokio::sync::watch::Receiver<()>> {
        Some(self.shared.queue_changed.subscribe())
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

    fn handle_run_native_job(
        &self,
        job_id: JobId,
        request: NativeRunRequest,
    ) -> Result<NativeRunResult> {
        self.poll(job_id, request)
    }
    async fn watch_native_job(
        &self,
        job_id: JobId,
        after: Option<NativeJobPhase>,
    ) -> Option<NativeJobPhase> {
        self.watch(job_id, after).await
    }
}

impl NativeDispatcher {
    pub(super) fn new(worker: NativeWorker, queue: Arc<ExecutionQueue>) -> Result<Self> {
        let width = queue.width();
        // All admitted jobs may advance through async stages independently.
        // Their actual transfers, decoding, storage and compiler operations
        // have separate resource admission. A parked job owns no stage slot.
        // The reservation bound includes assigned, staging, ready, running,
        // publishing. Terminal receipts have an independent budget. Each queue can hold
        // that entire bound, so a stage never deadlocks on downstream capacity.
        let capacity = if width > 0 && worker.platform().is_some() {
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
        let worker_result_limit = worker.max_result_bytes();
        let receipt_events = Arc::new(receipt_watch::Journal::default());
        let shared = Arc::new(Shared {
            worker,
            queue,
            reservations: Mutex::new(Reservations::new(
                capacity,
                worker_result_limit,
                Arc::clone(&receipt_events),
            )),
            completion_changed: tokio::sync::Notify::new(),
            queue_changed: tokio::sync::watch::channel(()).0,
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
        let completion_stop = CancellationToken::new();
        let completion_task = spawn_completion_reporter(runtime, &shared, completion_stop.clone());
        let receipt_task =
            receipt_watch::spawn(runtime, &shared, receipt_events, completion_stop.clone());
        Ok(Self {
            shared,
            compute,
            maintenance_stop,
            maintenance_task,
            placement_task,
            completion_stop,
            completion_task,
            receipt_task,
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
        // The serialized spec binds every required tree identity. The
        // authenticated job ID scopes replay; a different declaration
        // cannot replace an active job.
        let declaration = ContentId(
            sccache_binary_codec::encoding().digest(b"sccache-native-assignment-v1\0", &spec)?,
        );
        let remaining = spec.input_totals;
        let mut reservations = self
            .shared
            .reservations
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(previous) = reservations.active.get(&id) {
            ensure!(
                previous.declaration == declaration && !previous.cancelled.is_cancelled(),
                "conflicting or cancelled native assignment for job {id}"
            );
            return Ok(());
        }
        if let Some(previous) = reservations.receipts.get(&id) {
            ensure!(
                previous.declaration == declaration,
                "conflicting terminal assignment for job {id}"
            );
            return Ok(());
        }
        if !reservations.can_admit(self.shared.capacity) {
            return Err(sccache::build_runtime::NativeServiceBusy.into());
        }
        let Entry::Vacant(entry) = reservations.active.entry(id) else {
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
        let cancelled = CancellationToken::new();
        let now = Instant::now();
        if let Some(trace) = &mut trace {
            trace.phase("staging_queue");
        }
        let trace_parent = trace.as_ref().map(PhaseTrace::context);
        entry.insert(Reservation {
            ticket: spec.ticket,
            scheduler_incarnation: spec.scheduler_incarnation,
            orphaned: false,
            declaration,
            accepted_at: now,
            phase_since: now,
            remaining,
            cancelled: cancelled.clone(),
            phase: NativeJobPhase::Queued,
            changes: tokio::sync::watch::channel(NativeJobPhase::Queued).0,
            trace,
        });
        let task = Staging {
            trace_parent,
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
            reservations.active.remove(&id);
            drop(reservations);
            drop(error);
            anyhow::bail!("native staging dispatcher unavailable");
        }
        reservations.mark_changed(id);
        drop(reservations);
        self.shared.queue_changed.send_replace(());
        Ok(())
    }

    pub(super) fn snapshot(&self) -> NativeQueueSnapshot {
        self.capture_snapshot(false)
    }

    fn capture_snapshot(&self, reset_report: bool) -> NativeQueueSnapshot {
        let mut reservations = self
            .shared
            .reservations
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let mut snapshot = self.queue_header(&reservations);
        snapshot.jobs = reservations.progress(Instant::now()).collect();
        if reset_report {
            reservations.reset_report();
        }
        drop(reservations);
        snapshot
    }

    fn queue_header(&self, reservations: &Reservations) -> NativeQueueSnapshot {
        if self.shared.capacity == 0 {
            return NativeQueueSnapshot::storage_only();
        }
        NativeQueueSnapshot {
            capacity: u32::try_from(self.shared.capacity)
                .unwrap_or(NativeQueueSnapshot::MAX_CAPACITY),
            compiler_slots: u32::try_from(self.shared.queue.width())
                .unwrap_or(NativeQueueSnapshot::MAX_CAPACITY),
            compiler_active: u32::try_from(self.shared.queue.active())
                .unwrap_or(NativeQueueSnapshot::MAX_CAPACITY),
            staging_slots: u32::try_from(self.shared.capacity)
                .unwrap_or(NativeQueueSnapshot::MAX_CAPACITY),
            publication_slots: u32::try_from(self.shared.capacity)
                .unwrap_or(NativeQueueSnapshot::MAX_CAPACITY),
            receipt_credits: u32::try_from(reservations.receipt_credits())
                .unwrap_or(NativeQueueSnapshot::MAX_CAPACITY),
            jobs: sccache::dist::JobMap::new(),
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
        for (id, entry) in &mut reservations.active {
            if entry.accepted_at >= cutoff {
                continue;
            }
            if entry.scheduler_incarnation != scheduler_incarnation && !entry.orphaned {
                entry.orphaned = true;
                entry.cancelled.cancel();
                removed += 1;
            } else if !known.contains(id) && !entry.cancelled.is_cancelled() {
                entry.cancelled.cancel();
                removed += 1;
            }
        }
        let retired = reservations.retire_incarnations(scheduler_incarnation, cutoff);
        let reconciled = reservations.reconcile_reporters(known, cutoff);
        drop(reservations);
        if reconciled || retired != 0 {
            self.shared.queue_changed.send_replace(());
        }
        removed + retired
    }

    async fn watch(&self, id: JobId, after: Option<NativeJobPhase>) -> Option<NativeJobPhase> {
        let mut changes = {
            let reservations = self
                .shared
                .reservations
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if let Some(entry) = reservations.active.get(&id) {
                if Some(entry.phase) != after {
                    return Some(entry.phase);
                }
                // Snapshot and subscription share the reservation lock. The
                // terminal handoff publishes the final phase before sender drop.
                entry.changes.subscribe()
            } else {
                return reservations
                    .receipts
                    .get(&id)
                    .and_then(|receipt| receipt.result.as_ref())
                    .map(|_| NativeJobPhase::Terminal);
            }
        };
        loop {
            let phase = *changes.borrow_and_update();
            if Some(phase) != after {
                return Some(phase);
            }
            if changes.changed().await.is_err() {
                let phase = *changes.borrow();
                return (Some(phase) != after).then_some(phase);
            }
        }
    }

    /// Polls only observe state; assignment already initiated execution.
    /// Terminal data survives lost responses until explicit acknowledgement.
    pub(super) fn poll(&self, id: JobId, request: NativeRunRequest) -> Result<NativeRunResult> {
        let mut reservations = self
            .shared
            .reservations
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if request == NativeRunRequest::Acknowledge {
            ensure!(
                !reservations.active.contains_key(&id),
                "cannot acknowledge an active native job"
            );
            let released = reservations.acknowledge(id);
            drop(reservations);
            if released.is_some() {
                self.shared.queue_changed.send_replace(());
            }
            drop(released);
            return Ok(NativeRunResult::Acknowledged);
        }
        if let Some(entry) = reservations.active.get(&id) {
            return Ok(NativeRunResult::Pending(entry.phase));
        }
        let result = reservations
            .receipts
            .get(&id)
            .and_then(|entry| entry.result.clone());
        drop(reservations);
        result.map_or(Ok(NativeRunResult::JobNotFound), |result| result.response())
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
            for entry in reservations.active.values() {
                entry.cancelled.cancel();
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
        self.completion_stop.cancel();
        join_async_stage(&mut self.completion_task);
        join_async_stage(&mut self.receipt_task);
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
