//! Native action admission, missing-input negotiation and verified delivery.
//! The compiler frontend owns discovery; this layer needs no client cache.

use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::OsStr,
    fs,
    io::{self, Read, Seek, Take},
    os::unix::{ffi::OsStrExt, fs::PermissionsExt, process::ExitStatusExt},
    path::{Path, PathBuf},
    process::{ExitStatus, Output},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use anyhow::{Context, Result, bail, ensure};
use futures::{StreamExt as _, stream::FuturesUnordered};
mod input_recovery;
mod input_sources;
use crate::output_staging::{StageDirectories, StagedFile};
use input_recovery::{DemandAttempt, InputFailure, InputRecovery, rejected_source};
use input_sources::InputSources;

#[cfg(test)]
use super::copy_verified;
use super::{NativeCacheClient, retryable_transport_error};
use crate::build_runtime::{
    ActionMode, BlobRef, ContentId, ExecutionSpec, MaterializedTree, OpenedBlob, OutputKind,
    PreparedTree, ResultId, ResultManifest, TreeId, TreeManifest, TreePath,
    wire::{
        AdmissionPolicy, BlobSourcePlan, ClientDeliveryObservation, EarlyArtifactReceipt,
        InputDemand, InputPoll, LinkOutputs, NativeAdmission, NativeRunResult, NativeStatus,
        RecomputeQuote, RecomputeQuoteReply, RecomputeQuoteRequest, RecomputeReserveRequest,
        ScheduleReply, Ticket, WorkerAllocation,
    },
};

/// Explicit client admission and delivery bounds.
#[derive(Clone)]
pub struct NativeBuildPolicy {
    pub mode: ActionMode,
    pub timeout: Duration,
    pub renewal_interval: Duration,
    pub max_result_bytes: u64,
    /// Restrict delivery permissions without changing the execution identity.
    pub delivery_umask: Option<u32>,
    /// Relocate verified split DWARF companion names before publication.
    pub relocate_split_dwarf: bool,
    /// Relocate GCC coverage coordinates for this caller.
    pub gcov_delivery: Option<Arc<super::CoverageDelivery>>,
}

impl NativeBuildPolicy {
    pub(super) fn artifact_delivery(&self) -> result_staging::ArtifactDelivery<'_> {
        self.gcov_delivery.as_ref().map_or(
            if self.relocate_split_dwarf {
                result_staging::ArtifactDelivery::SplitDwarf
            } else {
                result_staging::ArtifactDelivery::Exact
            },
            |gcov| result_staging::ArtifactDelivery::Gcov(gcov),
        )
    }
}

// Exact test reuse is deliberately separate from ordinary compiler cache
// policy: a cached action key alone is not sufficient to authorize delivery.
#[derive(Clone, Copy)]
struct ActionSelection<'a> {
    build: &'a NativeBuildPolicy,
    expected: Option<ResultId>,
}

impl<'a> ActionSelection<'a> {
    const fn ordinary(build: &'a NativeBuildPolicy) -> Self {
        Self {
            build,
            expected: None,
        }
    }

    fn accepts(self, manifest: &ResultManifest) -> Result<bool> {
        match self.expected {
            Some(expected) => Ok(manifest.id()? == expected),
            None => Ok(true),
        }
    }
    fn refresh_after_failure(
        self,
        started: Instant,
        error: anyhow::Error,
    ) -> Result<NativeBuildPolicy> {
        let remaining = self.build.timeout.saturating_sub(started.elapsed());
        if remaining.is_zero() {
            return Err(error).context("exact test result unavailable before action deadline");
        }
        debug!("exact test result delivery failed; executing test: {error:#}");
        Ok(NativeBuildPolicy {
            mode: ActionMode::Refresh,
            timeout: remaining,
            ..self.build.clone()
        })
    }
}

use crate::server::activity::{self, IntervalKind, Phase, TraceInterval};
use crate::{latency_trace::TraceContext, protocol::NativeBuildSource};

/// Native compiler response after all declared results have been delivered.
pub struct NativeBuildResult {
    pub source: NativeBuildSource,
    pub output: Output,
    pub manifest: Option<ResultManifest>,
}

/// An input reader that can be abandoned on a direct upload, or drained
/// exactly to its frame boundary when the caller supplied it over IPC.
#[derive(Clone)]
pub(super) struct InputBlob {
    reader: Arc<Mutex<Take<Box<dyn Read + Send>>>>,
    framed: bool,
}

impl InputBlob {
    pub(super) fn new(reader: Box<dyn Read + Send>, size: u64, framed: bool) -> Self {
        Self {
            reader: Arc::new(Mutex::new(reader.take(size))),
            framed,
        }
    }

    /// Complete the caller's payload frame regardless of the remote upload
    /// outcome. A verified `AlreadyStaged` reply may arrive before the HTTP
    /// body is consumed; the bounded IPC producer is still sending bytes.
    /// A framing failure is terminal, whereas an upload failure may be
    /// retryable after the stream has been realigned.
    fn upload_and_align(&self, upload: impl FnOnce(Self) -> Result<()>) -> Result<Result<()>> {
        let outcome = upload(self.clone());
        if outcome
            .as_ref()
            .is_err_and(anyhow::Error::is::<crate::build_runtime::LocalUploadError>)
        {
            // A failed producer cannot be safely drained or replayed. End
            // this input exchange rather than reading the broken source again.
            return outcome.map(Ok);
        }
        self.discard_unread()?;
        Ok(outcome)
    }

    fn discard_unread(&self) -> Result<()> {
        if self.framed {
            let mut reader = self
                .reader
                .lock()
                .map_err(|_| anyhow::anyhow!("native input reader poisoned"))?;
            io::copy(&mut *reader, &mut io::sink())?;
            ensure!(reader.limit() == 0, "truncated native IPC input frame");
            drop(reader);
        }
        Ok(())
    }
}

impl Read for InputBlob {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        self.reader
            .lock()
            .map_err(|_| io::Error::other("native input reader poisoned"))?
            .read(buffer)
    }
}

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub(super) enum NativeProgress {
    Phase(Phase),
    WaitForProducer(Option<TraceContext>),
    Assigned {
        job: u64,
        worker: crate::build_runtime::PeerId,
        worker_name: Option<String>,
    },
}

impl NativeProgress {
    pub(super) fn apply(self) {
        match self {
            Self::Phase(phase) => activity::phase(phase),
            Self::WaitForProducer(producer) => activity::wait_for_producer(producer),
            Self::Assigned {
                job,
                worker,
                worker_name,
            } => {
                activity::job(job, worker, worker_name);
                activity::phase(Phase::StageInputs);
            }
        }
    }
}

pub type OriginDependencyResolver = Box<
    dyn FnMut(
            &crate::build_runtime::wire::DependencyDemand,
        ) -> Result<(
            crate::build_runtime::wire::DependencyResolution,
            Vec<PreparedTree>,
            BTreeMap<String, PathBuf>,
        )> + Send,
>;
pub(super) type EarlyGroups = BTreeMap<String, Arc<super::result_session::NativeResultSession>>;

#[derive(PartialEq, Eq)]
enum ProducerWait {
    Idle,
    Waiting(Option<TraceContext>),
}

fn report_waiting_producer(
    inputs: &mut impl InputProvider,
    trace: Option<TraceContext>,
    waiting: &mut ProducerWait,
    producer: Option<TraceContext>,
) -> Result<()> {
    let producer =
        producer.filter(|producer| trace.is_none_or(|own| own.trace_id != producer.trace_id));
    if *waiting != ProducerWait::Waiting(producer) {
        inputs.progress(NativeProgress::WaitForProducer(producer))?;
        *waiting = ProducerWait::Waiting(producer);
    }
    Ok(())
}

pub(super) trait InputProvider {
    fn resolve_dependency(
        &mut self,
        _demand: &crate::build_runtime::wire::DependencyDemand,
    ) -> Result<crate::build_runtime::wire::DependencyResolution> {
        bail!("native action has no origin linker resolver")
    }

    fn reset_dependencies(&mut self) {}

    fn link_outputs(&self) -> Option<&LinkOutputs> {
        None
    }

    fn effective_spec<'s>(
        &self,
        spec: &'s ExecutionSpec,
    ) -> Result<std::borrow::Cow<'s, ExecutionSpec>> {
        match self.link_outputs() {
            Some(outputs) if !outputs.is_empty() => {
                Ok(std::borrow::Cow::Owned(spec.with_link_outputs(outputs)?))
            }
            _ => Ok(std::borrow::Cow::Borrowed(spec)),
        }
    }

    fn trace_context(&self) -> Option<TraceContext> {
        activity::trace_context()
    }

    fn progress(&mut self, progress: NativeProgress) -> Result<()> {
        progress.apply();
        Ok(())
    }
    fn early_groups(&self) -> EarlyGroups {
        BTreeMap::new()
    }

    fn early_artifact(&mut self, _receipt: EarlyArtifactReceipt) -> Result<()> {
        bail!("unexpected early artifact")
    }

    fn manifest(&mut self, tree: TreeId) -> Result<TreeManifest>;
    fn open_blob(&mut self, tree: TreeId, blob: BlobRef) -> Result<Option<InputBlob>>;
}

pub(super) struct LocalInputs<'a> {
    sources: InputSources,
    early: Option<EarlyLocal<'a>>,
    dependency_resolver: Option<OriginDependencyResolver>,
    link_outputs: LinkOutputs,
    link_destinations: BTreeMap<String, PathBuf>,
}

struct EarlyLocal<'a> {
    requested: &'a BTreeSet<String>,
    destinations: &'a super::intermediate::Destinations,
    groups: EarlyGroups,
    umask: Option<u32>,
    max_result_bytes: u64,
    action: &'a super::action::ActionControl,
}

impl<'a> LocalInputs<'a> {
    pub(super) fn new(spec: &ExecutionSpec, inputs: &[PreparedTree]) -> Result<Self> {
        spec.validate()?;
        Ok(Self {
            sources: InputSources::new(inputs, &spec.input_trees())?,
            early: None,
            dependency_resolver: None,
            link_outputs: BTreeMap::new(),
            link_destinations: BTreeMap::new(),
        })
    }

    pub(super) fn with_dependency_resolver(
        mut self,
        resolver: Option<OriginDependencyResolver>,
    ) -> Self {
        self.dependency_resolver = resolver;
        self
    }

    fn enable_early(
        &mut self,
        spec: &'a ExecutionSpec,
        destinations: &'a super::intermediate::Destinations,
        groups: &BTreeMap<Ticket, Arc<super::result_session::NativeResultSession>>,
        policy: &NativeBuildPolicy,
        action: &'a super::action::ActionControl,
    ) -> Result<()> {
        let groups =
            super::result_session::early_groups(destinations.early_sessions(spec), groups)?;
        if !groups.is_empty() {
            self.early = Some(EarlyLocal {
                requested: &spec.early_outputs,
                destinations,
                groups,
                umask: policy.delivery_umask,
                max_result_bytes: policy.max_result_bytes,
                action,
            });
        }
        Ok(())
    }

    pub(super) fn final_destinations(
        &self,
        spec: &ExecutionSpec,
        initial: &BTreeMap<String, PathBuf>,
        destinations: &super::intermediate::Destinations,
    ) -> Result<Option<super::intermediate::Destinations>> {
        if self.link_destinations.is_empty() {
            return Ok(None);
        }
        let mut combined = initial.clone();
        for (name, path) in &self.link_destinations {
            ensure!(
                combined.insert(name.clone(), path.clone()).is_none(),
                "late linker delivery overlaps initial destination"
            );
        }
        let mut verified = verify_destinations(spec, &combined)?;
        verified.retain(|name, _| self.link_destinations.contains_key(name));
        Ok(Some(destinations.with_eager_companions(verified)?))
    }

    fn matching_sources(&self, blob: BlobRef) -> impl Iterator<Item = OpenedBlob> + '_ {
        self.sources.local(blob)
    }

    pub(super) fn tree(&self, id: TreeId) -> Result<&PreparedTree> {
        self.sources.tree(id)
    }

    pub(super) fn open_source(&self, tree: TreeId, blob: BlobRef) -> Result<Option<OpenedBlob>> {
        self.sources.open(tree, blob)
    }
}

impl InputProvider for LocalInputs<'_> {
    fn resolve_dependency(
        &mut self,
        demand: &crate::build_runtime::wire::DependencyDemand,
    ) -> Result<crate::build_runtime::wire::DependencyResolution> {
        if demand.sequence == 0 {
            self.reset_dependencies();
        }
        let (resolution, trees, destinations) =
            self.dependency_resolver
                .as_mut()
                .context("missing origin linker resolver")?(demand)?;
        ensure!(
            resolution.outputs.keys().eq(destinations.keys()),
            "late linker destination contract mismatch"
        );
        for tree in trees {
            self.sources.insert(tree)?;
        }
        self.link_outputs.clone_from(&resolution.outputs);
        self.link_destinations = destinations;
        Ok(resolution)
    }

    fn reset_dependencies(&mut self) {
        self.sources.reset_dependencies();
        self.link_outputs.clear();
        self.link_destinations.clear();
    }

    fn link_outputs(&self) -> Option<&LinkOutputs> {
        Some(&self.link_outputs)
    }

    fn early_groups(&self) -> EarlyGroups {
        self.early
            .as_ref()
            .map_or_else(BTreeMap::new, |early| early.groups.clone())
    }

    fn early_artifact(&mut self, receipt: EarlyArtifactReceipt) -> Result<()> {
        let early = self.early.as_ref().context("unexpected early output")?;
        ensure!(
            receipt.blob.size <= early.max_result_bytes,
            "early output exceeds result size limit"
        );
        early
            .destinations
            .install_early(early.requested, receipt, early.umask, early.action)
    }

    fn manifest(&mut self, tree: TreeId) -> Result<TreeManifest> {
        Ok(self.tree(tree)?.manifest().clone())
    }

    fn open_blob(&mut self, tree: TreeId, blob: BlobRef) -> Result<Option<InputBlob>> {
        Ok(self
            .open_source(tree, blob)?
            .map(|reader| InputBlob::new(reader.into_reader(), blob.size, false)))
    }
}

enum StagedOutput {
    File(StagedFile),
    FileWithParents(StagedFile, u32),
    Append(StagedFile, u32),
    Tree(MaterializedTree),
}

impl StagedOutput {
    fn publish(self, path: &Path) -> Result<()> {
        match self {
            Self::File(file) => {
                file.persist(path)?;
            }
            Self::FileWithParents(file, mode) => {
                file.persist_creating_parents(path, mode)?;
            }
            Self::Append(file, mode) => {
                use std::os::unix::fs::OpenOptionsExt as _;
                let mut file = file.open()?;
                file.rewind()?;
                let mut options = fs::OpenOptions::new();
                options
                    .append(true)
                    .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
                let mut destination =
                    sccache_build::process_spawn::ProtectedFile::open(|| -> Result<_> {
                        match options.clone().create_new(true).mode(mode).open(path) {
                            Ok(file) => {
                                file.set_permissions(fs::Permissions::from_mode(mode))?;
                                Ok(file)
                            }
                            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                                Ok(options.open(path)?)
                            }
                            Err(error) => Err(error.into()),
                        }
                    })?;
                ensure!(
                    destination.metadata()?.is_file(),
                    "native output destination is not a regular file"
                );
                io::copy(&mut file, &mut destination)?;
            }
            Self::Tree(tree) => tree.publish(path)?,
        }
        Ok(())
    }
}

pub(super) struct Pin<'a> {
    client: &'a NativeCacheClient,
    pub(super) ticket: Ticket,
    trace: Option<TraceContext>,
    assigned: bool,
    selected: BTreeSet<String>,
    delivery: Option<ClientDeliveryObservation>,
}

impl Drop for Pin<'_> {
    fn drop(&mut self) {
        let result = self.delivery.map_or_else(
            || self.client.close(self.ticket),
            |observation| self.client.close_delivered(self.ticket, observation),
        );
        if let Err(error) = result {
            debug!("native session could not be closed: {error:#}");
        }
    }
}

/// An action is either ready for verified delivery under a live result
/// lease, or returned compiler failure diagnostics without a cache entry.
pub(super) enum Outcome<'a> {
    Ready {
        delivery: Box<Delivery<'a>>,
        source: NativeBuildSource,
        manifest: ResultManifest,
    },
    Failed {
        source: NativeBuildSource,
        failure: NativeRunResult,
    },
}

/// Reset an exclusively owned private staging descriptor after a failed transfer.
pub(super) use super::reset_file;

pub(super) type BlobDownload<'a> =
    dyn FnMut(&mut [(BlobRef, sccache_build::process_spawn::ProtectedFile)]) -> Result<()> + 'a;

type ResultPlans = (Instant, BTreeMap<ContentId, BlobSourcePlan>);

pub(super) struct Delivery<'a> {
    pin: Pin<'a>,
    publication: Option<Box<Publication>>,
    plans: Option<ResultPlans>,
}

pub(super) struct Publication {
    allocation: WorkerAllocation,
    manifest: ResultManifest,
    deadline: Instant,
    max_result_bytes: u64,
}

impl Publication {
    fn confirm(&self, pin: &Pin<'_>) -> Result<()> {
        let manifest = pin.client.await_result_commit(pin.ticket, self.deadline)?;
        ensure!(
            manifest == self.manifest,
            "native committed result differs from negotiation"
        );
        // Durable publication is authoritative. Acknowledge promptly to
        // release the worker reservation, but do not wait for a lost RPC.
        let remaining = self
            .deadline
            .saturating_duration_since(Instant::now())
            .min(sccache_timing::timeouts().worker_completion_ack());
        if !remaining.is_zero() {
            let _ = pin
                .client
                .run_worker(&self.allocation, remaining, self.max_result_bytes);
        }
        Ok(())
    }
}

impl<'a> Delivery<'a> {
    pub(super) fn renewal(&self, interval: Duration) -> Result<super::renewal::Renewal> {
        super::renewal::Renewal::start(self.pin.client.clone(), self.pin.ticket, interval)
    }

    /// The original hit stays leased by the caller through comparison and
    /// assignment. Only an admitted alternate is allowed to replace it.
    pub(super) fn consider_recompute(
        &mut self,
        spec: &ExecutionSpec,
        missing: BTreeMap<ContentId, u64>,
        inputs: &mut impl InputProvider,
        policy: &NativeBuildPolicy,
    ) -> Result<Option<Outcome<'a>>> {
        if self.pin.assigned || policy.mode != ActionMode::Reuse || missing.is_empty() {
            return Ok(None);
        }
        let client = self.pin.client;
        let start = Instant::now();
        client.check_action()?;
        let Some((retrieval, rtt)) = self.retrieval_comparison(&missing, policy.timeout)? else {
            return Ok(None);
        };
        let comparison = RecomputeQuoteRequest {
            ticket: self.pin.ticket,
            spec: spec.clone(),
            selected: self.pin.selected.clone(),
            missing,
            declared: BTreeMap::new(),
            receiver: client.delivery_rates(),
        };
        // Charge measured negotiation time and the remaining RPCs. An
        // optional comparison cannot consume the ordinary delivery budget.
        let budget = retrieval.min(policy.timeout);
        let Some((token, quote)) =
            request_recompute_quote(client, comparison, inputs, budget, start, rtt)?
        else {
            return Ok(None);
        };
        let Some(max_cost) = comparison_budget(budget, start.elapsed(), rtt, 2) else {
            return Ok(None);
        };
        if quote.cost >= max_cost {
            return Ok(None);
        }
        let reservation = RecomputeReserveRequest {
            hit: self.pin.ticket,
            token,
            quote,
            max_cost,
            trace: self.pin.trace,
        };
        let ticket = match client.reserve_alternate(reservation) {
            Ok(Some(ticket)) => ticket,
            Ok(None) => return Ok(None),
            Err(error) => {
                debug!("optional alternate reservation unavailable: {error:#}");
                return Ok(None);
            }
        };
        let pin = Pin {
            client,
            ticket,
            trace: self.pin.trace,
            assigned: false,
            selected: self.pin.selected.clone(),
            delivery: None,
        };
        client.check_action()?;
        let Some(timeout) = comparison_budget(budget, start.elapsed(), quote.cost, 1) else {
            return Ok(None);
        };
        // The schedule transaction reprices the exact alternate. Closing an
        // unassigned ticket cancels its single-flight reservation.
        let allocation = match client.schedule_with_retry(&pin, spec, Instant::now(), timeout) {
            Ok(ScheduleReply::Assigned(allocation)) => allocation,
            Ok(ScheduleReply::Unavailable { .. }) => return Ok(None),
            Err(error) => {
                debug!("optional alternate assignment unavailable: {error:#}");
                return Ok(None);
            }
        };
        ensure!(
            allocation.peer == quote.worker,
            "recompute assigned a different worker"
        );
        info!(
            "native result recomputation selected: retrieval {retrieval:?}, alternate {:?}, worker {}",
            quote.cost, allocation.peer
        );
        client
            .run_allocated(pin, allocation, spec, inputs, policy, start)
            .map(Some)
    }

    fn retrieval_comparison(
        &mut self,
        missing: &BTreeMap<ContentId, u64>,
        timeout: Duration,
    ) -> Result<Option<(Duration, Duration)>> {
        use crate::dist::cluster_routes::Transfer;
        use sccache_peer_identity::Role;
        let client = self.pin.client;
        let rates = client.peer_download_rates();
        let Some(slowest) = rates.iter().map(|rate| rate.logical_bytes_per_second).min() else {
            return Ok(None);
        };
        let Some(rtt) = client
            .routes
            .delivery_routes(
                client.peer.scheduler_id(),
                Role::Scheduler,
                &client.cache_routes(),
                Transfer::DownloadWire(0),
            )
            .into_iter()
            .filter(|route| route.measured)
            .map(|route| route.setup)
            .min()
        else {
            return Ok(None);
        };
        let bytes = missing.values().map(|&size| u128::from(size)).sum::<u128>();
        let possible = Duration::from_nanos(
            u64::try_from(
                bytes
                    .saturating_mul(1_000_000_000)
                    .div_ceil(u128::from(slowest)),
            )
            .unwrap_or(u64::MAX),
        );
        // Cheap hits do not perform additional WAN discovery at all.
        if possible <= rtt.saturating_mul(3) {
            return Ok(None);
        }
        let blobs = missing
            .iter()
            .map(|(&id, &size)| BlobRef { id, size })
            .collect::<Vec<_>>();
        let obtained = Instant::now();
        let budget = possible.min(timeout).min(client.timeout);
        let runtime = crate::http_client::io_runtime()?;
        let deadline = obtained
            .checked_add(budget)
            .context("result comparison deadline overflow")?;
        let plans = runtime.block_on(client.source_plans_until(
            "blob_sources",
            self.pin.ticket,
            &blobs,
            Some(deadline),
        ));
        client.check_action()?;
        let cost = client.measured_result_cost(missing, &plans);
        self.plans = Some((obtained, plans));
        Ok(cost.map(|cost| (cost, rtt)))
    }

    pub(super) fn retain(
        &mut self,
        session: &super::result_session::NativeResultSession,
        manifest: &ResultManifest,
        interval: Duration,
    ) -> Result<()> {
        let Self {
            pin, publication, ..
        } = self;
        pin.client.with_renewal(pin.ticket, interval, |check| {
            check()?;
            if let Some(pending) = publication.take() {
                pending.confirm(pin)?;
            }
            session.retain(pin.client, pin.ticket, manifest)
        })
    }

    pub(super) fn with_download<T>(
        &mut self,
        renewal_interval: Duration,
        declared: &BTreeMap<crate::build_runtime::ContentId, u64>,
        operation: impl FnOnce(&mut BlobDownload<'_>) -> Result<T>,
    ) -> Result<T> {
        let Self {
            pin,
            publication,
            plans,
        } = self;
        let started = Instant::now();
        let (value, observation) =
            pin.client
                .with_renewal(pin.ticket, renewal_interval, |check| {
                    let mut delivery = super::peer_delivery::ResultDelivery::new(
                        pin.client,
                        pin.ticket,
                        declared,
                        publication.as_ref().map(|pending| pending.deadline),
                        pin.trace,
                    );
                    if let Some((obtained, plans)) = plans.take() {
                        delivery.seed(plans, obtained);
                    }
                    let result = operation(&mut |files| {
                        check()?;
                        delivery.download_batch(files, check)
                    })?;
                    check()?;
                    if let Some(publication) = publication {
                        publication.confirm(pin)?;
                    }
                    Ok((result, delivery.observation(started.elapsed())))
                })?;
        *publication = None;
        if pin.assigned {
            pin.delivery = Some(observation);
        }
        Ok(value)
    }
}

fn request_recompute_quote(
    client: &NativeCacheClient,
    mut comparison: RecomputeQuoteRequest,
    inputs: &mut impl InputProvider,
    budget: Duration,
    start: Instant,
    rtt: Duration,
) -> Result<Option<(Ticket, RecomputeQuote)>> {
    comparison.spec.validate()?;
    let input_trees = comparison.spec.input_trees();
    loop {
        let Some(timeout) = comparison_budget(budget, start.elapsed(), rtt, 2) else {
            return Ok(None);
        };
        let reply: Result<RecomputeQuoteReply> =
            client.control_with_timeout("quote_recompute", &comparison, timeout);
        match reply {
            Ok(RecomputeQuoteReply::Quote { token, quote }) => return Ok(Some((token, quote))),
            Ok(RecomputeQuoteReply::MissingInputs { trees }) => {
                ensure!(!trees.is_empty(), "empty recompute manifest request");
                for id in trees {
                    ensure!(input_trees.contains(&id), "undeclared recompute input tree");
                    let manifest = inputs.manifest(id)?;
                    ensure!(manifest.id()? == id, "incorrect recompute input manifest");
                    ensure!(
                        comparison.declared.insert(id, manifest).is_none(),
                        "recompute manifest rejected"
                    );
                }
            }
            Ok(RecomputeQuoteReply::Unavailable) => return Ok(None),
            Err(error) => {
                debug!("optional alternate quote unavailable: {error:#}");
                return Ok(None);
            }
        }
    }
}

fn comparison_budget(
    total: Duration,
    elapsed: Duration,
    control: Duration,
    calls: u32,
) -> Option<Duration> {
    let remaining = total
        .checked_sub(elapsed)?
        .checked_sub(control.saturating_mul(calls))?;
    (!remaining.is_zero()).then_some(remaining)
}

impl NativeCacheClient {
    /// Admit an exact native action, supply only absent inputs, and execute
    /// on a scheduler-assigned worker when needed. Results use the fastest
    /// authorized verified source.
    /// The caller may select any subset of declared outputs (including none).
    /// All outputs are still captured and validated under the same action key.
    /// No result is repackaged into the legacy cache.
    ///
    /// # Errors
    /// Returns an error for incomplete inputs, invalid destinations, admission,
    /// scheduling, transfer or output installation failures.
    pub fn run_action(
        &self,
        spec: &ExecutionSpec,
        inputs: &[PreparedTree],
        destinations: &BTreeMap<String, PathBuf>,
        policy: &NativeBuildPolicy,
    ) -> Result<NativeBuildResult> {
        self.run_action_inner(
            spec,
            inputs,
            destinations,
            ActionSelection::ordinary(policy),
            None,
            (BTreeSet::new(), None),
        )
    }

    pub(super) fn run_action_exact(
        &self,
        spec: &ExecutionSpec,
        inputs: &[PreparedTree],
        destinations: &BTreeMap<String, PathBuf>,
        policy: &NativeBuildPolicy,
        expected: ResultId,
    ) -> Result<NativeBuildResult> {
        ensure!(
            policy.mode == ActionMode::Reuse,
            "exact result selection requires reuse"
        );
        self.run_action_inner(
            spec,
            inputs,
            destinations,
            ActionSelection {
                build: policy,
                expected: Some(expected),
            },
            None,
            (BTreeSet::new(), None),
        )
    }

    pub(crate) fn run_action_retained(
        &self,
        spec: &ExecutionSpec,
        inputs: &[PreparedTree],
        destinations: &BTreeMap<String, PathBuf>,
        policy: &NativeBuildPolicy,
        retention: (&super::result_session::Registry, u32),
        delivery: (BTreeSet<Ticket>, Option<OriginDependencyResolver>),
    ) -> Result<NativeBuildResult> {
        self.run_action_inner(
            spec,
            inputs,
            destinations,
            ActionSelection::ordinary(policy),
            Some(retention),
            delivery,
        )
    }

    fn run_action_inner(
        &self,
        spec: &ExecutionSpec,
        inputs: &[PreparedTree],
        destinations: &BTreeMap<String, PathBuf>,
        selection: ActionSelection<'_>,
        retention: Option<(&super::result_session::Registry, u32)>,
        delivery: (BTreeSet<Ticket>, Option<OriginDependencyResolver>),
    ) -> Result<NativeBuildResult> {
        let client = if self.action.is_some() {
            self.clone()
        } else {
            self.clone()
                .for_action(super::action::ActionControl::new(selection.build.timeout)?)
        };
        client
            .run_action_scoped(spec, inputs, destinations, selection, retention, delivery)
            .map_err(|error| client.recover_error(error))
    }

    #[expect(
        clippy::too_many_lines,
        reason = "one action owns admission, verified download, retention and installation"
    )]
    fn run_action_scoped(
        &self,
        spec: &ExecutionSpec,
        inputs: &[PreparedTree],
        destinations: &BTreeMap<String, PathBuf>,
        selection: ActionSelection<'_>,
        retention: Option<(&super::result_session::Registry, u32)>,
        (mut retained, resolver): (BTreeSet<Ticket>, Option<OriginDependencyResolver>),
    ) -> Result<NativeBuildResult> {
        self.check_action()?;
        let policy = selection.build;
        let started = Instant::now();
        let initial_destinations = verify_destinations(spec, destinations)?;
        let destinations = super::intermediate::Destinations::new(
            spec,
            initial_destinations.clone(),
            policy.artifact_delivery(),
        )?;
        let mut inputs = LocalInputs::new(spec, inputs)?.with_dependency_resolver(resolver);
        retained.extend(destinations.sessions());
        let groups = super::result_session::resolve_groups(retained, retention)?;
        let action = self
            .action
            .as_ref()
            .context("missing native action lifetime")?;
        inputs.enable_early(spec, &destinations, &groups, policy, action)?;
        let selected = destinations.eager.keys().cloned().collect();
        let mut outcome = self.acquire_action_checked(spec, &mut inputs, selection, &selected)?;
        loop {
            self.check_action()?;
            match outcome {
                Outcome::Ready {
                    mut delivery,
                    source,
                    manifest,
                } => {
                    inputs.progress(NativeProgress::Phase(Phase::RestoreOutputs))?;
                    let renewal = delivery.renewal(policy.renewal_interval)?;
                    let effective_spec = inputs.effective_spec(spec)?;
                    let late_destinations = inputs.final_destinations(
                        &effective_spec,
                        &initial_destinations,
                        &destinations,
                    )?;
                    let final_destinations = late_destinations.as_ref().unwrap_or(&destinations);
                    let (prepared, declared) = prepare_result(
                        &effective_spec,
                        &manifest,
                        &final_destinations.eager,
                        &inputs,
                        policy.max_result_bytes,
                        policy.delivery_umask,
                        policy.artifact_delivery(),
                    )?;
                    if source == NativeBuildSource::Hit
                        && manifest.success()
                        && selection.expected.is_none()
                        && !spec.discovers_dependencies()
                    {
                        let _interval = TraceInterval::new(IntervalKind::ResultComparison);
                        if let Some(replacement) = delivery.consider_recompute(
                            spec,
                            prepared.missing(),
                            &mut inputs,
                            policy,
                        )? {
                            drop(prepared);
                            drop(renewal);
                            outcome = replacement;
                            continue;
                        }
                    }
                    let staged = renewal.finish().and_then(|()| {
                        delivery.with_download(policy.renewal_interval, &declared, |download| {
                            prepared.download(download)
                        })
                    });
                    let staged = match staged {
                        Ok(staged) => staged,
                        Err(error)
                            if source == NativeBuildSource::Hit && selection.expected.is_some() =>
                        {
                            // No destination or retention group has been changed.
                            // The trusted payload could not be verified and delivered.
                            drop(delivery);
                            let refresh = selection.refresh_after_failure(started, error)?;
                            outcome =
                                self.acquire_action(spec, &mut inputs, &refresh, &selected)?;
                            continue;
                        }
                        Err(error) => return Err(error),
                    };
                    {
                        let _interval = TraceInterval::new(IntervalKind::ResultFinalize);
                        if manifest.success() {
                            for group in groups.values() {
                                delivery.retain(group, &manifest, policy.renewal_interval)?;
                            }
                        }
                    }
                    let _interval = TraceInterval::new(IntervalKind::ResultInstall);
                    let output = staged.install_action(
                        action,
                        final_destinations,
                        &manifest,
                        policy.delivery_umask,
                    )?;
                    return Ok(NativeBuildResult {
                        source,
                        output,
                        manifest: manifest.success().then_some(manifest),
                    });
                }
                Outcome::Failed { source, failure } => {
                    return Ok(NativeBuildResult {
                        source,
                        output: failed_output(failure)?,
                        manifest: None,
                    });
                }
            }
        }
    }

    pub(super) fn acquire_action(
        &self,
        spec: &ExecutionSpec,
        inputs: &mut impl InputProvider,
        policy: &NativeBuildPolicy,
        selected: &BTreeSet<String>,
    ) -> Result<Outcome<'_>> {
        self.acquire_action_checked(spec, inputs, ActionSelection::ordinary(policy), selected)
    }

    fn replay_dependency_discovery(
        &self,
        (reservation, ticket, trace, resumed): (
            &mut super::admission::Reservation<'_>,
            Ticket,
            Option<TraceContext>,
            bool,
        ),
        spec: &mut ExecutionSpec,
        manifest: &ResultManifest,
        inputs: &mut impl InputProvider,
        renewal_interval: Duration,
    ) -> Result<bool> {
        use crate::build_runtime::wire::{
            DependencyDecision, DependencyDemand, DependencyDiscovery,
        };
        let blob = DependencyDiscovery::reference(manifest)?;
        ensure!(
            blob.size <= self.metadata_limit,
            "link discovery exceeds metadata limit"
        );
        let pin = self.admission_pin(
            reservation,
            ticket,
            trace,
            &BTreeSet::from([crate::build_runtime::wire::DEPENDENCY_DISCOVERY_OUTPUT.to_owned()]),
            resumed,
            inputs,
        )?;
        let mut delivery = Delivery {
            pin,
            publication: None,
            plans: None,
        };
        let mut file = sccache_build::process_spawn::ProtectedFile::open(tempfile::tempfile)?;
        delivery.with_download(
            renewal_interval,
            &BTreeMap::from([(blob.id, blob.size)]),
            |download| download(&mut [(blob, file.try_clone()?)]),
        )?;
        file.rewind()?;
        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes)?;
        let discovery = DependencyDiscovery::decode(
            &bytes,
            spec.runtime_dependencies,
            spec.late_link.is_some(),
        )?;
        drop(delivery);
        match discovery {
            discovery @ (DependencyDiscovery::Runtime(_)
            | DependencyDiscovery::WorkingRuntime(_)) => {
                let request = match discovery {
                    DependencyDiscovery::Runtime(replay) => {
                        crate::build_runtime::wire::DependencyRequest::Replay(replay)
                    }
                    DependencyDiscovery::WorkingRuntime(replay) => {
                        crate::build_runtime::wire::DependencyRequest::ReplayWorking(replay)
                    }
                    DependencyDiscovery::Link(_) => unreachable!(),
                };
                let demand = DependencyDemand {
                    sequence: 0,
                    request,
                };
                let resolution = inputs.resolve_dependency(&demand)?;
                let DependencyDecision::Verified { evidence, .. } = resolution.decision else {
                    return Ok(false);
                };
                *spec = spec.with_link_outputs(&resolution.outputs)?;
                spec.root = resolution.root;
                spec.resolve_dependencies(Some(evidence))?;
            }
            DependencyDiscovery::Link(links) => {
                let attempt_root = spec.root.id;
                for (sequence, request) in links.into_iter().enumerate() {
                    let demand = DependencyDemand {
                        sequence: u32::try_from(sequence)?,
                        request: crate::build_runtime::wire::DependencyRequest::Link(Box::new(
                            request,
                        )),
                    };
                    let resolution = match inputs.resolve_dependency(&demand) {
                        Ok(resolution) => resolution,
                        Err(error) => {
                            debug!("dependency receipt cannot be replayed: {error:#}");
                            return Ok(false);
                        }
                    };
                    if !matches!(resolution.decision, DependencyDecision::Link(_)) {
                        return Ok(false);
                    }
                    if let Err(error) = resolution.validate(
                        &demand,
                        &spec.root,
                        attempt_root,
                        &BTreeMap::new(),
                        &BTreeMap::new(),
                        false,
                    ) {
                        debug!("dependency receipt cannot be replayed: {error:#}");
                        return Ok(false);
                    }
                    spec.root = resolution.root;
                }
                spec.resolve_dependencies(None)?;
            }
        }
        Ok(true)
    }

    #[expect(
        clippy::too_many_lines,
        reason = "one admission state machine owns the reservation and its retry transitions"
    )]
    fn acquire_action_checked(
        &self,
        spec: &ExecutionSpec,
        inputs: &mut impl InputProvider,
        selection: ActionSelection<'_>,
        selected: &BTreeSet<String>,
    ) -> Result<Outcome<'_>> {
        let policy = selection.build;
        validate_policy(policy)?;
        let mut mode = policy.mode;
        let mut rejected_discoveries = BTreeSet::new();
        let mut replay_started = None;
        spec.validate()?;
        let initial = spec;
        let mut spec = initial.clone();
        let mut input_trees = spec.input_trees();
        inputs.progress(NativeProgress::Phase(Phase::CacheLookup))?;
        let start = Instant::now();
        let mut declared = BTreeMap::new();
        let mut accepted_inputs = BTreeSet::new();
        let trace = inputs.trace_context();
        let mut waiting = ProducerWait::Idle;
        let mut reservation = super::admission::Reservation::open(self, self.timeout)?;

        loop {
            self.check_action()?;
            let remaining = policy.timeout.saturating_sub(start.elapsed());
            ensure!(!remaining.is_zero(), "native admission timed out");
            let discovers = spec.discovers_dependencies();
            let replaying = initial.discovers_dependencies() && !discovers;
            let query = AdmissionPolicy {
                mode,
                rejected_discoveries: if discovers {
                    rejected_discoveries.clone()
                } else {
                    BTreeSet::new()
                },
            };
            let admission = reservation.admit(trace, &spec, &query, &declared)?;
            accepted_inputs.extend(declared.keys().copied());
            declared.clear();
            let exact_miss = replaying
                && matches!(
                    admission,
                    NativeAdmission::MissingInputs { .. } | NativeAdmission::Compile { .. }
                );
            let resumed = !matches!(admission, NativeAdmission::InFlight { .. })
                && std::mem::replace(&mut waiting, ProducerWait::Idle) != ProducerWait::Idle;
            match admission {
                NativeAdmission::Hit {
                    ticket,
                    manifest,
                    discovery_generation,
                } => {
                    ensure!(
                        mode == ActionMode::Reuse,
                        "forced execution returned a cache hit"
                    );
                    if discovers {
                        let generation =
                            discovery_generation.context("missing discovery generation")?;
                        ensure!(
                            rejected_discoveries.insert(generation),
                            "scheduler repeated an excluded discovery generation"
                        );
                        let replay_start = trace
                            .filter(|_| initial.runtime_dependencies.observes())
                            .map(|_| (crate::latency_trace::unix_nanos(), Instant::now()));
                        if self.replay_dependency_discovery(
                            (&mut reservation, ticket, trace, resumed),
                            &mut spec,
                            &manifest,
                            inputs,
                            policy.renewal_interval,
                        )? {
                            replay_started = replay_start;
                        } else {
                            spec = initial.clone();
                        }
                    } else {
                        ensure!(
                            discovery_generation.is_none(),
                            "unexpected discovery generation"
                        );
                        let mut selected = selected.clone();
                        if let Some(outputs) = inputs.link_outputs() {
                            selected.extend(outputs.keys().cloned());
                        }
                        let pin = self.admission_pin(
                            &mut reservation,
                            ticket,
                            trace,
                            &selected,
                            resumed,
                            inputs,
                        )?;
                        if selection.accepts(&manifest)? {
                            return Ok(Outcome::Ready {
                                delivery: Box::new(Delivery {
                                    pin,
                                    publication: None,
                                    plans: None,
                                }),
                                source: NativeBuildSource::Hit,
                                manifest,
                            });
                        }
                        // Reject the receipt before any output staging or transfer.
                        drop(pin);
                        if replaying {
                            spec = initial.clone();
                        } else {
                            mode = ActionMode::Refresh;
                        }
                    }
                }
                NativeAdmission::InFlight {
                    producer,
                    generation,
                } => {
                    self.check_action()?;
                    report_waiting_producer(inputs, trace, &mut waiting, producer)?;
                    // No speculative duplicate compilation. A new successful
                    // discovery publication has a new catalog generation,
                    // even if its receipt bytes have not changed.
                    reservation.wait_for_producer(
                        generation,
                        policy.timeout.saturating_sub(start.elapsed()),
                    )?;
                    continue;
                }
                NativeAdmission::MissingInputs { trees } => {
                    if replaying {
                        // This candidate has no live exact result. Do not
                        // prepare inputs for a compilation we cannot authorize.
                        spec = initial.clone();
                    } else {
                        self.check_action()?;
                        if resumed {
                            inputs.progress(NativeProgress::Phase(Phase::CacheLookup))?;
                        }
                        ensure!(
                            accepted_inputs.is_disjoint(&trees),
                            "scheduler requested an already accepted input"
                        );
                        self.declare_missing_inputs(
                            &mut declared,
                            &input_trees,
                            trees,
                            inputs,
                            start,
                            policy.timeout,
                        )?;
                        continue;
                    }
                }
                NativeAdmission::Compile { ticket } => {
                    let pin = self.admission_pin(
                        &mut reservation,
                        ticket,
                        trace,
                        selected,
                        resumed,
                        inputs,
                    )?;
                    if replaying {
                        // Discovery only predicts the closure. An exact-result
                        // miss must try remaining receipts before reserving
                        // the original continuation, never compile directly
                        // using an old receipt's inputs.
                        drop(pin);
                        spec = initial.clone();
                    } else if selection.expected.is_some() && mode == ActionMode::Reuse {
                        // The expected receipt has no live owner. Release the
                        // ordinary reuse reservation before mandatory refresh.
                        drop(pin);
                        mode = ActionMode::Refresh;
                    } else {
                        let effective = NativeBuildPolicy {
                            mode,
                            ..policy.clone()
                        };
                        return self.run_admitted(pin, &spec, inputs, &effective, start);
                    }
                }
            }
            if exact_miss && initial.runtime_dependencies.observes() {
                // Count exact misses independently from provisional discovery misses,
                // and measure replay plus exact admission (including producer waits).
                debug!("verified runtime replay missed exact result");
                if let (Some(parent), Some((start, clock))) = (trace, replay_started.take()) {
                    crate::latency_trace::submit(vec![crate::latency_trace::LatencySpan::child(
                        parent,
                        "sccache-client",
                        "verified_runtime_replay_exact_miss",
                        start,
                        start.saturating_add(crate::latency_trace::nanos(clock.elapsed())),
                    )]);
                }
            }
            // Every candidate starts from the original declaration, and a
            // resolved candidate has its own exact-result reservation.
            if spec.discovers_dependencies() {
                inputs.reset_dependencies();
            }
            input_trees = spec.input_trees();
            declared.clear();
            accepted_inputs.clear();
            drop(reservation);
            reservation = super::admission::Reservation::open(self, self.timeout)?;
        }
    }

    fn declare_missing_inputs(
        &self,
        declared: &mut BTreeMap<TreeId, TreeManifest>,
        input_trees: &BTreeSet<TreeId>,
        trees: BTreeSet<TreeId>,
        inputs: &mut impl InputProvider,
        start: Instant,
        timeout: Duration,
    ) -> Result<()> {
        ensure!(!trees.is_empty(), "empty native missing-input response");
        for id in trees {
            self.check_action()?;
            ensure!(
                start.elapsed() < timeout,
                "native input preparation timed out"
            );
            ensure!(
                input_trees.contains(&id),
                "scheduler requested undeclared input tree"
            );
            let manifest = inputs.manifest(id)?;
            ensure!(manifest.id()? == id, "input provider supplied wrong tree");
            ensure!(
                declared.insert(id, manifest).is_none(),
                "scheduler did not accept declared input"
            );
        }
        Ok(())
    }

    fn admission_pin(
        &self,
        reservation: &mut super::admission::Reservation<'_>,
        ticket: Ticket,
        trace: Option<TraceContext>,
        selected: &BTreeSet<String>,
        resumed: bool,
        inputs: &mut impl InputProvider,
    ) -> Result<Pin<'_>> {
        reservation.transfer(ticket)?;
        let pin = Pin {
            client: self,
            ticket,
            trace,
            assigned: false,
            selected: selected.clone(),
            delivery: None,
        };
        self.check_action()?;
        if resumed {
            inputs.progress(NativeProgress::Phase(Phase::CacheLookup))?;
        }
        Ok(pin)
    }

    fn schedule_with_retry(
        &self,
        pin: &Pin<'_>,
        spec: &ExecutionSpec,
        start: Instant,
        timeout: Duration,
    ) -> Result<ScheduleReply> {
        let mut delay = Duration::from_millis(10);
        loop {
            self.check_action()?;
            let remaining = timeout.saturating_sub(start.elapsed());
            ensure!(!remaining.is_zero(), "native allocation deadline exceeded");
            match self.schedule_selected(
                pin.trace,
                pin.ticket,
                spec.clone(),
                pin.selected.clone(),
                remaining,
            ) {
                Ok(reply) => return Ok(reply),
                Err(error) if retryable_transport_error(&error) => {
                    debug!("retrying native allocation: {error:#}");
                    self.action_sleep(delay.min(timeout.saturating_sub(start.elapsed())))?;
                    delay = (delay * 2).min(Duration::from_millis(200));
                }
                Err(error) => return Err(error),
            }
        }
    }

    fn run_admitted<'a>(
        &self,
        pin: Pin<'a>,
        spec: &ExecutionSpec,
        inputs: &mut impl InputProvider,
        policy: &NativeBuildPolicy,
        start: Instant,
    ) -> Result<Outcome<'a>> {
        inputs.progress(NativeProgress::Phase(Phase::AllocateWorker))?;
        let reply = self.schedule_with_retry(&pin, spec, start, policy.timeout)?;
        let allocation = match reply {
            ScheduleReply::Assigned(allocation) => allocation,
            ScheduleReply::Unavailable { message } => {
                bail!("native worker unavailable: {message}");
            }
        };
        self.run_allocated(pin, allocation, spec, inputs, policy, start)
    }

    fn run_allocated<'a>(
        &self,
        mut pin: Pin<'a>,
        allocation: WorkerAllocation,
        spec: &ExecutionSpec,
        inputs: &mut impl InputProvider,
        policy: &NativeBuildPolicy,
        start: Instant,
    ) -> Result<Outcome<'a>> {
        pin.assigned = true;
        self.check_action()?;
        inputs.progress(NativeProgress::Assigned {
            job: allocation.job,
            worker: allocation.peer,
            worker_name: allocation.worker_name.clone(),
        })?;
        let source = NativeBuildSource::Worker(allocation.peer);
        spec.validate()?;
        let input_trees = spec.input_trees();
        let deadline = start
            .checked_add(policy.timeout)
            .context("native worker deadline overflow")?;
        let result = self.observe_while_supplying(
            &pin,
            &allocation,
            &input_trees,
            inputs,
            (start, deadline),
            policy,
        );
        let result = match result {
            Ok(std::ops::ControlFlow::Break(manifest)) => {
                validate_manifest(
                    inputs.effective_spec(spec)?.as_ref(),
                    &manifest,
                    policy.max_result_bytes,
                    None,
                )?;
                let publication = Publication {
                    allocation,
                    manifest: manifest.clone(),
                    deadline,
                    max_result_bytes: policy.max_result_bytes,
                };
                return Ok(Outcome::Ready {
                    delivery: Box::new(Delivery {
                        pin,
                        publication: Some(Box::new(publication)),
                        plans: None,
                    }),
                    source,
                    manifest,
                });
            }
            Ok(std::ops::ControlFlow::Continue(result)) => Ok(result),
            Err(error) => Err(error),
        };
        self.finish_remote(pin, source, result)
    }

    fn observe_while_supplying(
        &self,
        pin: &Pin<'_>,
        allocation: &WorkerAllocation,
        input_trees: &BTreeSet<TreeId>,
        inputs: &mut impl InputProvider,
        (start, deadline): (Instant, Instant),
        policy: &NativeBuildPolicy,
    ) -> Result<super::observation::Observation> {
        // The original provider owns its synchronous IPC stream. Only network
        // observation runs on the shared reactor, with cancellation on drop.
        let runtime = crate::http_client::io_runtime()?;
        let observer = self.clone();
        let allocation = allocation.clone();
        let ticket = pin.ticket;
        let max_result_bytes = policy.max_result_bytes;
        let finished = tokio_util::sync::CancellationToken::new();
        let completion = finished.clone().drop_guard();
        let mut worker = crate::util::spawn_on(runtime, async move {
            let _completion = completion;
            observer
                .observe_worker(&allocation, deadline, max_result_bytes, Some(ticket))
                .await
        });
        // A runtime action may issue dependency demands after emitting
        // metadata. Retain independently approved outputs while continuing
        // to service those demands on the same origin IPC stream.
        let mut early = inputs
            .early_groups()
            .into_iter()
            .map(|(name, group)| async move {
                group
                    .retain_early(
                        self,
                        ticket,
                        &name,
                        deadline.saturating_duration_since(Instant::now()),
                    )
                    .await
            })
            .collect::<FuturesUnordered<_>>();
        let supply = self.supply_until_ready(
            ticket,
            input_trees,
            inputs,
            (start, policy),
            &finished,
            &mut early,
        );
        // A cancelled caller must not resume observation or wait for a
        // worker result. Dropping the observer aborts its asynchronous task;
        // the owning Pin releases the ticket exactly once.
        self.check_action()?;
        // An origin request may race a terminal result from another provider.
        let terminal = supply.is_err()
            && (worker.is_finished()
                || matches!(
                    self.preview_status(ticket),
                    Ok(NativeStatus::Negotiated(_) | NativeStatus::Ready(_) | NativeStatus::Failed)
                ));
        if !terminal {
            supply?;
        }
        loop {
            let ready = runtime.block_on(self.action_wait(async {
                tokio::select! {
                    biased;
                    result = &mut worker => Ok(std::ops::ControlFlow::Break(
                        result.context("native worker observation task failed")??,
                    )),
                    receipt = early.next(), if !early.is_empty() => Ok(std::ops::ControlFlow::Continue(receipt)),
                }
            }))?;
            match ready {
                std::ops::ControlFlow::Break(result) => return Ok(result),
                std::ops::ControlFlow::Continue(receipt) => deliver_early(inputs, receipt)?,
            }
        }
    }

    fn finish_remote<'a>(
        &self,
        pin: Pin<'a>,
        source: NativeBuildSource,
        result: Result<NativeRunResult>,
    ) -> Result<Outcome<'a>> {
        self.check_action()?;
        let error = match result {
            Ok(NativeRunResult::Stored) => None,
            Ok(failure @ NativeRunResult::Failed { .. }) => {
                return Ok(Outcome::Failed { source, failure });
            }
            Ok(NativeRunResult::JobNotFound) => Some(
                anyhow::Error::new(crate::build_runtime::NativeLeaseRejected::Expired)
                    .context("native worker lost its assigned job"),
            ),
            Ok(NativeRunResult::LeaseLost { message }) => Some(
                anyhow::Error::new(crate::build_runtime::NativeLeaseRejected::Expired)
                    .context(message),
            ),
            Ok(NativeRunResult::InfrastructureFailure { message }) => Some(anyhow::anyhow!(
                "native worker could not execute its assigned job: {message}"
            )),
            Ok(NativeRunResult::Pending(_) | NativeRunResult::Acknowledged) => {
                Some(anyhow::anyhow!("unexpected nonterminal worker result"))
            }
            Err(error) => Some(error),
        };
        // Successful publication is authoritative even if the worker's
        // terminal response was lost, expired, or the worker restarted.
        match (self.status(pin.ticket), error) {
            (Ok(NativeStatus::Ready(manifest)), _) => Ok(Outcome::Ready {
                delivery: Box::new(Delivery {
                    pin,
                    publication: None,
                    plans: None,
                }),
                source,
                manifest,
            }),
            (Err(error), _) if super::lease_revoked(&error) => Err(error),
            (_, Some(error)) | (Err(error), None) => Err(error),
            (Ok(_), None) => bail!("native worker did not publish its result"),
        }
    }
    fn supply_until_ready(
        &self,
        ticket: Ticket,
        input_trees: &BTreeSet<TreeId>,
        inputs: &mut impl InputProvider,
        (start, policy): (Instant, &NativeBuildPolicy),
        finished: &tokio_util::sync::CancellationToken,
        early: &mut (impl futures::Stream<Item = Result<Option<EarlyArtifactReceipt>>> + Unpin),
    ) -> Result<()> {
        let runtime = crate::http_client::io_runtime()?;
        let initial_inputs = input_trees;
        let mut input_trees = initial_inputs.clone();
        let mut recovery = InputRecovery::default();
        let mut early_done = false;
        let mut watch = crate::build_runtime::wire::InputWatch::new(ticket);
        while !finished.is_cancelled() {
            self.check_action()?;
            let deadline = super::transport::RequestDeadline::new(
                policy.timeout.saturating_sub(start.elapsed()),
            )?;
            let event = runtime.block_on(self.action_wait(async {
                tokio::select! {
                    biased;
                    () = finished.cancelled() => Ok(std::ops::ControlFlow::Break(None)),
                    result = self.watch_input(watch, deadline) => result.map(|poll| std::ops::ControlFlow::Break(Some(poll))),
                    receipt = early.next(), if !early_done => Ok(std::ops::ControlFlow::Continue(receipt)),
                }
            }))?;
            let result = match event {
                std::ops::ControlFlow::Break(result) => result,
                std::ops::ControlFlow::Continue(receipt) => {
                    early_done = receipt.is_none();
                    deliver_early(inputs, receipt)?;
                    continue;
                }
            };
            match result {
                None => break,
                Some(InputPoll::Complete) => {
                    inputs.progress(NativeProgress::Phase(Phase::RunDistributed))?;
                    break;
                }
                Some(InputPoll::InitialStagingComplete) => {
                    watch.initial_staging_seen = true;
                    inputs.progress(NativeProgress::Phase(Phase::RunDistributed))?;
                }
                Some(InputPoll::Waiting) => {
                    bail!("mesh input observation returned a nonterminal wait")
                }
                Some(InputPoll::Dependency(demand)) => {
                    recovery.clear();
                    let resolution = inputs.resolve_dependency(&demand)?;
                    let active = resolution.active_inputs(initial_inputs);
                    let mut manifests = BTreeMap::new();
                    for id in active.difference(&input_trees) {
                        let manifest = inputs.manifest(*id)?;
                        ensure!(
                            manifest.id()? == *id,
                            "link input provider supplied wrong tree"
                        );
                        manifests.insert(*id, manifest);
                    }
                    let supply = crate::build_runtime::wire::DependencySupply {
                        sequence: demand.sequence,
                        resolution,
                        manifests,
                    };
                    self.replay_control::<_, ()>("dependency_supply", &(ticket, supply))?;
                    input_trees = active;
                }
                Some(InputPoll::Demand {
                    input: demand,
                    offer,
                }) => {
                    ensure!(
                        input_trees.contains(&demand.tree),
                        "scheduler requested undeclared tree"
                    );
                    recovery.observe(demand, &offer)?;
                    match self.supply_demand(ticket, demand, &offer, inputs, policy)? {
                        DemandAttempt::Advanced => recovery.clear(),
                        DemandAttempt::Retry(failure) => {
                            let remaining = policy.timeout.saturating_sub(start.elapsed());
                            if remaining.is_zero() {
                                return Err(failure.exhausted());
                            }
                            let delay = recovery.retry(demand, &offer, failure);
                            self.action_sleep(delay.min(remaining))?;
                        }
                    }
                }
            }
        }
        Ok(())
    }

    fn supply_demand(
        &self,
        ticket: Ticket,
        demand: InputDemand,
        offer: &crate::build_runtime::wire::RoutedTreeOffer,
        inputs: &mut impl InputProvider,
        policy: &NativeBuildPolicy,
    ) -> Result<DemandAttempt> {
        self.check_action()?;
        let expected =
            crate::build_runtime::NativeStore::blob_retention_manifest(demand.blob)?.id()?;
        ensure!(
            offer.id == expected
                && offer.routes.valid()
                && (offer.missing.is_empty() || offer.missing.as_slice() == [demand.blob]),
            "invalid routed input offer"
        );
        if offer.missing.is_empty() {
            return self.commit_demand(ticket, demand, offer.ticket);
        }
        if let Some(reader) = inputs.open_blob(demand.tree, demand.blob)? {
            let renewal = super::renewal::Renewal::start_input(
                self.clone(),
                ticket,
                demand,
                offer.ticket,
                policy.renewal_interval,
            )?;
            let result = reader
                .upload_and_align(|source| self.upload_origin_input(offer, demand.blob, source))?;
            drop(renewal);
            match result {
                Ok(()) => return self.commit_demand(ticket, demand, offer.ticket),
                Err(error) if rejected_source(&error) => {
                    debug!("native input upload rejected: {error:#}");
                }
                Err(error) => return InputFailure::classify(error),
            }
        }
        // Declines are idempotent and do not consume a later alternate
        // claim. Replay the declaration, not the rejected source bytes.
        self.input_unavailable(ticket, demand)?;
        Ok(DemandAttempt::Advanced)
    }

    fn commit_demand(
        &self,
        ticket: Ticket,
        demand: InputDemand,
        remote: Ticket,
    ) -> Result<DemandAttempt> {
        match self.complete_input(ticket, demand, remote) {
            Ok(()) => Ok(DemandAttempt::Advanced),
            // Lost acknowledgements re-observe the worker's missing stages;
            // generic conflicts are not evidence of an expired offer.
            Err(error) => InputFailure::classify(error),
        }
    }
}

fn deliver_early(
    inputs: &mut impl InputProvider,
    receipt: Option<Result<Option<EarlyArtifactReceipt>>>,
) -> Result<()> {
    match receipt {
        Some(Ok(Some(receipt))) => inputs.early_artifact(receipt)?,
        Some(Err(error)) => debug!("early output unavailable: {error:#}"),
        _ => {}
    }
    Ok(())
}

pub(super) fn validate_policy(policy: &NativeBuildPolicy) -> Result<()> {
    ensure!(
        !policy.timeout.is_zero()
            && !policy.renewal_interval.is_zero()
            && policy.max_result_bytes > 0
            && policy.max_result_bytes < u64::MAX,
        "invalid native client bounds"
    );
    Ok(())
}

pub(super) fn failed_output(failure: NativeRunResult) -> Result<Output> {
    let NativeRunResult::Failed {
        code,
        signal,
        stdout,
        stderr,
    } = failure
    else {
        bail!("expected native compiler failure");
    };
    let status = match (code, signal) {
        (Some(code @ 1..=255), None) => crate::util::exit_status_from_code(code),
        (None, Some(signal @ 1..=64)) => ExitStatus::from_raw(signal),
        _ => bail!("invalid native compiler exit status"),
    };
    Ok(Output {
        status,
        stdout,
        stderr,
    })
}

pub(super) fn validate_manifest(
    spec: &ExecutionSpec,
    manifest: &ResultManifest,
    max_result_bytes: u64,
    selected: Option<&BTreeSet<String>>,
) -> Result<BTreeMap<ContentId, u64>> {
    ensure!(
        manifest.logical_bytes()? <= max_result_bytes,
        "native result exceeds client limits"
    );
    spec.validate_result(manifest, selected)
}

mod result_staging;
#[cfg(test)]
use result_staging::fetch_result;
pub(super) use result_staging::{
    ArtifactDelivery, PreparedResult, RESULT_BATCH_WIDTH, prepare_result, valid_result_batch,
};

/// Delivery can restrict canonical artifact access but must never grant
/// permissions absent from the verified result manifest.
pub(super) fn delivery_mode(mode: u32, umask: Option<u32>) -> u32 {
    mode & !umask.unwrap_or_default()
}

pub(super) fn delivery_tree(
    manifest: &TreeManifest,
    umask: Option<u32>,
) -> std::borrow::Cow<'_, TreeManifest> {
    let Some(mask) = umask.filter(|mask| *mask != 0) else {
        return std::borrow::Cow::Borrowed(manifest);
    };
    let mut delivery = manifest.clone();
    delivery.root.mode &= !mask;
    for entry in delivery.entries.values_mut() {
        match entry {
            crate::build_runtime::TreeEntry::Directory(metadata)
            | crate::build_runtime::TreeEntry::File { metadata, .. } => metadata.mode &= !mask,
            _ => {}
        }
    }
    std::borrow::Cow::Owned(delivery)
}

/// Generated file sets merge only explicitly returned regular files into a
/// pre-existing directory. Never replace the directory itself or follow a
/// pre-existing output symlink.
pub(super) fn generated_file_destination(directory: &Path, relative: &TreePath) -> Result<PathBuf> {
    ensure!(
        !relative.as_bytes().contains(&b'/'),
        "generated file must be a direct child"
    );
    ensure!(
        fs::symlink_metadata(directory)?.is_dir(),
        "generated file directory changed type"
    );
    let path = directory.join(OsStr::from_bytes(relative.as_bytes()));
    match fs::symlink_metadata(&path) {
        Ok(metadata) => ensure!(
            metadata.is_file(),
            "generated output would replace a nonregular file"
        ),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }
    Ok(path)
}

#[derive(Default)]
pub(super) struct StagedIntermediates {
    files: Vec<(StagedOutput, PathBuf)>,
    directories: StageDirectories,
}

impl StagedIntermediates {
    pub(super) fn reference(
        &mut self,
        destination: PathBuf,
        mode: Option<u32>,
        attach: impl FnOnce(&fs::File) -> Result<()>,
    ) -> Result<()> {
        let parent = destination
            .parent()
            .context("missing intermediate output parent")?;
        let (staged, file) = self.directories.create_reference(parent)?;
        attach(&file)?;
        if let Some(mode) = mode {
            file.set_permissions(fs::Permissions::from_mode(mode))?;
        }
        self.files.push((StagedOutput::File(staged), destination));
        Ok(())
    }

    pub(super) fn tree(&mut self, tree: MaterializedTree, destination: PathBuf) {
        self.files.push((StagedOutput::Tree(tree), destination));
    }

    pub(super) fn install(self) -> Result<()> {
        for (file, path) in self.files {
            file.publish(&path)?;
        }
        Ok(())
    }
}

pub(super) struct StagedResult {
    exit_code: u8,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
    files: Vec<(StagedOutput, PathBuf)>,
}

impl StagedResult {
    pub(super) fn install_action(
        self,
        action: &super::action::ActionControl,
        destinations: &super::intermediate::Destinations,
        manifest: &ResultManifest,
        umask: Option<u32>,
    ) -> Result<Output> {
        if !manifest.success() {
            return action.install(|| self.install());
        }
        let references = destinations.stage(manifest, umask)?;
        action.install(|| {
            let output = self.install()?;
            references.install()?;
            Ok(output)
        })
    }

    pub(super) fn install(self) -> Result<Output> {
        // File-wise atomic publication, not an atomic multi-file rename.
        for (temp, path) in self.files {
            temp.publish(&path)?;
        }
        Ok(Output {
            status: crate::util::exit_status_from_code(i32::from(self.exit_code)),
            stdout: self.stdout,
            stderr: self.stderr,
        })
    }
}

pub(super) fn verify_destinations(
    spec: &ExecutionSpec,
    destinations: &BTreeMap<String, PathBuf>,
) -> Result<BTreeMap<String, PathBuf>> {
    ensure!(
        destinations
            .keys()
            .all(|name| spec.outputs.contains_key(name)),
        "native output destination is not declared"
    );
    let mut seen = BTreeMap::<PathBuf, &str>::new();
    let mut verified = BTreeMap::new();
    for (name, path) in destinations {
        ensure!(
            path.is_absolute() && path != Path::new("/dev/null"),
            "invalid native output destination"
        );
        let output = &spec.outputs[name];
        let parent = path.parent().context("output parent missing")?;
        let parent = if output.kind == OutputKind::FileWithParents {
            crate::output_staging::resolve_output_parent(parent)?.1
        } else {
            parent.canonicalize()?
        };
        let filename = path.file_name().context("output file name missing")?;
        let path = parent.join(filename);
        for (other, other_name) in &seen {
            let other_output = &spec.outputs[*other_name];
            let allowed =
                |parent: &Path,
                 child: &Path,
                 parent_spec: &crate::build_runtime::OutputSpec,
                 child_spec: &crate::build_runtime::OutputSpec| {
                    parent_spec
                        .generated_file_child(child_spec)
                        .is_some_and(|name| {
                            child
                                .strip_prefix(parent)
                                .is_ok_and(|relative| relative.as_os_str().as_bytes() == name)
                        })
                };
            ensure!(
                (!path.starts_with(other) && !other.starts_with(&path))
                    || allowed(&path, other, output, other_output)
                    || allowed(other, &path, other_output, output),
                "native output destination paths overlap"
            );
        }
        if output.kind == OutputKind::GeneratedFiles {
            ensure!(
                fs::symlink_metadata(&path)?.is_dir(),
                "generated files destination must be an existing directory"
            );
        } else if matches!(
            output.kind,
            OutputKind::AppendFile | OutputKind::FileWithParents
        ) {
            match fs::symlink_metadata(&path) {
                Ok(metadata) => ensure!(
                    metadata.is_file(),
                    "append output destination is not a regular file"
                ),
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => return Err(error.into()),
            }
        } else if output.kind.is_tree() {
            match fs::symlink_metadata(&path) {
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Ok(_) => bail!("native tree output destination must not exist"),
                Err(error) => return Err(error.into()),
            }
        }
        seen.insert(path.clone(), name.as_str());
        verified.insert(name.clone(), path);
    }
    Ok(verified)
}

// The authenticated HTTP fixture drives the actual synchronous origin
// supply loop with an instrumented source, rather than duplicating retries.
#[cfg(all(test, feature = "dist-server"))]
impl NativeCacheClient {
    pub(in crate::dist) fn supply_test_input(
        &self,
        ticket: Ticket,
        tree: TreeId,
        mut open: impl FnMut(InputDemand) -> Result<Box<dyn Read + Send>>,
    ) -> Result<()> {
        struct Source<F>(F);
        impl<F> InputProvider for Source<F>
        where
            F: FnMut(InputDemand) -> Result<Box<dyn Read + Send>>,
        {
            fn manifest(&mut self, _: TreeId) -> Result<TreeManifest> {
                bail!("unexpected input declaration")
            }
            fn open_blob(&mut self, tree: TreeId, blob: BlobRef) -> Result<Option<InputBlob>> {
                let reader = (self.0)(InputDemand { tree, blob })?;
                Ok(Some(InputBlob::new(reader, blob.size, false)))
            }
        }
        let policy = NativeBuildPolicy {
            mode: ActionMode::Reuse,
            timeout: self.timeout,
            renewal_interval: Duration::from_secs(1),
            max_result_bytes: 1024,
            delivery_umask: None,
            relocate_split_dwarf: false,
            gcov_delivery: None,
        };
        self.supply_until_ready(
            ticket,
            &BTreeSet::from([tree]),
            &mut Source(&mut open),
            (Instant::now(), &policy),
            &tokio_util::sync::CancellationToken::new(),
            &mut futures::stream::empty(),
        )
    }
}

#[cfg(test)]
mod input_blob_tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn upload_completion_drains_frame_on_early_success_and_failure() -> Result<()> {
        for failed in [false, true] {
            for consumed in [0, 2, 5] {
                let source = InputBlob::new(Box::new(Cursor::new(b"firstnext")), 5, true);
                let outcome = source.upload_and_align(|mut uploader| {
                    let mut prefix = vec![0; consumed];
                    uploader.read_exact(&mut prefix)?;
                    assert_eq!(prefix, b"first"[..consumed]);
                    if failed {
                        anyhow::bail!("interrupted upload");
                    }
                    Ok(())
                })?;
                assert_eq!(outcome.is_err(), failed);
                let mut reader = source.reader.lock().unwrap();
                assert_eq!(reader.limit(), 0);
                let mut next = Vec::new();
                reader.get_mut().read_to_end(&mut next)?;
                drop(reader);
                assert_eq!(next, b"next");
            }
        }
        Ok(())
    }

    #[test]
    fn broken_framed_source_is_not_drained_again() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        struct Broken(Arc<AtomicUsize>);
        impl Read for Broken {
            fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
                self.0.fetch_add(1, Ordering::Relaxed);
                Err(io::Error::from(io::ErrorKind::BrokenPipe))
            }
        }
        let reads = Arc::new(AtomicUsize::new(0));
        let source = InputBlob::new(Box::new(Broken(Arc::clone(&reads))), 5, true);
        let error = source
            .upload_and_align(|mut reader| {
                reader
                    .read_exact(&mut [0])
                    .context(crate::build_runtime::LocalUploadError)
            })
            .expect_err("failed framed producer is terminal");
        assert!(error.is::<crate::build_runtime::LocalUploadError>());
        assert_eq!(reads.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn truncated_frame_is_terminal_even_after_successful_upload() {
        let source = InputBlob::new(Box::new(Cursor::new(b"short")), 6, true);
        assert!(source.upload_and_align(|_| Ok(())).is_err());
    }

    #[test]
    fn direct_input_is_not_read_to_satisfy_an_early_ack() -> Result<()> {
        let source = InputBlob::new(Box::new(Cursor::new(b"payload")), 7, false);
        source.upload_and_align(|_| Ok(()))??;
        assert_eq!(source.reader.lock().unwrap().limit(), 7);
        Ok(())
    }
}

#[cfg(test)]
mod result_tests {
    use super::*;
    use crate::build_runtime::Artifact;
    use crate::build_runtime::TreeEntry;
    use crate::build_runtime::{
        BuildPath, CommandSpec, ExecutionRoot, MappedTree, OutputKind, OutputSpec, TreeMetadata,
        TreePath, TreeRecipe, TreeTimestamp,
    };

    #[test]
    fn adaptive_comparison_charges_negotiation_and_rejects_exhausted_budget() {
        let ms = Duration::from_millis;
        assert_eq!(
            comparison_budget(ms(1000), ms(100), ms(90), 2),
            Some(ms(720))
        );
        assert_eq!(comparison_budget(ms(270), ms(90), ms(90), 2), None);
        assert_eq!(comparison_budget(ms(200), ms(250), ms(90), 2), None);
        assert_eq!(
            comparison_budget(ms(1000), ms(400), ms(550), 1),
            Some(ms(50))
        );
        assert_eq!(comparison_budget(ms(1000), ms(451), ms(550), 1), None);
    }

    fn metadata(mode: u32) -> TreeMetadata {
        TreeMetadata {
            mode,
            modified: TreeTimestamp {
                seconds: 1,
                nanoseconds: 0,
            },
        }
    }

    fn blob(data: &[u8]) -> BlobRef {
        BlobRef {
            id: ContentId::of(data),
            size: data.len() as u64,
        }
    }

    fn fetch_result(
        spec: &ExecutionSpec,
        manifest: &ResultManifest,
        destinations: &BTreeMap<String, PathBuf>,
        inputs: &LocalInputs<'_>,
        max_result_bytes: u64,
        delivery_umask: Option<u32>,
        mut download: impl FnMut(
            BlobRef,
            &mut sccache_build::process_spawn::ProtectedFile,
        ) -> Result<()>,
    ) -> Result<StagedResult> {
        super::fetch_result(
            spec,
            manifest,
            destinations,
            inputs,
            max_result_bytes,
            delivery_umask,
            |files| {
                for (blob, file) in files {
                    download(*blob, file)?;
                }
                Ok(())
            },
        )
    }

    fn fixture() -> Result<(ExecutionSpec, PreparedTree, ResultManifest)> {
        let mut input = MappedTree::new(metadata(0o755));
        input.add_bytes(
            TreePath::new(b"input".to_vec())?,
            b"input".to_vec(),
            metadata(0o644),
        )?;
        let input = input.prepare()?;
        let mut intermediate = MappedTree::new(metadata(0o755));
        for (name, data) in [
            ("input-copy", b"input".as_slice()),
            ("duplicate-a", b"codegen"),
            ("duplicate-b", b"codegen"),
        ] {
            intermediate.add_bytes(
                TreePath::new(name.as_bytes().to_vec())?,
                data.to_vec(),
                metadata(0o644),
            )?;
        }
        let intermediate = intermediate.prepare()?;
        let spec = ExecutionSpec {
            unkeyed_environment: std::collections::BTreeSet::new(),
            late_link: None,
            runtime_dependencies: crate::build_runtime::wire::RuntimeDependencies::Static,
            rust_argument_offset: None,
            early_outputs: std::collections::BTreeSet::new(),
            compiler_result: None,
            working_inputs: std::collections::BTreeSet::new(),
            working_producer: None,
            scratch: std::collections::BTreeSet::new(),
            platform: ContentId::of(b"platform"),
            root: ExecutionRoot::resolve(
                TreeRecipe::union(metadata(0o755), [input.id()]),
                &BTreeMap::from([(input.id(), input.manifest())]),
            )?,
            mounts: BTreeMap::new(),
            command: CommandSpec {
                address_space: crate::build_runtime::AddressSpaceLayout::Inherited,
                argv0: None,
                umask: 0o022,
                stdin: None,
                executable: BuildPath::new(b"/tool".to_vec())?,
                arguments: Vec::new(),
                cwd: BuildPath::new(b"/".to_vec())?,
                environment: BTreeMap::new(),
            },
            outputs: BTreeMap::from([
                (
                    "final".into(),
                    OutputSpec {
                        path: BuildPath::new(b"/final".to_vec())?,
                        required: true,
                        kind: OutputKind::File,
                    },
                ),
                (
                    "intermediate".into(),
                    OutputSpec {
                        path: BuildPath::new(b"/intermediate".to_vec())?,
                        required: true,
                        kind: OutputKind::Tree,
                    },
                ),
            ]),
        };
        let manifest = ResultManifest {
            exit_code: 0,
            outputs: BTreeMap::from([
                (
                    "final".into(),
                    Artifact::File {
                        blob: blob(b"final"),
                        mode: Some(0o755),
                    },
                ),
                (
                    "intermediate".into(),
                    Artifact::Tree(intermediate.manifest().clone()),
                ),
            ]),
            stdout: None,
            stderr: None,
        };
        Ok((spec, input, manifest))
    }

    #[test]
    fn append_results_replay_deltas_without_replacing_existing_report() -> Result<()> {
        let (mut spec, input, mut manifest) = fixture()?;
        spec.outputs.remove("intermediate");
        manifest.outputs.remove("intermediate");
        spec.outputs
            .get_mut("final")
            .context("missing output")?
            .kind = OutputKind::AppendFile;
        manifest.outputs.insert(
            "final".into(),
            Artifact::AppendFile {
                blob: blob(b"delta"),
                mode: Some(0o644),
            },
        );
        let root = tempfile::tempdir()?;
        let path = root.path().join("report");
        let destinations =
            verify_destinations(&spec, &BTreeMap::from([("final".into(), path.clone())]))?;
        fs::write(&path, b"prior")?;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
        let inputs = [input];
        let inputs = LocalInputs::new(&spec, &inputs)?;
        for expected in [b"priordelta".as_slice(), b"priordeltadelta"] {
            fetch_result(
                &spec,
                &manifest,
                &destinations,
                &inputs,
                1024,
                None,
                |content, sink| copy_verified(&b"delta"[..], content, sink),
            )?
            .install()?;
            assert_eq!(fs::read(&path)?, expected);
            assert_eq!(fs::metadata(&path)?.permissions().mode() & 0o777, 0o600);
        }
        let failed = fetch_result(
            &spec,
            &manifest,
            &destinations,
            &inputs,
            1024,
            None,
            |content, sink| copy_verified(&b"wrong"[..], content, sink),
        );
        assert!(failed.is_err());
        assert_eq!(fs::read(&path)?, b"priordeltadelta");
        Ok(())
    }

    #[test]
    fn generated_file_parents_are_published_only_after_verified_delivery() -> Result<()> {
        let (mut spec, input, mut manifest) = fixture()?;
        spec.outputs.remove("intermediate");
        manifest.outputs.remove("intermediate");
        let output = spec.outputs.get_mut("final").context("missing output")?;
        output.kind = OutputKind::FileWithParents;
        let root = tempfile::tempdir()?;
        let root = root.path().canonicalize()?;
        let repository = root.join("repository");
        let path = repository.join("nested/artifact");
        let destinations =
            verify_destinations(&spec, &BTreeMap::from([("final".into(), path.clone())]))?;
        let inputs = [input];
        let inputs = LocalInputs::new(&spec, &inputs)?;
        assert!(!repository.exists());
        let failed = fetch_result(
            &spec,
            &manifest,
            &destinations,
            &inputs,
            1024,
            None,
            |content, sink| copy_verified(&b"wrong"[..], content, sink),
        );
        assert!(failed.is_err());
        assert!(!repository.exists());
        let staged = fetch_result(
            &spec,
            &manifest,
            &destinations,
            &inputs,
            1024,
            None,
            |content, sink| copy_verified(&b"final"[..], content, sink),
        )?;
        assert!(!repository.exists());
        staged.install()?;
        assert_eq!(fs::read(&path)?, b"final");
        fs::write(repository.join("unrelated"), b"keep")?;
        fetch_result(
            &spec,
            &manifest,
            &destinations,
            &inputs,
            1024,
            None,
            |content, sink| copy_verified(&b"final"[..], content, sink),
        )?
        .install()?;
        assert_eq!(fs::read(repository.join("unrelated"))?, b"keep");
        Ok(())
    }

    #[test]
    fn generated_files_install_without_replacing_directory_or_named_outputs() -> Result<()> {
        let (mut spec, input, mut manifest) = fixture()?;
        spec.outputs
            .get_mut("intermediate")
            .context("missing output")?
            .kind = OutputKind::GeneratedFiles;
        spec.outputs
            .get_mut("final")
            .context("missing output")?
            .path = BuildPath::new(b"/intermediate/final".to_vec())?;
        let Artifact::Tree(tree) = manifest
            .outputs
            .remove("intermediate")
            .context("missing output")?
        else {
            anyhow::bail!("missing fixture tree");
        };
        manifest
            .outputs
            .insert("intermediate".into(), Artifact::GeneratedFiles(tree));
        let root = tempfile::tempdir()?;
        let directory = root.path().join("existing");
        fs::create_dir(&directory)?;
        fs::write(directory.join("unrelated"), b"keep")?;
        fs::write(directory.join("duplicate-a"), b"old dump")?;
        let destinations = verify_destinations(
            &spec,
            &BTreeMap::from([
                ("intermediate".into(), directory.clone()),
                ("final".into(), directory.join("final")),
            ]),
        )?;
        let inputs = [input];
        let inputs = LocalInputs::new(&spec, &inputs)?;
        fetch_result(
            &spec,
            &manifest,
            &destinations,
            &inputs,
            1024,
            None,
            |content, sink| {
                let bytes: &[u8] = if content == blob(b"final") {
                    b"final"
                } else {
                    b"codegen"
                };
                copy_verified(bytes, content, sink)
            },
        )?
        .install()?;
        assert_eq!(fs::read(directory.join("unrelated"))?, b"keep");
        assert_eq!(fs::read(directory.join("duplicate-a"))?, b"codegen");
        assert_eq!(fs::read(directory.join("duplicate-b"))?, b"codegen");
        assert_eq!(fs::read(directory.join("input-copy"))?, b"input");
        assert_eq!(fs::read(directory.join("final"))?, b"final");
        let Some(Artifact::GeneratedFiles(tree)) = manifest.outputs.get_mut("intermediate") else {
            anyhow::bail!("missing generated files");
        };
        tree.entries.insert(
            TreePath::new(b"final".to_vec())?,
            TreeEntry::File {
                blob: blob(b"bad"),
                metadata: metadata(0o644),
            },
        );
        assert!(validate_manifest(&spec, &manifest, 1024, None).is_err());
        Ok(())
    }

    #[test]
    fn large_generated_output_sets_use_bounded_descriptors() -> Result<()> {
        let (mut spec, input, mut manifest) = fixture()?;
        spec.outputs
            .get_mut("intermediate")
            .context("missing output")?
            .kind = OutputKind::GeneratedFiles;
        let mut entries = BTreeMap::new();
        let data = |index: u32| -> &'static [u8] {
            match index % 3 {
                0 => b"",
                1 => b"x",
                _ => b"y",
            }
        };
        for index in 0..384 {
            entries.insert(
                TreePath::new(format!("generated-{index}").into_bytes())?,
                TreeEntry::File {
                    blob: blob(data(index)),
                    metadata: metadata(0o644),
                },
            );
        }
        manifest.outputs.insert(
            "intermediate".into(),
            Artifact::GeneratedFiles(TreeManifest {
                root: metadata(0o755),
                entries,
            }),
        );
        let root = tempfile::tempdir()?;
        let directory = root.path().join("generated");
        fs::create_dir(&directory)?;
        fs::write(directory.join("unrelated"), b"keep")?;
        let destinations = verify_destinations(
            &spec,
            &BTreeMap::from([("intermediate".into(), directory.clone())]),
        )?;
        let inputs = [input];
        let inputs = LocalInputs::new(&spec, &inputs)?;
        let fetch = |fail: bool| {
            fetch_result(
                &spec,
                &manifest,
                &destinations,
                &inputs,
                4096,
                None,
                |reference, file| {
                    let bytes = [b"".as_slice(), b"x", b"y"]
                        .into_iter()
                        .find(|bytes| blob(bytes) == reference)
                        .context("unknown generated blob")?;
                    if fail && bytes == b"y" {
                        bail!("injected generated-output transfer failure");
                    }
                    copy_verified(bytes, reference, file)
                },
            )
        };
        assert!(fetch(true).is_err());
        assert_eq!(fs::read_dir(&directory)?.count(), 1);
        fetch(false)?.install()?;
        assert_eq!(fs::read_dir(&directory)?.count(), 385);
        for index in 0..384 {
            assert_eq!(
                fs::read(directory.join(format!("generated-{index}")))?,
                data(index)
            );
        }
        assert_eq!(fs::read(directory.join("unrelated"))?, b"keep");
        // The lazy publication path uses the same descriptor-free staging.
        let mut lazy = StagedIntermediates::default();
        for index in 0..384 {
            lazy.reference(
                directory.join(format!("lazy-{index}")),
                Some(0o644),
                |file| {
                    let access = rustix::fs::fcntl_getfl(file)? & rustix::fs::OFlags::ACCMODE;
                    assert_eq!(access, rustix::fs::OFlags::RDONLY);
                    Ok(())
                },
            )?;
        }
        lazy.install()?;
        assert_eq!(fs::read_dir(&directory)?.count(), 769);
        for index in 0..384 {
            assert_eq!(
                fs::metadata(directory.join(format!("lazy-{index}")))?.len(),
                0
            );
        }
        Ok(())
    }

    #[test]
    fn generated_output_delivery_succeeds_under_low_fd_limit() -> Result<()> {
        use std::os::unix::process::CommandExt as _;
        let mut command = std::process::Command::new(std::env::current_exe()?);
        command.args(["--exact", "dist::native::client::result_tests::large_generated_output_sets_use_bounded_descriptors"]);
        // SAFETY: Linux setrlimit is a synchronous syscall on a stack-local
        // rlimit. The child changes only its own descriptor limit before exec.
        unsafe {
            command.pre_exec(|| {
                let limit = libc::rlimit {
                    rlim_cur: 64,
                    rlim_max: 64,
                };
                if libc::setrlimit(libc::RLIMIT_NOFILE, &raw const limit) == -1 {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let output = command.output()?;
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            output.status.success() && stdout.contains("1 passed"),
            "{stdout}\n{}",
            String::from_utf8_lossy(&output.stderr)
        );
        Ok(())
    }

    #[test]
    fn private_blob_staging_can_retry_after_partial_or_corrupt_delivery() -> Result<()> {
        let expected = blob(b"correct");
        let mut file = tempfile::tempfile()?;
        assert!(copy_verified(b"corrupt".as_slice(), expected, &mut file).is_err());
        reset_file(&file)?;
        assert!(copy_verified(b"short".as_slice(), expected, &mut file).is_err());
        reset_file(&file)?;
        copy_verified(b"correct".as_slice(), expected, &mut file)?;
        file.rewind()?;
        let mut actual = Vec::new();
        file.read_to_end(&mut actual)?;
        assert_eq!(actual, b"correct");
        Ok(())
    }

    #[test]
    fn selected_results_reuse_verified_inputs_and_duplicate_content() -> Result<()> {
        let (spec, input, manifest) = fixture()?;
        let inputs = [input];
        let inputs = LocalInputs::new(&spec, &inputs)?;
        let root = tempfile::tempdir()?;
        let final_path = root.path().join("final");
        let intermediate_path = root.path().join("intermediate");
        let final_only = verify_destinations(
            &spec,
            &BTreeMap::from([("final".into(), final_path.clone())]),
        )?;
        let mut requested = Vec::new();
        fetch_result(
            &spec,
            &manifest,
            &final_only,
            &inputs,
            1024,
            None,
            |content, out| {
                requested.push(content);
                copy_verified(b"final".as_slice(), content, out)
            },
        )?
        .install()?;
        assert_eq!(requested, [blob(b"final")]);
        assert_eq!(fs::read(&final_path)?, b"final");
        assert!(!intermediate_path.exists());

        let all = verify_destinations(
            &spec,
            &BTreeMap::from([
                ("final".into(), final_path.clone()),
                ("intermediate".into(), intermediate_path.clone()),
            ]),
        )?;
        requested.clear();
        fetch_result(
            &spec,
            &manifest,
            &all,
            &inputs,
            1024,
            None,
            |content, out| {
                requested.push(content);
                copy_verified(b"codegen".as_slice(), content, out)
            },
        )?
        .install()?;
        assert_eq!(requested, [blob(b"codegen")]);
        assert_eq!(fs::read(intermediate_path.join("input-copy"))?, b"input");
        assert_eq!(fs::read(intermediate_path.join("duplicate-a"))?, b"codegen");
        assert_eq!(fs::read(intermediate_path.join("duplicate-b"))?, b"codegen");
        assert_eq!(fs::read(&final_path)?, b"final");
        fs::remove_dir_all(&intermediate_path)?;
        fetch_result(
            &spec,
            &manifest,
            &all,
            &inputs,
            1024,
            Some(0o077),
            |content, out| copy_verified(b"codegen".as_slice(), content, out),
        )?
        .install()?;
        assert_eq!(
            fs::metadata(&final_path)?.permissions().mode() & 0o777,
            0o700
        );
        assert_eq!(
            fs::metadata(&intermediate_path)?.permissions().mode() & 0o777,
            0o700
        );
        assert_eq!(
            fs::metadata(intermediate_path.join("duplicate-a"))?
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        assert_eq!(delivery_mode(0o600, Some(0)), 0o600);
        Ok(())
    }

    fn batch_payloads(tree: &mut TreeManifest) -> Result<BTreeMap<ContentId, Vec<u8>>> {
        let mut payloads = BTreeMap::from([
            (blob(b"final").id, b"final".to_vec()),
            (blob(b"diagnostic").id, b"diagnostic".to_vec()),
        ]);
        for index in 0..RESULT_BATCH_WIDTH + 2 {
            let bytes = format!("unique-{index}").into_bytes();
            let content = blob(&bytes);
            payloads.insert(content.id, bytes);
            tree.entries.insert(
                TreePath::new(format!("remote-{index}").into_bytes())?,
                TreeEntry::File {
                    blob: content,
                    metadata: metadata(0o644),
                },
            );
        }
        Ok(payloads)
    }

    #[test]
    fn result_batches_reuse_later_aliases_and_never_publish_partial_results() -> Result<()> {
        let (mut spec, input, mut manifest) = fixture()?;
        spec.outputs
            .get_mut("intermediate")
            .context("missing output")?
            .kind = OutputKind::GeneratedFiles;
        let Artifact::Tree(mut tree) = manifest
            .outputs
            .remove("intermediate")
            .context("missing tree")?
        else {
            bail!("missing fixture tree");
        };
        let payloads = batch_payloads(&mut tree)?;
        manifest
            .outputs
            .insert("intermediate".into(), Artifact::GeneratedFiles(tree));
        manifest.stdout = Some(blob(b"codegen"));
        manifest.stderr = Some(blob(b"diagnostic"));
        let root = tempfile::tempdir()?;
        let directory = root.path().join("generated");
        fs::create_dir(&directory)?;
        fs::write(directory.join("duplicate-a"), b"stale")?;
        fs::write(directory.join("duplicate-b"), b"codegen")?;
        let final_path = root.path().join("final");
        fs::write(&final_path, b"prior")?;
        let destinations = verify_destinations(
            &spec,
            &BTreeMap::from([
                ("final".into(), final_path.clone()),
                ("intermediate".into(), directory.clone()),
            ]),
        )?;
        let inputs = [input];
        let inputs = LocalInputs::new(&spec, &inputs)?;
        let restore = |fail_last: bool, batches: &mut Vec<Vec<ContentId>>| {
            let (prepared, _) = super::result_staging::prepare_result(
                &spec,
                &manifest,
                &destinations,
                &inputs,
                4096,
                None,
                super::result_staging::ArtifactDelivery::Exact,
            )?;
            let expected = payloads
                .iter()
                .map(|(id, bytes)| Ok((*id, u64::try_from(bytes.len())?)))
                .collect::<Result<BTreeMap<_, _>>>()?;
            assert_eq!(prepared.missing(), expected);
            prepared.download(|files| {
                batches.push(files.iter().map(|(blob, _)| blob.id).collect());
                for (blob, file) in files {
                    let bytes = payloads
                        .get(&blob.id)
                        .context("requested locally reusable content")?;
                    copy_verified(bytes.as_slice(), *blob, file)?;
                }
                if fail_last && batches.len() > 1 {
                    bail!("injected final batch failure");
                }
                Ok(())
            })
        };
        let mut batches = Vec::new();
        assert!(restore(true, &mut batches).is_err());
        assert_eq!(fs::read(&final_path)?, b"prior");
        assert_eq!(fs::read(directory.join("duplicate-a"))?, b"stale");
        assert!(!directory.join("remote-0").exists());
        assert!(batches.len() > 1);
        batches.clear();
        let output = restore(false, &mut batches)?.install()?;
        assert_eq!(output.stdout, b"codegen");
        assert_eq!(output.stderr, b"diagnostic");
        assert_eq!(fs::read(&final_path)?, b"final");
        assert_eq!(fs::read(directory.join("duplicate-a"))?, b"codegen");
        assert_eq!(fs::read(directory.join("input-copy"))?, b"input");
        assert!(batches.iter().any(|batch| batch.len() > 1));
        assert!(
            batches
                .iter()
                .all(|batch| batch.len() <= RESULT_BATCH_WIDTH)
        );
        let requested = batches.into_iter().flatten().collect::<Vec<_>>();
        assert_eq!(requested.len(), payloads.len());
        assert_eq!(
            requested.into_iter().collect::<BTreeSet<_>>(),
            payloads.keys().copied().collect()
        );
        Ok(())
    }

    #[test]
    fn corrupt_existing_output_is_replaced_and_unselected_outputs_still_validated() -> Result<()> {
        let (spec, input, mut manifest) = fixture()?;
        let inputs = [input];
        let inputs = LocalInputs::new(&spec, &inputs)?;
        let root = tempfile::tempdir()?;
        let output = root.path().join("final");
        fs::write(&output, b"wrong")?;
        let selected =
            verify_destinations(&spec, &BTreeMap::from([("final".into(), output.clone())]))?;
        assert!(
            verify_destinations(&spec, &BTreeMap::from([("unknown".into(), output.clone())]),)
                .is_err()
        );
        let mut downloads = 0;
        fetch_result(
            &spec,
            &manifest,
            &selected,
            &inputs,
            1024,
            None,
            |content, out| {
                downloads += 1;
                copy_verified(b"final".as_slice(), content, out)
            },
        )?
        .install()?;
        assert_eq!(downloads, 1);
        assert_eq!(fs::read(&output)?, b"final");
        // An unselected tree can be internally valid while contradicting
        // the length of a digest in a selected file.
        let mut inconsistent = manifest.clone();
        let Some(Artifact::Tree(tree)) = inconsistent.outputs.get_mut("intermediate") else {
            anyhow::bail!("missing intermediate tree");
        };
        tree.entries.insert(
            TreePath::new(b"conflict".to_vec())?,
            crate::build_runtime::TreeEntry::File {
                blob: BlobRef {
                    id: ContentId::of(b"final"),
                    size: 6,
                },
                metadata: metadata(0o644),
            },
        );
        assert!(
            inconsistent
                .selected_blobs(&BTreeSet::from(["final".to_owned()]))
                .is_ok()
        );
        assert!(validate_manifest(&spec, &inconsistent, 1024, None).is_err());
        manifest.outputs.remove("intermediate");
        assert!(
            fetch_result(&spec, &manifest, &selected, &inputs, 1024, None, |_, _| {
                anyhow::bail!("invalid complete manifest must not transfer content")
            })
            .is_err()
        );
        Ok(())
    }
}
