//! Configured native build executor for a distributed worker.

use serde::{Deserialize, Serialize};
use std::{
    path::PathBuf,
    sync::{Arc, Mutex, PoisonError},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use anyhow::{Result, ensure};
use sccache::{
    build_runtime::{
        BlobResidency, CapturedExecution, ContentId, ExecutionPolicy, NativeStore, OwnerLeases,
        PackageImportLimits, PackageTransferCost, SpaceReport, TreeIngress, TreeIngressLimits,
        wire::{CachePathRates, InterfaceReport, PeerTransferRate, WorkerTiming},
    },
    config::server::NativeWorkerConfig,
    dist::{
        JobId, NativePlacement,
        native::{
            CompletedWorker, NativeCacheClient, PackageTransportTracker, PreparedWorker,
            WorkerDelivery, WorkerPreparation,
        },
    },
};

struct ExecutionCapability {
    _scratch_lock: std::fs::File,
    nonrandomized_address_space: bool,
    policy: ExecutionPolicy,
    renewal_interval: Duration,
    max_inflight_jobs: Option<usize>,
    priority: Option<sccache::config::server::ExecutionPriority>,
    artifact_grace: sccache::dist::native::ArtifactGrace,
}

fn execution_capability(
    store: &NativeStore,
    space: sccache::build_runtime::SpacePolicy,
    execution: sccache::config::server::NativeExecutionConfig,
) -> Result<ExecutionCapability> {
    let grace_bytes = execution.artifact_grace_bytes.unwrap_or_else(|| {
        let default = execution.max_result_bytes.saturating_mul(2);
        space
            .max_resident_bytes
            .map_or(default, |limit| (limit / 4).max(default).min(limit))
    });
    ensure!(
        (1..=space.resident_limit()).contains(&grace_bytes),
        "artifact grace budget must fit the resident budget"
    );
    let artifact_grace = sccache::dist::native::ArtifactGrace::new(
        Duration::from_secs(execution.artifact_grace_secs),
        grace_bytes,
    )?;
    let scratch_lock = store.claim_execution_scratch(&execution.scratch)?;
    let nonrandomized_address_space =
        match sccache::build_runtime::sandbox::probe_nonrandomized_address_space(
            &execution.bubblewrap,
            &execution.scratch,
        ) {
            Ok(()) => true,
            Err(error) => {
                log::debug!("nonrandomized address layout unavailable: {error:#}");
                false
            }
        };
    Ok(ExecutionCapability {
        artifact_grace,
        _scratch_lock: scratch_lock,
        nonrandomized_address_space,
        policy: ExecutionPolicy {
            platform: ContentId::of(execution.platform_contract.as_bytes()),
            bubblewrap: execution.bubblewrap,
            scratch: execution.scratch,
            timeout: Duration::from_secs(execution.execution_timeout_secs),
            max_result_bytes: execution.max_result_bytes,
            compiler_cgroup: execution
                .compiler_cgroup
                .map(|weights| {
                    sccache::build_runtime::CompilerCgroup::prepare(weights.cpu, weights.io)
                })
                .transpose()?,
        },
        renewal_interval: Duration::from_secs(execution.renewal_interval_secs),
        max_inflight_jobs: execution.max_inflight_jobs.map(std::num::NonZeroUsize::get),
        priority: execution.priority,
    })
}

pub struct NativeWorker {
    store: NativeStore,
    client: NativeCacheClient,
    execution: Option<ExecutionCapability>,
    package_import: Option<PackageImportLimits>,
    package_service: Option<Arc<sccache::dist::http::PackageService>>,
    package_transfer: PackageTransportTracker,
    replication: sccache::build_runtime::wire::ReplicaPolicy,
    replica_receiver: Option<Arc<sccache::dist::native::ReplicaReceiver>>,
    owner_leases: Arc<OwnerLeases>,
    tree_ingress: Arc<TreeIngress>,
    placement: Mutex<PlacementCache>,
    placement_sample: Mutex<PlacementSample>,
    pub(super) metadata_limit: usize,
}

impl NativeWorker {
    pub(super) fn new(
        config: NativeWorkerConfig,
        transport: sccache::dist::cluster::PeerTransport,
    ) -> Result<Self> {
        config.validate_execution()?;
        let compute = config.execution_cores() > 0;

        let client = NativeCacheClient::new(
            &config.cache_url.to_url(),
            transport,
            Duration::from_secs(config.request_timeout_secs),
            config.max_metadata_bytes,
        )?;
        let store = if let Some(connection) = config.garage.clone() {
            NativeStore::open_managed_garage(
                sccache::CACHE_EPOCH,
                &config.directory,
                &config.index_directory,
                config.space,
                sccache::build_runtime::GarageStoreConfig {
                    connection,
                    owner: client.peer_id(),
                },
            )?
        } else {
            NativeStore::open_managed(
                sccache::CACHE_EPOCH,
                &config.directory,
                &config.index_directory,
                config.space,
            )?
        };
        let space = store
            .managed_space_policy()
            .ok_or_else(|| anyhow::anyhow!("worker requires a managed store"))?;
        let package_service =
            sccache::dist::http::PackageService::new(store.clone(), &config)?.map(Arc::new);
        // Reconstruction on receiving workers need not retain another archive;
        // the provisioning owner may retain the original for future transfers.
        let package_import = config
            .execution
            .as_ref()
            .filter(|_| compute)
            .and(config.package_import)
            .map(|mut limits| {
                limits.retain_original = false;
                limits
            });
        let owner_leases = OwnerLeases::new(
            store.clone(),
            Duration::from_secs(config.request_timeout_secs),
            usize::try_from(config.max_metadata_bytes)?,
        )?
        .with_package_policy(
            config
                .package_import
                .map(PackageImportLimits::policy)
                .transpose()?,
        )
        .with_replica_retention(config.replication.max_replica_bytes.is_some());
        let platform_contract = config
            .execution
            .as_ref()
            .map_or("", |execution| execution.platform_contract.as_str());
        let scope =
            ContentId::of(format!("{}\n{platform_contract}", config.cache_url.to_url()).as_bytes());
        let execution = config
            .execution
            .filter(|_| compute)
            .map(|execution| execution_capability(&store, space, execution))
            .transpose()?;
        let (mut placement, timing) = PlacementCache::open(
            store.root().join("worker-timing.json"),
            scope,
            config.package_transfer,
        );
        placement.analytics = Some(store.analytics_sampler()?);
        let package_transfer = PackageTransportTracker::new(timing)?;
        let parallelism = package_transfer.parallelism().get();
        let tree_ingress = Arc::new(TreeIngress::with_upload_slots(
            store.clone(),
            TreeIngressLimits {
                idle_timeout: Duration::from_secs(config.request_timeout_secs),
                metadata_bytes: usize::try_from(config.max_metadata_bytes)?,
                concurrent_uploads: parallelism,
                uploads_per_tree: parallelism,
            },
            package_transfer.upload_slots(),
        )?);
        let client = client.with_garage_connection(store.garage_connection());
        let replica_receiver = config.replication.max_replica_bytes.map(|max_bytes| {
            Arc::new(sccache::dist::native::ReplicaReceiver::new(
                store.clone(),
                client.clone(),
                package_transfer.clone(),
                max_bytes,
            ))
        });
        Ok(Self {
            store,
            client,
            execution,
            package_import,
            package_service,
            package_transfer,
            owner_leases: Arc::new(owner_leases),
            replication: config.replication,
            replica_receiver,
            tree_ingress,
            placement: Mutex::new(placement),
            placement_sample: Mutex::default(),
            metadata_limit: usize::try_from(config.max_metadata_bytes)?,
        })
    }

    pub(super) async fn wait_for_local_maintenance(&self, previous: Option<&SpaceReport>) {
        self.store.wait_for_space_maintenance(previous).await;
    }

    pub(super) fn maintain_local_store(&self) -> Result<Option<SpaceReport>> {
        if let Some(execution) = &self.execution {
            execution.artifact_grace.reap();
        }
        self.owner_leases.reap()?;
        self.tree_ingress.reap()?;
        let started = sccache::latency_trace::unix_nanos();
        match self.store.maintain_space_observed(trace_eviction) {
            Ok(report) => {
                if let Some(report) = &report {
                    trace_reclamation(report, started);
                    if !report.minimum_satisfied {
                        debug!("native worker cache space pressure: {report:?}");
                    }
                }
                Ok(report)
            }
            Err(error) => {
                if self.store.index_requires_restart() {
                    error!(
                        "native worker index requires reopening; terminating for supervised recovery: {error:#}"
                    );
                    std::process::exit(1);
                }
                Err(error)
            }
        }
    }

    pub(super) fn owner_lease(
        &self,
        request: sccache::build_runtime::wire::OwnerLeaseRequest,
    ) -> Result<sccache::build_runtime::wire::OwnerLeaseReply> {
        self.owner_leases.handle(request)
    }

    pub(super) fn package_catalog(
        &self,
        missing: &[sccache::build_runtime::BlobRef],
    ) -> Result<sccache::build_runtime::PackageCatalog> {
        self.store.package_catalog(missing)
    }

    pub(super) fn replica_receiver(&self) -> Option<Arc<sccache::dist::native::ReplicaReceiver>> {
        self.replica_receiver.clone()
    }

    pub(super) fn package_service(&self) -> Option<Arc<sccache::dist::http::PackageService>> {
        self.package_service.clone()
    }

    pub(super) fn tree_ingress(&self) -> Arc<TreeIngress> {
        Arc::clone(&self.tree_ingress)
    }

    pub(super) fn platform(&self) -> Option<ContentId> {
        self.execution
            .as_ref()
            .map(|execution| execution.policy.platform)
    }

    pub(super) fn nonrandomized_address_space(&self) -> bool {
        self.execution
            .as_ref()
            .is_some_and(|execution| execution.nonrandomized_address_space)
    }

    pub(super) fn max_inflight_jobs(&self) -> Option<usize> {
        self.execution
            .as_ref()
            .and_then(|execution| execution.max_inflight_jobs)
    }

    pub(super) fn max_result_bytes(&self) -> u64 {
        self.execution
            .as_ref()
            .map_or(0, |execution| execution.policy.max_result_bytes)
    }

    pub(super) fn execution_priority(&self) -> Option<sccache::config::server::ExecutionPriority> {
        self.execution
            .as_ref()
            .and_then(|execution| execution.priority)
    }

    fn execution(&self) -> Result<&ExecutionCapability> {
        self.execution
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("storage-only peer cannot execute"))
    }

    pub(super) fn open_blob(
        &self,
        blob: sccache::build_runtime::BlobRef,
    ) -> Result<Option<sccache::dist::WorkerBlobSource>> {
        use sccache::dist::WorkerBlobSource;
        if let Some((file, encoding)) = self.store.open_delivery_physical(blob)? {
            return Ok(Some(WorkerBlobSource::Physical(file, encoding)));
        }
        Ok(self
            .owner_leases
            .open_projected(blob)?
            .map(|reader| WorkerBlobSource::Logical(Box::new(reader))))
    }

    /// The heartbeat must never perform store scans, checkpoint writes or
    /// grace reclamation. Only the background sampler owns those operations.
    pub(super) fn refresh_placement(&self) {
        if let Some(execution) = &self.execution {
            execution.artifact_grace.reap();
        }
        let timing = self.package_transfer.snapshot();
        let mut cache = self
            .placement
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let mut placement = cache.refresh(&self.store, timing);
        drop(cache);
        placement.cache_path_rates = self.client.path_rates();
        placement.peer_download_rates = self.client.peer_download_rates();
        placement.interfaces = sccache::dist::cluster::interface_report();
        self.placement_sample
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .publish(placement);
    }

    pub(super) fn placement(&self, queue: sccache::dist::NativeQueueSnapshot) -> NativePlacement {
        let observation = self
            .placement_sample
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .current(Instant::now());
        let package_limits =
            self.package_import
                .map(|limits| sccache::build_runtime::PackageDeliveryLimits {
                    max_archive_bytes: limits.max_archive_bytes,
                    max_expanded_bytes: limits.max_expanded_bytes,
                    max_entries: u64::try_from(limits.max_entries).unwrap_or(u64::MAX),
                    parallelism: u32::try_from(limits.max_concurrent_imports.min(32)).unwrap_or(32),
                });
        let mut placement =
            observation.into_placement(queue, self.package_transfer.snapshot(), package_limits);
        placement.replication = self.replication;
        placement
    }

    fn delivery<'a>(
        &'a self,
        queue: &'a sccache::dist::execution_queue::ExecutionQueue,
        execution: &'a ExecutionCapability,
    ) -> WorkerDelivery<'a> {
        WorkerDelivery {
            renewal_interval: execution.renewal_interval,
            package_import: self.package_import,
            package_origins: self
                .package_service
                .as_deref()
                .map(sccache::dist::http::PackageService::origin_access),
            transport: &self.package_transfer,
            owner_leases: &self.owner_leases,
            execution_queue: queue,
            artifact_grace: &execution.artifact_grace,
        }
    }

    pub(super) async fn prepare<A, F>(
        &self,
        job: JobId,
        ticket: sccache::build_runtime::wire::Ticket,
        spec: &sccache::build_runtime::ExecutionSpec,
        queue: &sccache::dist::execution_queue::ExecutionQueue,
        preparation: WorkerPreparation<'_, A>,
    ) -> Result<PreparedWorker>
    where
        A: FnOnce() -> F + Send,
        F: std::future::Future<Output = Result<()>> + Send,
    {
        let execution = self.execution()?;
        ensure!(
            spec.command.address_space == sccache::build_runtime::AddressSpaceLayout::Inherited
                || execution.nonrandomized_address_space,
            "worker cannot realize declared process address space"
        );
        self.client
            .clone()
            .for_worker(job)
            .prepare_on_worker(
                ticket,
                spec,
                &self.store,
                &execution.policy,
                self.delivery(queue, execution),
                preparation,
            )
            .await
    }

    pub(super) fn execute(
        &self,
        prepared: PreparedWorker,
        queue: &sccache::dist::execution_queue::ExecutionQueue,
        on_phase: impl FnMut(sccache::dist::native::WorkerExecutionEvent),
    ) -> Result<CompletedWorker> {
        let execution = self.execution()?;
        Ok(prepared.execute(
            &self.store,
            &execution.policy,
            self.delivery(queue, execution),
            on_phase,
        ))
    }

    pub(super) async fn publish(&self, completed: CompletedWorker) -> Result<CapturedExecution> {
        // A publication owns captured execution state and its logical
        // control exchange. Do not embed that large state in every
        // upstream dispatcher future.
        Box::pin(completed.publish(
            &self.store,
            &self.execution()?.policy,
            &self.package_transfer,
        ))
        .await
    }
}

const TIMING_CHECKPOINT_LIMIT: u64 = 64 * 1024;

#[derive(Serialize, Deserialize)]
struct SavedTiming {
    scope: ContentId,
    observed_at: u64,
    timing: WorkerTiming,
}

/// Slow advisory telemetry only. Queue capacity, live timing and package
/// limits belong to the heartbeat producer, never to a cached observation.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct PlacementObservation {
    cache_analytics: Option<sccache::build_runtime::analytics::CacheSiteSummary>,
    residency: Option<BlobResidency>,
    cache_path_rates: CachePathRates,
    peer_download_rates: Vec<PeerTransferRate>,
    interfaces: InterfaceReport,
}

impl PlacementObservation {
    fn into_placement(
        self,
        queue: sccache::dist::NativeQueueSnapshot,
        timing: WorkerTiming,
        package_limits: Option<sccache::build_runtime::PackageDeliveryLimits>,
    ) -> NativePlacement {
        NativePlacement {
            cache_analytics: self.cache_analytics,
            package_limits,
            residency: self.residency,
            timing,
            cache_path_rates: self.cache_path_rates,
            peer_download_rates: self.peer_download_rates,
            interfaces: self.interfaces,
            queue,
            replication: sccache::build_runtime::wire::ReplicaPolicy::default(),
        }
    }
}

/// Latest completed advisory observation. A blocked sampler cannot block
/// queue/capacity heartbeats, and obsolete residency must not be advertised
/// indefinitely. The scheduler still verifies all actual input content.
#[derive(Default)]
struct PlacementSample(Option<(Instant, PlacementObservation)>);

impl PlacementSample {
    fn publish(&mut self, placement: PlacementObservation) {
        self.0 = Some((Instant::now(), placement));
    }

    fn current(&self, now: Instant) -> PlacementObservation {
        self.0
            .as_ref()
            .filter(|(created, _)| {
                now.saturating_duration_since(*created)
                    < sccache_timing::timeouts().cluster_peer_expiry()
            })
            .map_or_else(PlacementObservation::default, |(_, placement)| {
                placement.clone()
            })
    }
}

struct PlacementCache {
    path: PathBuf,
    scope: ContentId,
    last_saved: WorkerTiming,
    checkpoint: Instant,
    inventory: Option<(Instant, Option<BlobResidency>)>,
    analytics: Option<sccache::build_runtime::CacheAnalyticsSampler>,
    latest_analytics: Option<sccache::build_runtime::analytics::CacheSiteSummary>,
}

fn unix_seconds() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

impl PlacementCache {
    fn open(
        path: PathBuf,
        scope: ContentId,
        configured: PackageTransferCost,
    ) -> (Self, WorkerTiming) {
        let mut timing = WorkerTiming {
            transfer: configured,
            ..Default::default()
        };
        match std::fs::File::open(&path) {
            Ok(file) => match sccache_bounded_io::read_file(file, TIMING_CHECKPOINT_LIMIT)
                .map_err(anyhow::Error::from)
                .and_then(|bytes| Ok(serde_json::from_slice::<SavedTiming>(&bytes)?))
            {
                Ok(saved)
                    if saved.scope == scope
                        && unix_seconds()
                            .checked_sub(saved.observed_at)
                            .is_some_and(|age| age <= 24 * 60 * 60)
                        && saved.timing.valid() =>
                {
                    timing = saved.timing;
                    timing.revision = 0;
                    // Concurrency is configuration, not a learned rate.
                    timing.transfer.raw_parallelism = configured.raw_parallelism;
                }
                Ok(_) => {}
                Err(error) => warn!("Ignoring invalid native worker timing checkpoint: {error:#}"),
            },
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => warn!("Could not read native worker timing checkpoint: {error:#}"),
        }
        (
            Self {
                path,
                scope,
                last_saved: timing,
                checkpoint: Instant::now(),
                inventory: None,
                analytics: None,
                latest_analytics: None,
            },
            timing,
        )
    }

    fn refresh(&mut self, store: &NativeStore, timing: WorkerTiming) -> PlacementObservation {
        let now = Instant::now();
        if self
            .inventory
            .as_ref()
            .is_none_or(|(created, _)| now.duration_since(*created) >= Duration::from_secs(15))
        {
            let residency = store.blob_residency().unwrap_or_else(|error| {
                warn!("Native worker residency snapshot unavailable: {error:#}");
                None
            });
            self.inventory = Some((now, residency));
        }
        if now.duration_since(self.checkpoint) >= Duration::from_secs(60) {
            self.checkpoint = now;
            if self.last_saved != timing {
                match self.save(timing) {
                    Ok(()) => self.last_saved = timing,
                    Err(error) => warn!("Native worker timing checkpoint failed: {error:#}"),
                }
            }
        }
        if let Some(sample) = self
            .analytics
            .as_ref()
            .and_then(sccache::build_runtime::CacheAnalyticsSampler::poll)
        {
            trace_cache_retention(&sample);
            self.latest_analytics = Some(sample.site_summary());
        }
        PlacementObservation {
            cache_analytics: self.latest_analytics.clone(),
            residency: self
                .inventory
                .as_ref()
                .and_then(|(_, summary)| summary.clone()),
            ..Default::default()
        }
    }

    fn save(&self, timing: WorkerTiming) -> Result<()> {
        sccache_atomic_file::replace(&self.path, sccache_atomic_file::Durability::File, |file| {
            serde_json::to_writer(
                &mut *file,
                &SavedTiming {
                    scope: self.scope,
                    observed_at: unix_seconds(),
                    timing,
                },
            )?;
            ensure!(
                file.as_file().metadata()?.len() <= TIMING_CHECKPOINT_LIMIT,
                "worker timing checkpoint exceeds limit"
            );
            Ok(())
        })
    }
}

/// Record exact committed root removal without claiming physical blob deletion.
fn trace_eviction(event: sccache::build_runtime::EvictionObservation) {
    use sccache::{
        build_runtime::EvictionTarget,
        latency_trace::{self, LatencySpan},
    };
    if !latency_trace::enabled() {
        return;
    }
    let mut attributes = vec![(
        "sccache.unreferenced_logical_bytes",
        event.unreferenced_logical_bytes.to_string(),
    )];
    let name = match event.target {
        EvictionTarget::Result(result) => {
            attributes.push(("sccache.result_id", ContentId(result.0).to_hex()));
            attributes.push(("sccache.action_aliases", event.action_aliases.to_string()));
            "native_result_evicted"
        }
        EvictionTarget::Tree(tree) => {
            attributes.push(("sccache.tree_id", ContentId(tree.0).to_hex()));
            "native_tree_evicted"
        }
    };
    let now = latency_trace::unix_nanos();
    let mut span = LatencySpan::standalone("sccache-worker", name, now, now);
    span.attributes = attributes;
    latency_trace::submit(vec![span]);
}

/// One bounded maintenance observation, separating estimates, metadata
/// retirement, actual ledger reclamation and post-GC filesystem availability.
fn trace_reclamation(report: &SpaceReport, started: u64) {
    use sccache::latency_trace::{self, LatencySpan};
    if !latency_trace::enabled()
        || (report.reclamation.is_none()
            && report.compacted_retention_roots == 0
            && report.collected_blobs == 0
            && report.collection_failures == 0
            && report.eviction_regret.is_none()
            && report.timing.total < std::time::Duration::from_millis(100))
    {
        return;
    }
    let mut span = LatencySpan::standalone(
        "sccache-worker",
        "native_cas_reclamation",
        started,
        latency_trace::unix_nanos(),
    );
    span.attributes = vec![
        (
            "sccache.compacted_retention_roots",
            report.compacted_retention_roots.to_string(),
        ),
        ("sccache.evicted_roots", report.evicted_roots.to_string()),
        ("sccache.evicted_groups", report.evicted_groups.to_string()),
        (
            "sccache.plan_invalidated",
            report.plan_invalidated.to_string(),
        ),
        (
            "sccache.collected_blobs",
            report.collected_blobs.to_string(),
        ),
        (
            "sccache.collected_logical_bytes",
            report.collected_logical_bytes.to_string(),
        ),
        (
            "sccache.collected_allocated_bytes",
            report.collected_allocated_bytes.to_string(),
        ),
        (
            "sccache.collection_failures",
            report.collection_failures.to_string(),
        ),
        (
            "sccache.available_bytes",
            report.available_bytes.to_string(),
        ),
        (
            "sccache.resident_allocated_bytes",
            report.resident_bytes.to_string(),
        ),
        (
            "sccache.minimum_satisfied",
            report.minimum_satisfied.to_string(),
        ),
        (
            "sccache.target_satisfied",
            report.target_satisfied.to_string(),
        ),
    ];
    let demand = report.collected_demand_allocated_bytes;
    span.attributes.extend([
        (
            "sccache.collected_input_demand_allocated_bytes",
            demand.input.to_string(),
        ),
        (
            "sccache.collected_delivery_demand_allocated_bytes",
            demand.delivery.to_string(),
        ),
        (
            "sccache.collected_observed_demand_allocated_bytes",
            demand.either.to_string(),
        ),
        (
            "sccache.collected_current_generation_demand_allocated_bytes",
            demand.current_generation.to_string(),
        ),
    ]);
    if let Some(regret) = report.eviction_regret {
        trace_eviction_regret(&mut span, regret);
    }
    let timing = report.timing;
    span.attributes.extend(
        [
            ("sccache.maintenance_total_ns", timing.total),
            ("sccache.maintenance_preparation_ns", timing.preparation),
            ("sccache.reclamation_planning_ns", timing.planning),
            ("sccache.root_retirement_ns", timing.retirement),
            ("sccache.garbage_collection_ns", timing.garbage_collection),
            ("sccache.retention_compaction_ns", timing.compaction),
        ]
        .map(|(key, duration)| (key, duration.as_nanos().to_string())),
    );
    if let Some(plan) = report.reclamation {
        trace_reclamation_plan(&mut span, plan);
    }
    latency_trace::submit(vec![span]);
}

fn trace_eviction_regret(
    span: &mut sccache::latency_trace::LatencySpan,
    regret: sccache::build_runtime::EvictionRegret,
) {
    span.attributes.extend(
        [
            ("sccache.regret_tracking_since_ms", regret.tracking_since_ms),
            ("sccache.regret_collected_blobs", regret.collected_blobs),
            (
                "sccache.regret_collected_allocated_bytes",
                regret.collected_allocated_bytes,
            ),
            (
                "sccache.regret_collected_unknown_allocation",
                regret.collected_unknown_allocation,
            ),
            (
                "sccache.regret_recovered_collections",
                regret.recovered_collections,
            ),
            ("sccache.regret_admissions", regret.admissions),
            (
                "sccache.regret_admissions_without_witness",
                regret.admissions_without_witness,
            ),
            ("sccache.regret_readmitted_blobs", regret.readmitted_blobs),
            (
                "sccache.regret_readmitted_logical_bytes",
                regret.readmitted_logical_bytes,
            ),
            (
                "sccache.regret_readmitted_prior_allocated_bytes",
                regret.readmitted_prior_allocated_bytes,
            ),
            (
                "sccache.regret_readmitted_unknown_prior_allocation",
                regret.readmitted_unknown_prior_allocation,
            ),
            (
                "sccache.regret_readmitted_input_blobs",
                regret.readmitted_input_blobs,
            ),
            (
                "sccache.regret_readmitted_input_logical_bytes",
                regret.readmitted_input_logical_bytes,
            ),
            (
                "sccache.regret_readmitted_delivery_blobs",
                regret.readmitted_delivery_blobs,
            ),
            (
                "sccache.regret_readmitted_delivery_logical_bytes",
                regret.readmitted_delivery_logical_bytes,
            ),
            (
                "sccache.regret_readmitted_observed_blobs",
                regret.readmitted_observed_blobs,
            ),
            (
                "sccache.regret_readmitted_observed_logical_bytes",
                regret.readmitted_observed_logical_bytes,
            ),
            (
                "sccache.regret_readmitted_successful_execution_blobs",
                regret.readmitted_successful_execution_blobs,
            ),
            (
                "sccache.regret_readmitted_successful_execution_logical_bytes",
                regret.readmitted_successful_execution_logical_bytes,
            ),
            ("sccache.regret_expired_witnesses", regret.expired_witnesses),
            (
                "sccache.regret_capacity_discarded_witnesses",
                regret.capacity_discarded_witnesses,
            ),
            (
                "sccache.regret_retained_witnesses",
                regret.retained_witnesses,
            ),
            (
                "sccache.regret_witness_payload_bytes",
                regret.witness_payload_bytes,
            ),
            (
                "sccache.regret_collected_input_demand_allocated_bytes",
                regret.collected_demand_allocated_bytes.input,
            ),
            (
                "sccache.regret_collected_delivery_demand_allocated_bytes",
                regret.collected_demand_allocated_bytes.delivery,
            ),
            (
                "sccache.regret_collected_observed_demand_allocated_bytes",
                regret.collected_demand_allocated_bytes.either,
            ),
            (
                "sccache.regret_collected_current_generation_demand_allocated_bytes",
                regret.collected_demand_allocated_bytes.current_generation,
            ),
        ]
        .map(|(key, value)| (key, value.to_string())),
    );
}

fn trace_reclamation_plan(
    span: &mut sccache::latency_trace::LatencySpan,
    plan: sccache::build_runtime::ReclamationPlan,
) {
    let demand = plan.predicted_demand_allocated_bytes;
    span.attributes.extend([
        ("sccache.planned_roots", plan.selected_roots.to_string()),
        (
            "sccache.predicted_input_demand_allocated_bytes",
            demand.input.to_string(),
        ),
        (
            "sccache.predicted_delivery_demand_allocated_bytes",
            demand.delivery.to_string(),
        ),
        (
            "sccache.predicted_observed_demand_allocated_bytes",
            demand.either.to_string(),
        ),
        (
            "sccache.predicted_current_generation_demand_allocated_bytes",
            demand.current_generation.to_string(),
        ),
        ("sccache.planned_groups", plan.selected_groups.to_string()),
        (
            "sccache.predicted_allocated_bytes",
            plan.predicted_allocated_bytes.to_string(),
        ),
        (
            "sccache.predicted_shared_allocated_bytes",
            plan.predicted_shared_allocated_bytes.to_string(),
        ),
        (
            "sccache.pinned_allocated_bytes",
            plan.pinned_allocated_bytes.to_string(),
        ),
        (
            "sccache.oversized_group_allocated_bytes",
            plan.oversized_group_allocated_bytes.to_string(),
        ),
    ]);
    if let Some(generation) = plan.demand_generation {
        span.attributes
            .push(("sccache.demand_generation", generation.to_string()));
    }
}

/// Bounded distinct-blob observation from the existing asynchronous cache
/// sampler. Root touches, local input admissions and source opens differ.
fn trace_cache_retention(sample: &sccache::build_runtime::analytics::CacheAnalyticsSample) {
    use sccache::latency_trace::{self, LatencySpan};
    if !latency_trace::enabled() {
        return;
    }
    let Some(report) = &sample.report else {
        return;
    };
    let at = sample.sampled_at.saturating_mul(1_000_000_000);
    let mut span = LatencySpan::standalone("sccache-worker", "native_cas_retention", at, at);
    span.attributes = vec![
        (
            "sccache.result_epoch",
            sccache::build_runtime::RESULT_EPOCH.to_string(),
        ),
        (
            "sccache.demand_epoch_start_ms",
            report.demand_epoch_start_ms.to_string(),
        ),
        (
            "sccache.demand_generation",
            report.demand_generation.to_string(),
        ),
        (
            "sccache.retained_objects",
            report.retained_at_epoch.objects.to_string(),
        ),
        (
            "sccache.retained_allocated_bytes",
            report.retained_at_epoch.allocated_bytes.to_string(),
        ),
        (
            "sccache.retained_reused_objects",
            report.retained_reused_in_epoch.objects.to_string(),
        ),
        (
            "sccache.retained_reused_allocated_bytes",
            report.retained_reused_in_epoch.allocated_bytes.to_string(),
        ),
        ("sccache.live_objects", report.total.objects.to_string()),
        (
            "sccache.live_allocated_bytes",
            report.total.allocated_bytes.to_string(),
        ),
        (
            "sccache.owner_references",
            report.owner_references.to_string(),
        ),
        ("sccache.shared_objects", report.shared_objects.to_string()),
        (
            "sccache.shared_allocated_bytes",
            report.shared_allocated_bytes.to_string(),
        ),
    ];
    trace_demand_cohort(
        &mut span,
        &report.input_demand,
        [
            "sccache.input_demanded_objects",
            "sccache.input_demanded_allocated_bytes",
            "sccache.retained_input_demanded_objects",
            "sccache.retained_input_demanded_allocated_bytes",
            "sccache.unknown_input_demand_allocated_bytes",
        ],
    );
    trace_demand_cohort(
        &mut span,
        &report.delivery_demand,
        [
            "sccache.delivery_opened_objects",
            "sccache.delivery_opened_allocated_bytes",
            "sccache.retained_delivery_opened_objects",
            "sccache.retained_delivery_opened_allocated_bytes",
            "sccache.unknown_delivery_demand_allocated_bytes",
        ],
    );
    latency_trace::submit(vec![span]);
}

fn trace_demand_cohort(
    span: &mut sccache::latency_trace::LatencySpan,
    cohort: &sccache::build_runtime::analytics::DemandCohort,
    keys: [&'static str; 5],
) {
    let unknown = cohort
        .age_seconds
        .iter()
        .find(|bucket| bucket.upper.is_none())
        .map_or(0, |bucket| bucket.weight.allocated_bytes);
    let values = [
        cohort.in_epoch.objects,
        cohort.in_epoch.allocated_bytes,
        cohort.retained_in_epoch.objects,
        cohort.retained_in_epoch.allocated_bytes,
        unknown,
    ];
    span.attributes
        .extend(keys.into_iter().zip(values.map(|value| value.to_string())));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn placement_sample_expiry_does_not_change_live_capacity_or_timing() -> Result<()> {
        use anyhow::Context as _;
        use sccache::dist::NativeQueueSnapshot;
        let mut sample = PlacementSample::default();
        let observation = PlacementObservation {
            residency: Some(BlobResidency::for_count(1).context("residency fixture")?),
            ..Default::default()
        };
        let queue = NativeQueueSnapshot {
            capacity: 16,
            compiler_slots: 4,
            staging_slots: 16,
            publication_slots: 16,
            receipt_credits: 65536,
            ..Default::default()
        };
        let timing = WorkerTiming {
            revision: 42,
            ..Default::default()
        };
        let now = Instant::now();
        assert_eq!(sample.current(now), PlacementObservation::default());
        sample.publish(observation.clone());
        assert_eq!(sample.current(now), observation);
        let fresh = sample
            .current(now)
            .into_placement(queue.clone(), timing, None);
        let expired = sample
            .current(Instant::now() + sccache_timing::timeouts().cluster_peer_expiry())
            .into_placement(queue.clone(), timing, None);
        assert!(fresh.residency.is_some());
        assert!(expired.residency.is_none());
        assert_eq!(fresh.queue, queue);
        assert_eq!(expired.queue, queue);
        assert_eq!(fresh.timing, timing);
        assert_eq!(expired.timing, timing);
        assert_eq!(
            NativeQueueSnapshot::default(),
            NativeQueueSnapshot::storage_only()
        );
        Ok(())
    }

    #[test]
    fn timing_checkpoint_is_scoped_to_route_and_expires() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("timing.json");
        let scope = ContentId::of(b"worker route");
        let configured = PackageTransferCost::default();
        let (cache, mut timing) = PlacementCache::open(path.clone(), scope, configured);
        timing.transfer.download_bytes_per_second = 3_000_000;
        timing.execution_nanoseconds = 20_000_000;
        cache.save(timing)?;
        let (_, restored) = PlacementCache::open(path.clone(), scope, configured);
        assert_eq!(restored, timing);
        let (_, other) =
            PlacementCache::open(path.clone(), ContentId::of(b"other route"), configured);
        assert_eq!(other.transfer, configured);
        let mut file = std::fs::File::create(&path)?;
        serde_json::to_writer(
            &mut file,
            &SavedTiming {
                scope,
                observed_at: unix_seconds().saturating_sub(86_401),
                timing,
            },
        )?;
        let (_, stale) = PlacementCache::open(path, scope, configured);
        assert_eq!(stale.transfer, configured);
        Ok(())
    }
}
