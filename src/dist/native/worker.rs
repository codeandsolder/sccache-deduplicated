//! Worker-side native compilation orchestration. Inputs are fetched into the
//! native store and results are durably published on the executing worker
//! before transport. There is no legacy archive creation or client-side reupload.

use std::{
    collections::BTreeMap,
    num::NonZeroUsize,
    sync::{
        Arc, Mutex, PoisonError,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

use anyhow::{Context, Result, ensure};

use super::{LeaseCheck, NativeCacheClient, PackageDiscoverRequest, PackagePinRequest, ingress};
use crate::build_runtime::{
    ArchiveLength, BlobRef, CapturedExecution, ExecutionPhase, ExecutionPolicy, ExecutionSpec,
    NativeStore, PackageImportLimits, PackageOffer, PackagePreparation, PackageRoute,
    PackageRouteEstimates, PackageTransferCost, PackageTransportMetadata, ResidentInputs,
    RetainedRouteEstimates, TreeId, TreeLease, VerifiedPackage, execute,
    wire::{
        ActionObservation, ActionRequest, ArchiveSelection, BlobSource, PackageDiscovery, Ticket,
        WorkerTiming,
    },
};

/// Per-worker observed transfer and decoding rates.
///
/// Initial estimates come from worker configuration and are updated without
/// holding locks during I/O. A poisoned estimate is advisory and recoverable.
#[derive(Clone)]
pub struct PackageTransportTracker {
    timing: Arc<Mutex<WorkerTiming>>,
    slots: Arc<TransferSlots>,
    resident_slots: Arc<tokio::sync::Semaphore>,
}

struct TransferSlots {
    limit: NonZeroUsize,
    permits: Arc<tokio::sync::Semaphore>,
}

impl TransferSlots {
    fn new(limit: NonZeroUsize) -> Self {
        Self {
            limit,
            permits: Arc::new(tokio::sync::Semaphore::new(limit.get())),
        }
    }

    async fn acquire(&self, check: &LeaseCheck<'_>) -> Result<tokio::sync::OwnedSemaphorePermit> {
        let mut acquire = std::pin::pin!(Arc::clone(&self.permits).acquire_owned());
        loop {
            check()?;
            tokio::select! {
                permit = &mut acquire => return Ok(permit?),
                () = tokio::time::sleep(Duration::from_millis(50)) => {}
            }
        }
    }
}

impl PackageTransportTracker {
    /// Construct a rate tracker and the shared raw download budget.
    /// # Errors
    /// Returns an error when the initial costs or concurrency are invalid.
    pub fn new(mut initial: WorkerTiming) -> Result<Self> {
        ensure!(initial.valid(), "invalid worker timing estimate");
        initial.revision = 0;
        let limit = NonZeroUsize::new(usize::try_from(initial.transfer.raw_parallelism)?)
            .context("zero raw download parallelism")?;
        Ok(Self {
            timing: Arc::new(Mutex::new(initial)),
            slots: Arc::new(TransferSlots::new(limit)),
            resident_slots: Arc::new(tokio::sync::Semaphore::new(limit.get())),
        })
    }

    /// Maximum concurrent raw content fetches across this worker process.
    #[must_use = "raw transfer concurrency is bounded worker-wide"]
    pub fn parallelism(&self) -> NonZeroUsize {
        self.slots.limit
    }

    /// The same admission budget used by incoming tree body streams.
    #[must_use = "ingress must share the worker staging budget"]
    pub fn upload_slots(&self) -> Arc<tokio::sync::Semaphore> {
        Arc::clone(&self.slots.permits)
    }

    /// Acquire one raw HTTP-and-staging slot, checking cancellation while
    /// waiting. A slot is released on every return path, including failures.
    /// # Errors
    /// Returns an error if cancellation or lease renewal failed.
    pub(super) async fn raw_slot(
        &self,
        check: &LeaseCheck<'_>,
    ) -> Result<tokio::sync::OwnedSemaphorePermit> {
        self.slots.acquire(check).await
    }

    #[cfg(feature = "dist-server")]
    pub(super) fn try_raw_slot(&self) -> Option<tokio::sync::SemaphorePermit<'_>> {
        self.slots.permits.try_acquire().ok()
    }

    /// A point-in-time estimate to send with a package selection request.
    #[must_use = "the estimate changes as the worker observes real work"]
    pub fn estimate(&self) -> PackageTransferCost {
        self.snapshot().transfer
    }

    /// Snapshot both the estimates and their incarnation-local revision.
    #[must_use = "scheduler must not replace newer timing observations with stale heartbeats"]
    pub fn snapshot(&self) -> WorkerTiming {
        *self.timing.lock().unwrap_or_else(PoisonError::into_inner)
    }

    // Observe actual local CAS service and logical result size, not relay traffic.
    fn observe_publication(&self, duration: Duration, bytes: u64) {
        let mut timing = self.timing.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(observed) = service_nanoseconds(duration) {
            let observed = observed.max(1);
            let previous = timing.publication_nanoseconds;
            timing.publication_nanoseconds = if previous == 0 {
                observed
            } else {
                (3 * previous + observed).div_ceil(4)
            };
        }
        let bytes = bytes.min(1 << 40);
        timing.expected_result_bytes = Some(
            timing
                .expected_result_bytes
                .map_or(bytes, |previous| (3 * previous + bytes).div_ceil(4)),
        );
        timing.revision = timing.revision.saturating_add(1);
    }

    /// Update the service-time estimate from a completed sandbox execution.
    pub fn observe_execution(&self, duration: Duration) {
        let observed = u64::try_from(duration.as_nanos())
            .unwrap_or(u64::MAX)
            .clamp(1_000_000, 3_600_000_000_000);
        let mut timing = self.timing.lock().unwrap_or_else(PoisonError::into_inner);
        let previous = timing.execution_nanoseconds;
        timing.execution_nanoseconds = if previous == 0 {
            observed
        } else {
            (3 * previous + observed).div_ceil(4)
        };
        timing.revision = timing.revision.saturating_add(1);
    }

    fn smooth(rate: &mut u64, bytes: u64, duration: Duration) {
        let nanos = duration.as_nanos();
        if bytes < (1 << 20) || nanos < 1_000_000 {
            return;
        }
        let observed = (u128::from(bytes) * 1_000_000_000 / nanos).clamp(1, 1_000_000_000_000);
        let updated = (u128::from(*rate) + observed).div_ceil(2);
        *rate = u64::try_from(updated).unwrap_or(1_000_000_000_000);
    }

    /// Observe actual download and staging time for a verified raw blob.
    pub fn observe_raw(&self, bytes: u64, duration: Duration) {
        let mut timing = self.timing.lock().unwrap_or_else(PoisonError::into_inner);
        let before = timing.transfer;
        let rates = &mut timing.transfer;
        let nanos = duration.as_nanos();
        if (4096..(1 << 20)).contains(&bytes) && (200_000..=2_000_000_000).contains(&nanos) {
            // Small files are dominated by setup and staging. Discount the
            // predicted wire time and update an independent request overhead.
            let wire =
                u128::from(bytes) * 1_000_000_000 / u128::from(rates.download_bytes_per_second);
            let overhead = nanos.saturating_sub(wire).min(5_000_000_000);
            rates.raw_request_nanoseconds =
                u64::try_from((3 * u128::from(rates.raw_request_nanoseconds) + overhead) / 4)
                    .unwrap_or(5_000_000_000);
        } else if bytes >= 1 << 20 {
            let effective = nanos.saturating_sub(u128::from(rates.raw_request_nanoseconds));
            Self::smooth(
                &mut rates.download_bytes_per_second,
                bytes,
                Duration::from_nanos(u64::try_from(effective).unwrap_or(u64::MAX)),
            );
        }
        if timing.transfer != before {
            timing.revision = timing.revision.saturating_add(1);
        }
    }

    /// Observe original delivery plus verified full-package reconstruction.
    /// Measure archive-byte transfer separately from logical raw-blob goodput;
    /// subtract the actual download duration before attributing time to decoding.
    pub fn observe_archive(
        &self,
        archive: PackageTransportMetadata,
        duration: Duration,
        download: Duration,
        retained: bool,
    ) {
        let mut timing = self.timing.lock().unwrap_or_else(PoisonError::into_inner);
        let before = timing.transfer;
        let rates = &mut timing.transfer;
        let effective_download =
            download.saturating_sub(Duration::from_nanos(rates.raw_request_nanoseconds));
        if retained {
            Self::smooth(
                &mut rates.archive_download_bytes_per_second,
                archive.source.size,
                effective_download,
            );
        }
        let transfer_ns = download.as_nanos();
        let entry_cost = u128::from(rates.per_entry_nanoseconds) * u128::from(archive.entry_count);
        let overhead_ns = u128::from(rates.startup_nanoseconds) + entry_cost;
        let decode_ns = duration
            .as_nanos()
            .saturating_sub(transfer_ns.saturating_add(overhead_ns));
        let rate = match archive.source.identity.compression {
            crate::build_runtime::PackageCompression::Tar => &mut rates.decode_tar_bytes_per_second,
            crate::build_runtime::PackageCompression::Gzip => {
                &mut rates.decode_gzip_bytes_per_second
            }
            crate::build_runtime::PackageCompression::Xz => &mut rates.decode_xz_bytes_per_second,
            crate::build_runtime::PackageCompression::Zstd => {
                &mut rates.decode_zstd_bytes_per_second
            }
        };
        // The observed decompression time can be zero when the network was
        // slower than predicted; it is then not a useful decoder sample.
        if decode_ns >= 1_000_000 {
            Self::smooth(
                rate,
                archive.expanded_bytes,
                Duration::from_nanos(u64::try_from(decode_ns).unwrap_or(u64::MAX)),
            );
        }
        if timing.transfer != before {
            timing.revision = timing.revision.saturating_add(1);
        }
    }
}

/// Explicit worker delivery policy for a complete admitted action.
#[derive(Clone, Copy)]
pub struct WorkerDelivery<'a> {
    pub renewal_interval: Duration,
    pub package_import: Option<PackageImportLimits>,
    pub package_origins: Option<(
        &'a super::PackageUpstreams,
        &'a crate::build_runtime::NetworkMeter,
    )>,
    pub transport: &'a PackageTransportTracker,
    pub owner_leases: &'a Arc<crate::build_runtime::OwnerLeases>,
    pub execution_queue: &'a crate::dist::execution_queue::ExecutionQueue,
    pub artifact_grace: &'a super::ArtifactGrace,
}

impl NativeCacheClient {
    pub(super) async fn reconstruct_packages(
        &self,
        ticket: Ticket,
        missing: &[BlobRef],
        store: &NativeStore,
        (limits, delivery): (PackageImportLimits, WorkerDelivery<'_>),
        (deadline, check): (Instant, &LeaseCheck<'_>),
    ) -> Result<Vec<VerifiedPackage>> {
        let plan = self
            .discover_package_routes(ticket, missing, limits, delivery, deadline)
            .await;
        let offers = match plan {
            Ok(offers) => offers,
            Err(error) => {
                check()?;
                warn!("native original package plan unavailable: {error:#}");
                return Ok(Vec::new());
            }
        };
        let jobs = NonZeroUsize::new(limits.max_concurrent_imports)
            .context("zero package acquisition concurrency")?;
        let packages = super::map_bounded(offers, jobs, |offer| async move {
            check()?;
            match self
                .reconstruct_package(offer, store, (limits, delivery), (deadline, check))
                .await
            {
                Ok(package) => Ok(Some(package)),
                Err(error) => {
                    check()?;
                    // Failed or evicted optional archives do not change the required closure.
                    warn!("native package reconstruction unavailable: {error:#}");
                    Ok(None)
                }
            }
        })
        .await?;
        Ok(packages.into_iter().flatten().collect())
    }

    fn retained_archive_routes(
        &self,
        discovery: &PackageDiscovery,
    ) -> BTreeMap<crate::build_runtime::ContentId, (u128, crate::build_runtime::PeerId)> {
        use crate::dist::cluster_routes::Transfer;
        use sccache_cluster_identity::Role;
        for (&peer, routes) in &discovery.routes {
            self.routes.prime(peer, Role::Worker, routes);
        }
        let mut best = BTreeMap::new();
        for archive in discovery.catalog.archives() {
            if let Some((cost, owner)) = discovery
                .owners
                .get(&archive.blob.id)
                .into_iter()
                .flatten()
                .filter_map(|&owner| {
                    let routes = discovery.routes.get(&owner)?;
                    let cost = self
                        .routes
                        .delivery_routes(
                            owner,
                            Role::Worker,
                            routes,
                            Transfer::DownloadWire(archive.blob.size),
                        )
                        .into_iter()
                        .map(|route| route.cost)
                        .min()?;
                    Some((cost, owner))
                })
                .min()
            {
                best.insert(archive.blob.id, (cost, owner));
            }
        }
        best
    }

    async fn discover_package_routes(
        &self,
        ticket: Ticket,
        missing: &[BlobRef],
        limits: PackageImportLimits,
        delivery: WorkerDelivery<'_>,
        deadline: Instant,
    ) -> Result<Vec<(PackageOffer, Option<BlobSource>)>> {
        let timeout = || {
            deadline
                .saturating_duration_since(Instant::now())
                .min(self.timeout)
        };
        let discovery: PackageDiscovery = self
            .control_with_timeout_async(
                "package_discover",
                &PackageDiscoverRequest {
                    ticket,
                    missing: missing.to_vec(),
                },
                timeout(),
            )
            .await?;
        let best = self.retained_archive_routes(&discovery);
        let cost = delivery.transport.estimate();
        let retained = best.iter().map(|(&id, &(cost, _))| (id, cost)).collect();
        let origins = delivery
            .package_origins
            .map_or_else(BTreeMap::new, |(upstreams, _)| {
                upstreams.estimates(&discovery.catalog, cost.retained_route())
            });
        let mut remaining = missing.iter().map(|blob| (blob.id, blob.size)).collect();
        let offers = discovery.catalog.select(
            &mut remaining,
            crate::build_runtime::PackageDeliveryLimits {
                max_archive_bytes: limits.max_archive_bytes,
                max_expanded_bytes: limits.max_expanded_bytes,
                max_entries: u64::try_from(limits.max_entries)?,
                parallelism: u32::try_from(limits.max_concurrent_imports.min(32))?,
            },
            cost,
            PackageRouteEstimates {
                retained: RetainedRouteEstimates::Exact(&retained),
                origins: &origins,
            },
        );
        let selected: Vec<_> = offers
            .iter()
            .filter_map(|offer| {
                let PackageRoute::Retained(blob) = &offer.route else {
                    return None;
                };
                best.get(&blob.id)
                    .map(|&(_, owner)| ArchiveSelection { blob: *blob, owner })
            })
            .collect();
        let mut sources = BTreeMap::new();
        if !selected.is_empty() {
            let reply: Result<Vec<(BlobRef, BlobSource)>> = self
                .control_with_timeout_async(
                    "package_pin",
                    &PackagePinRequest {
                        ticket,
                        selected: selected.clone(),
                    },
                    timeout(),
                )
                .await;
            match reply {
                Ok(reply) => {
                    for (blob, source) in reply {
                        if source.routes.valid()
                            && selected.iter().any(|selection| {
                                selection.blob == blob && selection.owner == source.peer
                            })
                        {
                            sources.insert(blob.id, source);
                        }
                    }
                }
                Err(error) => warn!("native retained package pins unavailable: {error:#}"),
            }
        }
        Ok(offers
            .into_iter()
            .filter_map(|offer| match &offer.route {
                PackageRoute::Retained(blob) => {
                    sources.remove(&blob.id).map(|source| (offer, Some(source)))
                }
                PackageRoute::Origin(_) => Some((offer, None)),
            })
            .collect())
    }

    async fn reconstruct_package(
        &self,
        (offer, source): (PackageOffer, Option<BlobSource>),
        store: &NativeStore,
        (limits, delivery): (PackageImportLimits, WorkerDelivery<'_>),
        (deadline, check): (Instant, &LeaseCheck<'_>),
    ) -> Result<VerifiedPackage> {
        let metadata = offer.package;
        ensure!(
            !limits.retain_original && metadata.source.size <= limits.max_archive_bytes,
            "invalid native original archive offer"
        );
        let retained = matches!(&offer.route, PackageRoute::Retained(_));
        let cancelled = async {
            loop {
                check()?;
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        };
        let length = ArchiveLength::Exact(metadata.source.size);
        let prepared = store
            .await_package(
                metadata.source.identity,
                length,
                limits,
                deadline,
                cancelled,
            )
            .await?;
        check()?;
        let attempted = Instant::now();
        let (package, downloaded) = match prepared {
            PackagePreparation::Cached(package) => (*package, None),
            PackagePreparation::Import(mut upload) => {
                upload.expect_tree(metadata.tree);
                let transfer = async {
                    match &offer.route {
                        PackageRoute::Retained(blob) => {
                            let source =
                                source.as_ref().context("missing pinned package source")?;
                            ensure!(blob.size == metadata.source.size, "invalid archive size");
                            let mut response =
                                self.receive_peer_archive(source, *blob, deadline).await?;
                            ingress::receive_package(upload, &mut response, None, length).await
                        }
                        PackageRoute::Origin(_) => {
                            let (upstreams, network) = delivery
                                .package_origins
                                .context("missing package origin service")?;
                            upstreams
                                .resolve_offer(&offer)?
                                .receive(upload, length, network)
                                .await
                        }
                    }
                };
                let (package, finished) =
                    tokio::time::timeout_at(deadline.into(), transfer).await??;
                (package, Some(finished.duration_since(attempted)))
            }
        };
        ensure!(
            package.source() == metadata.source && package.tree().id() == metadata.tree,
            "reconstructed original package identity mismatch"
        );
        if let Some(download) = downloaded {
            delivery
                .transport
                .observe_archive(metadata, attempted.elapsed(), download, retained);
            info!(
                "native original package reconstructed from {} compressed bytes in {:.3}s",
                metadata.source.size,
                attempted.elapsed().as_secs_f64()
            );
        }
        Ok(package)
    }

    /// Acquire and pin an admitted worker action before it enters the compiler queue.
    /// # Errors
    /// Returns an error if the lease, execution contract or staging fails.
    pub async fn prepare_on_worker<A, F>(
        &self,
        ticket: Ticket,
        spec: &ExecutionSpec,
        store: &NativeStore,
        policy: &ExecutionPolicy,
        delivery: WorkerDelivery<'_>,
        preparation: WorkerPreparation<'_, A>,
    ) -> Result<PreparedWorker>
    where
        A: FnOnce() -> F + Send,
        F: std::future::Future<Output = Result<()>> + Send,
    {
        let started = Instant::now();
        let deadline = started
            .checked_add(sccache_timing::timeouts().native_staging())
            .context("native input staging deadline overflow")?;
        let lease = WorkerLease::start(
            self.clone(),
            ticket,
            spec,
            deadline.min(started + sccache_timing::timeouts().native_authorization()),
            delivery.renewal_interval,
            preparation.cancelled,
        )
        .await?;
        let staging = async {
            lease.check()?;
            (preparation.on_authorized)().await?;
            lease.check()?;
            let request = spec.action_request()?;
            ensure!(
                spec.platform == policy.platform,
                "native executor platform mismatch"
            );
            let check = &|| {
                lease.check()?;
                ensure!(
                    Instant::now() < deadline,
                    "native input staging deadline exceeded"
                );
                Ok(())
            };
            // The assignment has been acknowledged and delegated. Only now
            // inspect/pin its CAS closure, under a separate bounded I/O budget.
            let pins = pin_worker_inputs(
                store,
                &request,
                preparation.input_blobs,
                delivery.transport,
                check,
            )
            .await?;
            let progress = preparation.on_progress;
            progress(WorkerInputProgress::Missing(pins.missing()));
            let mut on_tree = |tree: &TreeLease| progress(WorkerInputProgress::Tree(tree));
            let mut warm = true;
            let mut inputs = Vec::new();
            for &id in &request.input_trees {
                let cached = pins.tree(id);
                warm &= cached.is_some();
                check()?;
                let (tree, hit) = self
                    .acquire_worker_input(
                        ticket,
                        (id, cached),
                        store,
                        delivery,
                        (deadline, check),
                        &mut on_tree,
                    )
                    .await?;
                trace_tree_access(id, &tree, hit)?;
                on_tree(&tree);
                inputs.push(tree);
            }
            // Complete tree leases now own the closure.
            drop(pins);
            warm &= self.announce_worker_inputs(ticket, deadline, check).await?;
            let warm_staging = warm.then(|| started.elapsed());
            Ok(PreparedExecution {
                incremental_predecessors: Vec::new(),
                request,
                inputs,
                grace: delivery.artifact_grace.clone(),
                warm_staging,
            })
        };
        let result = super::wait_for_worker_phase(
            (deadline, &|| lease.check()),
            "input staging",
            Box::pin(staging),
        )
        .await;
        let result = match result {
            Ok(prepared) => {
                self.prepare_optional_incremental(prepared, store, delivery, deadline, &lease)
                    .await
            }
            Err(error) => Err(error),
        };
        match result {
            Ok(prepared) => Ok(PreparedWorker {
                lease,
                prepared,
                spec: spec.clone(),
            }),
            Err(error) => {
                lease.fail().await;
                Err(error)
            }
        }
    }

    async fn prepare_optional_incremental(
        &self,
        mut prepared: PreparedExecution,
        store: &NativeStore,
        delivery: WorkerDelivery<'_>,
        deadline: Instant,
        lease: &WorkerLease,
    ) -> Result<PreparedExecution> {
        if let Some(identity) = prepared.request.incremental {
            prepared.incremental_predecessors = self
                .prepare_incremental(lease.ticket, identity, store, delivery, deadline, lease)
                .await?;
        }
        Ok(prepared)
    }

    async fn prepare_incremental(
        &self,
        ticket: Ticket,
        identity: crate::build_runtime::IncrementalIdentity,
        store: &NativeStore,
        delivery: WorkerDelivery<'_>,
        staging_deadline: Instant,
        lease: &WorkerLease,
    ) -> Result<Vec<crate::build_runtime::IncrementalPredecessor>> {
        // Advisory discovery and transfer share the cost-derived budget.
        // Observe predecessor incarnations before compilation, including
        // when a compatible local seed makes remote content unnecessary.
        let now = Instant::now();
        let budget = Duration::from_nanos(delivery.transport.snapshot().execution_estimate())
            .min(staging_deadline.saturating_duration_since(now));
        if budget.is_zero() {
            lease.check()?;
            return Ok(Vec::new());
        }
        let deadline = now
            .checked_add(budget)
            .context("incremental budget overflow")?;
        let check = &|| {
            lease.check()?;
            ensure!(
                Instant::now() < deadline,
                "advisory incremental budget exhausted"
            );
            Ok(())
        };
        let lease_check = &|| lease.check();
        let (observed, imported) = tokio::join!(
            super::wait_for_worker_phase(
                (deadline, lease_check),
                "incremental predecessor discovery",
                Box::pin(self.control_with_timeout_async::<_, Vec<crate::build_runtime::IncrementalPredecessor>>(
                    "incremental_observe", &ticket, budget.min(self.timeout),
                )),
            ),
            super::wait_for_worker_phase(
                (deadline, lease_check),
                "incremental seed delivery",
                Box::pin(self.prepare_incremental_seed(ticket, identity, store, delivery, (deadline, check))),
            ),
        );
        if let Err(error) = imported {
            log::debug!("optional incremental delivery unavailable: {error:#}");
        }
        // A seed is advisory: exhausting its staging budget must never
        // discard a successfully staged required input closure.
        lease.check()?;
        Ok(observed.unwrap_or_else(|error| {
            log::debug!("incremental predecessor discovery unavailable: {error:#}");
            Vec::new()
        }))
    }

    async fn prepare_incremental_seed(
        &self,
        ticket: Ticket,
        identity: crate::build_runtime::IncrementalIdentity,
        store: &NativeStore,
        delivery: WorkerDelivery<'_>,
        staging: (Instant, &LeaseCheck<'_>),
    ) -> Result<()> {
        let generation = {
            let store = store.clone();
            tokio::task::spawn_blocking(move || {
                if store.incremental_seed(identity)?.is_some() {
                    return Ok::<_, anyhow::Error>(None);
                }
                Ok(Some(store.begin_incremental()?))
            })
            .await??
        };
        let Some(generation) = generation else {
            return Ok(());
        };
        let Some(seed) = self
            .fetch_incremental_seed(ticket, store, delivery, staging)
            .await?
        else {
            return Ok(());
        };
        let store = store.clone();
        tokio::task::spawn_blocking(move || store.remember_incremental(identity, generation, seed))
            .await?
    }

    async fn acquire_worker_input(
        &self,
        ticket: Ticket,
        (id, cached): (TreeId, Option<Arc<TreeLease>>),
        store: &NativeStore,
        delivery: WorkerDelivery<'_>,
        (deadline, check): (Instant, &LeaseCheck<'_>),
        on_tree: &mut (dyn FnMut(&TreeLease) + Send),
    ) -> Result<(Arc<TreeLease>, bool)> {
        if let Some(tree) = cached {
            return Ok((tree, true));
        }
        let cancelled = async {
            loop {
                check()?;
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        };
        Box::pin(store.acquire_tree(id, deadline, cancelled, || {
            self.fetch_tree(ticket, id, store, delivery, (deadline, check), on_tree)
        }))
        .await
    }

    async fn announce_worker_inputs(
        &self,
        ticket: Ticket,
        deadline: Instant,
        check: &LeaseCheck<'_>,
    ) -> Result<bool> {
        super::retry_staging_control((deadline, check), self.timeout, |timeout| {
            self.control_with_timeout_async("inputs_staged", &ticket, timeout)
        })
        .await
    }

    async fn publish_dependency_discovery(
        &self,
        store: &NativeStore,
        ticket: Ticket,
        initial: &ActionRequest,
        link: Option<&(
            ActionRequest,
            crate::build_runtime::wire::DependencyDiscovery,
        )>,
        deadline: Instant,
        check: &LeaseCheck<'_>,
    ) -> Result<(
        crate::build_runtime::ActionFingerprint,
        Option<crate::build_runtime::ResultLease>,
    )> {
        let Some((request, discovery)) = link else {
            return Ok((initial.action_fingerprint()?, None));
        };
        let store = store.clone();
        let discovery = discovery.clone();
        let discovery_key = initial.action_fingerprint()?;
        let (lease, receipt) = tokio::task::spawn_blocking(move || {
            let bytes = discovery.encode()?;
            let manifest = discovery.manifest()?;
            let staged = store.stage(bytes.as_slice())?;
            let lease = store.publish_pinned(
                &discovery_key,
                &manifest,
                vec![staged],
                crate::build_runtime::ActionMode::Refresh,
            )?;
            Ok::<_, anyhow::Error>((lease, manifest))
        })
        .await??;
        super::retry_publication(deadline, || async {
            check()?;
            self.control_with_timeout_async::<_, ()>(
                "dependency_begin",
                &(ticket, &receipt),
                self.timeout,
            )
            .await
        })
        .await?;
        Ok((request.action_fingerprint()?, Some(lease)))
    }

    async fn publish_execution(
        &self,
        context: ExecutionContext<'_>,
        mut prepared: PreparedExecution,
        measured: MeasuredExecution,
        transport: Option<&PackageTransportTracker>,
        check: &LeaseCheck<'_>,
    ) -> Result<CapturedExecution> {
        let ExecutionContext { ticket, .. } = context;
        let MeasuredExecution {
            captured,
            duration,
            link,
        } = measured;
        check()?;
        let Some(manifest) = captured.successful_result().cloned() else {
            self.control_with_timeout_async::<_, ()>("fail", &ticket, self.timeout)
                .await?;
            return Ok(captured);
        };
        let publication_started = Instant::now();
        let deadline = publication_started
            .checked_add(sccache_timing::timeouts().native_publication())
            .context("native publication deadline overflow")?;
        super::wait_for_worker_phase(
            (deadline, check),
            "result publication",
            Box::pin(async {
                // Compilation has finished. Publication needs the result descriptors,
                // not leases over the compiler's input closure.
                prepared.inputs.clear();
                prepared.request.validate_result(&manifest)?;
                let mut captured = captured;
                let (fingerprint, discovery_lease) = self
                    .publish_dependency_discovery(
                        context.store,
                        ticket,
                        &prepared.request,
                        link.as_ref(),
                        deadline,
                        check,
                    )
                    .await?;
                let retained = prepared
                    .grace
                    .publish(
                        context.store.clone(),
                        fingerprint,
                        &mut captured,
                        deadline,
                        check,
                    )
                    .await?;
                let publication_setup = publication_started.elapsed();
                let result_bytes = manifest
                    .blobs()?
                    .values()
                    .copied()
                    .try_fold(0_u64, u64::checked_add)
                    .context("result size overflow")?;
                check()?;
                super::retry_publication(deadline, || async {
                    check()?;
                    self.begin_result(ticket, manifest.clone()).await
                })
                .await?;
                let retained_after_begin = retained.deadline.map_or(Duration::ZERO, |deadline| {
                    deadline.saturating_duration_since(Instant::now())
                });
                let worker_timing = transport.map(|tracker| {
                    tracker.observe_publication(publication_setup, result_bytes);
                    tracker.snapshot()
                });
                let request = super::CommitRequest {
                    ticket,
                    retained_after_begin_millis: u64::try_from(retained_after_begin.as_millis())
                        .unwrap_or(u64::MAX),
                    observation: Some(ActionObservation {
                        worker_timing,
                        warm_staging_nanoseconds: prepared
                            .warm_staging
                            .and_then(service_nanoseconds),
                        publication_setup_nanoseconds: service_nanoseconds(publication_setup),
                        execution_nanoseconds: u64::try_from(duration.as_nanos())
                            .unwrap_or(u64::MAX)
                            .max(1),
                    }),
                };
                let committed: crate::build_runtime::ResultManifest =
                    super::retry_publication(deadline, || async {
                        check()?;
                        self.control_with_timeout_async("commit", &request, self.timeout)
                            .await
                    })
                    .await?;
                ensure!(
                    link.is_some() || committed == manifest,
                    "native publication manifest mismatch"
                );
                drop(retained.lease);
                drop(discovery_lease);
                Ok(captured)
            }),
        )
        .await
    }
}

/// Bound filesystem admission independently of HTTP control, raw transfers
/// and compiler slots. The blocking task owns its permit even if cancelled.
async fn pin_worker_inputs(
    store: &NativeStore,
    request: &ActionRequest,
    blobs: crate::dist::NativeInputBlobs,
    transport: &PackageTransportTracker,
    check: &LeaseCheck<'_>,
) -> Result<ResidentInputs> {
    let mut acquire = std::pin::pin!(Arc::clone(&transport.resident_slots).acquire_owned());
    let permit = loop {
        check()?;
        tokio::select! {
            permit = &mut acquire => break permit?,
            () = tokio::time::sleep(Duration::from_millis(50)) => {}
        }
    };
    check()?;
    let store = store.clone();
    let trees = request.input_trees.clone();
    let pins = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        store.reserve_resident_inputs(trees, blobs)
    })
    .await??;
    check()?;
    Ok(pins)
}

fn trace_tree_access(id: TreeId, tree: &TreeLease, hit: bool) -> Result<()> {
    if log::log_enabled!(target: "native_cas_replay", log::Level::Trace) {
        let blobs = tree
            .manifest()
            .blobs()?
            .into_iter()
            .map(|(id, size)| BlobRef { id, size })
            .collect::<Vec<_>>();
        log::trace!(target: "native_cas_replay", "{}", serde_json::json!({
            "kind": "tree_access", "tree": id, "hit": hit, "blobs": blobs,
        }));
    }
    Ok(())
}

#[derive(Clone, Copy)]
struct ExecutionContext<'a> {
    ticket: Ticket,
    spec: &'a ExecutionSpec,
    store: &'a NativeStore,
    policy: &'a ExecutionPolicy,
}

struct PreparedExecution {
    incremental_predecessors: Vec<crate::build_runtime::IncrementalPredecessor>,
    warm_staging: Option<Duration>,
    request: ActionRequest,
    inputs: Vec<Arc<TreeLease>>,
    grace: super::ArtifactGrace,
}

fn service_nanoseconds(duration: Duration) -> Option<u64> {
    u64::try_from(duration.as_nanos())
        .ok()
        .filter(|&ns| ns <= 60_000_000_000)
}

struct MeasuredExecution {
    link: Option<(
        ActionRequest,
        crate::build_runtime::wire::DependencyDiscovery,
    )>,
    captured: CapturedExecution,
    duration: Duration,
}

fn compile(
    context: ExecutionContext<'_>,
    queue: Option<&crate::dist::execution_queue::ExecutionQueue>,
    transport: Option<&PackageTransportTracker>,
    inputs: &[Arc<TreeLease>],
    check: &LeaseCheck<'_>,
    observer: crate::build_runtime::ExecutionObserver<'_, impl FnMut(ExecutionPhase)>,
    continuation: (&NativeCacheClient, WorkerDelivery<'_>),
) -> Result<MeasuredExecution> {
    ensure!(
        context.spec.runtime_dependencies
            == crate::build_runtime::wire::RuntimeDependencies::Static,
        "runtime dependency execution is not yet integrated"
    );
    let _permit = queue.map(|queue| queue.acquire(check)).transpose()?;
    // Only actual captured output bytes enter managed CAS admission.
    let budget = Some(context.store.reserve_staging(0)?);
    let started = Instant::now();
    let (captured, link) = if let Some(config) = &context.spec.late_link {
        let (client, delivery) = continuation;
        let spec = context.spec;
        let mut requests = Vec::new();
        let mut leases = inputs.to_vec();
        let deadline = started
            .checked_add(context.policy.timeout)
            .context("link deadline overflow")?;
        let mut root = spec.root.clone();
        let captured = crate::build_runtime::execute_with_linker(
            spec,
            context.store,
            context.policy,
            inputs,
            budget,
            check,
            observer,
            &mut crate::build_runtime::LiveLinker {
                control: config.control.clone(),
                metadata_limit: client.metadata_limit,
                max_requests: usize::try_from(config.max_requests)?,
                resolve: &mut |request, execution, checkpoint| {
                    let demand = crate::build_runtime::wire::DependencyDemand {
                        sequence: u32::try_from(requests.len())?,
                        request: crate::build_runtime::wire::DependencyRequest::Link(Box::new(
                            request.clone(),
                        )),
                    };
                    let resolution = crate::http_client::io_runtime()?.block_on(async {
                        let resolution = loop {
                            check()?;
                            ensure!(Instant::now() < deadline, "link resolution deadline exceeded");
                            match client.control_with_timeout_async::<_, Option<crate::build_runtime::wire::DependencyResolution>>("dependency_request", &(context.ticket, &demand), client.timeout).await {
                                Ok(Some(resolution)) => break resolution,
                                Ok(None) => (),
                                Err(error) if super::retryable_transport_error(&error) => (),
                                Err(error) => return Err(error),
                            }
                            tokio::time::sleep(Duration::from_millis(20)).await;
                        };
                        resolution.validate(&demand, &root)?;
                        let existing = leases.iter().map(|lease| lease.id()).collect::<std::collections::BTreeSet<_>>();
                        let added = resolution.root.recipe.layers.iter().map(|layer| layer.tree).filter(|id| !existing.contains(id)).collect::<std::collections::BTreeSet<_>>();
                        for id in added {
                            let cached = context.store.lookup_shared_tree(id)?;
                            let (lease, hit) = client.acquire_worker_input(context.ticket, (id, cached), context.store, delivery, (deadline, check), &mut |_| {}).await?;
                            trace_tree_access(id, &lease, hit)?;
                            leases.push(lease);
                        }
                        client.announce_worker_inputs(context.ticket, deadline, check).await?;
                        Ok::<_, anyhow::Error>(resolution)
                    })?;
                    root = resolution.root.clone();
                    requests.push(demand.request);
                    let crate::build_runtime::wire::DependencyDecision::Link(command) =
                        resolution.decision
                    else {
                        anyhow::bail!("linker request returned a different dependency decision");
                    };
                    execution.run_extended(&command, &root, &leases, checkpoint)
                },
            },
        )?;
        let mut final_spec = context.spec.clone();
        final_spec.root = root;
        final_spec.resolve_dependencies(None)?;
        (
            captured,
            Some((
                final_spec.action_request()?,
                crate::build_runtime::wire::DependencyDiscovery { requests },
            )),
        )
    } else {
        (
            execute(
                context.spec,
                context.store,
                context.policy,
                inputs,
                budget,
                check,
                observer,
            )?,
            None,
        )
    };
    let duration = started.elapsed();
    if captured.successful_result().is_some()
        && let Some(transport) = transport
    {
        transport.observe_execution(duration);
    }
    Ok(MeasuredExecution {
        link,
        captured,
        duration,
    })
}

// The lease owns cancellation and renewal across queue handoffs. Errors
// release all local reservations and cancel the remote action exactly once.
struct WorkerLease {
    client: NativeCacheClient,
    ticket: Ticket,
    renewals: Option<super::renewal::Renewal>,
    cancelled: Arc<AtomicBool>,
    armed: bool,
}

impl WorkerLease {
    async fn start(
        client: NativeCacheClient,
        ticket: Ticket,
        spec: &ExecutionSpec,
        deadline: Instant,
        interval: Duration,
        cancelled: Arc<AtomicBool>,
    ) -> Result<Self> {
        let mut lease = Self {
            client,
            ticket,
            renewals: None,
            cancelled,
            armed: true,
        };
        // Verification is the delegation barrier: the scheduler cannot
        // authorize this worker until its assignment RPC has returned and
        // the session has installed the delegated publisher.
        let check = || {
            ensure!(
                !lease.cancelled.load(Ordering::Acquire),
                "native worker assignment cancelled"
            );
            Ok(())
        };
        let request = super::ExecutionRequest {
            ticket,
            spec: spec.clone(),
        };
        let result = super::wait_for_worker_phase(
            (deadline, &check),
            "assignment authorization",
            Box::pin(async {
                super::retry_staging_control(
                    (deadline, &check),
                    lease
                        .client
                        .timeout
                        .min(sccache_timing::timeouts().cluster_control()),
                    |timeout| {
                        lease
                            .client
                            .control_with_timeout_async("verify", &request, timeout)
                    },
                )
                .await?;
                super::renewal::Renewal::start(lease.client.clone(), ticket, interval)
            }),
        )
        .await;
        match result {
            Ok(renewals) => {
                lease.renewals = Some(renewals);
                Ok(lease)
            }
            Err(error) => {
                lease.fail().await;
                Err(error)
            }
        }
    }

    fn check(&self) -> Result<()> {
        ensure!(
            !self.cancelled.load(Ordering::Acquire),
            "native worker assignment cancelled"
        );
        self.renewals
            .as_ref()
            .context("native worker lease already finished")?
            .check()
    }

    fn start_early_publication(
        &self,
        artifact: crate::build_runtime::EarlyArtifact,
    ) -> Result<tokio_util::task::AbortOnDropHandle<()>> {
        let crate::build_runtime::Artifact::File {
            blob,
            mode: Some(mode),
        } = artifact.artifact
        else {
            anyhow::bail!("invalid early file artifact");
        };
        let receipt = crate::build_runtime::wire::EarlyArtifactReceipt {
            name: artifact.name,
            blob,
            mode,
        };
        let client = self.client.clone();
        let ticket = self.ticket;
        let runtime = crate::http_client::io_runtime()?;
        // Never block compiler supervision on an advisory network operation.
        // Own the pin until the scheduler acquires its own lease. A terminal
        // result can supersede an in-flight receipt without waiting for it.
        Ok(crate::util::spawn_on(runtime, async move {
            let pin = artifact.lease;
            if let Err(error) = client.publish_early_artifact(ticket, receipt).await {
                debug!("early artifact publication unavailable: {error:#}");
            }
            drop(pin);
        }))
    }

    async fn finish(mut self) {
        self.armed = false;
        if let Some(renewals) = self.renewals.take()
            && let Err(error) = renewals.finish_async().await
        {
            debug!("Native worker lease ended after terminal publication: {error:#}");
        }
    }

    async fn fail(mut self) {
        drop(self.renewals.take());
        let _ = self
            .client
            .cleanup_control_async::<_, ()>("fail", &self.ticket)
            .await;
        self.armed = false;
    }
}

impl Drop for WorkerLease {
    fn drop(&mut self) {
        drop(self.renewals.take());
        if self.armed {
            let client = self.client.clone();
            let ticket = self.ticket;
            if let Ok(runtime) = crate::http_client::io_runtime() {
                runtime.spawn(async move {
                    let _ = client.cleanup_control_async::<_, ()>("fail", &ticket).await;
                });
            }
        }
    }
}

/// Input progress after local CAS admission and as verified trees arrive.
pub enum WorkerInputProgress<'a> {
    Missing(&'a [BlobRef]),
    Tree(&'a TreeLease),
}

/// Cancellation and verified-tree progress for worker-side preparation.
pub struct WorkerPreparation<'a, A> {
    pub cancelled: Arc<AtomicBool>,
    pub input_blobs: crate::dist::NativeInputBlobs,
    pub on_progress: &'a mut (dyn FnMut(WorkerInputProgress<'_>) + Send),
    pub on_authorized: A,
}

/// A ready action owns its verified input closure and scheduler lease.
pub struct PreparedWorker {
    prepared: PreparedExecution,
    spec: ExecutionSpec,
    lease: WorkerLease,
}

impl PreparedWorker {
    /// Execute only after compiler admission, retaining output descriptors.
    #[must_use = "publication must finish the lease"]
    pub fn execute(
        mut self,
        store: &NativeStore,
        policy: &ExecutionPolicy,
        delivery: WorkerDelivery<'_>,
        on_phase: impl FnMut(ExecutionPhase),
    ) -> CompletedWorker {
        let inputs = std::mem::take(&mut self.prepared.inputs);
        let context = ExecutionContext {
            ticket: self.lease.ticket,
            spec: &self.spec,
            store,
            policy,
        };
        let mut publications = Vec::new();
        let mut publish_early = |artifact| -> Result<()> {
            self.lease.check()?;
            match self.lease.start_early_publication(artifact) {
                Ok(task) => publications.push(task),
                Err(error) => debug!("early artifact publication unavailable: {error:#}"),
            }
            Ok(())
        };
        let early = (!self.spec.early_outputs.is_empty()).then_some(
            crate::build_runtime::EarlyArtifactObserver {
                outputs: &self.spec.early_outputs,
                ready: &mut publish_early,
            },
        );
        let captured = compile(
            context,
            Some(delivery.execution_queue),
            Some(delivery.transport),
            &inputs,
            &|| self.lease.check(),
            crate::build_runtime::ExecutionObserver {
                phase: on_phase,
                early,
            },
            (&self.lease.client, delivery),
        );
        // Terminal capture supersedes an unfinished early publication.
        drop(publications);
        // Captured outputs own descriptors. Input pins are no longer needed.
        drop(inputs);
        CompletedWorker {
            worker: self,
            captured,
        }
    }
}

/// A compiler has exited; publication does not occupy a compiler slot.
pub struct CompletedWorker {
    worker: PreparedWorker,
    captured: Result<MeasuredExecution>,
}

impl CompletedWorker {
    /// Publish retained outputs and finish the scheduler lease.
    /// # Errors
    /// Returns an error for failed publication, verification or cancellation.
    pub async fn publish(
        self,
        store: &NativeStore,
        policy: &ExecutionPolicy,
        transport: &PackageTransportTracker,
    ) -> Result<CapturedExecution> {
        let PreparedWorker {
            lease,
            mut prepared,
            spec,
        } = self.worker;
        let predecessors = std::mem::take(&mut prepared.incremental_predecessors);
        let context = ExecutionContext {
            ticket: lease.ticket,
            spec: &spec,
            store,
            policy,
        };
        let result = match self.captured {
            Ok(captured) => {
                lease
                    .client
                    .publish_execution(context, prepared, captured, Some(transport), &|| {
                        lease.check()
                    })
                    .await
            }
            Err(error) => Err(error),
        };
        match result {
            Ok(mut captured) => {
                let client = lease.client.unscoped();
                lease.finish().await;
                match captured
                    .retain_incremental(store, policy.timeout, predecessors)
                    .await
                {
                    Ok(Some(notice)) => {
                        match client
                            .control_with_timeout_async::<_, usize>(
                                "incremental_supersede",
                                &notice,
                                client.timeout.min(policy.timeout),
                            )
                            .await
                        {
                            Ok(_) => {
                                let store = store.clone();
                                match tokio::task::spawn_blocking(move || {
                                    store.ack_incremental_announcement(
                                        notice.identity.family(),
                                        notice.successor,
                                    )
                                })
                                .await
                                {
                                    Ok(Ok(())) => {}
                                    Ok(Err(error)) => log::debug!(
                                        "incremental announcement acknowledgement failed: {error:#}"
                                    ),
                                    Err(error) => log::debug!(
                                        "incremental announcement acknowledgement task failed: {error:#}"
                                    ),
                                }
                            }
                            Err(error) => {
                                log::debug!(
                                    "incremental supersession deferred to heartbeat: {error:#}"
                                );
                            }
                        }
                    }
                    Ok(None) => {}
                    Err(error) => {
                        log::warn!("could not retain advisory incremental state: {error:#}");
                    }
                }
                Ok(captured)
            }
            Err(error) => {
                lease.fail().await;
                Err(error)
            }
        }
    }
}

#[cfg(test)]
mod transport_tests {
    use super::*;
    use crate::build_runtime::{
        BlobRef, ContentId, PackageCompression, PackageIdentity, PackageSource, TreeId,
    };

    #[tokio::test]
    async fn slots_bound_parallel_downloads_and_restore_admission_on_drop() -> Result<()> {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let tracker = PackageTransportTracker::new(WorkerTiming {
            transfer: PackageTransferCost {
                raw_parallelism: 2,
                ..Default::default()
            },
            ..Default::default()
        })?;
        let running = AtomicUsize::new(0);
        let peak = AtomicUsize::new(0);
        futures::future::try_join_all((0..8).map(|_| async {
            let _permit = tracker.raw_slot(&|| Ok(())).await?;
            let count = running.fetch_add(1, Ordering::SeqCst) + 1;
            peak.fetch_max(count, Ordering::SeqCst);
            tokio::time::sleep(Duration::from_millis(30)).await;
            running.fetch_sub(1, Ordering::SeqCst);
            Ok::<_, anyhow::Error>(())
        }))
        .await?;
        assert_eq!(peak.load(Ordering::SeqCst), 2);
        assert_eq!(running.load(Ordering::SeqCst), 0);
        assert!(
            tracker
                .raw_slot(&|| anyhow::bail!("expired session"))
                .await
                .is_err()
        );
        assert_eq!(tracker.slots.permits.available_permits(), 2);
        let initial = tracker.estimate().raw_request_nanoseconds;
        tracker.observe_raw(8192, Duration::from_millis(35));
        assert!(tracker.estimate().raw_request_nanoseconds > initial);
        assert_eq!(tracker.estimate().raw_parallelism, 2);
        Ok(())
    }

    #[test]
    fn observed_worker_timing_revisions_cover_every_published_service_update() -> Result<()> {
        let tracker = PackageTransportTracker::new(WorkerTiming::default())?;
        let initial = tracker.snapshot();
        assert_eq!(initial.execution_estimate(), 1_000_000_000);
        tracker.observe_execution(Duration::from_millis(50));
        let compiled = tracker.snapshot();
        assert_eq!(compiled.execution_estimate(), 50_000_000);
        assert!(compiled.revision > initial.revision);
        tracker.observe_publication(Duration::from_millis(5), 8192);
        let published = tracker.snapshot();
        assert_eq!(published.publication_estimate(), 5_000_000);
        assert_eq!(published.result_estimate(), 8192);
        assert!(published.revision > compiled.revision);
        tracker.observe_raw(32 << 20, Duration::from_secs(2));
        let transferred = tracker.snapshot();
        assert_ne!(transferred.transfer, published.transfer);
        assert!(transferred.revision > published.revision);
        let mut scheduler = transferred;
        scheduler.adopt(published);
        assert_eq!(scheduler, transferred);
        scheduler.adopt(WorkerTiming {
            revision: transferred.revision + 1,
            execution_nanoseconds: u64::MAX,
            ..transferred
        });
        assert_eq!(scheduler, transferred);
        Ok(())
    }

    #[test]
    fn observed_rates_change_future_costs_without_overreacting_to_tiny_files() -> Result<()> {
        let tracker = PackageTransportTracker::new(WorkerTiming::default())?;
        let initial = tracker.estimate();
        tracker.observe_raw(100, Duration::from_secs(20));
        assert_eq!(tracker.estimate(), initial);
        tracker.observe_raw(32 << 20, Duration::from_secs(2));
        let observed = tracker.estimate();
        assert!(observed.download_bytes_per_second < initial.download_bytes_per_second);
        assert!(observed.download_bytes_per_second > (16 << 20));
        let archive = crate::build_runtime::PackageArchive {
            source: PackageSource {
                identity: PackageIdentity {
                    sha256: [5; 32],
                    compression: PackageCompression::Zstd,
                },
                size: 16 << 20,
            },
            tree: TreeId([4; 32]),
            blob: BlobRef {
                id: ContentId([3; 32]),
                size: 16 << 20,
            },
            expanded_bytes: 64 << 20,
            entry_count: 250,
        };
        tracker.observe_archive(
            archive.metadata(),
            Duration::from_secs(6),
            Duration::from_secs(1),
            true,
        );
        assert!(
            tracker.estimate().decode_zstd_bytes_per_second < observed.decode_zstd_bytes_per_second
        );
        assert_eq!(
            tracker.estimate().download_bytes_per_second,
            observed.download_bytes_per_second
        );
        assert!(
            tracker.estimate().archive_download_bytes_per_second
                < observed.archive_download_bytes_per_second
        );
        assert_eq!(
            tracker.estimate().decode_xz_bytes_per_second,
            observed.decode_xz_bytes_per_second
        );
        Ok(())
    }
}
