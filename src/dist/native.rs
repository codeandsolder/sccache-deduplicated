//! Client and worker adapters for the scheduler's native cache protocol.

use std::{
    collections::BTreeMap,
    fs::File,
    io::{self, Read, Seek, Write},
    time::{Duration, Instant},
};

use anyhow::{Context, Result, ensure};
use bincode::Options;
use serde::{Deserialize, Serialize, de::DeserializeOwned};

use crate::build_runtime::{
    ActionMode, BlobEncoding, BlobRef, ContentId, ExecutionSpec, PackageTransferCost,
    ResultManifest, TreeId, TreeManifest,
    wire::{
        InputDemand, InputPoll, NativeAdmission, NativeRunRequest, NativeRunResult, NativeStatus,
        RoutedTreeOffer, ScheduleReply, Ticket, TreeRead, WorkerAllocation,
    },
};
use crate::dist::{
    JobId,
    cluster_routes::{MeasuredReader, Transfer},
};

mod batch;
#[cfg(any(
    feature = "dist-server",
    all(target_os = "linux", feature = "native-store")
))]
pub(in crate::dist) mod ingress;
mod observation;
mod package;
#[cfg(all(target_os = "linux", feature = "native-store"))]
mod peer_delivery;
mod transport;
mod upload;
pub use batch::map_bounded;
pub use package::{
    PackageAcquisition, PackageLocator, validate_upstream_base, validate_upstream_name,
};

type LeaseCheck<'a> = dyn Fn() -> Result<()> + Sync + 'a;

/// A busy response is an explicit refusal of admission, not an uncertain
/// completion. Replayable metadata and immutable uploads can retry in this
/// case. Do not retry connection loss or a failed integrity check here.
async fn retry_busy<T, F, Fut>(timeout: Duration, mut attempt: F) -> Result<T>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Result<T>>,
{
    let mut delay = Duration::from_millis(25);
    tokio::time::timeout(timeout, async {
        loop {
            match attempt().await {
                Err(error)
                    if error.downcast_ref::<wreq::Error>().is_some_and(|error| {
                        error.status() == Some(http::StatusCode::SERVICE_UNAVAILABLE)
                    }) =>
                {
                    tokio::time::sleep(delay).await;
                    delay = (delay * 2).min(Duration::from_millis(250));
                }
                result => return result,
            }
        }
    })
    .await
    .context("native admission deadline exceeded")?
}

#[derive(Serialize, Deserialize)]
pub(super) struct ExecutionRequest {
    pub ticket: Ticket,
    pub spec: ExecutionSpec,
}

#[derive(Serialize, Deserialize)]
pub(super) struct ScheduleRequest {
    pub ticket: Ticket,
    pub trace: Option<crate::latency_trace::TraceContext>,
    pub spec: ExecutionSpec,
    pub receiver: crate::build_runtime::wire::ClientDeliveryRates,
    pub selected: std::collections::BTreeSet<String>,
}

#[derive(Serialize, Deserialize)]
pub(super) struct ManifestRequest {
    pub ticket: Ticket,
    pub manifest: ResultManifest,
}

#[derive(Serialize, Deserialize)]
pub(super) struct CommitRequest {
    pub ticket: Ticket,
    // Duration from receipt of the begin response until local grace expiry.
    pub retained_after_begin_millis: u64,
    pub observation: Option<crate::build_runtime::wire::ActionObservation>,
}

#[derive(Serialize, Deserialize)]
pub(super) struct DownloadRequest {
    pub ticket: Ticket,
    pub id: ContentId,
}

#[derive(Serialize, Deserialize)]
pub(super) struct RetainRequest {
    pub group: Ticket,
    pub action: Ticket,
    pub result: crate::build_runtime::ResultId,
}

#[derive(Serialize, Deserialize)]
pub(super) struct CloseRequest {
    pub ticket: Ticket,
    pub delivery: Option<crate::build_runtime::wire::ClientDeliveryObservation>,
}

#[derive(Serialize, Deserialize)]
pub(super) struct StatusRequest {
    pub ticket: Ticket,
    pub preview: bool,
}

#[derive(Serialize, Deserialize)]
pub(super) struct BlobSourceRequest {
    pub ticket: Ticket,
    pub blobs: Vec<BlobRef>,
}

#[derive(Serialize, Deserialize)]
pub(super) struct OpenTreeRequest {
    pub action: Ticket,
    pub tree: TreeId,
}

#[derive(Serialize, Deserialize)]
pub(super) struct InputPrefetchRequest {
    pub ticket: Ticket,
    pub missing: Vec<BlobRef>,
}

#[cfg(all(target_os = "linux", feature = "native-store"))]
#[derive(Serialize, Deserialize)]
pub(super) struct PackagePlanRequest {
    pub ticket: Ticket,
    pub missing: Vec<BlobRef>,
    pub max_archive_bytes: u64,
    pub cost: PackageTransferCost,
}

#[derive(Clone, Copy)]
enum Role {
    Client,
    Worker(JobId),
}

/// Bounded streaming HTTP client for native result publication and retrieval.
///
/// The worker uses the same authenticated listener as clients, but is scoped
/// to its scheduler-assigned job and the delegated ticket.
#[derive(Clone)]
pub struct NativeCacheClient {
    routes: std::sync::Arc<crate::dist::cluster::ClusterRoutes>,
    peer: std::sync::Arc<sccache_cluster_identity::PeerCredentials>,
    address: std::net::SocketAddr,
    candidates: std::sync::Arc<std::sync::Mutex<transport::RouteDiscoveryState>>,
    discovery: std::sync::Arc<tokio::sync::Mutex<()>>,
    role: Role,
    metadata_limit: u64,
    timeout: Duration,
}

impl NativeCacheClient {
    /// Create an authenticated native client with explicit request bounds.
    ///
    /// # Errors
    /// Returns an error for invalid endpoint configuration or HTTP setup.
    pub fn new(
        base: &url::Url,
        peer: std::sync::Arc<sccache_cluster_identity::PeerCredentials>,
        timeout: Duration,
        metadata_limit: u64,
    ) -> Result<Self> {
        let address = sccache_cluster_identity::endpoint(base)?;
        ensure!(
            metadata_limit > 0 && metadata_limit < u64::MAX && !timeout.is_zero(),
            "invalid native client bounds"
        );
        Ok(Self {
            routes: std::sync::Arc::new(crate::dist::cluster::ClusterRoutes::for_peer(
                std::sync::Arc::clone(&peer),
            )),
            peer,
            address,
            candidates: std::sync::Arc::default(),
            discovery: std::sync::Arc::default(),
            role: Role::Client,
            metadata_limit,
            timeout,
        })
    }

    /// Reuse a configured HTTP client for one authenticated worker job.
    #[must_use = "the returned client is scoped to this worker job"]
    pub const fn for_worker(mut self, job: JobId) -> Self {
        self.role = Role::Worker(job);
        self
    }

    /// Refresh the shared member credential without discarding its route measurements.
    pub fn refresh_credentials(&self) {
        if let Err(error) = crate::dist::cluster::refresh_blocking(&self.peer) {
            warn!("Native client certificate renewal will be retried: {error:#}");
        }
    }

    /// Query scheduler status using the same pinned cluster identity as builds.
    #[cfg(all(target_os = "linux", feature = "dist-client"))]
    pub(crate) async fn scheduler_status(&self) -> Result<super::SchedulerStatusResult> {
        let client = self.routes.endpoint(
            self.peer.scheduler_id(),
            sccache_cluster_identity::Role::Scheduler,
            crate::dist::cluster_routes::Route::unbound(self.peer.scheduler_address()),
        )?;
        super::http::transport::send_async(
            client.request(http::Method::GET, super::http::paths::SCHEDULER_STATUS)?,
        )
        .await
    }

    /// Admit a complete native action.
    ///
    /// # Errors
    /// Returns an error on invalid metadata, authentication or transport failure.
    pub fn admit(
        &self,
        trace: Option<crate::latency_trace::TraceContext>,
        spec: &ExecutionSpec,
        mode: ActionMode,
        declared: &BTreeMap<TreeId, TreeManifest>,
    ) -> Result<NativeAdmission> {
        self.control("admit", &(trace, spec, mode, declared))
    }

    #[cfg(all(target_os = "linux", feature = "dist-client"))]
    pub(crate) async fn report_live_traces(
        &self,
        report: &crate::build_runtime::wire::LiveTraceBatch,
    ) -> Result<()> {
        self.control_with_timeout_async("trace_live", report, Duration::from_secs(2))
            .await
    }

    pub(super) fn poll_input(&self, ticket: Ticket) -> Result<InputPoll> {
        self.control("poll_input", &ticket)
    }

    #[cfg(all(test, feature = "dist-server"))]
    pub(super) fn inputs_staged(&self, ticket: Ticket) -> Result<()> {
        self.control("inputs_staged", &ticket)
    }

    fn input_unavailable(&self, ticket: Ticket, demand: InputDemand) -> Result<()> {
        self.control("input_unavailable", &(ticket, demand))
    }

    pub(super) fn complete_input(
        &self,
        ticket: Ticket,
        demand: InputDemand,
        remote: Ticket,
    ) -> Result<()> {
        self.control("complete_input", &(ticket, demand, remote))
    }

    /// Verify that a publisher is executing exactly the admitted specification.
    ///
    /// # Errors
    /// Returns an error if the ticket, publisher or specification differs.
    pub fn verify_execution(&self, ticket: Ticket, spec: ExecutionSpec) -> Result<()> {
        self.control("verify", &ExecutionRequest { ticket, spec })
    }

    /// Allocate a compatible worker, replaying the same reservation on retry.
    ///
    /// # Errors
    /// Returns an error for an invalid or expired action.
    pub fn schedule(&self, ticket: Ticket, spec: ExecutionSpec) -> Result<ScheduleReply> {
        let selected = spec.outputs.keys().cloned().collect();
        self.schedule_selected(
            crate::server::activity::trace_context(),
            ticket,
            spec,
            selected,
        )
    }

    fn schedule_selected(
        &self,
        trace: Option<crate::latency_trace::TraceContext>,
        ticket: Ticket,
        spec: ExecutionSpec,
        selected: std::collections::BTreeSet<String>,
    ) -> Result<ScheduleReply> {
        let receiver = crate::build_runtime::wire::ClientDeliveryRates {
            scheduler: self.path_rates().download,
            interfaces: crate::dist::cluster::interface_report(),
            #[cfg(all(target_os = "linux", feature = "native-store"))]
            peers: self.peer_download_rates(),
            #[cfg(not(all(target_os = "linux", feature = "native-store")))]
            peers: Vec::new(),
        };
        self.control(
            "schedule",
            &ScheduleRequest {
                ticket,
                trace,
                spec,
                receiver,
                selected,
            },
        )
    }

    /// Negotiate and upload a tree using the sender's immutable content.
    ///
    /// # Errors
    /// Returns an error for a rejected tree or transfer failure.
    pub fn offer_tree(&self, manifest: &TreeManifest) -> Result<RoutedTreeOffer> {
        self.admission_control("tree_offer", manifest)
    }

    /// Publish the offered tree, retaining the ticket's delivery pin.
    ///
    /// # Errors
    /// Returns an error if content is missing or the offer expired.
    pub fn commit_tree(&self, ticket: Ticket) -> Result<TreeId> {
        self.admission_control("tree_commit", &ticket)
    }

    /// Renew the scheduler-routed worker tree lease.
    /// # Errors
    /// Expired or unauthorized tree ticket.
    pub fn renew_tree(&self, ticket: Ticket) -> Result<crate::build_runtime::wire::LeaseRenewal> {
        self.control("tree_renew", &ticket)
    }

    /// Release a direct worker tree offer or committed tree pin.
    /// # Errors
    /// Expired or unauthorized tree ticket.
    pub fn close_tree(&self, ticket: Ticket) -> Result<()> {
        self.control("tree_close", &ticket)
    }

    /// Obtain a tree's manifest and delivery pin for an authorized job.
    ///
    /// # Errors
    /// Returns an error if this action cannot access the tree.
    pub fn open_tree(&self, action: Ticket, tree: TreeId) -> Result<TreeRead> {
        self.control("tree_open", &OpenTreeRequest { action, tree })
    }

    /// Publish a tree directly from its declared sources, transferring only
    /// absent blobs. Readers are opened lazily; no client CAS is needed.
    /// # Errors
    /// Returns an error on negotiation, verification or transport failure.
    pub fn push_tree<R: Read + Send + 'static>(
        &self,
        manifest: &TreeManifest,
        mut open: impl FnMut(ContentId) -> Result<R>,
        renewal_interval: Duration,
    ) -> Result<Ticket> {
        self.push_tree_with(manifest, renewal_interval, |ticket, blob| {
            self.upload(ticket, blob, open(blob.id)?)
        })
    }

    /// Publish a tree from its local physical CAS representation.
    /// Already encoded data travels unchanged, while native ZFS raw content
    /// is compressed temporarily for transfer without changing its disk format.
    ///
    /// # Errors
    /// Returns an error if a reserved blob is absent or fails remote validation.
    pub fn push_tree_stored(
        &self,
        manifest: &TreeManifest,
        mut open: impl FnMut(ContentId) -> Result<(File, BlobEncoding)>,
        renewal_interval: Duration,
    ) -> Result<Ticket> {
        self.push_tree_with(manifest, renewal_interval, |ticket, blob| {
            let (file, encoding) = open(blob.id)?;
            match encoding {
                // Preserve network compression even though ZFS stores the
                // plain bytes and lets ARC compress them natively.
                BlobEncoding::Raw => self.upload(ticket, blob, file),
                BlobEncoding::ZstdChunks => self.upload_stored_file(ticket, blob, encoding, file),
            }
        })
    }

    fn push_tree_with(
        &self,
        manifest: &TreeManifest,
        renewal_interval: Duration,
        mut upload: impl FnMut(&RoutedTreeOffer, BlobRef) -> Result<()>,
    ) -> Result<Ticket> {
        let id = manifest.id()?;
        let blobs = manifest.blobs()?;
        let offer = self.offer_tree(manifest)?;
        debug!(
            "native tree {id:?}: upload {}/{} blobs, {}/{} logical bytes",
            offer.missing.len(),
            blobs.len(),
            offer
                .missing
                .iter()
                .map(|blob| u128::from(blob.size))
                .sum::<u128>(),
            blobs.values().copied().map(u128::from).sum::<u128>()
        );
        let renewals = renewal::Renewal::start_tree(self.clone(), offer.ticket, renewal_interval)?;
        let result = (|| {
            ensure!(offer.id == id, "native tree offer identity mismatch");
            let mut seen = std::collections::BTreeSet::new();
            for &blob in &offer.missing {
                renewals.check()?;
                ensure!(
                    blobs.get(&blob.id) == Some(&blob.size) && seen.insert(blob.id),
                    "scheduler requested undeclared or duplicate input content"
                );
                upload(&offer, blob)?;
            }
            ensure!(
                self.commit_tree(offer.ticket)? == id,
                "native tree commit identity mismatch"
            );
            Ok(offer.ticket)
        })();
        let renewed = renewals.finish();
        let result = result.and_then(|ticket| renewed.map(|()| ticket));
        if result.is_err() {
            let _ = self.close_tree(offer.ticket);
        }
        result
    }

    /// Fetch a declared input tree into the worker store.
    ///
    /// # Errors
    /// Returns an error for an invalid manifest or failed transfer.
    #[cfg(all(target_os = "linux", feature = "native-store"))]
    async fn fetch_tree(
        &self,
        action: Ticket,
        id: TreeId,
        store: &crate::build_runtime::NativeStore,
        delivery: worker::WorkerDelivery<'_>,
        staging: (Instant, &LeaseCheck<'_>),
        on_tree: &mut (dyn FnMut(&crate::build_runtime::TreeLease) + Send),
    ) -> Result<crate::build_runtime::TreeLease> {
        let (deadline, action_check) = staging;
        action_check()?;
        let transport = delivery.transport;
        let read: crate::build_runtime::wire::TreeRead = self
            .control_with_timeout_async(
                "tree_open",
                &OpenTreeRequest { action, tree: id },
                self.timeout,
            )
            .await?;
        let ticket = read.ticket;
        let result = async {
            let renewals = renewal::Renewal::start(self.clone(), ticket, delivery.renewal_interval)?;

            let check = &|| { action_check()?; renewals.check() };
            check()?;
            ensure!(read.manifest.id()? == id, "native tree download identity mismatch");
            let manifest = read.manifest;
            let reserved = {
                let store = store.clone();
                let manifest = manifest.clone();
                tokio::task::spawn_blocking(move || store.reserve_tree_upload(&manifest)).await??
            };
            let packages = match delivery.package_import {
                Some(limits) if !reserved.missing().is_empty() => self.reconstruct_packages(
                    ticket, reserved.missing(), store, limits, transport, check
                ).await?,
                _ => Vec::new(),
            };
            let updated = {
                let store = store.clone();
                let manifest = manifest.clone();
                tokio::task::spawn_blocking(move || store.reserve_tree_upload(&manifest)).await??
            };
            drop(reserved);
            let mut raw_missing = updated.missing().to_vec();
            raw_missing.sort_unstable_by_key(|blob| std::cmp::Reverse(blob.size));
            let mut acquired = Vec::new();
            let lookahead = transport.parallelism().get().saturating_mul(8).min(256);
            for chunk in raw_missing.chunks(lookahead) {
                let plans = self.source_plans_async("blob_sources", ticket, chunk).await;
                let prefetch = self.plan_prefetch(&plans, chunk).await;
                if !prefetch.is_empty() {
                    self.prefetch_inputs(ticket, prefetch, (deadline, check)).await?;
                }
                let leases = map_bounded(
                    chunk.iter().copied(), std::num::NonZeroUsize::new(chunk.len()).context("empty raw input batch")?, |blob| {
                        self.fetch_input_blob(ticket, blob, plans.get(&blob.id), store, transport, (deadline, check))
                    },
                ).await?;
                for lease in &leases { on_tree(lease); }
                acquired.extend(leases);
            }
            let tree = store.publish_tree_pinned_async(manifest, Vec::new(), (acquired, packages, updated)).await?;
            if log::log_enabled!(target: "native_cas_replay", log::Level::Trace) {
                log::trace!(target: "native_cas_replay", "{}", serde_json::json!({
                    "kind": "tree_transfer", "tree": id, "raw_missing_blobs": raw_missing.len(),
                    "raw_missing_bytes": raw_missing.iter().map(|blob| u128::from(blob.size)).sum::<u128>(),
                }));
            }
            renewals.finish_async().await?;
            Ok(tree)
        }.await;
        let _ = self
            .control_with_timeout_async::<_, ()>(
                "close",
                &CloseRequest {
                    ticket,
                    delivery: None,
                },
                self.timeout,
            )
            .await;
        result
    }

    #[cfg(all(target_os = "linux", feature = "native-store"))]
    async fn prefetch_inputs(
        &self,
        ticket: Ticket,
        missing: Vec<BlobRef>,
        staging: (Instant, &LeaseCheck<'_>),
    ) -> Result<()> {
        // Replaying the same declaration merges reservations and demands.
        // Unlike tree_open, it does not allocate another delivery ticket.
        let request = InputPrefetchRequest { ticket, missing };
        retry_input_prefetch(staging, self.timeout, |timeout| {
            self.control_with_timeout_async::<_, ()>("input_prefetch", &request, timeout)
        })
        .await
    }

    #[cfg(all(target_os = "linux", feature = "native-store"))]
    async fn fetch_input_blob(
        &self,
        ticket: Ticket,
        blob: BlobRef,
        plan: Option<&crate::build_runtime::wire::BlobSourcePlan>,
        store: &crate::build_runtime::NativeStore,
        transport: &worker::PackageTransportTracker,
        staging: (Instant, &LeaseCheck<'_>),
    ) -> Result<std::sync::Arc<crate::build_runtime::TreeLease>> {
        let (deadline, check) = staging;
        check()?;
        let manifest = crate::build_runtime::NativeStore::blob_retention_manifest(blob)?;
        let id = manifest.id()?;
        let cancelled = async {
            loop {
                check()?;
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        };
        let (lease, _) = Box::pin(store.acquire_tree_async(id, deadline, cancelled, || async {
            check()?;
            let reservation = {
                let store = store.clone();
                let manifest = manifest.clone();
                tokio::task::spawn_blocking(move || store.reserve_tree_upload(&manifest)).await??
            };
            if reservation.missing().is_empty() {
                return store
                    .publish_tree_pinned_async(manifest, Vec::new(), reservation)
                    .await;
            }
            if let Some(staged) = self
                .fetch_peer_input(blob, plan, store, transport, staging)
                .await?
            {
                return store
                    .publish_tree_pinned_async(manifest, vec![staged], reservation)
                    .await;
            }
            // Until package ownership is migrated, only actual scheduler
            // package residency may be read here. Lazy origin input is never
            // uploaded to, recovered by, or staged on the scheduler.
            if plan.is_some_and(|plan| plan.scheduler_present)
                && let Some(staged) = self
                    .fetch_provisioned_blob(ticket, blob, store, transport, staging)
                    .await?
            {
                return store
                    .publish_tree_pinned_async(manifest, vec![staged], reservation)
                    .await;
            }
            self.prefetch_inputs(ticket, vec![blob], staging).await?;
            // Wait on publication of the exact digest in this worker's CAS.
            // Re-discover peers periodically if the origin disappears or
            // declines the locator; neither path uses a scheduler body relay.
            loop {
                check()?;
                let wanted = BTreeMap::from([(blob.id, blob.size)]);
                let wait = store.await_blobs(wanted, deadline, std::future::pending());
                tokio::pin!(wait);
                let pins = tokio::select! {
                    pins = &mut wait => Some(pins?),
                    () = tokio::time::sleep(Duration::from_secs(1)) => None,
                };
                if let Some(pins) = pins {
                    return store
                        .publish_tree_pinned_async(manifest, Vec::new(), (pins, reservation))
                        .await;
                }
                check()?;
                ensure!(
                    Instant::now() < deadline,
                    "native input staging deadline exceeded for {blob:?}"
                );
                let plans = self
                    .source_plans_async("blob_sources", ticket, &[blob])
                    .await;
                if let Some(staged) = self
                    .fetch_peer_input(blob, plans.get(&blob.id), store, transport, staging)
                    .await?
                {
                    return store
                        .publish_tree_pinned_async(manifest, vec![staged], reservation)
                        .await;
                }
            }
        }))
        .await?;
        // The returned lease pins content even if the worker followed an
        // existing acquisition instead of producing it itself.
        let receipt = (ticket, blob);
        retry_input_prefetch(staging, self.timeout, |timeout| {
            self.control_with_timeout_async::<_, ()>("input_received", &receipt, timeout)
        })
        .await?;
        Ok(lease)
    }

    #[cfg(all(target_os = "linux", feature = "native-store"))]
    async fn fetch_peer_input(
        &self,
        blob: BlobRef,
        plan: Option<&crate::build_runtime::wire::BlobSourcePlan>,
        store: &crate::build_runtime::NativeStore,
        transport: &worker::PackageTransportTracker,
        (deadline, check): (Instant, &LeaseCheck<'_>),
    ) -> Result<Option<crate::build_runtime::StagedBlob>> {
        let Some(plan) = plan.filter(|plan| !plan.sources.is_empty()) else {
            return Ok(None);
        };
        let slot = transport.raw_slot(check).await?;
        let started = Instant::now();
        let direct = self
            .try_peer_blob_async(plan, deadline, |mut reader, encoding| async move {
                ingress::stage_blob(store.clone(), blob, encoding, &mut reader, None).await
            })
            .await;
        drop(slot);
        if direct.is_some() {
            transport.observe_raw(blob.size, started.elapsed());
        }
        Ok(direct)
    }

    #[cfg(all(target_os = "linux", feature = "native-store"))]
    async fn fetch_provisioned_blob(
        &self,
        ticket: Ticket,
        blob: BlobRef,
        store: &crate::build_runtime::NativeStore,
        transport: &worker::PackageTransportTracker,
        (deadline, check): (Instant, &LeaseCheck<'_>),
    ) -> Result<Option<crate::build_runtime::StagedBlob>> {
        let slot = transport.raw_slot(check).await?;
        let remaining = deadline.saturating_duration_since(Instant::now());
        ensure!(
            !remaining.is_zero(),
            "native input staging deadline exceeded for {blob:?}"
        );
        let transfer = Instant::now();
        let result = match self
            .try_download_response_async(ticket, blob, remaining.min(self.timeout))
            .await
        {
            Ok(Some((response, encoding))) => {
                let length = response.content_length().unwrap_or(0);
                let mut stream = InputDownload {
                    reader: response,
                    remaining: length,
                    interrupted: false,
                };
                match ingress::stage_blob(store.clone(), blob, encoding, &mut stream, None).await {
                    Ok(staged) => {
                        transport.observe_raw(blob.size, transfer.elapsed());
                        Ok(Some(staged))
                    }
                    Err(error) if stream.interrupted => {
                        debug!("interrupted provisioned package blob transfer {blob:?}: {error:#}");
                        Ok(None)
                    }
                    Err(error) if error.is::<crate::build_runtime::StageSpaceExhausted>() => {
                        Ok(None)
                    }
                    Err(error) => Err(error),
                }
            }
            Ok(None) => Ok(None),
            Err(error) if retryable_transport_error(&error) => Ok(None),
            Err(error) => Err(error),
        };
        drop(slot);
        result
    }

    #[cfg(all(target_os = "linux", feature = "native-store"))]
    pub(super) async fn begin_result(
        &self,
        ticket: Ticket,
        manifest: ResultManifest,
    ) -> Result<()> {
        self.control_with_timeout_async(
            "begin",
            &ManifestRequest { ticket, manifest },
            self.timeout,
        )
        .await
    }

    /// Declare an already resident successful worker result.
    /// # Errors
    /// Invalid output contract or session.
    pub fn begin(&self, ticket: Ticket, manifest: ResultManifest) -> Result<()> {
        self.admission_control("begin", &ManifestRequest { ticket, manifest })
    }

    /// Commit the negotiated result.
    ///
    /// # Errors
    /// Returns an error if uploads are unfinished or publication failed.
    pub fn commit(
        &self,
        ticket: Ticket,
        retained_after_begin: Duration,
        observation: Option<crate::build_runtime::wire::ActionObservation>,
    ) -> Result<ResultManifest> {
        self.admission_control(
            "commit",
            &CommitRequest {
                ticket,
                retained_after_begin_millis: u64::try_from(retained_after_begin.as_millis())
                    .unwrap_or(u64::MAX),
                observation,
            },
        )
    }

    /// Renew the publishing lease during a long-running compilation.
    ///
    /// # Errors
    /// Returns an error for expired or unauthorized tickets.
    pub fn renew(&self, ticket: Ticket) -> Result<crate::build_runtime::wire::LeaseRenewal> {
        self.control("renew", &ticket)
    }

    /// Open a build-scoped immutable result retention lease.
    /// # Errors
    /// Returns an error when the scheduler cannot admit the lease.
    pub fn open_retention(&self) -> Result<Ticket> {
        self.control("retain_open", &())
    }

    /// Pin the exact committed result under the build lease.
    /// # Errors
    /// Returns an error for an expired, unauthorized, or changed result.
    pub fn retain_result(
        &self,
        group: Ticket,
        action: Ticket,
        result: crate::build_runtime::ResultId,
    ) -> Result<()> {
        self.control(
            "retain_add",
            &RetainRequest {
                group,
                action,
                result,
            },
        )
    }

    /// Renew a build lease in one RPC regardless of its artifact count.
    /// # Errors
    /// Returns an error for an expired or unauthorized lease.
    pub fn renew_retention(
        &self,
        group: Ticket,
    ) -> Result<crate::build_runtime::wire::LeaseRenewal> {
        self.control("retain_renew", &group)
    }

    /// Release the build lease and its retained content.
    /// # Errors
    /// Returns an error if the scheduler rejects the release.
    pub fn close_retention(&self, group: Ticket) -> Result<()> {
        self.control("retain_close", &group)
    }

    /// Download retained content directly from a verified worker source.
    /// # Errors
    /// No available owner or invalid content.
    #[cfg(all(target_os = "linux", feature = "native-store"))]
    pub fn download_retained(&self, group: Ticket, blob: BlobRef) -> Result<File> {
        self.download_owner("retain_sources", group, blob)
    }

    /// Report a failed compilation without publishing any shared result.
    ///
    /// # Errors
    /// Returns an error for expired or unauthorized tickets.
    pub fn fail(&self, ticket: Ticket) -> Result<()> {
        self.control("fail", &ticket)
    }

    fn with_renewal<T>(
        &self,
        ticket: Ticket,
        interval: Duration,
        operation: impl FnOnce(&LeaseCheck<'_>) -> Result<T>,
    ) -> Result<T> {
        let renewals = renewal::Renewal::start(self.clone(), ticket, interval)?;

        let result = operation(&|| renewals.check());
        let renewed = renewals.finish();
        result.and_then(|value| renewed.map(|()| value))
    }
    /// Observe the client's result ticket.
    ///
    /// # Errors
    /// Returns an error on an unavailable ticket or transport failure.
    pub fn status(&self, ticket: Ticket) -> Result<NativeStatus> {
        self.control(
            "status",
            &StatusRequest {
                ticket,
                preview: false,
            },
        )
    }

    #[cfg(all(target_os = "linux", feature = "dist-client"))]
    fn preview_status(&self, ticket: Ticket) -> Result<NativeStatus> {
        self.control(
            "status",
            &StatusRequest {
                ticket,
                preview: true,
            },
        )
    }

    /// Release a result ticket or cancel an unfinished action.
    ///
    /// # Errors
    /// Returns an error if the ticket cannot be closed.
    pub fn close(&self, ticket: Ticket) -> Result<()> {
        self.control(
            "close",
            &CloseRequest {
                ticket,
                delivery: None,
            },
        )
    }

    #[cfg(all(target_os = "linux", feature = "dist-client"))]
    fn close_delivered(
        &self,
        ticket: Ticket,
        delivery: crate::build_runtime::wire::ClientDeliveryObservation,
    ) -> Result<()> {
        self.control(
            "close",
            &CloseRequest {
                ticket,
                delivery: Some(delivery),
            },
        )
    }

    #[cfg(all(target_os = "linux", feature = "native-store"))]
    fn download_owner(&self, operation: &str, ticket: Ticket, blob: BlobRef) -> Result<File> {
        let deadline = Instant::now() + self.timeout;
        let mut delay = Duration::from_millis(10);
        let mut file = tempfile::tempfile()?;
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            ensure!(
                !remaining.is_zero(),
                "native worker-owned content unavailable"
            );
            let reply: Result<Vec<crate::build_runtime::wire::BlobSourcePlan>> = self
                .control_with_timeout(
                    operation,
                    &BlobSourceRequest {
                        ticket,
                        blobs: vec![blob],
                    },
                    remaining,
                );
            match reply {
                Ok(plans) => {
                    ensure!(plans.len() == 1, "invalid owner source reply count");
                    let plan = &plans[0];
                    ensure!(
                        plan.blob == blob
                            && !plan.scheduler_present
                            && plan.sources.len() <= crate::build_runtime::wire::MAX_BLOB_SOURCES
                            && plan.sources.iter().all(|source| source.routes.valid()),
                        "invalid worker-owned content source reply"
                    );
                    if self
                        .try_peer_blob_until(plan, deadline, |reader, encoding| {
                            file.set_len(0)?;
                            file.rewind()?;
                            crate::build_runtime::transfer_native_blob(
                                reader,
                                io::sink(),
                                &mut file,
                                blob,
                                encoding,
                            )
                        })
                        .is_some()
                    {
                        file.rewind()?;
                        return Ok(file);
                    }
                }
                Err(error) if retryable_transport_error(&error) => {
                    debug!("native owner source discovery failed: {error:#}");
                }
                Err(error) => return Err(error),
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            ensure!(
                !remaining.is_zero(),
                "native worker-owned content unavailable"
            );
            std::thread::sleep(delay.min(remaining));
            delay = (delay * 2).min(Duration::from_millis(200));
        }
    }

    /// Retrieve a committed result directly from its worker owner.
    /// # Errors
    /// Missing owner, invalid content or destination I/O.
    #[cfg(all(target_os = "linux", feature = "native-store"))]
    pub fn download_result(
        &self,
        ticket: Ticket,
        blob: BlobRef,
        mut destination: impl Write,
    ) -> Result<()> {
        let mut file = self.download_owner("blob_sources", ticket, blob)?;
        io::copy(&mut file, &mut destination)?;
        Ok(())
    }

    /// Stream a scheduler-owned input tree blob and verify it.
    ///
    /// Do not expose the destination to consumers until this method succeeds.
    ///
    /// # Errors
    /// Returns an error for a rejected transfer, wrong length/digest or I/O.
    pub fn download(
        &self,
        ticket: Ticket,
        blob: BlobRef,
        mut destination: impl Write,
    ) -> Result<()> {
        let (response, encoding) = self.download_response(ticket, blob)?;
        crate::build_runtime::transfer_native_blob(
            response,
            io::sink(),
            &mut destination,
            blob,
            encoding,
        )
    }

    fn download_response(
        &self,
        ticket: Ticket,
        blob: BlobRef,
    ) -> Result<(
        MeasuredReader<crate::http_client::ResponseReader>,
        BlobEncoding,
    )> {
        self.try_download_response(ticket, blob, self.timeout)?
            .context("native content not yet available")
    }

    fn try_download_response(
        &self,
        ticket: Ticket,
        blob: BlobRef,
        timeout: Duration,
    ) -> Result<
        Option<(
            MeasuredReader<crate::http_client::ResponseReader>,
            BlobEncoding,
        )>,
    > {
        let request = codec().serialize(&DownloadRequest {
            ticket,
            id: blob.id,
        })?;
        self.receive_blob("download", request, blob, timeout)
    }

    fn receive_blob(
        &self,
        operation: &str,
        request: Vec<u8>,
        blob: BlobRef,
        timeout: Duration,
    ) -> Result<
        Option<(
            MeasuredReader<crate::http_client::ResponseReader>,
            BlobEncoding,
        )>,
    > {
        let response = crate::http_client::io_runtime()?
            .block_on(self.receive_blob_response(operation, request, blob, timeout))?;
        response
            .map(|(response, address, encoding)| {
                Ok((
                    self.routes.measure_response(
                        self.peer.scheduler_id(),
                        sccache_cluster_identity::Role::Scheduler,
                        address,
                        response,
                    )?,
                    encoding,
                ))
            })
            .transpose()
    }

    #[cfg(all(target_os = "linux", feature = "native-store"))]
    async fn try_download_response_async(
        &self,
        ticket: Ticket,
        blob: BlobRef,
        timeout: Duration,
    ) -> Result<
        Option<(
            MeasuredReader<crate::dist::cluster::AsyncResponseReader>,
            BlobEncoding,
        )>,
    > {
        let request = codec().serialize(&DownloadRequest {
            ticket,
            id: blob.id,
        })?;
        let response = self
            .receive_blob_response("download", request, blob, timeout)
            .await?;
        Ok(response.map(|(response, address, encoding)| {
            (
                self.routes.measure_response_async(
                    self.peer.scheduler_id(),
                    sccache_cluster_identity::Role::Scheduler,
                    address,
                    response,
                ),
                encoding,
            )
        }))
    }

    async fn receive_blob_response(
        &self,
        operation: &str,
        request: Vec<u8>,
        blob: BlobRef,
        timeout: Duration,
    ) -> Result<
        Option<(
            wreq::Response,
            crate::dist::cluster_routes::Route,
            BlobEncoding,
        )>,
    > {
        let (response, address) = self
            .send_to_cache_async(
                operation,
                request.into(),
                timeout,
                Some(Transfer::Download(blob.size)),
            )
            .await?;
        if response.status() == http::StatusCode::ACCEPTED {
            return Ok(None);
        }
        let response = response.error_for_status()?;
        let encoding = BlobEncoding::from_http_value(
            response
                .headers()
                .get("x-sccache-cas-encoding")
                .context("native response missing encoding")?
                .to_str()?,
        )?;
        Ok(Some((response, address, encoding)))
    }
}

// Only remote transport interruptions are retried. Local CAS errors and
// complete streams with the wrong digest are not silently treated as misses.
#[cfg(all(target_os = "linux", feature = "native-store"))]
struct InputDownload<R> {
    reader: R,
    remaining: u64,
    interrupted: bool,
}

#[cfg(all(target_os = "linux", feature = "native-store"))]
impl<R: tokio::io::AsyncRead + Unpin> tokio::io::AsyncRead for InputDownload<R> {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buffer: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        use std::{pin::Pin, task::Poll};
        let this = self.get_mut();
        let before = buffer.filled().len();
        let nonempty = buffer.remaining() > 0;
        match Pin::new(&mut this.reader).poll_read(cx, buffer) {
            Poll::Ready(Ok(())) => {
                let count = buffer.filled().len() - before;
                if count == 0 && nonempty && this.remaining != 0 {
                    this.interrupted = true;
                }
                this.remaining = this.remaining.saturating_sub(count as u64);
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(error)) => {
                if error.kind() != io::ErrorKind::Interrupted {
                    this.interrupted = true;
                }
                Poll::Ready(Err(error))
            }
            Poll::Pending => Poll::Pending,
        }
    }
}

fn retryable_transport_error(error: &anyhow::Error) -> bool {
    if let Some(error) = error.downcast_ref::<wreq::Error>() {
        return error.is_timeout()
            || error.is_connect()
            || error.is_body()
            || error.is_request()
            || error.status().is_some_and(|status| {
                status.is_server_error() || status == http::StatusCode::TOO_MANY_REQUESTS
            });
    }
    error.downcast_ref::<io::Error>().is_some_and(|error| {
        matches!(
            error.kind(),
            io::ErrorKind::UnexpectedEof
                | io::ErrorKind::ConnectionReset
                | io::ErrorKind::ConnectionAborted
                | io::ErrorKind::TimedOut
                | io::ErrorKind::BrokenPipe
        )
    })
}

#[cfg(all(target_os = "linux", feature = "native-store"))]
async fn retry_input_prefetch<F, Fut>(
    (deadline, check): (Instant, &LeaseCheck<'_>),
    request_timeout: Duration,
    mut send: F,
) -> Result<()>
where
    F: FnMut(Duration) -> Fut,
    Fut: std::future::Future<Output = Result<()>>,
{
    let mut delay = Duration::from_millis(10);
    loop {
        check()?;
        let remaining = deadline.saturating_duration_since(Instant::now());
        ensure!(
            !remaining.is_zero(),
            "native input prefetch staging deadline exceeded"
        );
        match send(request_timeout.min(remaining)).await {
            Ok(()) => return Ok(()),
            Err(error) if retryable_transport_error(&error) => {
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    return Err(error).context("native input prefetch staging deadline exceeded");
                }
                tokio::time::sleep(delay.min(remaining)).await;
                delay = (delay * 2).min(Duration::from_millis(200));
            }
            Err(error) => return Err(error),
        }
    }
}

#[cfg(all(test, target_os = "linux", feature = "native-store"))]
#[tokio::test]
async fn input_prefetch_retries_only_replayable_transport_failures() -> Result<()> {
    let deadline = Instant::now() + Duration::from_secs(2);
    let mut attempts = 0;
    retry_input_prefetch((deadline, &|| Ok(())), Duration::from_secs(1), |timeout| {
        assert!(timeout <= Duration::from_secs(1));
        attempts += 1;
        std::future::ready(if attempts == 1 {
            Err(io::Error::from(io::ErrorKind::ConnectionReset).into())
        } else {
            Ok(())
        })
    })
    .await?;
    assert_eq!(attempts, 2);

    let mut attempts = 0;
    let result = retry_input_prefetch((deadline, &|| Ok(())), Duration::from_secs(1), |_| {
        attempts += 1;
        std::future::ready(Err(anyhow::anyhow!("invalid input declaration")))
    })
    .await;
    assert_eq!(attempts, 1);
    assert_eq!(result.unwrap_err().to_string(), "invalid input declaration");

    let result = retry_input_prefetch(
        (Instant::now(), &|| Ok(())),
        Duration::from_secs(1),
        |_| -> std::future::Ready<Result<()>> {
            panic!("expired prefetch must not send another request")
        },
    )
    .await;
    assert!(result.is_err());
    Ok(())
}

#[cfg(all(test, target_os = "linux", feature = "native-store"))]
#[tokio::test]
async fn native_input_stream_distinguishes_truncation_from_complete_transfer() -> Result<()> {
    use tokio::io::AsyncReadExt;
    let mut short = InputDownload {
        reader: std::io::Cursor::new(b"short"),
        remaining: 8,
        interrupted: false,
    };
    let mut bytes = Vec::new();
    short.read_to_end(&mut bytes).await?;
    assert!(short.interrupted);
    assert_eq!(short.remaining, 3);
    let mut complete = InputDownload {
        reader: std::io::Cursor::new(b"complete"),
        remaining: 8,
        interrupted: false,
    };
    bytes.clear();
    complete.read_to_end(&mut bytes).await?;
    assert!(!complete.interrupted);
    assert_eq!(complete.remaining, 0);
    Ok(())
}

fn copy_verified(reader: impl Read, blob: BlobRef, mut destination: impl Write) -> Result<()> {
    let limit = blob
        .size
        .checked_add(1)
        .context("native download size overflow")?;
    let mut reader = reader.take(limit);
    let mut hash = blake3::Hasher::new();
    let mut buffer = vec![0_u8; 64 * 1024];
    let mut received = 0_u64;
    loop {
        let count = match reader.read(&mut buffer) {
            Ok(0) => break,
            Ok(count) => count,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error.into()),
        };
        received = received
            .checked_add(u64::try_from(count)?)
            .context("native download length overflow")?;
        ensure!(
            received <= blob.size,
            "native download exceeds declared length"
        );
        hash.update(&buffer[..count]);
        destination.write_all(&buffer[..count])?;
    }
    ensure!(
        received == blob.size && ContentId(*hash.finalize().as_bytes()) == blob.id,
        "native download digest or length mismatch"
    );
    Ok(())
}

pub(super) async fn decode_response_async<T: DeserializeOwned>(
    response: wreq::Response,
    limit: u64,
) -> Result<T> {
    let bytes =
        crate::http_client::read_bounded_bytes_async(response, usize::try_from(limit)?).await?;
    ensure!(
        u64::try_from(bytes.len())? <= limit,
        "native response exceeds configured limit"
    );
    Ok(codec().with_limit(limit).deserialize(&bytes)?)
}

pub(super) fn codec() -> impl Options {
    bincode::DefaultOptions::new()
        .with_fixint_encoding()
        .with_little_endian()
        .reject_trailing_bytes()
}

#[cfg(all(target_os = "linux", feature = "native-store"))]
mod grace;
mod renewal;
#[cfg(all(target_os = "linux", feature = "native-store"))]
mod worker;
#[cfg(all(target_os = "linux", feature = "native-store"))]
pub use grace::ArtifactGrace;
#[cfg(all(target_os = "linux", feature = "native-store"))]
pub use worker::{
    CompletedWorker, PackageTransportTracker, PreparedWorker, WorkerDelivery, WorkerPreparation,
};

#[cfg(all(target_os = "linux", feature = "dist-client"))]
mod client;
#[cfg(all(target_os = "linux", feature = "dist-client"))]
pub use crate::protocol::NativeBuildSource;
#[cfg(all(target_os = "linux", feature = "dist-client"))]
pub use client::{NativeBuildPolicy, NativeBuildResult};

#[cfg(all(target_os = "linux", feature = "dist-client"))]
pub(crate) mod broker;

#[cfg(all(target_os = "linux", feature = "dist-client"))]
pub(crate) mod result_session;

#[cfg(all(target_os = "linux", feature = "dist-client"))]
pub(crate) mod intermediate;
