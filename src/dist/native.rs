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
    ActionMode, BlobEncoding, BlobRef, ContentId, ExecutionSpec, ResultManifest, TreeId,
    TreeManifest,
    wire::{
        InputDemand, InputPoll, NativeAdmission, NativeStatus, RoutedTreeOffer, ScheduleReply,
        Ticket, TreeRead,
    },
};
use crate::dist::JobId;

pub(crate) mod action;
pub(in crate::dist) mod admission;
mod batch;
#[cfg(any(
    feature = "dist-server",
    all(target_os = "linux", feature = "native-store")
))]
pub(in crate::dist) mod ingress;
#[cfg(all(target_os = "linux", feature = "dist-server", feature = "dist-client"))]
mod local_content;
#[cfg(all(target_os = "linux", feature = "dist-server", feature = "dist-client"))]
pub use local_content::LocalContent;
mod observation;
mod package;
#[cfg(all(target_os = "linux", feature = "native-store"))]
mod peer_delivery;
#[cfg(all(target_os = "linux", feature = "native-store", feature = "dist-server"))]
mod replica;
#[cfg(all(target_os = "linux", feature = "native-store", feature = "dist-server"))]
pub use replica::ReplicaReceiver;
#[cfg(all(target_os = "linux", feature = "dist-client"))]
pub(crate) mod recovery;
mod transport;
mod upload;
pub use batch::map_bounded;
pub use package::{
    PackageAcquisition, PackageLocator, validate_upstream_base, validate_upstream_name,
};
#[cfg(any(
    feature = "dist-server",
    all(target_os = "linux", feature = "native-store")
))]
pub use package::{PackageUpstreams, ResolvedPackageOrigin};

#[cfg(all(target_os = "linux", feature = "native-store"))]
struct TreeReadGuard {
    client: NativeCacheClient,
    ticket: Ticket,
}

#[cfg(all(target_os = "linux", feature = "native-store"))]
impl Drop for TreeReadGuard {
    fn drop(&mut self) {
        let client = self.client.clone();
        let ticket = self.ticket;
        if let Ok(runtime) = crate::http_client::io_runtime() {
            runtime.spawn(async move {
                if let Err(error) = client
                    .cleanup_control_async::<_, ()>(
                        "close",
                        &CloseRequest {
                            ticket,
                            delivery: None,
                        },
                    )
                    .await
                {
                    debug!("native tree ticket cleanup failed: {error:#}");
                }
            });
        }
    }
}

type LeaseCheck<'a> = dyn Fn() -> Result<()> + Sync + 'a;

#[cfg(all(target_os = "linux", feature = "native-store"))]
enum AcquiredInput {
    Resident(crate::build_runtime::UploadReservation),
    Staged(Vec<crate::build_runtime::StagedBlob>),
}

#[cfg(all(target_os = "linux", feature = "native-store"))]
impl AcquiredInput {
    fn local(
        store: &crate::build_runtime::NativeStore,
        owners: &crate::build_runtime::OwnerLeases,
        blob: BlobRef,
    ) -> Result<Option<Self>> {
        // A producer can publish after the caller's missing-input snapshot.
        // Pin the actual indexed content rather than reading or staging it again.
        let pins = store.reserve_blobs(&BTreeMap::from([(blob.id, blob.size)]))?;
        if pins.missing().is_empty() {
            return Ok(Some(Self::Resident(pins)));
        }
        drop(pins);
        owners
            .open_projected(blob)?
            .map(|reader| store.stage_expected(blob, reader).map(Self::staged))
            .transpose()
    }

    fn staged(blob: crate::build_runtime::StagedBlob) -> Self {
        Self::Staged(vec![blob])
    }

    fn into_parts(
        self,
    ) -> (
        Vec<crate::build_runtime::StagedBlob>,
        Option<crate::build_runtime::UploadReservation>,
    ) {
        match self {
            Self::Resident(pins) => (Vec::new(), Some(pins)),
            Self::Staged(staged) => (staged, None),
        }
    }

    async fn publish(
        self,
        store: &crate::build_runtime::NativeStore,
        manifest: TreeManifest,
        reservation: crate::build_runtime::UploadReservation,
    ) -> Result<crate::build_runtime::TreeLease> {
        let (staged, pins) = self.into_parts();
        store
            .publish_tree_pinned_async(manifest, staged, (reservation, pins))
            .await
    }
}

#[cfg(all(target_os = "linux", feature = "native-store"))]
async fn wait_for_worker_phase<T>(
    (deadline, check): (Instant, &LeaseCheck<'_>),
    phase: &str,
    work: std::pin::Pin<Box<dyn std::future::Future<Output = Result<T>> + Send + '_>>,
) -> Result<T> {
    check()?;
    ensure!(
        Instant::now() < deadline,
        "native {phase} deadline exceeded"
    );
    let cancelled = async {
        loop {
            tokio::time::sleep(Duration::from_millis(100)).await;
            check()?;
        }
    };
    tokio::select! {
        biased;
        result = cancelled => result,
        result = tokio::time::timeout_at(deadline.into(), work) => {
            result.with_context(|| format!("native {phase} deadline exceeded"))?
        }
    }
}

/// A busy response is an explicit refusal of admission, not an uncertain
/// completion. Do not retry connection loss for non-idempotent operations.
async fn retry_busy<T, F, Fut>(timeout: Duration, attempt: F) -> Result<T>
where
    T: Send,
    F: FnMut() -> Fut + Send,
    Fut: std::future::Future<Output = Result<T>> + Send,
{
    retry_native(timeout, attempt, |error| {
        error.is::<crate::build_runtime::NativeServiceBusy>()
            || error
                .downcast_ref::<wreq::Error>()
                .is_some_and(|error| error.status() == Some(http::StatusCode::SERVICE_UNAVAILABLE))
    })
    .await
}

/// Replay only operations whose scheduler-side effects are idempotent.
#[cfg(all(target_os = "linux", feature = "native-store"))]
async fn retry_publication<T, F, Fut>(deadline: Instant, attempt: F) -> Result<T>
where
    T: Send,
    F: FnMut() -> Fut + Send,
    Fut: std::future::Future<Output = Result<T>> + Send,
{
    let remaining = deadline.saturating_duration_since(Instant::now());
    ensure!(!remaining.is_zero(), "native publication deadline exceeded");
    retry_native(remaining, attempt, |error| {
        !error.is::<upload::LocalUploadError>() && retryable_transport_error(error)
    })
    .await
}

async fn retry_native<T, F, Fut>(
    timeout: Duration,
    mut attempt: F,
    retryable: fn(&anyhow::Error) -> bool,
) -> Result<T>
where
    T: Send,
    F: FnMut() -> Fut + Send,
    Fut: std::future::Future<Output = Result<T>> + Send,
{
    let mut delay = Duration::from_millis(25);
    let mut last_error = None;
    match tokio::time::timeout(timeout, async {
        loop {
            match attempt().await {
                Err(error) if retryable(&error) => {
                    debug!("retrying native request: {error:#}");
                    last_error = Some(error);
                    tokio::time::sleep(delay).await;
                    delay = (delay * 2).min(Duration::from_millis(250));
                }
                result => return result,
            }
        }
    })
    .await
    {
        Ok(result) => result,
        Err(elapsed) => Err(last_error.unwrap_or_else(|| elapsed.into()))
            .context("native request retry deadline exceeded"),
    }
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
pub(super) struct PackageDiscoverRequest {
    pub ticket: Ticket,
    pub missing: Vec<BlobRef>,
}

#[cfg(all(target_os = "linux", feature = "native-store"))]
#[derive(Serialize, Deserialize)]
pub(super) struct PackagePinRequest {
    pub ticket: Ticket,
    pub selected: Vec<crate::build_runtime::wire::ArchiveSelection>,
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
    #[cfg(all(target_os = "linux", feature = "native-store"))]
    identity: crate::build_runtime::PeerId,
    address: std::net::SocketAddr,
    candidates: std::sync::Arc<std::sync::Mutex<transport::RouteDiscoveryState>>,
    role: Role,
    metadata_limit: u64,
    timeout: Duration,
    action: Option<action::ActionControl>,
    #[cfg(all(target_os = "linux", feature = "dist-client"))]
    recovery: Option<std::sync::Arc<recovery::Recovery>>,

    #[cfg(all(target_os = "linux", feature = "dist-server", feature = "dist-client"))]
    local_content: Option<LocalContent>,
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
            #[cfg(all(target_os = "linux", feature = "native-store"))]
            identity: peer.current()?.id()?,
            peer,
            address,
            candidates: std::sync::Arc::default(),
            role: Role::Client,
            metadata_limit,
            timeout,
            action: None,
            #[cfg(all(target_os = "linux", feature = "dist-client"))]
            recovery: None,

            #[cfg(all(target_os = "linux", feature = "dist-server", feature = "dist-client"))]
            local_content: None,
        })
    }

    #[cfg(all(target_os = "linux", feature = "dist-server", feature = "dist-client"))]
    pub(crate) fn with_local_content(mut self, content: Option<LocalContent>) -> Self {
        self.local_content = content;
        self
    }

    #[cfg(all(target_os = "linux", feature = "native-store"))]
    fn is_own_worker(&self, peer: crate::build_runtime::PeerId) -> bool {
        self.identity == peer
    }

    #[cfg(all(target_os = "linux", feature = "dist-client", feature = "dist-server"))]
    fn has_local_worker(&self, peer: crate::build_runtime::PeerId) -> bool {
        self.local_content
            .as_ref()
            .is_some_and(|local| local.owns_peer(peer))
    }

    #[cfg(all(target_os = "linux", feature = "dist-client", feature = "dist-server"))]
    fn local_worker(
        &self,
        peer: crate::build_runtime::PeerId,
    ) -> Result<Option<(&LocalContent, crate::build_runtime::PeerId)>> {
        let Some(local) = self
            .local_content
            .as_ref()
            .filter(|local| local.owns_peer(peer))
        else {
            return Ok(None);
        };
        self.check_action()?;
        let credentials = self.peer.current()?;
        ensure!(
            matches!(self.role, Role::Client) && !credentials.renewal_due(Duration::ZERO),
            crate::build_runtime::NativeLeaseRejected::Unauthorized
        );
        Ok(Some((local, self.identity)))
    }

    #[cfg(all(target_os = "linux", feature = "dist-client"))]
    pub(crate) fn with_recovery(
        mut self,
        recovery: Option<std::sync::Arc<recovery::Recovery>>,
    ) -> Self {
        self.recovery = recovery;
        self
    }

    #[must_use = "the returned client owns this action lifetime"]
    pub(crate) fn for_action(mut self, action: action::ActionControl) -> Self {
        self.action = Some(action);
        self
    }

    fn unscoped(&self) -> Self {
        let mut client = self.clone();
        client.action = None;
        client
    }

    fn check_action(&self) -> Result<()> {
        self.action
            .as_ref()
            .map_or(Ok(()), action::ActionControl::check)
    }

    fn action_timeout(&self, timeout: Duration) -> Result<Duration> {
        self.action
            .as_ref()
            .map_or(Ok(timeout), |action| Ok(timeout.min(action.remaining()?)))
    }

    #[cfg(all(target_os = "linux", feature = "dist-client"))]
    fn action_sleep(&self, duration: Duration) -> Result<()> {
        crate::http_client::io_runtime()?.block_on(self.action_wait(async {
            tokio::time::sleep(duration).await;
            Ok(())
        }))
    }

    async fn action_wait<T>(
        &self,
        work: impl std::future::Future<Output = Result<T>>,
    ) -> Result<T> {
        if let Some(action) = &self.action {
            action.run(work).await
        } else {
            work.await
        }
    }

    fn cleanup_control<T: Serialize + Sync, R: DeserializeOwned>(
        &self,
        operation: &str,
        value: &T,
    ) -> Result<R> {
        let timeout = if self.action.is_some() {
            self.timeout
                .min(sccache_timing::timeouts().native_cleanup())
        } else {
            self.timeout
        };
        self.unscoped()
            .control_with_timeout(operation, value, timeout)
    }

    #[cfg(all(target_os = "linux", feature = "native-store"))]
    async fn cleanup_control_async<T: Serialize + Sync, R: DeserializeOwned>(
        &self,
        operation: &str,
        value: &T,
    ) -> Result<R> {
        self.unscoped()
            .control_with_timeout_async(
                operation,
                value,
                self.timeout
                    .min(sccache_timing::timeouts().native_cleanup()),
            )
            .await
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

    /// Observe the authenticated scheduler process incarnation. When the
    /// caller already knows that incarnation the scheduler may hold the
    /// response until the liveness interval expires or transport closes.
    ///
    /// # Errors
    /// The authenticated scheduler transport or response failed.
    #[cfg(feature = "dist-client")]
    pub async fn scheduler_incarnation(
        &self,
        known: Option<u64>,
    ) -> Result<super::SchedulerIncarnation> {
        use super::http::paths;
        let client = self.routes.endpoint(
            self.peer.scheduler_id(),
            sccache_cluster_identity::Role::Scheduler,
            crate::dist::cluster_routes::Route::unbound(self.peer.scheduler_address()),
        )?;
        let mut request = client
            .request(http::Method::GET, paths::SCHEDULER_INCARNATION)?
            .timeout(known.map_or(Duration::from_secs(2), |_| {
                paths::INCARNATION_WATCH_INTERVAL + Duration::from_secs(5)
            }));
        if let Some(known) = known {
            request = request.header("X-Sccache-Incarnation", known.to_string());
        }
        let response = request.send().await?.error_for_status()?;
        let bytes = crate::http_client::read_bounded_bytes_async(response, 9).await?;
        Ok(bincode::deserialize(&bytes)?)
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
        let mut reservation = admission::Reservation::open(self, self.timeout)?;
        let reply = reservation.admit(trace, spec, mode, declared)?;
        if let NativeAdmission::Hit { ticket, .. } | NativeAdmission::Compile { ticket } = &reply {
            reservation.transfer(*ticket)?;
        }
        Ok(reply)
    }

    #[cfg(all(target_os = "linux", feature = "dist-client"))]
    pub(crate) async fn report_live_traces(
        &self,
        report: &crate::build_runtime::wire::LiveTraceBatch,
    ) -> Result<()> {
        self.control_with_timeout_async(
            "trace_live",
            report,
            sccache_timing::timeouts().native_trace_report(),
        )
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

    /// Compare a live hit with a compatible worker without reserving capacity.
    /// The caller supplies its exact selected missing closure; no result
    /// bytes are transferred by this operation.
    /// # Errors
    /// Invalid or expired hit, metadata or transport failure.
    pub fn quote_recompute(
        &self,
        request: &crate::build_runtime::wire::RecomputeQuoteRequest,
    ) -> Result<crate::build_runtime::wire::RecomputeQuoteReply> {
        self.control("quote_recompute", request)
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
            self.timeout,
        )
    }

    fn delivery_rates(&self) -> crate::build_runtime::wire::ClientDeliveryRates {
        crate::build_runtime::wire::ClientDeliveryRates {
            scheduler: self.path_rates().download,
            interfaces: crate::dist::cluster::interface_report(),
            uploads: self.routes.peer_upload_rates(),
            #[cfg(all(target_os = "linux", feature = "native-store"))]
            peers: self.peer_download_rates(),
            #[cfg(not(all(target_os = "linux", feature = "native-store")))]
            peers: Vec::new(),
        }
    }

    fn schedule_selected(
        &self,
        trace: Option<crate::latency_trace::TraceContext>,
        ticket: Ticket,
        spec: ExecutionSpec,
        selected: std::collections::BTreeSet<String>,
        timeout: Duration,
    ) -> Result<ScheduleReply> {
        let receiver = self.delivery_rates();
        self.control_with_timeout(
            "schedule",
            &ScheduleRequest {
                ticket,
                trace,
                spec,
                receiver,
                selected,
            },
            timeout,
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
    /// Already encoded data travels unchanged, while indexed raw content
    /// is compressed on demand for transfer without changing its disk format.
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
            self.upload_stored_file(ticket, blob, encoding, file)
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
        // A worker can start staging before the scheduler finishes
        // committing its assignment. An explicit busy reply has not
        // opened a tree lease; connection loss is not safe to replay.
        let request = OpenTreeRequest { action, tree: id };
        let remaining = deadline.saturating_duration_since(Instant::now());
        ensure!(
            !remaining.is_zero(),
            "native tree staging deadline exceeded"
        );
        let read: crate::build_runtime::wire::TreeRead = retry_busy(remaining, || async {
            action_check()?;
            self.control_with_timeout_async(
                "tree_open",
                &request,
                self.timeout
                    .min(deadline.saturating_duration_since(Instant::now())),
            )
            .await
        })
        .await?;
        let ticket = read.ticket;
        let _guard = TreeReadGuard {
            client: self.clone(),
            ticket,
        };
        async {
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
                    ticket, reserved.missing(), store, (limits, delivery), (deadline, check)
                ).await?,
                _ => Vec::new(),
            };
            let updated = {
                let store = store.clone();
                let manifest = manifest.clone();
                tokio::task::spawn_blocking(move || store.reserve_tree_upload(&manifest)).await??
            };
            drop(reserved);
            let raw_missing = updated.missing();
            let acquired = self.acquire_missing_inputs(ticket, raw_missing, store, delivery, (deadline, check), on_tree).await?;
            if log::log_enabled!(target: "native_cas_replay", log::Level::Trace) {
                log::trace!(target: "native_cas_replay", "{}", serde_json::json!({
                    "kind": "tree_transfer", "tree": id, "raw_missing_blobs": raw_missing.len(),
                    "raw_missing_bytes": raw_missing.iter().map(|blob| u128::from(blob.size)).sum::<u128>(),
                }));
            }
            let tree = store.publish_tree_pinned_async(std::sync::Arc::unwrap_or_clone(manifest), Vec::new(), (acquired, packages, updated)).await?;
            renewals.finish_async().await?;
            Ok(tree)
        }.await
    }

    /// Optional worker-to-worker seed delivery. Unlike required inputs,
    /// there is no client backfill: missing remote data simply means cold rustc.
    #[cfg(all(target_os = "linux", feature = "native-store"))]
    async fn fetch_incremental_seed(
        &self,
        action: Ticket,
        store: &crate::build_runtime::NativeStore,
        delivery: worker::WorkerDelivery<'_>,
        (deadline, action_check): (Instant, &LeaseCheck<'_>),
    ) -> Result<Option<crate::build_runtime::TreeLease>> {
        let remaining = deadline.saturating_duration_since(Instant::now());
        let Some(read): Option<TreeRead> = self
            .control_with_timeout_async("incremental_open", &action, remaining.min(self.timeout))
            .await?
        else {
            return Ok(None);
        };
        let ticket = read.ticket;
        let _guard = TreeReadGuard {
            client: self.clone(),
            ticket,
        };
        async {
            let renewals =
                renewal::Renewal::start(self.clone(), ticket, delivery.renewal_interval)?;
            let check = &|| {
                action_check()?;
                renewals.check()
            };
            check()?;
            let manifest = read.manifest;
            let reserved = {
                let store = store.clone();
                let manifest = manifest.clone();
                tokio::task::spawn_blocking(move || store.reserve_tree_upload(&manifest)).await??
            };
            // Even a perfectly reusable seed cannot save more than a cold
            // compile. Compare missing bytes, not its logical full size.
            let cost = delivery.transport.estimate();
            let missing = reserved.missing();
            let bytes: u128 = missing.iter().map(|blob| u128::from(blob.size)).sum();
            let batches = (missing.len() as u128).div_ceil(u128::from(cost.raw_parallelism));
            let nanos = bytes.saturating_mul(1_000_000_000)
                / u128::from(cost.download_bytes_per_second)
                + batches.saturating_mul(u128::from(cost.raw_request_nanoseconds));
            if nanos
                >= deadline
                    .saturating_duration_since(Instant::now())
                    .as_nanos()
            {
                return Ok(None);
            }
            let mut staged = Vec::new();
            let mut pins = Vec::new();
            for batch in reserved
                .missing()
                .chunks(crate::build_runtime::wire::MAX_SOURCE_BATCH)
            {
                check()?;
                let plans = self
                    .source_plans_until("blob_sources", ticket, batch, Some(deadline))
                    .await;
                let blobs = map_bounded(
                    batch.iter().copied(),
                    delivery.transport.parallelism(),
                    |blob| {
                        let plan = plans.get(&blob.id);
                        async move {
                            self.fetch_peer_input(blob, plan, store, delivery, (deadline, check))
                                .await?
                                .context("incremental seed content unavailable")
                        }
                    },
                )
                .await?;
                for input in blobs {
                    let (stage, pin) = input.into_parts();
                    staged.extend(stage);
                    pins.extend(pin);
                }
            }
            check()?;
            let tree = store
                .publish_tree_pinned_async(
                    std::sync::Arc::unwrap_or_clone(manifest),
                    staged,
                    (reserved, pins),
                )
                .await?;
            // The verified local tree is independent of the remote lease now.
            if let Err(error) = renewals.finish_async().await {
                log::debug!("incremental source renewal ended after import: {error:#}");
            }
            Ok(Some(tree))
        }
        .await
    }

    #[cfg(all(target_os = "linux", feature = "native-store"))]
    async fn acquire_missing_inputs(
        &self,
        ticket: Ticket,
        missing: &[BlobRef],
        store: &crate::build_runtime::NativeStore,
        delivery: worker::WorkerDelivery<'_>,
        staging: (Instant, &LeaseCheck<'_>),
        on_tree: &mut (dyn FnMut(&crate::build_runtime::TreeLease) + Send),
    ) -> Result<Vec<std::sync::Arc<crate::build_runtime::TreeLease>>> {
        let mut missing = missing.to_vec();
        missing.sort_unstable_by_key(|blob| std::cmp::Reverse(blob.size));
        let mut acquired = Vec::new();
        let lookahead = delivery
            .transport
            .parallelism()
            .get()
            .saturating_mul(8)
            .min(256);
        for chunk in missing.chunks(lookahead) {
            let local = delivery.owner_leases.available_projections(chunk)?;
            let remote = chunk
                .iter()
                .copied()
                .filter(|blob| !local.contains(&blob.id))
                .collect::<Vec<_>>();
            let plans = self
                .source_plans_until("blob_sources", ticket, &remote, Some(staging.0))
                .await;
            let prefetch = self.plan_prefetch(&plans, &remote);
            if !prefetch.is_empty() {
                self.prefetch_inputs(ticket, prefetch, staging).await?;
            }
            let leases = map_bounded(
                chunk.iter().copied(),
                std::num::NonZeroUsize::new(chunk.len()).context("empty raw input batch")?,
                |blob| {
                    self.fetch_input_blob(
                        ticket,
                        blob,
                        (plans.get(&blob.id), local.contains(&blob.id)),
                        store,
                        delivery,
                        staging,
                    )
                },
            )
            .await?;
            for lease in &leases {
                on_tree(lease);
            }
            acquired.extend(leases);
        }
        Ok(acquired)
    }

    #[cfg(all(target_os = "linux", feature = "native-store"))]
    async fn acquire_local_input(
        blob: BlobRef,
        store: &crate::build_runtime::NativeStore,
        delivery: worker::WorkerDelivery<'_>,
        check: &LeaseCheck<'_>,
    ) -> Result<Option<AcquiredInput>> {
        let permit = delivery.transport.raw_slot(check).await?;
        let store = store.clone();
        let owners = std::sync::Arc::clone(delivery.owner_leases);
        let staged = tokio::task::spawn_blocking(move || {
            // Cancellation must not release the transfer budget while the
            // blocking decoder is still consuming the retained original.
            let _permit = permit;
            AcquiredInput::local(&store, &owners, blob)
        })
        .await??;
        check()?;
        Ok(staged)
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
        (plan, local): (Option<&crate::build_runtime::wire::BlobSourcePlan>, bool),
        store: &crate::build_runtime::NativeStore,
        delivery: worker::WorkerDelivery<'_>,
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
            let rediscovered;
            let plan = if local {
                if let Some(input) = Self::acquire_local_input(blob, store, delivery, check).await?
                {
                    return input.publish(store, manifest, reservation).await;
                }
                // The original owner lease may have closed between planning
                // and staging. Rediscover ordinary exact sources before
                // requesting any origin backfill.
                rediscovered = self
                    .source_plans_until("blob_sources", ticket, &[blob], Some(deadline))
                    .await;
                rediscovered.get(&blob.id)
            } else {
                plan
            };
            if let Some(input) =
                Box::pin(self.fetch_peer_input(blob, plan, store, delivery, staging)).await?
            {
                return input.publish(store, manifest, reservation).await;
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
                    .source_plans_until("blob_sources", ticket, &[blob], Some(deadline))
                    .await;
                if let Some(input) = Box::pin(self.fetch_peer_input(
                    blob,
                    plans.get(&blob.id),
                    store,
                    delivery,
                    staging,
                ))
                .await?
                {
                    return input.publish(store, manifest, reservation).await;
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
        delivery: worker::WorkerDelivery<'_>,
        (deadline, check): (Instant, &LeaseCheck<'_>),
    ) -> Result<Option<AcquiredInput>> {
        let Some(plan) = plan.filter(|plan| !plan.sources.is_empty()) else {
            return Ok(None);
        };
        // A retained projection may appear after initial local planning, and
        // incremental seeds can also name this worker as their exact producer.
        if plan
            .sources
            .iter()
            .any(|source| self.is_own_worker(source.peer))
            && let Some(input) = Self::acquire_local_input(blob, store, delivery, check).await?
        {
            return Ok(Some(input));
        }
        let transport = delivery.transport;
        let slot = transport.raw_slot(check).await?;
        let result = self
            .fetch_peer_staged(blob, plan, store, transport, deadline)
            .await;
        drop(slot);
        Ok(result.map(AcquiredInput::staged))
    }

    #[cfg(all(target_os = "linux", feature = "native-store"))]
    async fn fetch_peer_staged(
        &self,
        blob: BlobRef,
        plan: &crate::build_runtime::wire::BlobSourcePlan,
        store: &crate::build_runtime::NativeStore,
        transport: &worker::PackageTransportTracker,
        deadline: Instant,
    ) -> Option<crate::build_runtime::StagedBlob> {
        let started = Instant::now();
        let direct = Box::pin(self.try_peer_blob_async(
            plan,
            deadline,
            None,
            |mut reader, encoding| async move {
                ingress::stage_blob(store.clone(), blob, encoding, &mut reader, None).await
            },
        ))
        .await;
        if direct.is_some() {
            transport.observe_raw(blob.size, started.elapsed());
        }
        direct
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

    /// Publish a verified immutable early output for an assigned action.
    /// # Errors
    /// Invalid publication authority or unavailable immutable content.
    pub async fn publish_early_artifact(
        &self,
        ticket: Ticket,
        receipt: crate::build_runtime::wire::EarlyArtifactReceipt,
    ) -> Result<bool> {
        self.control_with_timeout_async("early_artifact", &(ticket, receipt), self.timeout)
            .await
    }

    /// Retain the requested output in the build group before returning its receipt.
    /// # Errors
    /// Invalid action, build lease or transport failure.
    pub async fn retain_early_artifact(
        &self,
        group: Ticket,
        action: Ticket,
        name: &str,
        timeout: Duration,
    ) -> Result<Option<crate::build_runtime::wire::EarlyArtifactReceipt>> {
        let names = std::collections::BTreeSet::from([name.to_owned()]);
        let deadline = transport::RequestDeadline::new(self.action_timeout(timeout)?)?;
        self.control_until("retain_early", &(group, action, names), deadline)
            .await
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
        // A retained result is idempotent for this exact group, action and
        // result; the action lease remains live until delivery completes.
        // Retry transient scheduler or worker transport loss, never a
        // definitive invalid/expired/unauthorized declaration.
        self.replay_control(
            "retain_add",
            &RetainRequest {
                group,
                action,
                result,
            },
        )
    }

    /// Pin an exact verified package under a build lease.
    /// # Errors
    /// Invalid metadata or retention group.
    pub fn retain_package(
        &self,
        group: Ticket,
        package: &crate::build_runtime::RetainedPackage,
    ) -> Result<bool> {
        self.control("retain_package", &(group, package))
    }

    /// Derive link-facing identities from already retained exact originals.
    ///
    /// # Errors
    /// Invalid batch, expired lease or invalid owner reply.
    pub fn project_retained_archives(
        &self,
        group: Ticket,
        originals: &[BlobRef],
    ) -> Result<Vec<crate::build_runtime::OwnerProjection>> {
        ensure!(
            !originals.is_empty()
                && originals.len() <= crate::build_runtime::wire::MAX_SOURCE_BATCH,
            "invalid archive projection batch"
        );
        let outcomes: Vec<_> = self.replay_control("retain_projection", &(group, originals))?;
        ensure!(
            outcomes.len() == originals.len(),
            "invalid archive projection response count"
        );
        Ok(outcomes)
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
        self.check_action()?;
        let renewals = renewal::Renewal::start(self.clone(), ticket, interval)?;

        let result = operation(&|| {
            self.check_action()?;
            renewals.check()
        });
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
        self.cleanup_control(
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
        self.cleanup_control(
            "close",
            &CloseRequest {
                ticket,
                delivery: Some(delivery),
            },
        )
    }

    #[cfg(all(target_os = "linux", feature = "native-store"))]
    fn download_owner(&self, operation: &str, ticket: Ticket, blob: BlobRef) -> Result<File> {
        let file = crate::http_client::io_runtime()?.block_on(self.download_owner_file(
            operation,
            ticket,
            blob,
            None,
            Instant::now() + self.timeout,
            None,
        ))?;
        let mut file = std::sync::Arc::try_unwrap(file)
            .map_err(|_| anyhow::anyhow!("owner descriptor remained shared after delivery"))?;
        file.rewind()?;
        Ok(file)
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
}

#[cfg(all(target_os = "linux", feature = "native-store"))]
fn reset_file(mut file: &File) -> Result<()> {
    file.set_len(0)?;
    file.rewind()?;
    Ok(())
}

fn interrupted_http(error: &wreq::Error) -> bool {
    // Wreq's body stream reports truncated HTTP responses as decode errors.
    // Complete invalid bincode messages are decoded separately and are fatal.
    error.is_timeout()
        || error.is_connect()
        || error.is_body()
        || error.is_request()
        || error.is_decode()
}

/// A scheduler has definitively rejected a lease. An interrupted or timed-out
/// request is not evidence that the lease was released.
#[must_use = "revoked leases must not be retried as transport errors"]
pub fn lease_revoked(error: &anyhow::Error) -> bool {
    use crate::build_runtime::NativeLeaseRejected;
    error.downcast_ref::<NativeLeaseRejected>() == Some(&NativeLeaseRejected::Expired)
        || error
            .downcast_ref::<wreq::Error>()
            .and_then(wreq::Error::status)
            == Some(http::StatusCode::GONE)
}

fn retryable_transport_error(error: &anyhow::Error) -> bool {
    if let Some(error) = error.downcast_ref::<wreq::Error>() {
        return interrupted_http(error)
            || error.status().is_some_and(|status| {
                status.is_server_error()
                    || matches!(
                        status,
                        http::StatusCode::TOO_MANY_REQUESTS | http::StatusCode::REQUEST_TIMEOUT
                    )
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
    staging: (Instant, &LeaseCheck<'_>),
    request_timeout: Duration,
    send: F,
) -> Result<()>
where
    F: FnMut(Duration) -> Fut,
    Fut: std::future::Future<Output = Result<()>>,
{
    retry_staging_control(staging, request_timeout, send)
        .await
        .map(|_| ())
}

/// Idempotent staging declarations may be replayed, but every attempt and
/// backoff shares the caller's staging deadline. True means no retry was needed.
#[cfg(all(target_os = "linux", feature = "native-store"))]
async fn retry_staging_control<F, Fut>(
    (deadline, check): (Instant, &LeaseCheck<'_>),
    request_timeout: Duration,
    mut send: F,
) -> Result<bool>
where
    F: FnMut(Duration) -> Fut,
    Fut: std::future::Future<Output = Result<()>>,
{
    let mut warm = true;
    let mut delay = Duration::from_millis(10);
    loop {
        check()?;
        let remaining = deadline.saturating_duration_since(Instant::now());
        ensure!(
            !remaining.is_zero(),
            "native staging control deadline exceeded"
        );
        let attempt_timeout = request_timeout.min(remaining);
        let attempt = tokio::time::timeout(attempt_timeout, send(attempt_timeout))
            .await
            .unwrap_or_else(|_| {
                Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "native staging control request timed out",
                )
                .into())
            });
        match attempt {
            Ok(()) => return Ok(warm),
            Err(error) if retryable_transport_error(&error) => {
                warm = false;
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    return Err(error).context("native staging control deadline exceeded");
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
async fn staging_control_bounds_stalled_attempts_and_reports_recovery() -> Result<()> {
    let deadline = Instant::now() + Duration::from_secs(2);
    let mut attempts = 0;
    let warm = retry_staging_control((deadline, &|| Ok(())), Duration::from_millis(20), |_| {
        attempts += 1;
        let first = attempts == 1;
        async move {
            if first {
                std::future::pending().await
            } else {
                Ok(())
            }
        }
    })
    .await?;
    assert!(!warm);
    assert_eq!(attempts, 2);
    let warm = retry_staging_control((deadline, &|| Ok(())), Duration::from_millis(20), |_| {
        std::future::ready(Ok(()))
    })
    .await?;
    assert!(warm);

    // A long per-RPC configuration cannot extend a short staging deadline.
    let deadline = Instant::now() + Duration::from_millis(30);
    let result = tokio::time::timeout(
        Duration::from_secs(2),
        retry_staging_control((deadline, &|| Ok(())), Duration::from_secs(60), |_| {
            std::future::pending()
        }),
    )
    .await?;
    assert!(
        result
            .unwrap_err()
            .to_string()
            .contains("deadline exceeded")
    );
    Ok(())
}

#[cfg(all(test, target_os = "linux", feature = "native-store"))]
#[tokio::test]
async fn worker_phase_interrupts_stalled_work_on_lease_cancellation() -> Result<()> {
    use std::sync::atomic::{AtomicBool, Ordering};
    let cancelled = AtomicBool::new(false);
    let check = || {
        ensure!(!cancelled.load(Ordering::Acquire), "worker lease cancelled");
        Ok(())
    };
    for phase in ["input staging", "result publication"] {
        cancelled.store(false, Ordering::Release);
        let work = wait_for_worker_phase::<()>(
            (Instant::now() + Duration::from_secs(30), &check),
            phase,
            Box::pin(std::future::pending()),
        );
        let cancel = async {
            tokio::task::yield_now().await;
            cancelled.store(true, Ordering::Release);
        };
        let (result, ()) =
            tokio::time::timeout(Duration::from_secs(2), async { tokio::join!(work, cancel) })
                .await?;
        assert_eq!(result.unwrap_err().to_string(), "worker lease cancelled");
    }
    let result = wait_for_worker_phase::<()>(
        (Instant::now() + Duration::from_millis(20), &|| Ok(())),
        "result publication",
        Box::pin(std::future::pending()),
    )
    .await;
    assert!(
        result
            .unwrap_err()
            .to_string()
            .contains("result publication deadline exceeded")
    );
    Ok(())
}

#[cfg(all(test, target_os = "linux", feature = "native-store"))]
#[tokio::test]
async fn late_resident_input_survives_eviction_without_staging_a_duplicate() -> Result<()> {
    use crate::build_runtime::{Eviction, NativeStore, OwnerLeases};
    let root = tempfile::tempdir()?;
    let store = NativeStore::open(root.path())?;
    let bytes = b"published while input sources are being resolved";
    let blob = BlobRef {
        id: ContentId::of(bytes),
        size: bytes.len() as u64,
    };
    let manifest = NativeStore::blob_retention_manifest(blob)?;
    let reservation = store.reserve_tree_upload(&manifest)?;
    assert_eq!(reservation.missing(), &[blob]);
    let id = store.publish_tree(&manifest, vec![store.stage_expected(blob, &bytes[..])?])?;
    let owners = OwnerLeases::new(store.clone(), Duration::from_secs(30), 64 * 1024)?;
    let input = AcquiredInput::local(&store, &owners, blob)?.context("missing local content")?;
    assert!(
        std::fs::read_dir(store.root().join("staging"))?
            .next()
            .is_none(),
        "resident input created a second physical staging file"
    );
    assert!(matches!(store.evict_tree(id)?, Eviction::Removed { .. }));
    assert_eq!(store.collect_garbage(8)?.blobs, 0);
    let lease = input.publish(&store, manifest, reservation).await?;
    let mut actual = Vec::new();
    lease.open_blob(blob.id)?.read_to_end(&mut actual)?;
    assert_eq!(actual, bytes);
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
    Ok(codec().with_limit(bytes.len() as u64).deserialize(&bytes)?)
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
    CompletedWorker, PackageTransportTracker, PreparedWorker, WorkerDelivery, WorkerInputProgress,
    WorkerPreparation,
};

#[cfg(all(target_os = "linux", feature = "dist-client"))]
mod client;
#[cfg(all(target_os = "linux", feature = "dist-client"))]
pub use crate::compiler::CoverageDelivery;
#[cfg(all(target_os = "linux", feature = "dist-client"))]
pub use crate::protocol::NativeBuildSource;
#[cfg(all(target_os = "linux", feature = "dist-client"))]
pub(crate) use client::OriginLinkResolver;
#[cfg(all(target_os = "linux", feature = "dist-client"))]
pub use client::{NativeBuildPolicy, NativeBuildResult};
#[cfg(all(target_os = "linux", feature = "dist-client"))]
mod test_execution;
#[cfg(all(target_os = "linux", feature = "dist-client"))]
pub use test_execution::coverage::{AggregateProfiles, CollectedProfile, CoverageTools};
#[cfg(all(target_os = "linux", feature = "dist-client"))]
pub use test_execution::impact::prepare_source_delta;
#[cfg(all(target_os = "linux", feature = "dist-client"))]
pub(crate) use test_execution::nextest::run_if_requested as run_nextest_observation;
#[cfg(all(target_os = "linux", feature = "dist-client"))]
pub use test_execution::nextest::{NextestRun, observe_nextest};
#[cfg(all(target_os = "linux", feature = "dist-client"))]
pub use test_execution::{NativeTestAction, NativeTestResult};

#[cfg(all(target_os = "linux", feature = "dist-client"))]
pub(crate) mod broker;

#[cfg(all(target_os = "linux", feature = "dist-client"))]
pub(crate) mod result_session;

#[cfg(all(target_os = "linux", feature = "dist-client"))]
pub mod intermediate;
