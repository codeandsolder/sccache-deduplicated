//! Client and worker adapters for the scheduler's native cache protocol.

use std::{
    collections::BTreeMap,
    fs::File,
    io::{self, Read, Seek, Write},
    time::{Duration, Instant},
};

use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize, de::DeserializeOwned};

use crate::build_runtime::{
    ActionMode, BlobEncoding, BlobRef, ContentId, ExecutionSpec, ResultManifest, TreeId,
    TreeManifest, copy_verified,
    wire::{
        ActionLifecycle, InputDemand, InputPoll, InputWatch, NativeAdmission, NativeStatus,
        ReservationControl, RoutedTreeOffer, ScheduleReply, Ticket, TreeDeliveryTarget, TreeRead,
    },
};
use crate::dist::JobId;

#[cfg(all(target_os = "linux", feature = "native-store"))]
mod acquire_trace;
#[cfg(all(target_os = "linux", feature = "native-store"))]
use acquire_trace::{AcquireTrace, Part, Progress, RawCounts};
pub(crate) mod action;
pub(in crate::dist) mod admission;
mod batch;
pub(crate) mod failure;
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
#[cfg(all(target_os = "linux", feature = "native-store"))]
mod result_target;
#[cfg(all(target_os = "linux", feature = "native-store"))]
pub use peer_delivery::RetainedFile;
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
#[cfg(feature = "dist-server")]
pub(crate) use package::{PackageUpstreamUnavailable, validate_rust_manifest_path};
#[cfg(any(
    feature = "dist-server",
    all(target_os = "linux", feature = "native-store")
))]
pub use package::{PackageUpstreams, ResolvedPackageOrigin};

// The reliable reservation owns lost open replies. Once claimed, this guard
// owns every failure or cancellation of the large HTTP manifest exchange.
struct TreeOfferGuard {
    client: NativeCacheClient,
    ticket: Ticket,
    armed: bool,
}

impl TreeOfferGuard {
    async fn cancel(&mut self) -> Result<()> {
        cancel_tree_offer(&self.client, self.ticket).await?;
        self.armed = false;
        Ok(())
    }
}

async fn cancel_tree_offer(client: &NativeCacheClient, ticket: Ticket) -> Result<()> {
    let client = client.unscoped();
    let timeout = client
        .timeout
        .min(sccache_timing::timeouts().native_cleanup());
    let reply = retry_busy(timeout, || {
        client.reservation_control(ReservationControl::CancelTreeOffer(ticket), timeout)
    })
    .await?;
    ensure!(
        reply.is_none(),
        "tree offer cancellation returned a reservation"
    );
    Ok(())
}

impl Drop for TreeOfferGuard {
    fn drop(&mut self) {
        if self.armed
            && let Ok(runtime) = crate::http_client::io_runtime()
        {
            let client = self.client.clone();
            let ticket = self.ticket;
            runtime.spawn(async move {
                if let Err(error) = cancel_tree_offer(&client, ticket).await {
                    debug!("explicit tree reservation cleanup failed: {error:#}");
                }
            });
        }
    }
}

struct TreeReadGuard {
    client: NativeCacheClient,
    ticket: Ticket,
    armed: bool,
}

impl TreeReadGuard {
    const fn ticket(&self) -> Ticket {
        self.ticket
    }

    fn transfer(mut self) {
        self.armed = false;
    }
}

impl Drop for TreeReadGuard {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        let ticket = self.ticket;
        let client = self.client.clone();
        if let Ok(runtime) = crate::http_client::io_runtime() {
            runtime.spawn(async move {
                if let Err(error) = client
                    .cleanup_lifecycle_async(ActionLifecycle::CloseTreeDelivery(ticket))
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
use crate::build_runtime::BlobAcquisition;

#[cfg(all(target_os = "linux", feature = "native-store"))]
fn acquire_local_content(
    store: &crate::build_runtime::NativeStore,
    owners: &crate::build_runtime::OwnerLeases,
    blob: BlobRef,
) -> Result<Option<BlobAcquisition>> {
    // A producer can publish after the caller's missing-input snapshot.
    // Pin the actual indexed content rather than reading or staging it again.
    use crate::build_runtime::BlobDestinationError;
    let pins = store
        .reserve_blobs(&BTreeMap::from([(blob.id, blob.size)]))
        .context(BlobDestinationError)?;
    if pins.missing().is_empty() {
        return Ok(Some(BlobAcquisition::Resident(vec![pins])));
    }
    drop(pins);
    let result = owners.open_projected(blob).and_then(|reader| {
        reader
            .map(|reader| {
                store
                    .seal_expected_physical(blob, BlobEncoding::Raw, reader)
                    .map(BlobAcquisition::staged)
            })
            .transpose()
    });
    match result {
        Err(error) if !error.is::<BlobDestinationError>() => {
            debug!("local projected CAS source rejected: {error:#}");
            Ok(None)
        }
        result => result,
    }
}

#[cfg(all(target_os = "linux", feature = "native-store"))]
async fn wait_for_worker_phase<T>(
    (deadline, check): (Instant, &LeaseCheck<'_>),
    phase: &str,
    interrupted: impl std::future::Future<Output = anyhow::Error> + Send,
    work: std::pin::Pin<Box<dyn std::future::Future<Output = Result<T>> + Send + '_>>,
) -> Result<T> {
    check()?;
    ensure!(
        Instant::now() < deadline,
        "native {phase} deadline exceeded"
    );
    tokio::select! {
        biased;
        error = interrupted => Err(error),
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
    retry_native(timeout, attempt, retryable_busy_error).await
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
    retry_native(remaining, attempt, retryable_transport_error).await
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
enum ActionRole {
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
    role: ActionRole,
    metadata_limit: u64,
    timeout: Duration,
    action: Option<action::ActionControl>,
    #[cfg(all(target_os = "linux", feature = "native-store"))]
    retained_reads: std::sync::Arc<peer_delivery::RetainedReads>,
    #[cfg(all(target_os = "linux", feature = "dist-client"))]
    recovery: Option<std::sync::Arc<recovery::Recovery>>,
    #[cfg(all(target_os = "linux", feature = "dist-client"))]
    recovery_generation: Option<u64>,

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
        transport: crate::dist::cluster::PeerTransport,
        timeout: Duration,
        metadata_limit: u64,
    ) -> Result<Self> {
        let (peer, routes) = transport.into_parts();
        let address = sccache_cluster_identity::endpoint(base)?;
        ensure!(
            metadata_limit > 0 && metadata_limit < u64::MAX && !timeout.is_zero(),
            "invalid native client bounds"
        );
        Ok(Self {
            routes,
            #[cfg(all(target_os = "linux", feature = "native-store"))]
            identity: peer.current()?.id()?,
            peer,
            address,
            candidates: std::sync::Arc::default(),
            role: ActionRole::Client,
            metadata_limit,
            timeout,
            action: None,
            #[cfg(all(target_os = "linux", feature = "native-store"))]
            retained_reads: std::sync::Arc::default(),
            #[cfg(all(target_os = "linux", feature = "dist-client"))]
            recovery: None,
            #[cfg(all(target_os = "linux", feature = "dist-client"))]
            recovery_generation: None,

            #[cfg(all(target_os = "linux", feature = "dist-server", feature = "dist-client"))]
            local_content: None,
        })
    }

    #[cfg(all(target_os = "linux", feature = "dist-server", feature = "dist-client"))]
    pub(crate) fn with_local_content(mut self, content: LocalContent) -> Result<Self> {
        ensure!(
            content.peer() == self.identity,
            "local CAS service belongs to a different node"
        );
        self.local_content = Some(content);
        Ok(self)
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
        if !matches!(self.role, ActionRole::Client) {
            return Err(local_worker_denied(
                "local observation requires action origin role",
            ));
        }
        if credentials.renewal_due(Duration::ZERO) {
            return Err(local_worker_denied("local origin credential expired"));
        }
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
        #[cfg(all(target_os = "linux", feature = "dist-client"))]
        {
            self.recovery_generation = self.recovery.as_ref().map(|state| state.generation());
        }
        self
    }

    #[cfg(all(target_os = "linux", feature = "dist-client"))]
    fn for_recovery_generation(mut self) -> Self {
        self.recovery_generation = self.recovery.as_ref().map(|state| state.generation());
        self
    }

    /// Publish authoritative ownership loss before the supervisor sees a
    /// failing compiler or retained-artifact operation. Transport failures
    /// and authorization rejections never advance this generation.
    #[cfg(all(target_os = "linux", feature = "dist-client"))]
    fn recover_error(&self, error: anyhow::Error) -> anyhow::Error {
        if lease_revoked(&error)
            && let (Some(recovery), Some(generation)) = (&self.recovery, self.recovery_generation)
            && let Err(recovery_error) = recovery.lost(generation)
        {
            return error.context(format!(
                "could not publish build recovery: {recovery_error:#}"
            ));
        }
        error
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

    async fn lifecycle_until(&self, operation: ActionLifecycle, timeout: Duration) -> Result<()> {
        let timeout = self.action_timeout(timeout.min(self.timeout))?;
        self.action_wait(retry_busy(timeout, || {
            self.lifecycle_control(operation, timeout)
        }))
        .await
    }

    fn lifecycle(&self, operation: ActionLifecycle) -> Result<()> {
        crate::http_client::io_runtime()?.block_on(self.lifecycle_until(operation, self.timeout))
    }

    fn cleanup_lifecycle(&self, operation: ActionLifecycle) -> Result<()> {
        let timeout = if self.action.is_some() {
            self.timeout
                .min(sccache_timing::timeouts().native_cleanup())
        } else {
            self.timeout
        };
        crate::http_client::io_runtime()?
            .block_on(self.unscoped().lifecycle_until(operation, timeout))
    }

    async fn cleanup_lifecycle_async(&self, operation: ActionLifecycle) -> Result<()> {
        self.unscoped()
            .lifecycle_until(
                operation,
                self.timeout
                    .min(sccache_timing::timeouts().native_cleanup()),
            )
            .await
    }

    /// Reuse a configured HTTP client for one authenticated worker job.
    #[must_use = "the returned client is scoped to this worker job"]
    pub const fn for_worker(mut self, job: JobId) -> Self {
        self.role = ActionRole::Worker(job);
        self
    }

    /// Refresh the shared member credential without discarding its route measurements.
    pub fn refresh_credentials(&self) {
        if let Err(error) = crate::dist::cluster::refresh_blocking(&self.peer) {
            warn!("Native client certificate renewal will be retried: {error:#}");
        }
    }

    /// Observe the authenticated scheduler process and compute registration.
    /// A known snapshot becomes a cancellable mesh subscription.
    /// # Errors
    /// The authenticated scheduler transport or response failed.
    #[cfg(feature = "dist-client")]
    pub async fn scheduler_incarnation(
        &self,
        known: Option<super::SchedulerIncarnation>,
    ) -> Result<super::SchedulerIncarnation> {
        use super::http::paths;
        use sccache_cluster_identity::{
            Role,
            mesh::{decode, encode},
        };
        if let Some(known) = known {
            let hints = sccache_peer_identity::RouteSet::new(
                self.peer.scheduler_address(),
                self.cache_routes().iter(),
            );
            let link = self
                .routes
                .mesh_link(self.peer.scheduler_id(), Role::Scheduler, &hints)
                .await?;
            return decode(
                &link
                    .call(paths::MESH_WATCH_INCARNATION, encode(&known)?)
                    .await?,
            );
        }
        // A read-only observation may establish a new session after a remote
        // incarnation change, but never extend its original time budget.
        let deadline = transport::RequestDeadline::new(
            sccache_timing::timeouts().cluster_heartbeat_request(),
        )?;
        let client = self.unscoped();
        let first = client
            .reliable_scheduler_control(paths::MESH_OBSERVE_INCARNATION, &(), deadline.remaining()?)
            .await;
        match first {
            Err(error) if error.is::<sccache_cluster_identity::mesh::ReliableSessionLost>() => {
                client
                    .reliable_scheduler_control(
                        paths::MESH_OBSERVE_INCARNATION,
                        &(),
                        deadline.remaining()?,
                    )
                    .await
            }
            result => result,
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
        let mut reservation = admission::Reservation::open(self, self.timeout)?;
        let reply = reservation.admit(trace, spec, &mode.into(), declared)?;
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

    #[cfg(all(test, feature = "dist-server"))]
    pub(super) fn poll_input(&self, ticket: Ticket) -> Result<InputPoll> {
        self.control("poll_input", &InputWatch::new(ticket))
    }

    #[cfg(all(target_os = "linux", feature = "dist-client"))]
    async fn watch_input(
        &self,
        request: InputWatch,
        deadline: transport::RequestDeadline,
    ) -> Result<InputPoll> {
        let result: std::result::Result<_, crate::build_runtime::wire::LeaseRenewalFailure> = self
            .mesh_watch(
                self.peer.scheduler_id(),
                sccache_cluster_identity::Role::Scheduler,
                &self.cache_routes(),
                crate::build_runtime::wire::MESH_WAIT_INPUT,
                &request,
                deadline,
            )
            .await?;
        result.map_err(Into::into)
    }

    #[cfg(all(
        test,
        feature = "dist-server",
        feature = "dist-client",
        target_os = "linux"
    ))]
    pub(super) fn wait_input_for_test(&self, ticket: Ticket) -> Result<InputPoll> {
        let deadline = transport::RequestDeadline::new(self.timeout)?;
        crate::http_client::io_runtime()?
            .block_on(self.watch_input(InputWatch::new(ticket), deadline))
    }

    #[cfg(all(test, feature = "dist-server"))]
    pub(super) fn inputs_staged(&self, ticket: Ticket) -> Result<()> {
        self.lifecycle(ActionLifecycle::InputsStaged(ticket))
    }

    fn input_unavailable(&self, ticket: Ticket, demand: InputDemand) -> Result<()> {
        self.lifecycle(ActionLifecycle::InputUnavailable { ticket, demand })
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
    pub fn verify_execution(&self, ticket: Ticket, spec: &ExecutionSpec) -> Result<()> {
        crate::http_client::io_runtime()?.block_on(self.await_delegation(
            ticket,
            spec,
            self.timeout,
        ))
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
            #[cfg(all(target_os = "linux", feature = "dist-server", feature = "dist-client"))]
            local_cas: self.local_content.as_ref().map(LocalContent::rates),
            #[cfg(not(all(
                target_os = "linux",
                feature = "dist-server",
                feature = "dist-client"
            )))]
            local_cas: None,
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
        let timeout = self.action_timeout(self.timeout)?;
        crate::http_client::io_runtime()?.block_on(async {
            let deadline = Instant::now() + timeout;
            retry_busy(timeout, || async {
                let remaining = deadline.saturating_duration_since(Instant::now());
                let ticket = self
                    .reservation_control(ReservationControl::OpenTreeOffer, remaining)
                    .await?
                    .context("tree offer open returned no reservation")?;
                let mut guard = TreeOfferGuard {
                    client: self.clone(),
                    ticket,
                    armed: true,
                };
                let result = async {
                    let offer: RoutedTreeOffer = self
                        .control_with_timeout_async(
                            "tree_offer",
                            &(ticket, manifest),
                            deadline.saturating_duration_since(Instant::now()),
                        )
                        .await?;
                    ensure!(offer.ticket == ticket, "native tree offer ticket mismatch");
                    Ok(offer)
                }
                .await;
                if result.is_ok() {
                    guard.armed = false;
                } else if let Err(error) = guard.cancel().await {
                    debug!("explicit tree reservation cleanup failed: {error:#}");
                }
                result
            })
            .await
        })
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
        self.renew_lease(crate::build_runtime::wire::LeaseRenewalRequest::Tree { ticket })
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
        crate::http_client::io_runtime()?.block_on(async {
            let deadline = Instant::now() + self.timeout;
            let guard = self
                .reserve_tree_read(
                    action,
                    TreeDeliveryTarget::Required(tree),
                    (deadline, &|| Ok(())),
                )
                .await?;
            let read = self
                .read_reserved_tree("tree_open", guard.ticket(), (deadline, &|| Ok(())))
                .await?;
            guard.transfer();
            Ok(read)
        })
    }

    async fn reserve_tree_read(
        &self,
        action: Ticket,
        target: TreeDeliveryTarget,
        (deadline, check): (Instant, &LeaseCheck<'_>),
    ) -> Result<TreeReadGuard> {
        use crate::build_runtime::wire::ReservationControl;
        check()?;
        let ActionRole::Worker(job) = self.role else {
            anyhow::bail!("tree delivery requires a worker");
        };
        let remaining = deadline.saturating_duration_since(Instant::now());
        ensure!(
            !remaining.is_zero(),
            "native tree staging deadline exceeded"
        );
        let request = ReservationControl::OpenTreeDelivery {
            action,
            job: job.0,
            target,
        };
        // The reliable reservation service owns abandoned replies; an explicit
        // busy refusal is the only reason to start a new logical reservation.
        let attempt = || async {
            check()?;
            self.reservation_control(
                request,
                self.timeout
                    .min(deadline.saturating_duration_since(Instant::now())),
            )
            .await
        };
        let ticket = if matches!(target, TreeDeliveryTarget::Incremental) {
            // Advisory pressure never delays required staging or compilation.
            attempt().await?
        } else {
            retry_busy(remaining, attempt).await?
        }
        .context("tree delivery returned no reservation")?;
        Ok(TreeReadGuard {
            client: self.clone(),
            ticket,
            armed: true,
        })
    }

    async fn read_reserved_tree(
        &self,
        operation: &str,
        ticket: Ticket,
        staging: (Instant, &LeaseCheck<'_>),
    ) -> Result<TreeRead> {
        let read: TreeRead = self.read_tree_metadata(operation, ticket, staging).await?;
        ensure!(
            read.ticket == ticket,
            "tree delivery returned a different reservation"
        );
        Ok(read)
    }

    async fn read_tree_metadata<R: DeserializeOwned + Send>(
        &self,
        operation: &str,
        ticket: Ticket,
        (deadline, check): (Instant, &LeaseCheck<'_>),
    ) -> Result<R> {
        let remaining = deadline.saturating_duration_since(Instant::now());
        ensure!(
            !remaining.is_zero(),
            "native tree staging deadline exceeded"
        );
        // Manifest opens are idempotent on this already-known reservation.
        retry_native(
            remaining,
            || async {
                check()?;
                self.control_with_timeout_async(
                    operation,
                    &ticket,
                    self.timeout
                        .min(deadline.saturating_duration_since(Instant::now())),
                )
                .await
            },
            retryable_transport_error,
        )
        .await
    }

    /// Retire an exact tree delivery independently of its action.
    /// # Errors
    /// Invalid lease ownership or unavailable scheduler.
    pub fn close_tree_delivery(&self, ticket: Ticket) -> Result<()> {
        self.cleanup_lifecycle(ActionLifecycle::CloseTreeDelivery(ticket))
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
        let (id, blobs) = manifest.identity_and_blobs()?;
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
        let result = (|| {
            let renewals =
                renewal::Renewal::start_tree(self.clone(), offer.ticket, renewal_interval)?;
            let upload_result = (|| {
                ensure!(offer.id == id, "native tree offer identity mismatch");
                crate::build_runtime::validate_blob_subset(&blobs, &offer.missing)
                    .context("invalid scheduler tree offer content")?;
                for &blob in &offer.missing {
                    renewals.check()?;
                    upload(&offer, blob)?;
                }
                ensure!(
                    self.commit_tree(offer.ticket)? == id,
                    "native tree commit identity mismatch"
                );
                Ok(offer.ticket)
            })();
            let renewed = renewals.finish();
            upload_result.and_then(|ticket| renewed.map(|()| ticket))
        })();
        if result.is_err()
            && let Err(error) = crate::http_client::io_runtime()
                .and_then(|runtime| runtime.block_on(cancel_tree_offer(self, offer.ticket)))
        {
            debug!("explicit tree cleanup failed: {error:#}");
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
        (on_tree, trace): (&mut Progress<'_>, &mut AcquireTrace),
    ) -> Result<crate::build_runtime::TreeLease> {
        trace.fetch();
        let (deadline, action_check) = staging;
        action_check()?;
        let guard = self
            .reserve_tree_read(action, TreeDeliveryTarget::Required(id), staging)
            .await?;
        let ticket = guard.ticket();
        let read = self
            .read_reserved_tree("tree_open", ticket, staging)
            .await?;
        let renewals = renewal::Renewal::start(self.clone(), ticket, delivery.renewal_interval)?;
        let work = async {
            let check = &|| {
                action_check()?;
                renewals.check()
            };
            check()?;
            let manifest = read.manifest;
            trace.part(Part::Reserve);
            let reserved = {
                let store = store.clone();
                let manifest = std::sync::Arc::clone(&manifest);
                tokio::task::spawn_blocking(move || {
                    let (actual, blobs) = manifest.identity_and_blobs()?;
                    ensure!(actual == id, "native tree download identity mismatch");
                    store.reserve_blobs(&blobs)
                })
                .await??
            };
            trace.part(Part::Packages);
            let packages = match delivery.package_import {
                Some(limits) if !reserved.missing().is_empty() => {
                    self.reconstruct_packages(
                        ticket,
                        reserved.missing(),
                        store,
                        (limits, delivery),
                        (deadline, check),
                        trace,
                    )
                    .await?
                }
                _ => Vec::new(),
            };
            let updated = store.refresh_upload(reserved).await?;
            let raw_missing = updated.missing();
            trace.candidates(raw_missing.len());
            let acquired = self
                .acquire_missing_inputs(
                    ticket,
                    raw_missing,
                    store,
                    delivery,
                    (deadline, check),
                    (on_tree, &mut *trace),
                )
                .await?;
            if log::log_enabled!(target: "native_cas_replay", log::Level::Trace) {
                log::trace!(target: "native_cas_replay", "{}", serde_json::json!({
                    "kind": "tree_transfer", "tree": id, "raw_missing_blobs": raw_missing.len(),
                    "raw_missing_bytes": raw_missing.iter().map(|blob| u128::from(blob.size)).sum::<u128>(),
                }));
            }
            trace.part(Part::Publish);
            let tree = store
                .publish_tree_pinned_async(
                    std::sync::Arc::unwrap_or_clone(manifest),
                    Vec::new(),
                    (acquired, packages, updated),
                )
                .await?;
            Ok::<_, anyhow::Error>(tree)
        };
        let tree = tokio::select! {
            biased;
            error = renewals.interrupted() => return Err(error),
            result = Box::pin(work) => result?,
        };
        trace.part(Part::Finish);
        renewals.finish_async().await?;
        trace.part(Part::Flight);
        Ok(tree)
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
        action_check()?;
        let guard = self
            .reserve_tree_read(
                action,
                TreeDeliveryTarget::Incremental,
                (deadline, action_check),
            )
            .await?;
        let ticket = guard.ticket();
        let Some(read): Option<TreeRead> = self
            .read_tree_metadata("incremental_open", ticket, (deadline, action_check))
            .await?
        else {
            return Ok(None);
        };
        ensure!(
            read.ticket == ticket,
            "incremental delivery returned a different reservation"
        );
        let renewals = renewal::Renewal::start(self.clone(), ticket, delivery.renewal_interval)?;
        let work = async {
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
            if !Self::seed_fits_deadline(reserved.missing(), delivery, deadline) {
                return Ok(None);
            }
            let mut acquired = Vec::new();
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
                            Box::pin(store.acquire_blob(
                                blob,
                                deadline,
                                std::future::pending(),
                                || async {
                                    self.fetch_peer_input(
                                        blob,
                                        plan,
                                        store,
                                        delivery,
                                        (deadline, check),
                                    )
                                    .await?
                                    .context("incremental seed content unavailable")
                                },
                            ))
                            .await
                        }
                    },
                )
                .await?;
                acquired.extend(blobs);
            }
            check()?;
            let tree = store
                .publish_tree_pinned_async(
                    std::sync::Arc::unwrap_or_clone(manifest),
                    Vec::new(),
                    (reserved, acquired),
                )
                .await?;
            Ok::<_, anyhow::Error>(Some(tree))
        };
        let tree = tokio::select! {
            biased;
            error = renewals.interrupted() => return Err(error),
            result = Box::pin(work) => result?,
        };
        // The verified local tree is independent of the remote lease now.
        if let Err(error) = renewals.finish_async().await {
            log::debug!("incremental source renewal ended after import: {error:#}");
        }
        Ok(tree)
    }

    #[cfg(all(target_os = "linux", feature = "native-store"))]
    fn seed_fits_deadline(
        missing: &[BlobRef],
        delivery: worker::WorkerDelivery<'_>,
        deadline: Instant,
    ) -> bool {
        let cost = delivery.transport.estimate();
        let bytes: u128 = missing.iter().map(|blob| u128::from(blob.size)).sum();
        let batches = (missing.len() as u128).div_ceil(u128::from(cost.raw_parallelism));
        let nanos = bytes.saturating_mul(1_000_000_000)
            / u128::from(cost.download_bytes_per_second)
            + batches.saturating_mul(u128::from(cost.raw_request_nanoseconds));
        nanos
            < deadline
                .saturating_duration_since(Instant::now())
                .as_nanos()
    }

    #[cfg(all(target_os = "linux", feature = "native-store"))]
    async fn acquire_missing_inputs(
        &self,
        ticket: Ticket,
        missing: &[BlobRef],
        store: &crate::build_runtime::NativeStore,
        delivery: worker::WorkerDelivery<'_>,
        staging: (Instant, &LeaseCheck<'_>),
        (on_tree, trace): (&mut Progress<'_>, &mut AcquireTrace),
    ) -> Result<Vec<std::sync::Arc<crate::build_runtime::TreeLease>>> {
        trace.part(Part::Plan);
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
            trace.part(Part::Plan);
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
            trace.part(Part::Raw);
            let raw = trace.raw();
            let leases = map_bounded(
                chunk.iter().copied(),
                std::num::NonZeroUsize::new(chunk.len()).context("empty raw input batch")?,
                |blob| {
                    self.fetch_input_blob(
                        ticket,
                        blob,
                        (plans.get(&blob.id), local.contains(&blob.id), raw),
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
    ) -> Result<Option<BlobAcquisition>> {
        let permit = delivery.transport.raw_slot(check).await?;
        let store = store.clone();
        let owners = std::sync::Arc::clone(delivery.owner_leases);
        let staged = tokio::task::spawn_blocking(move || {
            // Cancellation must not release the transfer budget while the
            // blocking decoder is still consuming the retained original.
            let _permit = permit;
            acquire_local_content(&store, &owners, blob)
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
        // The action-owned tree reservation remains unchanged.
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
        (plan, local, raw): (
            Option<&crate::build_runtime::wire::BlobSourcePlan>,
            bool,
            Option<&RawCounts>,
        ),
        store: &crate::build_runtime::NativeStore,
        delivery: worker::WorkerDelivery<'_>,
        staging: (Instant, &LeaseCheck<'_>),
    ) -> Result<std::sync::Arc<crate::build_runtime::TreeLease>> {
        let (deadline, check) = staging;
        check()?;
        // The enclosing worker phase owns interruption.
        let lease =
            Box::pin(
                store.acquire_blob(blob, deadline, std::future::pending(), || async {
                    check()?;
                    let rediscovered;
                    let plan = if local {
                        if let Some(input) =
                            Self::acquire_local_input(blob, store, delivery, check).await?
                        {
                            return Ok(input);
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
                        Box::pin(self.fetch_peer_input(blob, plan, store, delivery, staging))
                            .await?
                    {
                        return Ok(input);
                    }
                    check()?;
                    self.prefetch_inputs(ticket, vec![blob], staging).await?;
                    if let Some(raw) = raw {
                        raw.backfill();
                    }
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
                            return Ok(BlobAcquisition::Resident(pins));
                        }
                        check()?;
                        ensure!(
                            Instant::now() < deadline,
                            "native input staging deadline exceeded for {blob:?}"
                        );
                        if let Some(raw) = raw {
                            raw.rediscover();
                        }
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
                            return Ok(input);
                        }
                    }
                }),
            )
            .await?;
        // The returned lease pins content even if the worker followed an
        // existing acquisition instead of producing it itself.
        retry_input_prefetch(staging, self.timeout, |timeout| {
            self.lifecycle_control(ActionLifecycle::InputReceived { ticket, blob }, timeout)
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
    ) -> Result<Option<BlobAcquisition>> {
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
        let result = result?;
        check()?;
        Ok(result.map(BlobAcquisition::staged))
    }

    #[cfg(all(target_os = "linux", feature = "native-store"))]
    async fn fetch_peer_staged(
        &self,
        blob: BlobRef,
        plan: &crate::build_runtime::wire::BlobSourcePlan,
        store: &crate::build_runtime::NativeStore,
        transport: &worker::PackageTransportTracker,
        deadline: Instant,
    ) -> Result<Option<crate::build_runtime::StagedBlob>> {
        let started = Instant::now();
        let direct = Box::pin(self.try_peer_blob_async(
            plan,
            deadline,
            None,
            |mut reader, encoding| async move {
                ingress::stage_blob(store.clone(), blob, encoding, &mut reader, None).await
            },
        ))
        .await?;
        if direct.is_some() {
            transport.observe_raw(blob.size, started.elapsed());
        }
        Ok(direct)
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
        self.renew_lease(self.action_renewal_request(ticket))
    }

    /// Open a build-scoped immutable result retention lease.
    /// # Errors
    /// Returns an error when the scheduler cannot admit the lease.
    pub fn open_retention(&self) -> Result<Ticket> {
        use crate::build_runtime::wire::ReservationControl;
        let timeout = self.action_timeout(self.timeout)?;
        crate::http_client::io_runtime()?
            .block_on(self.action_wait(Box::pin(retry_busy(timeout, || {
                self.reservation_control(ReservationControl::OpenRetention, timeout)
            }))))?
            .context("retention open returned no reservation")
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
        self.renew_lease(crate::build_runtime::wire::LeaseRenewalRequest::Retention { group })
    }

    /// Release the build lease and its retained content.
    /// # Errors
    /// Returns an error if the scheduler rejects the release.
    pub fn close_retention(&self, group: Ticket) -> Result<()> {
        use crate::build_runtime::wire::ReservationControl;
        let reply = crate::http_client::io_runtime()?.block_on(
            self.reservation_control(ReservationControl::CloseRetention(group), self.timeout),
        )?;
        ensure!(reply.is_none(), "retention close returned a reservation");
        Ok(())
    }

    /// Download retained content directly from a verified worker source.
    /// # Errors
    /// No available owner or invalid content.
    #[cfg(all(target_os = "linux", feature = "native-store"))]
    pub fn download_retained(&self, group: Ticket, blob: BlobRef) -> Result<RetainedFile> {
        crate::http_client::io_runtime()?.block_on(self.download_retained_async(group, blob))
    }

    /// Report a failed compilation without publishing any shared result.
    ///
    /// # Errors
    /// Returns an error for expired or unauthorized tickets.
    pub fn fail(&self, ticket: Ticket) -> Result<()> {
        self.lifecycle(ActionLifecycle::Fail(ticket))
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
        self.cleanup_lifecycle(ActionLifecycle::Close {
            ticket,
            delivery: None,
        })
    }

    #[cfg(all(target_os = "linux", feature = "dist-client"))]
    fn close_delivered(
        &self,
        ticket: Ticket,
        delivery: crate::build_runtime::wire::ClientDeliveryObservation,
    ) -> Result<()> {
        self.cleanup_lifecycle(ActionLifecycle::Close {
            ticket,
            delivery: Some(delivery),
        })
    }

    #[cfg(all(target_os = "linux", feature = "native-store"))]
    fn download_owner(
        &self,
        ticket: Ticket,
        blob: BlobRef,
    ) -> Result<sccache_build::process_spawn::ProtectedFile> {
        let file = crate::http_client::io_runtime()?.block_on(self.download_owner_target(
            peer_delivery::OwnerRead::Result,
            ticket,
            blob,
            None,
            Instant::now() + self.timeout,
            None,
        ))?;
        let mut file = std::sync::Arc::try_unwrap(file.into_file()?)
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
        let mut file = self.download_owner(ticket, blob)?;
        io::copy(&mut file, &mut destination)?;
        Ok(())
    }
}

#[cfg(all(target_os = "linux", feature = "native-store"))]
fn reset_file(mut file: &File) -> Result<()> {
    use crate::build_runtime::BlobDestinationError;
    file.set_len(0).context(BlobDestinationError)?;
    file.rewind().context(BlobDestinationError)?;
    Ok(())
}

#[cfg(all(target_os = "linux", feature = "dist-client"))]
/// A local candidate is not yet a trusted result. Verify the actual
/// private COW snapshot, never hash the mutable original and then clone it.
pub(super) fn stage_local_candidate(
    source: crate::build_runtime::OpenedBlob,
    blob: BlobRef,
    mut destination: &File,
) -> Result<()> {
    use crate::build_runtime::{BlobDestinationError, OpenedBlob, transfer_native_blob};
    reset_file(destination)?;
    match source {
        OpenedBlob::File(mut source) => {
            // A clone error may originate at either descriptor. Use the same
            // source's checked copy to establish which side actually failed.
            // A successful clone is verified from the private destination.
            let cloned = match crate::build_runtime::try_reflink(&source, destination) {
                Ok(cloned) => cloned,
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::StorageFull
                            | io::ErrorKind::ReadOnlyFilesystem
                            | io::ErrorKind::QuotaExceeded
                            | io::ErrorKind::FileTooLarge
                    ) =>
                {
                    return Err(anyhow::Error::from(error).context(BlobDestinationError));
                }
                Err(error) => {
                    debug!("native result clone failed; verifying source by copy: {error}");
                    false
                }
            };
            if cloned {
                destination.rewind().context(BlobDestinationError)?;
                ensure!(
                    crate::build_runtime::hash_descriptor(destination)
                        .context(BlobDestinationError)?
                        == blob,
                    "cloned native result digest or length mismatch"
                );
                return Ok(());
            }
            // An unsupported clone may have partially modified the file.
            reset_file(destination)?;
            source.rewind()?;
            transfer_native_blob(source, io::sink(), destination, blob, BlobEncoding::Raw)
        }
        OpenedBlob::Reader(source) => {
            transfer_native_blob(source, io::sink(), destination, blob, BlobEncoding::Raw)
        }
    }
}

#[cfg(all(target_os = "linux", feature = "dist-client", feature = "dist-server"))]
pub(in crate::dist) fn local_worker_denied(reason: &'static str) -> anyhow::Error {
    anyhow::Error::new(crate::build_runtime::NativeLeaseRejected::Unauthorized).context(reason)
}

pub(super) fn interrupted_http(error: &wreq::Error) -> bool {
    // Wreq's body stream reports truncated HTTP responses as decode errors.
    // Complete invalid metadata messages are decoded separately and are fatal.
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
    failure::NativeFailure::classify(error) == failure::NativeFailure::Expired
}

/// Preserve the authenticated worker's explicit lease and capacity
/// responses across the scheduler's ingress control boundary.
#[cfg(feature = "dist-server")]
pub(super) fn classify_worker_ingress_error(error: anyhow::Error) -> anyhow::Error {
    use crate::build_runtime::{NativeLeaseRejected, NativeServiceBusy};
    match error
        .downcast_ref::<wreq::Error>()
        .and_then(wreq::Error::status)
    {
        Some(http::StatusCode::SERVICE_UNAVAILABLE) => error.context(NativeServiceBusy),
        Some(http::StatusCode::GONE) => error.context(NativeLeaseRejected::Expired),
        Some(http::StatusCode::FORBIDDEN) => error.context(NativeLeaseRejected::Unauthorized),
        _ => error.context("worker ingress control failed"),
    }
}

pub(super) fn retryable_busy_error(error: &anyhow::Error) -> bool {
    failure::NativeFailure::classify(error) == failure::NativeFailure::Busy
}

pub(super) fn retryable_transport_error(error: &anyhow::Error) -> bool {
    failure::NativeFailure::classify(error).replayable()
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
            Err(error)
                if retryable_transport_error(&error)
                    || error.is::<crate::build_runtime::NativeServiceBusy>() =>
            {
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
    for phase in ["input staging", "result publication"] {
        let cancelled = tokio_util::sync::CancellationToken::new();
        let check = || {
            ensure!(!cancelled.is_cancelled(), "worker lease cancelled");
            Ok(())
        };
        let work = wait_for_worker_phase::<()>(
            (Instant::now() + Duration::from_secs(30), &check),
            phase,
            async {
                cancelled.cancelled().await;
                anyhow::anyhow!("worker lease cancelled")
            },
            Box::pin(std::future::pending()),
        );
        let cancel = async {
            tokio::task::yield_now().await;
            cancelled.cancel();
        };
        let (result, ()) =
            tokio::time::timeout(Duration::from_secs(2), async { tokio::join!(work, cancel) })
                .await?;
        assert_eq!(result.unwrap_err().to_string(), "worker lease cancelled");
    }
    let result = wait_for_worker_phase::<()>(
        (Instant::now() + Duration::from_millis(20), &|| Ok(())),
        "result publication",
        std::future::pending(),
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
    let owners = OwnerLeases::new(store.clone(), Duration::from_secs(30), 64 * 1024)?;
    let lease = store
        .acquire_blob(
            blob,
            Instant::now() + Duration::from_secs(5),
            std::future::pending(),
            || async {
                let manifest = NativeStore::blob_retention_manifest(blob)?;
                let id =
                    store.publish_tree(&manifest, vec![store.stage_expected(blob, &bytes[..])?])?;
                let input = acquire_local_content(&store, &owners, blob)?
                    .context("missing local content")?;
                assert!(
                    std::fs::read_dir(store.root().join("staging"))?
                        .next()
                        .is_none(),
                    "resident input created a second physical staging file"
                );
                assert!(matches!(store.evict_tree(id)?, Eviction::Removed { .. }));
                assert_eq!(store.collect_garbage(8)?.blobs, 0);
                Ok(input)
            },
        )
        .await?;
    let mut actual = Vec::new();
    lease.open_blob(blob.id)?.read_to_end(&mut actual)?;
    assert_eq!(actual, bytes);
    Ok(())
}

pub(super) async fn decode_response_async<T: DeserializeOwned>(
    response: wreq::Response,
    limit: u64,
) -> Result<T> {
    let bytes =
        crate::http_client::read_bounded_bytes_async(response, usize::try_from(limit)?).await?;
    Ok(sccache_binary_codec::decode(&bytes, limit)?)
}

pub(super) use sccache_binary_codec::encoding as codec;

#[cfg(all(target_os = "linux", feature = "native-store"))]
mod grace;
mod renewal;
#[cfg(all(target_os = "linux", feature = "native-store"))]
mod worker;
#[cfg(all(target_os = "linux", feature = "native-store"))]
pub use grace::ArtifactGrace;
#[cfg(all(target_os = "linux", feature = "native-store"))]
pub use worker::{
    CompletedWorker, PackageTransportTracker, PreparedWorker, WorkerDelivery, WorkerExecutionEvent,
    WorkerPreparation,
};

#[cfg(all(target_os = "linux", feature = "dist-client"))]
mod client;
#[cfg(all(target_os = "linux", feature = "dist-client"))]
pub use crate::compiler::CoverageDelivery;
#[cfg(all(target_os = "linux", feature = "dist-client"))]
pub use crate::protocol::NativeBuildSource;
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
