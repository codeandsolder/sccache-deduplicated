//! Authenticated native control requests and scheduler route discovery.

use super::{
    ActionRole, NativeCacheClient, codec, decode_response_async, failure::NativeFailure,
    retry_native, retryable_busy_error, retryable_transport_error,
};
use crate::dist::{
    JobId,
    cluster_routes::{Route, Transfer},
};
use anyhow::{Context, Result, ensure};
use sccache_peer_identity::RouteSet;
use serde::{Serialize, de::DeserializeOwned};
use std::{
    future::Future,
    io,
    pin::Pin,
    time::{Duration, Instant},
};

fn request_timeout() -> io::Error {
    io::Error::new(io::ErrorKind::TimedOut, "native request deadline expired")
}

#[derive(Clone, Copy)]
pub(super) struct RequestDeadline(tokio::time::Instant);

impl RequestDeadline {
    pub(super) fn new(timeout: Duration) -> Result<Self> {
        let deadline = tokio::time::Instant::now()
            .checked_add(timeout)
            .context("native request deadline overflow")?;
        Ok(Self(deadline))
    }

    pub(super) const fn at(deadline: tokio::time::Instant) -> Self {
        Self(deadline)
    }

    pub(super) fn capped(self, limit: Duration) -> Self {
        tokio::time::Instant::now()
            .checked_add(limit)
            .map_or(self, |limit| Self(self.0.min(limit)))
    }

    #[cfg(all(unix, feature = "native-store"))]
    pub(super) fn std_deadline(self) -> std::time::Instant {
        self.0.into_std()
    }

    pub(super) fn remaining(self) -> Result<Duration> {
        let remaining = self
            .0
            .saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            return Err(request_timeout().into());
        }
        Ok(remaining)
    }

    pub(super) async fn run<T>(self, request: impl Future<Output = Result<T>>) -> Result<T> {
        self.remaining()?;
        tokio::time::timeout_at(self.0, request)
            .await
            .map_err(|_| request_timeout())?
    }
}

/// Every attempted route failed before the request was sent. This is
/// stronger than a generic transport failure: even a non-idempotent
/// control operation may safely try a fresh connection.
#[derive(Debug)]
struct UnsentControlRequest;

impl std::fmt::Display for UnsentControlRequest {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("native control request could not establish any route")
    }
}

struct Advertisement {
    routes: RouteSet,
    received_at: Instant,
}

/// Retry throttling and the lifetime of the last verified advertisement are independent.
#[derive(Default)]
pub(super) struct RouteDiscoveryState {
    last_attempt: Option<Instant>,
    advertisement: Option<Advertisement>,
    pending: Option<tokio::sync::watch::Receiver<()>>,
}

impl RouteDiscoveryState {
    fn refresh_due(&self, now: Instant) -> bool {
        self.last_attempt.is_none_or(|attempted| {
            now.saturating_duration_since(attempted)
                >= sccache_timing::timeouts().native_route_refresh()
        })
    }

    fn claim(&mut self, now: Instant) -> bool {
        if !self.refresh_due(now) {
            return false;
        }
        // Throttle even if the request is cancelled before a reply arrives.
        self.last_attempt = Some(now);
        if self.usable_routes(now).is_none() {
            self.advertisement = None;
        }
        true
    }

    fn usable_routes(&self, now: Instant) -> Option<&RouteSet> {
        self.advertisement
            .as_ref()
            .filter(|ad| {
                now.saturating_duration_since(ad.received_at)
                    < sccache_timing::timeouts().native_route_lifetime()
            })
            .map(|ad| &ad.routes)
    }

    fn finish(&mut self, attempt: Instant, now: Instant, routes: Option<RouteSet>) {
        // A severely delayed older attempt must not replace a newer snapshot.
        if self.last_attempt != Some(attempt) {
            return;
        }
        self.pending = None;
        if let Some(routes) = routes {
            self.advertisement = Some(Advertisement {
                routes,
                received_at: now,
            });
        } else if self.usable_routes(now).is_none() {
            self.advertisement = None;
        }
    }
}

/// Ordered distinct routes for one operation. Only when all initial routes
/// have failed safely may the caller wait for one in-flight refresh.
pub(super) struct RouteAttempts {
    attempted: Vec<Route>,
    transfer: Option<Transfer>,
    refreshed: bool,
}

impl RouteAttempts {
    pub(super) async fn next(
        &mut self,
        client: &NativeCacheClient,
        deadline: RequestDeadline,
    ) -> Result<Option<Route>> {
        let mut routes = client.cache_routes();
        loop {
            let ordered = client
                .order_cache_endpoints(
                    &routes,
                    self.transfer,
                    &self.attempted,
                    deadline.remaining()?,
                )
                .await;
            if let Some(route) = ordered.first().copied() {
                self.attempted.push(route);
                return Ok(Some(route));
            }
            if self.refreshed {
                return Ok(None);
            }
            self.refreshed = true;
            routes = client.routes_after_failure(deadline).await?;
        }
    }
}

// Explicit capacity refusals are safe to retry; preserve the typed wire
// failure for lease classification and the common local busy marker.
fn control_failure(error: crate::build_runtime::wire::LeaseRenewalFailure) -> anyhow::Error {
    use crate::build_runtime::{NativeServiceBusy, wire::LeaseRenewalFailure};
    if error == LeaseRenewalFailure::Busy {
        anyhow::Error::from(error).context(NativeServiceBusy)
    } else {
        error.into()
    }
}

impl NativeCacheClient {
    /// Route discovery is advisory. Return a verified snapshot immediately,
    /// then refresh it independently of the caller's RPC or transfer budget.
    pub(super) fn cache_routes(&self) -> RouteSet {
        use sccache_peer_identity::Role;
        let peer = self.peer.scheduler_id();
        let fallback = || RouteSet::new(self.address, []);
        if self.routes.roster_routes().is_some() {
            let advertised = self.routes.advertised_routes(peer, Role::Scheduler);
            let verified = advertised.is_some();
            let routes = advertised.map_or_else(fallback, |routes| {
                RouteSet::new(self.address, routes.iter())
            });
            self.routes
                .update_demand(peer, Role::Scheduler, &routes, verified);
            return routes;
        }
        let (routes, attempt) = {
            let Ok(mut cached) = self.candidates.lock() else {
                let routes = fallback();
                self.routes
                    .update_demand(peer, Role::Scheduler, &routes, false);
                return routes;
            };
            let now = Instant::now();
            let attempt = cached.claim(now).then(|| {
                let (completion, pending) = tokio::sync::watch::channel(());
                cached.pending = Some(pending);
                (now, completion)
            });
            let advertised = cached.usable_routes(now);
            let routes = advertised.cloned().unwrap_or_else(fallback);
            // Publish while holding the discovery state lock: a concurrent
            // refresh cannot publish a newer snapshot and then be overwritten
            // by this older read. Missing discovery only seeds an empty demand.
            self.routes
                .update_demand(peer, Role::Scheduler, &routes, advertised.is_some());
            (routes, attempt)
        };
        if let Some((attempt, completion)) = attempt
            && let Ok(runtime) = crate::http_client::io_runtime()
        {
            let client = self.clone();
            runtime.spawn(async move {
                client.refresh_cache_routes(attempt).await;
                drop(completion);
            });
        }
        routes
    }

    async fn refresh_cache_routes(&self, attempt: Instant) {
        use sccache_peer_identity::Role;
        #[derive(serde::Deserialize)]
        struct Reply {
            routes: RouteSet,
        }
        let fetched =
            tokio::time::timeout(sccache_timing::timeouts().native_route_discovery(), async {
                let client = self.routes.endpoint(
                    self.peer.scheduler_id(),
                    Role::Scheduler,
                    crate::dist::cluster_routes::Route::unbound(self.peer.scheduler_address()),
                )?;
                let response = client
                    .request(http::Method::GET, "/api/v1/scheduler/native_routes")?
                    .header(http::header::ACCEPT, "application/octet-stream")
                    .timeout(sccache_timing::timeouts().native_route_discovery())
                    .send()
                    .await?
                    .error_for_status()?;
                let reply: Reply = decode_response_async(response, 4096).await?;
                ensure!(reply.routes.valid(), "invalid scheduler routes");
                Ok::<_, anyhow::Error>(RouteSet::new(self.address, reply.routes.iter()))
            })
            .await;
        let fetched = match fetched {
            Ok(Ok(routes)) => Some(routes),
            Ok(Err(error)) => {
                debug!("Native cache path discovery unavailable: {error:#}");
                None
            }
            Err(error) => {
                debug!("Native cache path discovery timed out: {error}");
                None
            }
        };
        let routes = {
            let Ok(mut cached) = self.candidates.lock() else {
                return;
            };
            let now = Instant::now();
            cached.finish(attempt, now, fetched);
            let routes = cached.usable_routes(now).cloned();
            if let Some(routes) = &routes {
                self.routes
                    .update_demand(self.peer.scheduler_id(), Role::Scheduler, routes, true);
            }
            routes
        };
        if let Some(routes) = routes {
            self.routes
                .prime(self.peer.scheduler_id(), Role::Scheduler, &routes);
        }
    }

    // The healthy path never waits. A caller that has exhausted replay-safe
    // routes may use the remaining budget to observe one discovery completion.
    async fn routes_after_failure(&self, deadline: RequestDeadline) -> Result<RouteSet> {
        if let Some(mut roster) = self.routes.roster_routes() {
            let _ = deadline
                .capped(sccache_timing::timeouts().native_route_discovery())
                .run(async {
                    drop(
                        roster
                            .wait_for(|snapshot| {
                                snapshot.contains_key(&(
                                    self.peer.scheduler_id(),
                                    sccache_cluster_identity::Role::Scheduler,
                                ))
                            })
                            .await?,
                    );
                    Ok(())
                })
                .await;
            deadline.remaining()?;
            return Ok(self.cache_routes());
        }
        let pending = self
            .candidates
            .lock()
            .ok()
            .and_then(|cached| cached.pending.clone());
        if let Some(mut pending) = pending {
            let _ = deadline
                .capped(sccache_timing::timeouts().native_route_discovery())
                .run(async {
                    // The sender is dropped on every task exit, including failure.
                    let _ = pending.changed().await;
                    Ok(())
                })
                .await;
        }
        deadline.remaining()?;
        Ok(self
            .candidates
            .lock()
            .ok()
            .and_then(|cached| cached.usable_routes(Instant::now()).cloned())
            .unwrap_or_else(|| RouteSet::new(self.address, [])))
    }

    /// Report only fresh path measurements; heartbeat generation never
    /// performs network I/O or waits for route discovery.
    #[must_use = "the snapshot supplies current route costs"]
    pub fn path_rates(&self) -> crate::build_runtime::wire::CachePathRates {
        use sccache_peer_identity::Role;
        let routes = self
            .routes
            .roster_routes()
            .map_or_else(
                || {
                    self.candidates
                        .try_lock()
                        .ok()
                        .and_then(|cached| cached.usable_routes(Instant::now()).cloned())
                },
                |_| {
                    self.routes
                        .advertised_routes(self.peer.scheduler_id(), Role::Scheduler)
                        .map(|routes| RouteSet::new(self.address, routes.iter()))
                },
            )
            .unwrap_or_else(|| RouteSet::new(self.address, []));
        let peer = self.peer.scheduler_id();
        crate::build_runtime::wire::CachePathRates {
            download: self.routes.best_rate(
                peer,
                Role::Scheduler,
                &routes,
                Transfer::DownloadWire(0),
            ),
            upload: self
                .routes
                .best_rate(peer, Role::Scheduler, &routes, Transfer::UploadWire(0)),
        }
    }

    /// Fresh verified worker-to-receiver logical delivery rates, bounded
    /// for heartbeat transport. Never initiates network I/O.
    #[cfg(all(target_os = "linux", feature = "native-store"))]
    #[must_use = "the snapshot supplies peer delivery forecasts"]
    pub fn peer_download_rates(&self) -> Vec<crate::build_runtime::wire::PeerTransferRate> {
        self.routes.peer_download_rates()
    }

    fn operation_path(&self, operation: &str) -> (String, Option<JobId>) {
        let (role, job) = match self.role {
            ActionRole::Client => ("client", None),
            ActionRole::Worker(job) => ("worker", Some(job)),
        };
        (format!("/api/v5/native/{role}/{operation}"), job)
    }

    pub(super) fn request_at(
        &self,
        operation: &str,
        address: crate::dist::cluster_routes::Route,
    ) -> Result<wreq::RequestBuilder> {
        let (path, job) = self.operation_path(operation);
        let client = self.routes.endpoint(
            self.peer.scheduler_id(),
            sccache_cluster_identity::Role::Scheduler,
            address,
        )?;
        let mut request = client
            .request(http::Method::POST, &path)?
            .timeout(self.timeout)
            .header(http::header::CONTENT_TYPE, "application/octet-stream");
        if let Some(job) = job {
            request = request.header("X-Sccache-Native-Job", job.to_string());
        }
        Ok(request)
    }

    pub(super) const fn cache_attempts(transfer: Option<Transfer>) -> RouteAttempts {
        RouteAttempts {
            attempted: Vec::new(),
            transfer,
            refreshed: false,
        }
    }

    async fn order_cache_endpoints(
        &self,
        routes: &sccache_peer_identity::RouteSet,
        transfer: Option<Transfer>,
        attempted: &[Route],
        budget: Duration,
    ) -> Vec<Route> {
        self.routes
            .ordered_for_request(
                self.peer.scheduler_id(),
                sccache_cluster_identity::Role::Scheduler,
                routes,
                transfer,
                attempted,
                budget,
            )
            .await
    }

    pub(super) async fn send_to_cache_async(
        &self,
        operation: &str,
        body: bytes::Bytes,
        deadline: RequestDeadline,
        transfer: Option<Transfer>,
    ) -> Result<(wreq::Response, crate::dist::cluster_routes::Route)> {
        retry_native(
            deadline.remaining()?,
            || Box::pin(self.send_to_cache_once(operation, body.clone(), deadline, transfer)),
            anyhow::Error::is::<UnsentControlRequest>,
        )
        .await
    }

    async fn send_to_cache_once(
        &self,
        operation: &str,
        body: bytes::Bytes,
        deadline: RequestDeadline,
        transfer: Option<Transfer>,
    ) -> Result<(wreq::Response, Route)> {
        deadline
            .run(async {
                let mut last_error = None;
                let mut routes = Self::cache_attempts(transfer);
                while let Some(address) = routes.next(self, deadline).await? {
                    deadline.remaining()?;
                    let request = self.request_at(operation, address)?;
                    // Client construction and route selection are part of the same
                    // budget. Wreq carries the remaining timeout into the body.
                    let started = Instant::now();
                    let response = request
                        .timeout(deadline.remaining()?)
                        .body(body.clone())
                        .send()
                        .await;
                    match response {
                        Err(error) if error.is_connect() => {
                            self.routes.failed(
                                self.peer.scheduler_id(),
                                sccache_cluster_identity::Role::Scheduler,
                                address,
                            );
                            last_error = Some(anyhow::Error::new(error).context(format!(
                                "native {operation} connection via {address:?} failed"
                            )));
                        }
                        Ok(response) => {
                            // A real authenticated response is route evidence even
                            // when the advisory probe has not completed yet.
                            self.routes.observe_response(
                                self.peer.scheduler_id(),
                                sccache_cluster_identity::Role::Scheduler,
                                address,
                                started.elapsed(),
                                &response,
                            );
                            return Ok((response, address));
                        }
                        Err(error) => {
                            self.routes.note_http_failure(
                                self.peer.scheduler_id(),
                                sccache_cluster_identity::Role::Scheduler,
                                address,
                                &error,
                            );
                            return Err(error.into());
                        }
                    }
                }
                Err(last_error
                    .context("native cache route unavailable")?
                    .context(UnsentControlRequest))
            })
            .await
    }

    pub(super) fn control<T: Serialize + Sync, R: DeserializeOwned>(
        &self,
        operation: &str,
        value: &T,
    ) -> Result<R> {
        self.control_with_timeout(operation, value, self.timeout)
    }

    pub(super) fn control_with_timeout<T: Serialize + Sync, R: DeserializeOwned>(
        &self,
        operation: &str,
        value: &T,
        timeout: Duration,
    ) -> Result<R> {
        crate::http_client::io_runtime()?
            .block_on(self.control_with_timeout_async(operation, value, timeout))
    }

    /// Read-only waits survive a broken connection by resubscribing to the
    /// current state, not by resending an execution or allocation request.
    /// Healthy long-running waits have no per-RPC polling deadline.
    pub(super) async fn mesh_watch<T: Serialize + Sync, R: DeserializeOwned>(
        &self,
        peer: sccache_cluster_identity::PeerId,
        role: sccache_cluster_identity::Role,
        routes: &RouteSet,
        method: u16,
        value: &T,
        deadline: RequestDeadline,
    ) -> Result<R> {
        let body = codec().with_limit(8192).encode(value)?;
        self.action_wait(deadline.run(async {
            let mut backoff = Duration::from_millis(100);
            loop {
                // A long-running watch must follow a new scheduler advertisement
                // after renumbering, not redial the snapshot it started with.
                let current_routes;
                let hints = if role == sccache_cluster_identity::Role::Scheduler
                    && peer == self.peer.scheduler_id()
                {
                    current_routes = self.cache_routes();
                    &current_routes
                } else {
                    routes
                };
                match self.routes.mesh_link(peer, role, hints).await {
                    Ok(link) => match link.call(method, body.clone()).await {
                        Ok(reply) => {
                            return sccache_cluster_identity::mesh::decode(&reply);
                        }
                        Err(error)
                            if {
                                let failure = NativeFailure::classify(&error);
                                failure.replayable() || failure == NativeFailure::Deferred
                            } =>
                        {
                            debug!("mesh observation interrupted: {error:#}");
                        }
                        Err(error) => return Err(error),
                    },
                    Err(error) => debug!("mesh observation awaiting reachable path: {error:#}"),
                }
                tokio::time::sleep(backoff.min(deadline.remaining()?)).await;
                backoff = (backoff * 2).min(Duration::from_secs(2));
            }
        }))
        .await
    }

    pub(super) async fn await_delegation(
        &self,
        ticket: crate::build_runtime::wire::Ticket,
        spec: &crate::build_runtime::ExecutionSpec,
        timeout: Duration,
    ) -> Result<()> {
        use crate::build_runtime::wire::{
            DelegationWatch, LeaseRenewalFailure, MESH_WATCH_DELEGATION,
        };
        let super::ActionRole::Worker(job) = self.role else {
            anyhow::bail!("delegation requires worker identity");
        };
        let watch = DelegationWatch {
            ticket,
            job: job.0,
            declaration: spec.action_request()?.declaration_digest()?,
        };
        let deadline = RequestDeadline::new(self.action_timeout(timeout)?)?;
        self.mesh_watch::<_, std::result::Result<(), LeaseRenewalFailure>>(
            self.peer.scheduler_id(),
            sccache_cluster_identity::Role::Scheduler,
            &self.cache_routes(),
            MESH_WATCH_DELEGATION,
            &watch,
            deadline,
        )
        .await?
        .map_err(Into::into)
    }

    #[cfg(all(target_os = "linux", feature = "native-store"))]
    pub(super) async fn await_dependency(
        &self,
        ticket: crate::build_runtime::wire::Ticket,
        sequence: u32,
        deadline: std::time::Instant,
    ) -> Result<crate::build_runtime::wire::DependencyResolution> {
        use crate::build_runtime::wire::{DependencyWatch, MESH_WAIT_DEPENDENCY};
        let super::ActionRole::Worker(job) = self.role else {
            anyhow::bail!("dependency observation requires worker identity");
        };
        let result: std::result::Result<_, crate::build_runtime::wire::LeaseRenewalFailure> = self
            .mesh_watch(
                self.peer.scheduler_id(),
                sccache_cluster_identity::Role::Scheduler,
                &self.cache_routes(),
                MESH_WAIT_DEPENDENCY,
                &DependencyWatch {
                    ticket,
                    job: job.0,
                    sequence,
                },
                RequestDeadline::new(
                    deadline.saturating_duration_since(std::time::Instant::now()),
                )?,
            )
            .await?;
        result.map_err(control_failure)
    }

    pub(super) async fn watch_publication(
        &self,
        ticket: crate::build_runtime::wire::Ticket,
        preview: bool,
        deadline: RequestDeadline,
    ) -> Result<crate::build_runtime::wire::PublicationState> {
        use crate::build_runtime::wire::{MESH_WATCH_PUBLICATION, PublicationWatch};
        let result: std::result::Result<_, crate::build_runtime::wire::LeaseRenewalFailure> = self
            .mesh_watch(
                self.peer.scheduler_id(),
                sccache_cluster_identity::Role::Scheduler,
                &self.cache_routes(),
                MESH_WATCH_PUBLICATION,
                &PublicationWatch { ticket, preview },
                deadline,
            )
            .await?;
        result.map_err(control_failure)
    }

    /// A bounded unary lifecycle operation is one logical exchange across
    /// all authenticated scheduler paths, not a series of HTTP mutations.
    pub(super) async fn reliable_scheduler_control<T: Serialize + Sync, R: DeserializeOwned>(
        &self,
        method: u16,
        value: &T,
        timeout: Duration,
    ) -> Result<R> {
        use sccache_cluster_identity::{
            Role,
            mesh::{decode, encode},
        };
        let timeout = self.action_timeout(timeout.min(self.timeout))?;
        self.action_wait(async {
            let peer = self.peer.scheduler_id();
            // Register the shared demand before reading the discovery state.
            // Every subsequent successful refresh publishes to this demand.
            let _demand = self.routes.demand(peer, Role::Scheduler, None)?;
            self.cache_routes();
            let reply = self
                .routes
                .reliable_control(peer, Role::Scheduler, None, method, encode(value)?, timeout)
                .await?;
            decode(&reply)
        })
        .await
    }

    pub(in crate::dist) async fn reservation_control(
        &self,
        request: crate::build_runtime::wire::ReservationControl,
        timeout: Duration,
    ) -> Result<Option<crate::build_runtime::wire::Ticket>> {
        use crate::build_runtime::wire::{LeaseRenewalFailure, MESH_RESERVATION_CONTROL};
        let reply: std::result::Result<_, LeaseRenewalFailure> = self
            .reliable_scheduler_control(MESH_RESERVATION_CONTROL, &request, timeout)
            .await?;
        reply.map_err(control_failure)
    }

    pub(super) async fn lifecycle_control(
        &self,
        operation: crate::build_runtime::wire::ActionLifecycle,
        timeout: Duration,
    ) -> Result<()> {
        use crate::build_runtime::wire::{
            ActionLifecycleRequest, LeaseRenewalFailure, MESH_ACTION_LIFECYCLE,
        };
        let job = match self.role {
            ActionRole::Client => None,
            ActionRole::Worker(job) => Some(job.0),
        };
        let request = ActionLifecycleRequest { job, operation };
        self.reliable_scheduler_control::<_, std::result::Result<(), LeaseRenewalFailure>>(
            MESH_ACTION_LIFECYCLE,
            &request,
            timeout,
        )
        .await?
        .map_err(control_failure)
    }

    pub(super) const fn action_renewal_request(
        &self,
        ticket: crate::build_runtime::wire::Ticket,
    ) -> crate::build_runtime::wire::LeaseRenewalRequest {
        let job = match self.role {
            ActionRole::Client => None,
            ActionRole::Worker(job) => Some(job.0),
        };
        crate::build_runtime::wire::LeaseRenewalRequest::Action { ticket, job }
    }

    pub(super) fn renew_lease(
        &self,
        request: crate::build_runtime::wire::LeaseRenewalRequest,
    ) -> Result<crate::build_runtime::wire::LeaseRenewal> {
        crate::http_client::io_runtime()?.block_on(self.renew_lease_async(request, self.timeout))
    }

    pub(super) async fn renew_lease_async(
        &self,
        request: crate::build_runtime::wire::LeaseRenewalRequest,
        timeout: Duration,
    ) -> Result<crate::build_runtime::wire::LeaseRenewal> {
        use crate::build_runtime::wire::{LeaseRenewal, LeaseRenewalFailure, MESH_RENEW_LEASE};
        let reply = self.reliable_scheduler_control::<_, std::result::Result<LeaseRenewal, LeaseRenewalFailure>>(
            MESH_RENEW_LEASE, &request, timeout,
        ).await?;
        let result = reply.map_err(Into::into);
        #[cfg(all(target_os = "linux", feature = "dist-client"))]
        if matches!(
            request,
            crate::build_runtime::wire::LeaseRenewalRequest::Retention { .. }
        ) {
            // A background loss of build-owned content must invalidate the
            // attempt even when Cargo is not currently calling the wrapper.
            return result.map_err(|error| self.recover_error(error));
        }
        result
    }

    pub(super) async fn control_with_timeout_async<T: Serialize + Sync, R: DeserializeOwned>(
        &self,
        operation: &str,
        value: &T,
        timeout: Duration,
    ) -> Result<R> {
        let deadline = RequestDeadline::new(self.action_timeout(timeout.min(self.timeout))?)?;
        self.control_until(operation, value, deadline).await
    }

    /// The caller sets the deadline for a passive, cancellable observation.
    /// Ordinary control requests continue to use their short request budget.
    pub(super) async fn control_until<T: Serialize + Sync, R: DeserializeOwned>(
        &self,
        operation: &str,
        value: &T,
        deadline: RequestDeadline,
    ) -> Result<R> {
        deadline.remaining()?;
        let data = codec().with_limit(self.metadata_limit).encode(value)?;
        let bytes = self.control_bytes(operation, data.into(), deadline).await?;
        Ok(sccache_binary_codec::decode(&bytes, self.metadata_limit)?)
    }

    // Erase the transport future once, independently of request and response types.
    // The byte boundary keeps nested async control calls small.
    fn control_bytes<'a>(
        &'a self,
        operation: &'a str,
        data: bytes::Bytes,
        deadline: RequestDeadline,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<u8>>> + Send + 'a>> {
        Box::pin(async move {
            let result = self
                .action_wait(deadline.run(async move {
                    let (response, address) = self
                        .send_to_cache_async(operation, data, deadline, None)
                        .await?;
                    let result = crate::http_client::read_bounded_bytes_async(
                        response.error_for_status()?,
                        usize::try_from(self.metadata_limit)?,
                    )
                    .await;
                    if let Err(error) = &result
                        && let Some(error) = error.downcast_ref::<wreq::Error>()
                    {
                        self.routes.note_http_failure(
                            self.peer.scheduler_id(),
                            sccache_cluster_identity::Role::Scheduler,
                            address,
                            error,
                        );
                    }
                    result
                }))
                .await;
            #[cfg(all(target_os = "linux", feature = "dist-client"))]
            if let Some(recovery) = &self.recovery
                && result.as_ref().is_err_and(|error| {
                    let failure = NativeFailure::classify(error);
                    failure.replayable()
                        || matches!(failure, NativeFailure::Expired | NativeFailure::Conflict)
                })
            {
                recovery.confirm(self).await;
            }
            result
        })
    }

    // Only call for operations whose server-side mutation is replayable
    // with an identical request. Keep one deadline across attempts.
    pub(super) fn replay_control<T: Serialize + Sync, R: DeserializeOwned + Send>(
        &self,
        operation: &str,
        value: &T,
    ) -> Result<R> {
        crate::http_client::io_runtime()?.block_on(self.replayable_control_async(
            operation,
            value,
            retryable_transport_error,
        ))
    }

    // A busy reply does not mutate admission; retry only explicitly rejected
    // package or transfer negotiations, never an uncertain completion.
    pub(super) fn admission_control<T: Serialize + Sync, R: DeserializeOwned + Send>(
        &self,
        operation: &str,
        value: &T,
    ) -> Result<R> {
        crate::http_client::io_runtime()?.block_on(self.admission_control_async(operation, value))
    }

    pub(super) async fn admission_control_async<T: Serialize + Sync, R: DeserializeOwned + Send>(
        &self,
        operation: &str,
        value: &T,
    ) -> Result<R> {
        self.replayable_control_async(operation, value, retryable_busy_error)
            .await
    }

    async fn replayable_control_async<T: Serialize + Sync, R: DeserializeOwned + Send>(
        &self,
        operation: &str,
        value: &T,
        retryable: fn(&anyhow::Error) -> bool,
    ) -> Result<R> {
        let deadline = RequestDeadline::new(self.action_timeout(self.timeout)?)?;
        let data = bytes::Bytes::from(codec().with_limit(self.metadata_limit).encode(value)?);
        self.action_wait(retry_native(
            deadline.remaining()?,
            || async {
                let bytes = self
                    .control_bytes(operation, data.clone(), deadline)
                    .await?;
                Ok(sccache_binary_codec::decode(&bytes, self.metadata_limit)?)
            },
            retryable,
        ))
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn advertisement() -> RouteSet {
        RouteSet::new(
            std::net::SocketAddr::from(([127, 0, 0, 1], 4226)),
            [std::net::SocketAddr::from(([10, 0, 0, 1], 4226))],
        )
    }

    #[test]
    fn failed_refresh_cannot_extend_advertisement_lifetime() {
        let start = Instant::now();
        let mut state = RouteDiscoveryState::default();
        let routes = advertisement();
        assert!(state.refresh_due(start));
        assert!(state.usable_routes(start).is_none());
        assert!(state.claim(start));
        state.finish(start, start, Some(routes.clone()));
        let failed_at = start
            + sccache_timing::timeouts()
                .native_route_lifetime()
                .saturating_sub(sccache_timing::timeouts().native_route_refresh() / 2);
        assert!(state.refresh_due(failed_at));
        assert!(state.claim(failed_at));
        state.finish(failed_at, failed_at, None);
        assert_eq!(state.usable_routes(failed_at), Some(&routes));
        let expired_at = start + sccache_timing::timeouts().native_route_lifetime();
        assert!(!state.refresh_due(expired_at));
        assert!(state.usable_routes(expired_at).is_none());
        let retry_at = failed_at + sccache_timing::timeouts().native_route_refresh();
        assert!(state.refresh_due(retry_at));
        assert!(state.claim(retry_at));
        state.finish(retry_at, retry_at, None);
        assert!(state.advertisement.is_none());
    }

    #[test]
    fn successful_refresh_replaces_the_advertisement_and_resets_its_lifetime() {
        let start = Instant::now();
        let mut state = RouteDiscoveryState::default();
        let routes = advertisement();
        assert!(state.claim(start));
        state.finish(start, start, None);
        assert!(!state.refresh_due(start));
        assert!(state.usable_routes(start).is_none());
        let refreshed_at = start + sccache_timing::timeouts().native_route_refresh();
        assert!(state.refresh_due(refreshed_at));
        assert!(state.claim(refreshed_at));
        state.finish(refreshed_at, refreshed_at, Some(routes.clone()));
        assert!(!state.refresh_due(refreshed_at));
        assert_eq!(
            state.usable_routes(start + sccache_timing::timeouts().native_route_lifetime()),
            Some(&routes)
        );
        assert!(
            state
                .usable_routes(refreshed_at + sccache_timing::timeouts().native_route_lifetime())
                .is_none()
        );
    }

    #[test]
    fn cancelled_refresh_throttles_and_late_reply_cannot_replace_current_generation() {
        let start = Instant::now();
        let mut state = RouteDiscoveryState::default();
        assert!(state.claim(start));
        assert!(!state.claim(start + Duration::from_secs(1)));
        let next = start + sccache_timing::timeouts().native_route_refresh();
        assert!(state.claim(next));
        let routes = advertisement();
        state.finish(next, next, Some(routes.clone()));
        state.finish(
            start,
            next + Duration::from_secs(1),
            Some(RouteSet::new("127.0.0.1:1234".parse().unwrap(), [])),
        );
        assert_eq!(
            state.usable_routes(next + Duration::from_secs(1)),
            Some(&routes)
        );
    }

    // The test scheduler runs on this current-thread runtime; the advisory
    // refresh runs on the shared HTTP reactor. Blocking here on discovery
    // would prevent the scheduler from answering until that request expired.
    #[cfg(feature = "dist-server")]
    async fn discovery_fixture(
        root: &std::path::Path,
        release: std::sync::Arc<tokio::sync::Notify>,
        extra: axum::Router,
    ) -> Result<(
        NativeCacheClient,
        RouteSet,
        tokio_util::task::AbortOnDropHandle<()>,
        tokio::net::TcpSocket,
    )> {
        discovery_fixture_with_services(root, release, extra, |_| Ok(Vec::new())).await
    }

    #[cfg(feature = "dist-server")]
    async fn discovery_fixture_with_services(
        root: &std::path::Path,
        release: std::sync::Arc<tokio::sync::Notify>,
        extra: axum::Router,
        register: impl FnOnce(
            &std::sync::Arc<sccache_cluster_identity::mesh::Mesh>,
        )
            -> Result<Vec<sccache_cluster_identity::mesh::ServiceRegistration>>,
    ) -> Result<(
        NativeCacheClient,
        RouteSet,
        tokio_util::task::AbortOnDropHandle<()>,
        tokio::net::TcpSocket,
    )> {
        use sccache_cluster_identity::{
            ClusterCa, ClusterListener, EnrollmentAuthority, Identity, PeerConfig, PeerCredentials,
            Registry, Role, SchedulerEnrollment, TlsCredentials,
        };
        use std::sync::Arc;
        let authority = EnrollmentAuthority::new(
            ClusterCa::open(&root.join("ca.pem"))?,
            Registry::initialize(&root.join("registry.bin"))?,
            7,
        )?;
        let scheduler = Identity::open(&root.join("scheduler.pem"))?;
        let scheduler_id = scheduler.id()?;
        let ca = authority.certificate().clone();
        let leaf = authority.scheduler_certificate(&scheduler)?;
        let tls = Arc::new(ClusterListener::new(&TlsCredentials::new(
            scheduler,
            leaf,
            ca.clone(),
            Role::Scheduler,
        )?)?);
        let enrollment = Arc::new(SchedulerEnrollment::new(authority, |role, _, _, token| {
            role == Role::Node && token == "client-token"
        }));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let address = listener.local_addr()?;
        let advertised = RouteSet::new(
            address,
            [std::net::SocketAddr::from(([127, 0, 0, 2], address.port()))],
        );
        let reply = codec().encode(&advertised)?;
        // Reserve a non-listening port for the entire fixture so parallel
        // tests cannot turn the deliberately unreachable route into a listener.
        let unavailable = tokio::net::TcpSocket::new_v4()?;
        unavailable.bind("127.0.0.1:0".parse()?)?;
        let missing = unavailable.local_addr()?;
        let expected = RouteSet::new(missing, advertised.iter());
        let router = tls.scheduler_router(
            enrollment,
            axum::Router::new()
                .route(
                    "/api/v1/scheduler/native_routes",
                    axum::routing::get(move || {
                        let release = Arc::clone(&release);
                        let reply = reply.clone();
                        async move {
                            release.notified().await;
                            reply
                        }
                    }),
                )
                .route(
                    "/api/v5/native/client/route_test",
                    axum::routing::post(|| std::future::ready(vec![7_u8])),
                )
                .merge(extra),
        )?;
        let reliable = tls.mesh().register_reliable(
            20_000,
            sccache_cluster_identity::mesh::ReliablePolicy::control(),
            |_, body| async move {
                sccache_cluster_identity::mesh::decode::<()>(&body)?;
                sccache_cluster_identity::mesh::encode(&7_u8)
            },
        )?;
        let services = register(tls.mesh())?;
        let server = crate::util::spawn(async move {
            let _reliable = (reliable, services);
            let mut connections = tokio::task::JoinSet::new();
            loop {
                tokio::select! {
                    accepted = listener.accept() => {
                        let Ok((socket, _)) = accepted else { break; };
                        let tls = Arc::clone(&tls);
                        let router = router.clone();
                        connections.spawn(async move { tls.serve(socket, router).await });
                    },
                    Some(_) = connections.join_next(), if !connections.is_empty() => {},
                }
            }
        });
        let ca_path = root.join("trust.pem");
        std::fs::write(&ca_path, ca.to_pem()?)?;
        let peer = PeerCredentials::open(
            PeerConfig {
                directory: root.join("client"),
                ca_certificate: ca_path,
                scheduler_id,
            },
            address,
            Role::Node,
            || Ok("client-token".to_owned()),
        )
        .await?;
        let client = NativeCacheClient::new(
            &url::Url::parse(&format!("https://{missing}/"))?,
            crate::dist::cluster::PeerTransport::new(Arc::new(peer)),
            Duration::from_secs(5),
            1024,
        )?;
        Ok((client, expected, server, unavailable))
    }

    #[cfg(feature = "dist-server")]
    #[tokio::test]
    async fn discovery_completes_after_snapshot_and_recovers_unreachable_configured_route()
    -> Result<()> {
        let directory = tempfile::tempdir()?;
        let release = std::sync::Arc::new(tokio::sync::Notify::new());
        let (client, advertised, _server, _unavailable) = discovery_fixture(
            directory.path(),
            std::sync::Arc::clone(&release),
            axum::Router::new(),
        )
        .await?;
        assert_eq!(client.cache_routes(), RouteSet::new(advertised.primary, []));
        // The discovery reply cannot arrive until the control future has
        // selected the unreachable configured route. Recovery must wait for
        // the in-flight advertisement, then use an untried authenticated path.
        let (reply, ()) = tokio::join!(biased;
            client.control_with_timeout_async::<_, u8>("route_test", &(), Duration::from_secs(5)),
            async { release.notify_one(); },
        );
        assert_eq!(reply?, 7);
        assert_eq!(client.cache_routes(), advertised);
        Ok(())
    }

    #[cfg(feature = "dist-server")]
    #[tokio::test]
    async fn reliable_control_dials_alternate_discovered_during_the_call() -> Result<()> {
        use sccache_cluster_identity::Role;
        for membership in [false, true] {
            let directory = tempfile::tempdir()?;
            let release = std::sync::Arc::new(tokio::sync::Notify::new());
            let (client, advertised, _server, _unavailable) =
                discovery_fixture(directory.path(), release.clone(), axum::Router::new()).await?;
            let peer = client.peer.scheduler_id();
            if membership {
                client.routes.enable_roster_routes();
            }
            // The configured data endpoint is deliberately unreachable.
            // Neither discovery source can publish before the logical call
            // creates its demand. No subsequent call/cache read may be
            // needed to discover the healthy alternate.
            let (reply, ()) = tokio::join!(biased;
                client.reliable_scheduler_control::<_, u8>(20_000, &(), Duration::from_secs(5)),
                async {
                    if membership {
                        client.routes.update_roster_routes([((peer, Role::Scheduler), advertised.clone())].into());
                        // A stale advisory snapshot must not overwrite
                        // the newer authoritative membership routes.
                        client.routes.update_demand(peer, Role::Scheduler, &RouteSet::new(advertised.primary, []), true);
                    } else {
                        release.notify_one();
                    }
                },
            );
            assert_eq!(reply?, 7);
            assert_eq!(client.cache_routes(), advertised);
        }
        Ok(())
    }

    #[cfg(feature = "dist-server")]
    #[tokio::test]
    async fn control_recovers_after_all_initial_connections_fail() -> Result<()> {
        let directory = tempfile::tempdir()?;
        // Never answer the advisory discovery request: the first pass has
        // only its configured, non-listening route to try.
        let release = std::sync::Arc::new(tokio::sync::Notify::new());
        let (client, advertised, _server, dormant) =
            discovery_fixture(directory.path(), release, axum::Router::new()).await?;
        assert_eq!(client.cache_routes(), RouteSet::new(advertised.primary, []));
        let mut discovery = client
            .candidates
            .lock()
            .map_err(|_| anyhow::anyhow!("route discovery lock poisoned"))?
            .pending
            .clone()
            .context("missing initial discovery attempt")?;
        let destination = client.peer.scheduler_address();
        let recovered = async move {
            // The refresh timeout completes the initial failed-route pass.
            // Reopen the original endpoint and forward TCP bytes transparently;
            // the scheduler still terminates and verifies the real TLS session.
            let _ = discovery.changed().await;
            let listener = dormant.listen(128)?;
            let proxy = crate::util::spawn(async move {
                let mut connections = tokio::task::JoinSet::new();
                loop {
                    tokio::select! {
                        accepted = listener.accept() => {
                            let Ok((mut incoming, _)) = accepted else { break; };
                            connections.spawn(async move {
                                if let Ok(mut outgoing) = tokio::net::TcpStream::connect(destination).await {
                                    let _ = tokio::io::copy_bidirectional(&mut incoming, &mut outgoing).await;
                                }
                            });
                        }
                        Some(_) = connections.join_next(), if !connections.is_empty() => {},
                    }
                }
            });
            Ok::<_, anyhow::Error>(proxy)
        };
        let (reply, proxy) = tokio::join!(biased;
            client.control_with_timeout_async::<_, u8>("route_test", &(), Duration::from_secs(5)),
            recovered,
        );
        let _proxy = proxy?;
        assert_eq!(reply?, 7);
        Ok(())
    }

    #[cfg(feature = "dist-server")]
    #[tokio::test]
    async fn live_alternate_wins_over_tcp_blackhole_without_waiting_for_connect_timeout()
    -> Result<()> {
        use sccache_cluster_identity::Role;
        let directory = tempfile::tempdir()?;
        let release = std::sync::Arc::new(tokio::sync::Notify::new());
        let (client, advertised, _server, dormant) =
            discovery_fixture(directory.path(), release, axum::Router::new()).await?;
        // Simulate an interface that still accepts TCP but never completes
        // TLS; another authenticated interface remains available throughout.
        let listener = dormant.listen(128)?;
        let _blackhole = crate::util::spawn(async move {
            let mut connections = tokio::task::JoinSet::new();
            while let Ok((socket, _)) = listener.accept().await {
                connections.spawn(async move {
                    std::future::pending::<()>().await;
                    drop(socket);
                });
            }
        });
        client.routes.enable_roster_routes();
        let peer = client.peer.scheduler_id();
        client
            .routes
            .update_roster_routes([((peer, Role::Scheduler), advertised.clone())].into());
        let started = tokio::time::Instant::now();
        let reply = tokio::time::timeout(
            Duration::from_secs(2),
            client.control_with_timeout_async::<_, u8>("route_test", &(), Duration::from_secs(5)),
        )
        .await??;
        assert_eq!(reply, 7);
        assert!(started.elapsed() < sccache_timing::timeouts().cluster_connect());
        let selected = client.routes.ordered(peer, Role::Scheduler, &advertised);
        assert_ne!(selected[0].address, advertised.primary);
        Ok(())
    }

    #[cfg(feature = "dist-server")]
    #[tokio::test]
    async fn control_does_not_repeat_a_request_after_response_body_failure() -> Result<()> {
        use std::sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        };
        let directory = tempfile::tempdir()?;
        let release = Arc::new(tokio::sync::Notify::new());
        let requests = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&requests);
        let routes = axum::Router::new().route(
            "/api/v5/native/client/ambiguous",
            axum::routing::post(move || {
                let counter = Arc::clone(&counter);
                async move {
                    counter.fetch_add(1, Ordering::Relaxed);
                    axum::body::Body::from_stream(futures::stream::iter([
                        Ok(bytes::Bytes::from_static(&[7])),
                        Err(io::Error::from(io::ErrorKind::ConnectionReset)),
                    ]))
                }
            }),
        );
        let (client, _, _server, _unavailable) =
            discovery_fixture(directory.path(), Arc::clone(&release), routes).await?;
        release.notify_one();
        client
            .control_with_timeout_async::<_, u8>("route_test", &(), Duration::from_secs(5))
            .await?;
        let result = client
            .control_with_timeout_async::<_, u8>("ambiguous", &(), Duration::from_secs(5))
            .await;
        assert!(result.is_err());
        assert_eq!(requests.load(Ordering::Relaxed), 1);
        Ok(())
    }

    #[cfg(feature = "dist-server")]
    #[tokio::test]
    async fn managed_node_shares_route_evidence_and_recovers_via_roster() -> Result<()> {
        use sccache_cluster_identity::Role;
        let directory = tempfile::tempdir()?;
        let release = std::sync::Arc::new(tokio::sync::Notify::new());
        let (origin, advertised, _server, _unavailable) =
            discovery_fixture(directory.path(), release, axum::Router::new()).await?;
        let executor = NativeCacheClient::new(
            &url::Url::parse(&format!("https://{}/", advertised.primary))?,
            crate::dist::cluster::PeerTransport::new(std::sync::Arc::clone(&origin.peer)),
            Duration::from_secs(5),
            1024,
        )?;
        origin.routes.enable_roster_routes();
        assert_eq!(
            executor.cache_routes(),
            RouteSet::new(advertised.primary, [])
        );
        // The HTTP advertisement endpoint never responds. Only the roster can
        // enable recovery after the configured route fails.
        let (reply, ()) = tokio::join!(biased;
            executor.control_with_timeout_async::<_, u8>("route_test", &(), Duration::from_secs(5)),
            async { origin.routes.update_roster_routes([((origin.peer.scheduler_id(), Role::Scheduler), advertised.clone())].into()); },
        );
        assert_eq!(reply?, 7);
        assert_eq!(origin.cache_routes(), advertised);
        assert_eq!(executor.cache_routes(), advertised);
        let peer = origin.peer.scheduler_id();
        let successful = executor.routes.ordered(peer, Role::Scheduler, &advertised)[0];
        assert_ne!(successful.address, advertised.primary);
        assert_eq!(
            origin.routes.ordered(peer, Role::Scheduler, &advertised)[0],
            successful
        );
        origin.routes.failed(peer, Role::Scheduler, successful);
        assert!(
            !executor
                .routes
                .delivery_allowed(peer, Role::Scheduler, successful)
        );
        Ok(())
    }

    #[cfg(all(feature = "dist-server", target_os = "linux", feature = "native-store"))]
    #[tokio::test]
    async fn cancelled_tree_owner_closes_ticket_over_authenticated_transport() -> Result<()> {
        use crate::build_runtime::wire::{
            ActionLifecycle, ActionLifecycleRequest, LeaseRenewalFailure, MESH_ACTION_LIFECYCLE,
        };
        use sccache_cluster_identity::mesh::{ReliablePolicy, decode, encode};
        let directory = tempfile::tempdir()?;
        let release = std::sync::Arc::new(tokio::sync::Notify::new());
        let (sent, mut seen) = tokio::sync::mpsc::unbounded_channel();
        let (client, _, _server, _unavailable) = discovery_fixture_with_services(
            directory.path(),
            release.clone(),
            axum::Router::new(),
            |mesh| {
                Ok(vec![mesh.register_reliable(
                    MESH_ACTION_LIFECYCLE,
                    ReliablePolicy::control(),
                    move |peer, body| {
                        let sent = sent.clone();
                        async move {
                            let request: ActionLifecycleRequest = decode(&body)?;
                            ensure!(
                                peer.role == sccache_cluster_identity::Role::Node,
                                "node required"
                            );
                            sent.send(request)?;
                            encode(&Ok::<(), LeaseRenewalFailure>(()))
                        }
                    },
                )?])
            },
        )
        .await?;
        release.notify_one();
        client
            .control_with_timeout_async::<_, u8>("route_test", &(), Duration::from_secs(5))
            .await?;
        let control = super::super::action::ActionControl::new(Duration::from_secs(60))?;
        let client = client
            .for_worker(crate::dist::JobId(42))
            .for_action(control.clone());
        let ticket = crate::build_runtime::wire::Ticket([7; 32]);
        let guard = super::super::TreeReadGuard {
            client,
            ticket,
            armed: true,
        };
        control.cancellation().cancel();
        drop(guard);
        let body = tokio::time::timeout(Duration::from_secs(5), seen.recv())
            .await?
            .context("cancelled tree ticket was not closed")?;
        assert_eq!(body.job, Some(42));
        assert!(
            matches!(body.operation, ActionLifecycle::CloseTreeDelivery(closed) if closed == ticket)
        );
        Ok(())
    }

    #[cfg(feature = "dist-server")]
    #[tokio::test]
    async fn lifecycle_retries_explicit_capacity_not_uncertain_application_failure() -> Result<()> {
        use crate::build_runtime::wire::{
            ActionLifecycle, ActionLifecycleRequest, LeaseRenewalFailure, MESH_ACTION_LIFECYCLE,
            Ticket,
        };
        use sccache_cluster_identity::mesh::{ReliablePolicy, decode, encode};
        use std::sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        };
        let directory = tempfile::tempdir()?;
        let release = Arc::new(tokio::sync::Notify::new());
        let attempts = Arc::new(AtomicUsize::new(0));
        let ticket = Ticket([7; 32]);
        let (client, _, _server, _unavailable) = discovery_fixture_with_services(
            directory.path(),
            Arc::clone(&release),
            axum::Router::new(),
            |mesh| {
                let attempts = Arc::clone(&attempts);
                Ok(vec![mesh.register_reliable(
                    MESH_ACTION_LIFECYCLE,
                    ReliablePolicy::control(),
                    move |_, body| {
                        let attempts = Arc::clone(&attempts);
                        async move {
                            let request: ActionLifecycleRequest = decode(&body)?;
                            let attempt = attempts.fetch_add(1, Ordering::Relaxed);
                            let result = match request.operation {
                                ActionLifecycle::Fail(actual) if actual == ticket => {
                                    if attempt == 0 {
                                        Err(LeaseRenewalFailure::Busy)
                                    } else {
                                        Ok(())
                                    }
                                }
                                ActionLifecycle::Close {
                                    ticket: actual,
                                    delivery: None,
                                } if actual == ticket => Err(LeaseRenewalFailure::Unavailable),
                                _ => anyhow::bail!("unexpected action lifecycle request"),
                            };
                            encode(&result)
                        }
                    },
                )?])
            },
        )
        .await?;
        release.notify_one();
        client
            .lifecycle_until(ActionLifecycle::Fail(ticket), Duration::from_secs(5))
            .await?;
        assert_eq!(attempts.load(Ordering::Relaxed), 2);
        let error = client
            .lifecycle_until(
                ActionLifecycle::Close {
                    ticket,
                    delivery: None,
                },
                Duration::from_secs(5),
            )
            .await
            .unwrap_err();
        assert_eq!(
            error.downcast_ref::<LeaseRenewalFailure>(),
            Some(&LeaseRenewalFailure::Unavailable)
        );
        assert_eq!(attempts.load(Ordering::Relaxed), 3);
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn route_discovery_cannot_extend_native_request_deadline() -> Result<()> {
        let start = tokio::time::Instant::now();
        let timeout = Duration::from_millis(12);
        let deadline = RequestDeadline::new(timeout)?;
        let result: Result<()> = deadline.run(std::future::pending()).await;
        assert_eq!(
            result
                .unwrap_err()
                .downcast_ref::<io::Error>()
                .map(io::Error::kind),
            Some(io::ErrorKind::TimedOut)
        );
        assert!(
            (start + timeout..=start + timeout + Duration::from_millis(1))
                .contains(&tokio::time::Instant::now())
        );
        assert!(deadline.remaining().is_err());
        let mut sent = false;
        assert!(
            deadline
                .run(async {
                    sent = true;
                    Ok(())
                })
                .await
                .is_err()
        );
        assert!(!sent);
        Ok(())
    }
}
