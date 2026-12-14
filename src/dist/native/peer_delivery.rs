//! A receiver negotiates exact content against its authorized lease. The same
//! peer transport serves committed results and worker input closures.
use anyhow::{Context, Result};

use sccache_build::process_spawn::ProtectedFile;
use sccache_cluster_identity::Role;
use std::{
    collections::BTreeMap,
    fs::File,
    future::Future,
    sync::{Arc, Mutex, Weak},
    time::{Duration, Instant},
};

use super::{BlobSourceRequest, NativeCacheClient, codec, result_target::ResultTarget};
use crate::{
    build_runtime::{
        BlobDestinationError, BlobEncoding, BlobRef, ContentId,
        wire::{BlobSource, BlobSourcePlan, MAX_SOURCE_BATCH, Ticket},
    },
    dist::{
        cluster::AsyncResponseReader,
        cluster_routes::{CompletedBody, DeliveryRoute, MeasuredReader, Route, Transfer},
    },
};

/// Cumulative route attempt costs, including failed attempts. A successful
/// route and encoded length are recorded only after content verification.
#[derive(Default)]
pub(super) struct PeerDownloadStats {
    attempts: u64,
    passes: u64,
    empty_passes: u64,
    cooldown_skips: u64,
    header_errors: u64,
    unavailable: u64,
    body_errors: u64,
    #[cfg(feature = "dist-client")]
    last_header_failure: Option<crate::dist::cluster_routes::Route>,
    headers: Duration,
    body: Duration,
    route_selection: Duration,
    route_bookkeeping: Duration,
    server_samples: u64,
    server: crate::dist::http::transport::PeerServiceTiming,
    #[cfg(feature = "dist-client")]
    route: Option<(
        crate::build_runtime::PeerId,
        crate::dist::cluster_routes::Route,
    )>,
    #[cfg(feature = "dist-client")]
    wire_bytes: Option<u64>,
    #[cfg(feature = "dist-client")]
    local_bytes: u64,
}

impl PeerDownloadStats {
    fn pass(&mut self, empty: bool) {
        self.passes = self.passes.saturating_add(1);
        self.empty_passes = self.empty_passes.saturating_add(u64::from(empty));
    }

    fn header<T>(
        &mut self,
        elapsed: Duration,
        #[cfg(feature = "dist-client")] route: Route,
        received: &Result<Option<T>>,
    ) {
        self.attempts = self.attempts.saturating_add(1);
        self.headers += elapsed;
        match received {
            Ok(Some(_)) => {}
            Ok(None) => self.unavailable = self.unavailable.saturating_add(1),
            Err(_) => {
                self.header_errors = self.header_errors.saturating_add(1);
                #[cfg(feature = "dist-client")]
                {
                    self.last_header_failure = Some(route);
                }
            }
        }
    }

    fn server_timing(&mut self, headers: &http::HeaderMap) {
        if let Some(timing) = crate::dist::http::transport::PeerServiceTiming::read(headers) {
            self.server_samples = self.server_samples.saturating_add(1);
            self.server.add(timing);
        }
    }

    fn body<T>(
        &mut self,
        elapsed: Duration,
        consumed: &Result<T>,
        #[cfg(feature = "dist-client")] route: (crate::build_runtime::PeerId, Route, Option<u64>),
    ) {
        self.body += elapsed;
        match consumed {
            Ok(_) => {
                #[cfg(feature = "dist-client")]
                {
                    let (peer, address, bytes) = route;
                    self.route = Some((peer, address));
                    self.wire_bytes = bytes;
                }
            }
            Err(error) if !error.is::<BlobDestinationError>() => {
                self.body_errors = self.body_errors.saturating_add(1);
            }
            Err(_) => {}
        }
    }
}

#[derive(Default)]
struct DecodeTiming {
    #[cfg(feature = "dist-client")]
    queue: Duration,
    #[cfg(feature = "dist-client")]
    cpu_ns: u64,
}

#[derive(Default)]
pub(super) struct BlobDeliveryStats {
    peer: PeerDownloadStats,
    #[cfg(feature = "dist-client")]
    slot_wait: Duration,
    owner_lookup: Duration,
    retry_sleep: Duration,
    #[cfg(feature = "dist-client")]
    publication_wait: Duration,
    decode: DecodeTiming,
    retained_wait: Duration,
    retained_shared: bool,
}

impl BlobDeliveryStats {
    fn report_retained(self, blob: BlobRef, start: u64, elapsed: Duration, failed: bool) {
        if failed || elapsed >= Duration::from_secs(2) {
            log::warn!(
                "retained read: blob={} bytes={} elapsed={elapsed:?} owner_lookup={:?} shared_wait={:?} shared={} headers={:?} body={:?} retry_sleep={:?} attempts={} unavailable={} failed={failed}",
                blob.id.to_hex(),
                blob.size,
                self.owner_lookup,
                self.retained_wait,
                self.retained_shared,
                self.peer.headers,
                self.peer.body,
                self.retry_sleep,
                self.peer.attempts,
                self.peer.unavailable,
            );
        }
        #[cfg(feature = "dist-client")]
        if (failed || elapsed >= Duration::from_millis(100)) && crate::latency_trace::enabled() {
            use crate::latency_trace::{LatencySpan, TraceContext, nanos, submit};
            let mut span = LatencySpan {
                context: TraceContext::request(&format!("retained-{}", rand::random::<u128>())),
                parent: None,
                links: Vec::new(),
                service: "sccache-client",
                name: "retained_blob_delivery",
                start,
                end: start.saturating_add(nanos(elapsed)),
                attributes: Vec::new(),
                error: failed,
            };
            let wait = self.retained_wait;
            let shared = self.retained_shared;
            self.annotate(&mut span, blob);
            span.attributes.extend([
                ("sccache.retained.wait_ns", nanos(wait).to_string()),
                ("sccache.retained.shared", shared.to_string()),
            ]);
            submit(vec![span]);
        }
        #[cfg(not(feature = "dist-client"))]
        let _ = start;
    }
}

#[cfg(feature = "dist-client")]
impl BlobDeliveryStats {
    fn emit(
        self,
        parent: crate::latency_trace::TraceContext,
        blob: BlobRef,
        start: u64,
        elapsed: Duration,
        failed: bool,
    ) {
        use crate::latency_trace::{LatencySpan, nanos, submit};
        let mut span = LatencySpan::child(
            parent,
            "sccache-client",
            "result_blob_delivery",
            start,
            start.saturating_add(nanos(elapsed)),
        );
        span.error = failed;
        self.annotate(&mut span, blob);
        submit(vec![span]);
    }

    fn annotate(self, span: &mut crate::latency_trace::LatencySpan, blob: BlobRef) {
        use crate::latency_trace::nanos;
        span.attributes = vec![
            ("sccache.content.id", blob.id.to_hex()),
            ("sccache.result.logical_bytes", blob.size.to_string()),
            (
                "sccache.result.route_attempts",
                self.peer.attempts.to_string(),
            ),
            ("sccache.result.route_passes", self.peer.passes.to_string()),
            (
                "sccache.result.empty_route_passes",
                self.peer.empty_passes.to_string(),
            ),
            (
                "sccache.result.cooldown_skips",
                self.peer.cooldown_skips.to_string(),
            ),
            (
                "sccache.result.header_errors",
                self.peer.header_errors.to_string(),
            ),
            (
                "sccache.result.unavailable_replies",
                self.peer.unavailable.to_string(),
            ),
            (
                "sccache.result.body_errors",
                self.peer.body_errors.to_string(),
            ),
            (
                "sccache.result.retry_sleep_ns",
                nanos(self.retry_sleep).to_string(),
            ),
            (
                "sccache.result.headers_ns",
                nanos(self.peer.headers).to_string(),
            ),
            ("sccache.result.body_ns", nanos(self.peer.body).to_string()),
            (
                "sccache.result.route_selection_ns",
                nanos(self.peer.route_selection).to_string(),
            ),
            (
                "sccache.result.route_bookkeeping_ns",
                nanos(self.peer.route_bookkeeping).to_string(),
            ),
            (
                "sccache.result.server_timing_samples",
                self.peer.server_samples.to_string(),
            ),
            (
                "sccache.result.server_request_body_ns",
                self.peer.server.body.to_string(),
            ),
            (
                "sccache.result.server_blocking_queue_ns",
                self.peer.server.queue.to_string(),
            ),
            (
                "sccache.result.server_handler_ns",
                self.peer.server.handler.to_string(),
            ),
            (
                "sccache.result.slot_wait_ns",
                nanos(self.slot_wait).to_string(),
            ),
            (
                "sccache.result.owner_lookup_ns",
                nanos(self.owner_lookup).to_string(),
            ),
            (
                "sccache.result.publication_wait_ns",
                nanos(self.publication_wait).to_string(),
            ),
            (
                "sccache.result.decoder_queue_ns",
                nanos(self.decode.queue).to_string(),
            ),
            (
                "sccache.result.decoder_cpu_ns",
                self.decode.cpu_ns.to_string(),
            ),
        ];
        span.attributes.push((
            "sccache.result.local_bytes",
            self.peer.local_bytes.to_string(),
        ));
        self.annotate_route(span);
    }

    fn annotate_route(self, span: &mut crate::latency_trace::LatencySpan) {
        if let Some(route) = self.peer.last_header_failure {
            span.attributes.push((
                "sccache.result.last_failed_route",
                route.address.to_string(),
            ));
            if let Some(source) = route.source {
                span.attributes
                    .push(("sccache.result.last_failed_source", source.to_string()));
            }
        }
        if let Some((peer, route)) = self.peer.route {
            span.attributes
                .push(("sccache.result.peer", peer.to_string()));
            span.attributes
                .push(("sccache.result.route", route.address.to_string()));
            if let Some(source) = route.source {
                span.attributes
                    .push(("sccache.result.source_address", source.to_string()));
            }
        }
        if let Some(bytes) = self.peer.wire_bytes {
            span.attributes
                .push(("sccache.result.encoded_bytes", bytes.to_string()));
        }
    }
}

/// Bound connection/response setup independently from bulk delivery. A slow
/// dead address must not consume the entire large-object transfer allowance.
#[derive(Clone, Copy)]
struct RouteBudget {
    headers: Duration,
    total: Duration,
}

impl RouteBudget {
    fn new(route: DeliveryRoute, remaining: Duration) -> Self {
        let policy = sccache_timing::timeouts();
        let headers = policy
            .peer_header_budget(route.measured.then_some(route.setup))
            .min(remaining);
        let total = policy
            .peer_transfer_margin()
            .saturating_add(Duration::from_nanos(
                u64::try_from(route.cost.saturating_mul(4)).unwrap_or(u64::MAX),
            ))
            .min(remaining);
        Self {
            headers: headers.min(total),
            total,
        }
    }
}

impl NativeCacheClient {
    pub(in crate::dist) fn source_plans(
        &self,
        ticket: Ticket,
        blobs: &[BlobRef],
    ) -> BTreeMap<ContentId, BlobSourcePlan> {
        self.source_plans_for("blob_sources", ticket, blobs)
    }

    fn source_plans_for(
        &self,
        operation: &str,
        ticket: Ticket,
        blobs: &[BlobRef],
    ) -> BTreeMap<ContentId, BlobSourcePlan> {
        crate::http_client::io_runtime().map_or_else(
            |_| BTreeMap::new(),
            |runtime| runtime.block_on(self.source_plans_async(operation, ticket, blobs)),
        )
    }

    pub(super) async fn source_plans_async(
        &self,
        operation: &str,
        ticket: Ticket,
        blobs: &[BlobRef],
    ) -> BTreeMap<ContentId, BlobSourcePlan> {
        self.source_plans_until(operation, ticket, blobs, None)
            .await
    }

    /// Retain the completed grants even when optional preflight runs out of
    /// its comparison budget; normal retrieval need not ask for them again.
    pub(super) async fn source_plans_until(
        &self,
        operation: &str,
        ticket: Ticket,
        blobs: &[BlobRef],
        deadline: Option<Instant>,
    ) -> BTreeMap<ContentId, BlobSourcePlan> {
        let mut plans = BTreeMap::new();
        for batch in blobs.chunks(MAX_SOURCE_BATCH) {
            if self.check_action().is_err() {
                break;
            }
            let timeout = deadline.map_or(self.timeout, |deadline| {
                deadline
                    .saturating_duration_since(Instant::now())
                    .min(self.timeout)
            });
            if timeout.is_zero() {
                break;
            }
            let reply: Result<Vec<BlobSourcePlan>> = self
                .control_with_timeout_async(
                    operation,
                    &BlobSourceRequest {
                        ticket,
                        blobs: batch.to_vec(),
                    },
                    timeout,
                )
                .await;
            match reply {
                Ok(reply) => {
                    if let Err(error) = BlobSourcePlan::validate_reply(batch, &reply) {
                        debug!("invalid native peer source reply: {error:#}");
                    } else {
                        plans.extend(reply.into_iter().map(|plan| (plan.blob.id, plan)));
                    }
                }
                Err(error) => debug!("native peer source discovery unavailable: {error:#}"),
            }
        }
        plans
    }

    pub(super) fn direct_candidates<'a>(
        &self,
        plan: &'a BlobSourcePlan,
    ) -> Vec<(DeliveryRoute, &'a BlobSource)> {
        self.wire_candidates(
            plan.blob,
            plan.sources.iter().filter(|source| {
                if self.is_own_worker(source.peer) {
                    return false;
                }
                #[cfg(all(feature = "dist-client", feature = "dist-server"))]
                if self.has_local_worker(source.peer) {
                    return false;
                }
                true
            }),
        )
    }

    fn wire_candidates<'a>(
        &self,
        blob: BlobRef,
        sources: impl Iterator<Item = &'a BlobSource>,
    ) -> Vec<(DeliveryRoute, &'a BlobSource)> {
        let transfer = Transfer::DownloadCas(blob.size);
        let mut candidates = sources
            .flat_map(|source| {
                self.routes
                    .delivery_routes(source.peer, Role::Node, &source.routes, transfer)
                    .into_iter()
                    .map(move |route| (route, source))
            })
            .collect::<Vec<_>>();
        candidates.sort_by_key(|(route, _)| (!route.measured, route.cost));
        candidates
    }

    /// Optional recomputation uses measured logical delivery, never a
    /// cold-route prior masquerading as verified throughput.
    #[cfg(feature = "dist-client")]
    pub(super) fn measured_result_cost(
        &self,
        missing: &BTreeMap<ContentId, u64>,
        plans: &BTreeMap<ContentId, BlobSourcePlan>,
    ) -> Option<Duration> {
        let mut service = BTreeMap::<crate::build_runtime::PeerId, u128>::new();
        let mut setup = 0_u128;
        for (&id, &size) in missing {
            let plan = plans.get(&id)?;
            if plan.blob.size != size {
                return None;
            }
            #[cfg(feature = "dist-server")]
            if self
                .local_content
                .as_ref()
                .is_some_and(|local| plan.sources.iter().any(|source| local.owns(source)))
            {
                // Local CAS service has no network rate; do not misprice it.
                return None;
            }
            let candidates = self.direct_candidates(plan);
            // An unmeasured alternative might be cheaper. Do not execute
            // unnecessarily when the available evidence cannot price it.
            let (route, source) = candidates.first()?;
            if !route.verified
                || candidates
                    .iter()
                    .any(|(candidate, other)| other.peer != source.peer && !candidate.verified)
            {
                return None;
            }
            let body = route.cost.saturating_sub(route.setup.as_nanos());
            let total = service.entry(source.peer).or_default();
            *total = total.saturating_add(body);
            setup = setup.max(route.setup.as_nanos());
        }
        // Independent producers can serve concurrently; charge each producer
        // once for its full aggregate body service, not one setup per blob.
        // This is optimistic for retrieval when the receiver is shared.
        let body = service.values().copied().max()?;
        Some(Duration::from_nanos(
            u64::try_from(body.saturating_add(setup)).ok()?,
        ))
    }

    pub(super) fn plan_prefetch(
        &self,
        plans: &BTreeMap<ContentId, BlobSourcePlan>,
        blobs: &[BlobRef],
    ) -> Vec<BlobRef> {
        blobs
            .iter()
            .copied()
            .filter(|blob| {
                plans.get(&blob.id).is_none_or(|plan| {
                    if plan
                        .sources
                        .iter()
                        .any(|source| self.is_own_worker(source.peer))
                    {
                        // The delivery path first pins or projects the local producer.
                        // A failed local acquisition requests backfill itself.
                        return false;
                    }
                    #[cfg(all(feature = "dist-client", feature = "dist-server"))]
                    if plan
                        .sources
                        .iter()
                        .any(|source| self.has_local_worker(source.peer))
                    {
                        return false;
                    }
                    self.direct_candidates(plan).is_empty()
                })
            })
            .collect()
    }

    /// Exercise the wire transport explicitly, including one-worker fixtures
    /// that intentionally send a worker's own authenticated grant over HTTP.
    #[cfg(test)]
    pub(in crate::dist) fn try_peer_blob<T>(
        &self,
        plan: &BlobSourcePlan,
        mut consume: impl FnMut(
            tokio_util::io::SyncIoBridge<MeasuredReader<AsyncResponseReader>>,
            BlobEncoding,
        ) -> Result<T>,
    ) -> Result<Option<T>> {
        crate::http_client::io_runtime()?.block_on(self.try_peer_routes(
            plan,
            self.wire_candidates(plan.blob, plan.sources.iter()),
            Instant::now() + self.timeout,
            None,
            |reader, encoding| {
                let reader = tokio_util::io::SyncIoBridge::new(reader);
                std::future::ready(tokio::task::block_in_place(|| consume(reader, encoding)))
            },
        ))
    }

    #[cfg(test)]
    pub(in crate::dist) fn test_download_owner_file(
        &self,
        ticket: Ticket,
        blob: BlobRef,
        file: std::fs::File,
    ) -> Result<ProtectedFile> {
        let file = crate::http_client::io_runtime()?.block_on(self.download_owner_target(
            OwnerRead::Result,
            ticket,
            blob,
            Some(ResultTarget::from_file(ProtectedFile::open(|| {
                Ok::<_, std::io::Error>(file)
            })?)),
            Instant::now() + self.timeout,
            None,
        ))?;
        std::sync::Arc::try_unwrap(file.into_file()?)
            .map_err(|_| anyhow::anyhow!("shared result descriptor"))
    }

    fn prime_sources(&self, plan: &BlobSourcePlan) {
        for source in &plan.sources {
            if self.is_own_worker(source.peer) {
                continue;
            }
            #[cfg(all(feature = "dist-client", feature = "dist-server"))]
            if self
                .local_content
                .as_ref()
                .is_some_and(|local| local.owns(source))
            {
                continue;
            }
            self.routes.prime(source.peer, Role::Node, &source.routes);
        }
    }

    fn note_verified_delivery(
        &self,
        plan: &BlobSourcePlan,
        peer: crate::build_runtime::PeerId,
        address: Route,
        body: Option<&CompletedBody>,
        elapsed: Duration,
        stats: Option<&mut PeerDownloadStats>,
    ) {
        let started = Instant::now();
        if let Some(body) = body {
            self.routes.verified_download(
                peer,
                address,
                body.connection,
                plan.blob.size,
                Some(body.encoded_bytes),
                elapsed,
            );
        }
        // The real request established this path; sample other advertised
        // routes away from the critical path.
        self.prime_sources(plan);
        if let Some(stats) = stats {
            stats.route_bookkeeping += started.elapsed();
        }
    }

    fn note_delivery_failure(&self, source: &BlobSource, address: Route, error: &anyhow::Error) {
        // HTTP admission/status errors do not invalidate a reachable path.
        if error.is::<tokio::time::error::Elapsed>()
            || error
                .downcast_ref::<wreq::Error>()
                .is_some_and(super::interrupted_http)
        {
            self.routes.failed(source.peer, Role::Node, address);
        }
    }

    /// The consumer verifies before success. A rejected transfer starts with
    /// a fresh consumer, and never exposes its unverified prefix.
    pub(super) async fn try_peer_blob_async<T, F, Fut>(
        &self,
        plan: &BlobSourcePlan,
        deadline: Instant,
        mut stats: Option<&mut PeerDownloadStats>,
        consume: F,
    ) -> Result<Option<T>>
    where
        F: FnMut(MeasuredReader<AsyncResponseReader>, BlobEncoding) -> Fut,
        Fut: Future<Output = Result<T>>,
    {
        let started = Instant::now();
        let candidates = self.direct_candidates(plan);
        if let Some(stats) = &mut stats {
            stats.route_selection += started.elapsed();
        }
        self.action_wait(self.try_peer_routes(plan, candidates, deadline, stats, consume))
            .await
    }

    async fn try_peer_routes<T, F, Fut>(
        &self,
        plan: &BlobSourcePlan,
        candidates: Vec<(DeliveryRoute, &BlobSource)>,
        deadline: Instant,
        mut stats: Option<&mut PeerDownloadStats>,
        mut consume: F,
    ) -> Result<Option<T>>
    where
        F: FnMut(MeasuredReader<AsyncResponseReader>, BlobEncoding) -> Fut,
        Fut: Future<Output = Result<T>>,
    {
        let blob = plan.blob;
        let mut unavailable = std::collections::BTreeSet::new();
        if let Some(stats) = stats.as_deref_mut() {
            stats.pass(candidates.is_empty());
        }
        for (route, source) in candidates {
            self.check_action()?;
            if unavailable.contains(&source.peer) {
                continue;
            }
            if !self
                .routes
                .delivery_allowed(source.peer, Role::Node, route.address)
            {
                if let Some(stats) = stats.as_deref_mut() {
                    stats.cooldown_skips = stats.cooldown_skips.saturating_add(1);
                }
                continue;
            }
            let remaining = deadline
                .saturating_duration_since(Instant::now())
                .min(self.timeout);
            if remaining.is_zero() {
                break;
            }
            let budget = RouteBudget::new(route, remaining);
            let address = route.address;
            let started = Instant::now();
            let received = self
                .receive_peer_blob(
                    blob,
                    source,
                    address,
                    budget,
                    crate::dist::http::paths::WORKER_BLOB,
                    stats.as_deref_mut(),
                )
                .await;
            if let Some(stats) = stats.as_deref_mut() {
                stats.header(
                    started.elapsed(),
                    #[cfg(feature = "dist-client")]
                    address,
                    &received,
                );
            }
            self.check_action()?;
            match received {
                Ok(Some((mut reader, encoding))) => {
                    let completion = reader.observer_mut().completion();
                    let body_started = Instant::now();
                    let consumed = consume(reader, encoding).await;
                    let elapsed = body_started.elapsed();
                    if let Some(stats) = stats.as_deref_mut() {
                        stats.body(
                            elapsed,
                            &consumed,
                            #[cfg(feature = "dist-client")]
                            (
                                source.peer,
                                address,
                                completion.get().map(|body| body.encoded_bytes),
                            ),
                        );
                    }
                    match consumed {
                        Ok(value) => {
                            self.check_action()?;
                            self.note_verified_delivery(
                                plan,
                                source.peer,
                                address,
                                completion.get(),
                                elapsed,
                                stats.as_deref_mut(),
                            );
                            return Ok(Some(value));
                        }
                        Err(error) if error.is::<BlobDestinationError>() => return Err(error),
                        Err(error) => {
                            self.check_action()?;
                            // Transport read errors are already recorded by
                            // MeasuredReader; a digest error is not a reason
                            // to suppress unrelated route traffic.
                            debug!("native peer content rejected: {error:#}");
                        }
                    }
                }
                Ok(None) => {
                    unavailable.insert(source.peer);
                }
                Err(error) => {
                    self.note_delivery_failure(source, address, &error);
                    debug!("native direct content delivery failed: {error:#}");
                }
            }
        }
        // A failed pass, including one where every route is cooling down,
        // should drive bounded authenticated recovery probes.
        self.check_action()?;
        self.prime_sources(plan);
        Ok(None)
    }

    /// Receive the original compressed archive, not a secondary CAS
    /// encoding. The exact source is pinned by the scheduler's owner lease.
    pub(super) async fn receive_peer_archive(
        &self,
        source: &BlobSource,
        blob: BlobRef,
        deadline: Instant,
    ) -> Result<MeasuredReader<AsyncResponseReader>> {
        self.routes.prime(source.peer, Role::Node, &source.routes);
        let mut last = None;
        for route in self.routes.delivery_routes(
            source.peer,
            Role::Node,
            &source.routes,
            Transfer::DownloadWire(blob.size),
        ) {
            let address = route.address;
            if !self
                .routes
                .delivery_allowed(source.peer, Role::Node, address)
            {
                continue;
            }
            let remaining = deadline
                .saturating_duration_since(Instant::now())
                .min(self.timeout);
            anyhow::ensure!(!remaining.is_zero(), "original archive deadline exceeded");
            match self
                .receive_peer_blob(
                    blob,
                    source,
                    address,
                    RouteBudget::new(route, remaining),
                    crate::dist::http::paths::WORKER_ARCHIVE,
                    None,
                )
                .await
            {
                Ok(Some((reader, BlobEncoding::Raw))) => return Ok(reader),
                Ok(Some(_)) => anyhow::bail!("worker original archive is not raw"),
                Ok(None) => anyhow::bail!("worker original archive unavailable"),
                Err(error) => {
                    self.note_delivery_failure(source, address, &error);
                    last = Some(error);
                }
            }
        }
        Err(last.unwrap_or_else(|| anyhow::anyhow!("worker archive has no route")))
    }

    async fn receive_peer_blob(
        &self,
        blob: BlobRef,
        source: &BlobSource,
        address: crate::dist::cluster_routes::Route,
        budget: RouteBudget,
        path: &str,
        stats: Option<&mut PeerDownloadStats>,
    ) -> Result<Option<(MeasuredReader<AsyncResponseReader>, BlobEncoding)>> {
        let client = self.routes.endpoint(source.peer, Role::Node, address)?;
        let started = Instant::now();
        let request = client
            .request(http::Method::POST, path)?
            .bearer_auth(&source.token)
            .header(http::header::CONTENT_TYPE, "application/octet-stream")
            .timeout(budget.total)
            .body(codec().encode(&blob)?);
        let response = tokio::time::timeout(budget.headers, request.send()).await??;
        if let Some(stats) = stats {
            stats.server_timing(response.headers());
        }
        self.routes.observe_response(
            source.peer,
            Role::Node,
            address,
            started.elapsed(),
            &response,
        );
        if matches!(
            response.status(),
            http::StatusCode::NOT_FOUND
                | http::StatusCode::UNAUTHORIZED
                | http::StatusCode::FORBIDDEN
        ) {
            return Ok(None);
        }
        let response = response.error_for_status()?;
        let encoding = BlobEncoding::from_http_value(
            response
                .headers()
                .get("x-sccache-cas-encoding")
                .context("missing peer encoding")?
                .to_str()?,
        )?;
        let reader = self.routes.measure_response_async(
            source.peer,
            Role::Node,
            address,
            response,
            blob.size,
        );
        Ok(Some((reader, encoding)))
    }
}

#[cfg(feature = "dist-client")]
impl NativeCacheClient {
    /// A negotiated manifest is not a successful result until the scheduler
    /// confirms its durable publication. Wait only to the action's deadline.
    pub(super) fn await_result_commit(
        &self,
        ticket: Ticket,
        deadline: Instant,
    ) -> Result<crate::build_runtime::ResultManifest> {
        crate::http_client::io_runtime()?
            .block_on(self.action_wait(self.await_result_commit_async(ticket, deadline)))
    }

    async fn await_result_commit_async(
        &self,
        ticket: Ticket,
        deadline: Instant,
    ) -> Result<crate::build_runtime::ResultManifest> {
        use crate::build_runtime::wire::{NativeStatus, PublicationState};
        let deadline =
            super::transport::RequestDeadline::at(tokio::time::Instant::from_std(deadline));
        anyhow::ensure!(
            self.watch_publication(ticket, false, deadline).await? == PublicationState::Ready,
            "native result publication failed"
        );
        // Manifests may be large: retrieve once over the existing bounded
        // metadata transport after the small control notification.
        let status = self
            .control_with_timeout_async(
                "status",
                &super::StatusRequest {
                    ticket,
                    preview: false,
                },
                deadline.remaining()?,
            )
            .await?;
        match status {
            NativeStatus::Ready(manifest) => Ok(manifest),
            _ => anyhow::bail!("committed result is no longer available"),
        }
    }
}

// Materialization follows output paths, not digest order. Always include the
// requested blob, then fill the batch from a monotonic scan of the remaining
// declared closure without cloning that closure or repeatedly scanning it.
#[cfg(feature = "dist-client")]
fn take_source_batch(
    declared: &BTreeMap<ContentId, u64>,
    plans: &BTreeMap<ContentId, Option<BlobSourcePlan>>,
    cursor: &mut std::ops::Bound<ContentId>,
    requested: BlobRef,
) -> Vec<BlobRef> {
    use std::ops::Bound::{Excluded, Unbounded};
    if plans.contains_key(&requested.id) {
        return Vec::new();
    }
    let mut batch = Vec::with_capacity(MAX_SOURCE_BATCH.min(declared.len()));
    batch.push(requested);
    for (&id, &size) in declared.range((*cursor, Unbounded)) {
        *cursor = Excluded(id);
        if id != requested.id && !plans.contains_key(&id) {
            batch.push(BlobRef { id, size });
            if batch.len() == MAX_SOURCE_BATCH {
                break;
            }
        }
    }
    batch
}

#[cfg(feature = "dist-client")]
pub(super) struct ResultDelivery<'a> {
    client: &'a NativeCacheClient,
    ticket: Ticket,
    declared: &'a BTreeMap<ContentId, u64>,
    plans: BTreeMap<ContentId, Option<BlobSourcePlan>>,
    cursor: std::ops::Bound<ContentId>,
    obtained: Instant,
    publication_deadline: Option<Instant>,
    trace: Option<crate::latency_trace::TraceContext>,
    trace_budget: std::sync::atomic::AtomicUsize,
    delivered: std::collections::BTreeSet<ContentId>,
    observation: crate::build_runtime::wire::ClientDeliveryObservation,
}

#[cfg(feature = "dist-client")]
impl<'a> ResultDelivery<'a> {
    pub(super) fn new(
        client: &'a NativeCacheClient,
        ticket: Ticket,
        declared: &'a BTreeMap<ContentId, u64>,
        publication_deadline: Option<Instant>,
        trace: Option<crate::latency_trace::TraceContext>,
    ) -> Self {
        Self {
            client,
            ticket,
            declared,
            plans: BTreeMap::new(),
            cursor: std::ops::Bound::Unbounded,
            obtained: Instant::now(),
            publication_deadline,
            trace,
            trace_budget: std::sync::atomic::AtomicUsize::new(0),
            delivered: std::collections::BTreeSet::new(),
            observation: crate::build_runtime::wire::ClientDeliveryObservation::default(),
        }
    }

    pub(super) fn seed(&mut self, plans: BTreeMap<ContentId, BlobSourcePlan>, obtained: Instant) {
        self.plans
            .extend(plans.into_iter().map(|(id, plan)| (id, Some(plan))));
        self.obtained = obtained;
    }

    fn refresh(&mut self, blob: BlobRef) {
        if self.obtained.elapsed() >= sccache_timing::timeouts().peer_source_lifetime() {
            self.plans.clear();
            self.cursor = std::ops::Bound::Unbounded;
            self.obtained = Instant::now();
        }
        let batch = take_source_batch(self.declared, &self.plans, &mut self.cursor, blob);
        if batch.is_empty() {
            return;
        }
        let trace = self.trace.filter(|_| {
            self.trace_budget
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
                < 32
        });
        let mut span = trace.map(|parent| {
            crate::latency_trace::SpanGuard::new(parent, "sccache-client", "result_source_planning")
        });
        let mut plans = self.client.source_plans(self.ticket, &batch);
        if let Some(span) = &mut span {
            span.succeed();
        }
        drop(span);
        self.plans.extend(
            batch
                .into_iter()
                .map(|blob| (blob.id, plans.remove(&blob.id))),
        );
    }

    pub(super) fn observation(
        &self,
        elapsed: Duration,
    ) -> crate::build_runtime::wire::ClientDeliveryObservation {
        crate::build_runtime::wire::ClientDeliveryObservation {
            selected_bytes: self.declared.values().copied().sum(),
            staging_nanoseconds: u64::try_from(elapsed.as_nanos()).unwrap_or(u64::MAX),
            ..self.observation
        }
    }

    fn record(&mut self, blob: BlobRef, local: u64) {
        if self.delivered.insert(blob.id) {
            self.observation.unique_blobs += 1;
            self.observation.local_bytes += local;
            self.observation.direct_bytes += blob.size - local;
        }
    }

    pub(super) fn download_batch(
        &mut self,
        files: &[(BlobRef, ResultTarget)],
        check: &super::LeaseCheck<'_>,
    ) -> Result<()> {
        use super::client::{RESULT_BATCH_WIDTH, valid_result_batch};
        let blobs = files.iter().map(|(blob, _)| *blob).collect::<Vec<_>>();
        anyhow::ensure!(
            valid_result_batch(&blobs),
            "invalid native result download batch"
        );
        for blob in blobs {
            check()?;
            anyhow::ensure!(
                self.declared.get(&blob.id) == Some(&blob.size),
                "undeclared native result blob"
            );
            self.refresh(blob);
        }
        let publication = tokio::sync::Mutex::new(self.publication_deadline);
        let jobs = files
            .iter()
            .map(|(blob, file)| {
                (
                    *blob,
                    self.plans.get(&blob.id).and_then(Option::as_ref),
                    file.clone(),
                )
            })
            .collect::<Vec<_>>();
        let client = self.client;
        let ticket = self.ticket;
        let trace = self.trace;
        let trace_budget = &self.trace_budget;
        let runtime = crate::http_client::io_runtime()?;
        let width =
            std::num::NonZeroUsize::new(RESULT_BATCH_WIDTH).context("zero result batch width")?;
        let completed = runtime.block_on(client.action_wait(super::map_bounded(
            jobs,
            width,
            |(blob, plan, file)| {
                let publication = &publication;
                async move {
                    // Global cap on active synchronous verification consumers.
                    // All network waits and route decisions remain on the reactor.
                    let started = Instant::now();
                    let wall = crate::latency_trace::unix_nanos();
                    let _permit = RESULT_DOWNLOAD_SLOTS.acquire().await?;
                    let mut stats = BlobDeliveryStats {
                        slot_wait: started.elapsed(),
                        ..BlobDeliveryStats::default()
                    };
                    check()?;
                    let result =
                        download_file(client, ticket, blob, plan, publication, file, &mut stats)
                            .await;
                    let elapsed = started.elapsed();
                    let local = stats.peer.local_bytes;
                    if let Some(parent) = trace
                        && (result.is_err()
                            || elapsed >= Duration::from_millis(100)
                            || blob.size >= 1 << 20)
                        && trace_budget.fetch_add(1, std::sync::atomic::Ordering::Relaxed) < 32
                    {
                        stats.emit(parent, blob, wall, elapsed, result.is_err());
                    }
                    result?;
                    check()?;
                    Ok((blob, local))
                }
            },
        )))?;
        self.publication_deadline = publication.into_inner();
        for (blob, local) in completed {
            self.record(blob, local);
        }
        Ok(())
    }
}

/// A fixed host-wide ceiling for active decode/write consumers, shared
/// across actions. Per-action batching is smaller to leave other builds room.
#[cfg(feature = "dist-client")]
static RESULT_DOWNLOAD_SLOTS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(32);

#[cfg(feature = "dist-client")]
fn thread_cpu_ns() -> u64 {
    let time = rustix::time::clock_gettime(rustix::time::ClockId::ThreadCPUTime);
    u64::try_from(time.tv_sec)
        .unwrap_or_default()
        .saturating_mul(1_000_000_000)
        .saturating_add(u64::try_from(time.tv_nsec).unwrap_or_default())
}

async fn verify_file(
    reader: MeasuredReader<AsyncResponseReader>,
    encoding: BlobEncoding,
    blob: BlobRef,
    destination: Option<ResultTarget>,
) -> Result<(DecodeTiming, ResultTarget)> {
    // Bridge only the existing synchronous CAS decoder/write sink. Buffer
    // small frame-header reads rather than crossing the runtime for each one.
    let reader =
        std::io::BufReader::with_capacity(64 * 1024, tokio_util::io::SyncIoBridge::new(reader));
    #[cfg(feature = "dist-client")]
    let queued = Instant::now();
    tokio::task::spawn_blocking(move || {
        #[cfg(feature = "dist-client")]
        let queue = queued.elapsed();
        #[cfg(feature = "dist-client")]
        let cpu = thread_cpu_ns();
        let file = match destination {
            Some(target) => target,
            None => ResultTarget::temporary()?,
        };
        file.transfer(reader, encoding, blob)?;
        Ok((
            DecodeTiming {
                #[cfg(feature = "dist-client")]
                queue,
                #[cfg(feature = "dist-client")]
                cpu_ns: thread_cpu_ns().saturating_sub(cpu),
            },
            file,
        ))
    })
    .await
    .context(BlobDestinationError)?
}

#[cfg(all(feature = "dist-client", feature = "dist-server"))]
fn local_verified_content(
    content: crate::dist::WorkerBlobSource,
    blob: BlobRef,
    destination: Option<ResultTarget>,
) -> Result<ResultTarget> {
    use crate::dist::WorkerBlobSource;
    use rustix::fs::{OFlags, fcntl_getfl};
    use std::io::Seek;
    let content = match content {
        WorkerBlobSource::Physical(mut file, BlobEncoding::Raw)
            if destination.is_none() && fcntl_getfl(&file)? & OFlags::ACCMODE == OFlags::RDONLY =>
        {
            // Return the same immutable inode that we verified, not a second
            // materialization. The open descriptor survives CAS unlink/eviction.
            file.rewind()?;
            super::copy_verified(&mut file, blob, std::io::sink())?;
            file.rewind()?;
            return Ok(ResultTarget::from_file(ProtectedFile::open(|| {
                Ok::<_, std::io::Error>(file)
            })?));
        }
        content => content,
    };
    let target = match destination {
        Some(target) => target,
        None => ResultTarget::temporary()?,
    };
    match content {
        WorkerBlobSource::Physical(mut reader, BlobEncoding::Raw) => {
            if let Some(file) = target.as_file() {
                super::stage_local_candidate(
                    crate::build_runtime::OpenedBlob::File(reader),
                    blob,
                    file,
                )?;
            } else {
                reader.rewind()?;
                target.transfer(reader, BlobEncoding::Raw, blob)?;
            }
        }
        WorkerBlobSource::Physical(reader, encoding) => target.transfer(reader, encoding, blob)?,
        WorkerBlobSource::Logical(reader) => target.transfer(reader, BlobEncoding::Raw, blob)?,
    }
    Ok(target)
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum OwnerRead {
    Result,
    Retained,
}

impl OwnerRead {
    const fn rpc(self) -> &'static str {
        match self {
            Self::Result => "blob_sources",
            Self::Retained => "retain_sources",
        }
    }
}

type VerifiedFile = (DecodeTiming, Arc<ProtectedFile>);
type RetainedSlot = tokio::sync::Mutex<Option<Arc<ProtectedFile>>>;

/// Only in-flight transfers and active readers share a verified descriptor.
/// No second persistent client CAS and no cached failure.
#[derive(Default)]
pub(super) struct RetainedReads {
    slots: Mutex<BTreeMap<(ContentId, u64), RetainedEntry>>,
}

#[derive(Default)]
struct RetainedEntry {
    pending: Weak<RetainedSlot>,
    verified: Weak<ProtectedFile>,
}

struct RetainedRead {
    result: Result<Option<VerifiedFile>>,
    wait: Duration,
    shared: bool,
}

impl RetainedReads {
    fn slot(&self, blob: BlobRef) -> Result<Arc<RetainedSlot>> {
        let mut slots = self
            .slots
            .lock()
            .map_err(|_| anyhow::anyhow!("retained read registry poisoned"))?;
        slots.retain(|_, entry| {
            entry.pending.strong_count() != 0 || entry.verified.strong_count() != 0
        });
        let entry = slots.entry((blob.id, blob.size)).or_default();
        if let Some(slot) = entry.pending.upgrade() {
            return Ok(slot);
        }
        let slot = Arc::new(RetainedSlot::new(entry.verified.upgrade()));
        entry.pending = Arc::downgrade(&slot);
        drop(slots);
        Ok(slot)
    }

    async fn retrieve<F, Fut>(&self, blob: BlobRef, deadline: Instant, fetch: F) -> RetainedRead
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = Result<Option<VerifiedFile>>>,
    {
        let mut wait = Duration::ZERO;
        let mut shared = false;
        let result = async {
            let slot = self.slot(blob)?;
            let started = Instant::now();
            let acquired = tokio::time::timeout_at(deadline.into(), slot.lock()).await;
            wait = started.elapsed();
            let mut guard = acquired.context("waiting for retained content transfer")?;
            anyhow::ensure!(
                Instant::now() < deadline,
                "native worker-owned content unavailable"
            );
            if let Some(file) = guard.as_ref() {
                shared = true;
                return Ok(Some((DecodeTiming::default(), Arc::clone(file))));
            }
            let result = fetch().await?;
            let Some((_, file)) = &result else {
                return Ok(result);
            };
            *guard = Some(Arc::clone(file));
            drop(guard);
            // The slot remains pinned here, so newly arriving readers can
            // use it before the weak active-consumer entry is published.
            self.slots
                .lock()
                .map_err(|_| anyhow::anyhow!("retained read registry poisoned"))?
                .get_mut(&(blob.id, blob.size))
                .context("missing live retained read entry")?
                .verified = Arc::downgrade(file);
            Ok(result)
        }
        .await;
        RetainedRead {
            result,
            wait,
            shared,
        }
    }
}

/// A duplicated descriptor would share the file offset with every consumer.
/// Reopen the pinned inode read-only to give each reader an independent
/// cursor without copying the verified payload or exposing writable content.
fn retained_reader(file: &File) -> Result<File> {
    use std::os::fd::AsRawFd;
    File::open(format!("/proc/self/fd/{}", file.as_raw_fd()))
        .context("open independent retained content reader")
}

/// An independently positioned read-only descriptor for verified retained
/// bytes. The shared backing file remains pinned only for active consumers.
pub struct RetainedFile {
    reader: File,
    verified: Arc<ProtectedFile>,
}

impl RetainedFile {
    fn new(verified: Arc<ProtectedFile>) -> Result<Self> {
        Ok(Self {
            reader: retained_reader(&verified)?,
            verified,
        })
    }

    /// The metadata of the pinned verified inode.
    /// # Errors
    /// The descriptor cannot be inspected.
    pub fn metadata(&self) -> std::io::Result<std::fs::Metadata> {
        self.verified.metadata()
    }

    #[cfg(feature = "dist-client")]
    pub(crate) fn into_parts(self) -> (File, Arc<ProtectedFile>) {
        (self.reader, self.verified)
    }
}

impl std::io::Read for RetainedFile {
    fn read(&mut self, bytes: &mut [u8]) -> std::io::Result<usize> {
        std::io::Read::read(&mut self.reader, bytes)
    }
}

impl NativeCacheClient {
    /// Retrieve a retained artifact using the existing async owner path.
    /// No synchronous runtime re-entry or occupied blocking thread during
    /// scheduler/peer waits.
    pub(crate) async fn download_retained_async(
        &self,
        group: Ticket,
        blob: BlobRef,
    ) -> Result<RetainedFile> {
        let started = Instant::now();
        let wall = crate::latency_trace::unix_nanos();
        let mut stats = BlobDeliveryStats::default();
        let result = self
            .download_owner_target(
                OwnerRead::Retained,
                group,
                blob,
                None,
                started + self.timeout,
                Some(&mut stats),
            )
            .await
            .and_then(ResultTarget::into_file)
            .and_then(RetainedFile::new);
        stats.report_retained(blob, wall, started.elapsed(), result.is_err());
        result
    }

    #[cfg(all(feature = "dist-client", feature = "dist-server"))]
    async fn try_local_content(
        &self,
        plan: &BlobSourcePlan,
        deadline: Instant,
        destination: Option<ResultTarget>,
    ) -> Result<Option<(DecodeTiming, ResultTarget)>> {
        use crate::build_runtime::wire::BlobRecipient;
        self.check_action()?;
        let Some(source) = plan
            .sources
            .iter()
            .find(|source| self.has_local_worker(source.peer))
            .cloned()
        else {
            return Ok(None);
        };
        if Instant::now() >= deadline {
            return Ok(None);
        }
        let Some((local, sender)) = self.local_worker(source.peer)? else {
            return Ok(None);
        };
        let recipient = BlobRecipient::Node(sender);
        let local = local.clone();
        let blob = plan.blob;
        let queued = Instant::now();
        let result =
            tokio::task::spawn_blocking(move || -> Result<Option<(DecodeTiming, ResultTarget)>> {
                if Instant::now() >= deadline {
                    return Ok(None);
                }
                let queue = queued.elapsed();
                let Some(content) = local.open(&source, blob, recipient)? else {
                    return Ok(None);
                };
                let cpu = thread_cpu_ns();
                let started = Instant::now();
                let file = local_verified_content(content, blob, destination)?;
                local.observe_read(blob.size, started.elapsed());
                Ok(Some((
                    DecodeTiming {
                        queue,
                        cpu_ns: thread_cpu_ns().saturating_sub(cpu),
                    },
                    file,
                )))
            })
            .await;
        match result {
            Ok(Ok(timing)) => {
                self.check_action()?;
                Ok(timing)
            }
            Ok(Err(error)) if error.is::<BlobDestinationError>() => Err(error),
            Ok(Err(error)) => {
                debug!("local CAS content rejected: {error:#}");
                self.check_action()?;
                Ok(None)
            }
            Err(error) => Err(anyhow::Error::from(error).context(BlobDestinationError)),
        }
    }

    async fn try_result_target(
        &self,
        plan: &BlobSourcePlan,
        deadline: Instant,
        destination: Option<ResultTarget>,
        stats: Option<&mut PeerDownloadStats>,
    ) -> Result<Option<(DecodeTiming, ResultTarget)>> {
        #[cfg(all(feature = "dist-client", feature = "dist-server"))]
        if let Some((timing, file)) = self
            .try_local_content(plan, deadline, destination.clone())
            .await?
        {
            if let Some(stats) = stats {
                stats.local_bytes = stats.local_bytes.saturating_add(plan.blob.size);
            }
            return Ok(Some((timing, file)));
        }
        self.try_peer_blob_async(plan, deadline, stats, |reader, encoding| {
            verify_file(reader, encoding, plan.blob, destination.clone())
        })
        .await
    }

    /// Recover exact owner grants without relaying payloads through the
    /// scheduler. Verification writes into the caller's private descriptor.
    pub(super) async fn download_owner_target(
        &self,
        operation: OwnerRead,
        ticket: Ticket,
        blob: BlobRef,
        destination: Option<ResultTarget>,
        deadline: Instant,
        mut stats: Option<&mut BlobDeliveryStats>,
    ) -> Result<ResultTarget> {
        let mut delay = Duration::from_millis(10);
        loop {
            self.check_action()?;
            let remaining = deadline.saturating_duration_since(Instant::now());
            anyhow::ensure!(
                !remaining.is_zero(),
                "native worker-owned content unavailable"
            );
            let started = Instant::now();
            let reply: Result<Vec<BlobSourcePlan>> = self
                .control_with_timeout_async(
                    operation.rpc(),
                    &BlobSourceRequest {
                        ticket,
                        blobs: vec![blob],
                    },
                    remaining,
                )
                .await;
            if let Some(stats) = stats.as_deref_mut() {
                stats.owner_lookup += started.elapsed();
            }
            match reply {
                Ok(plans) => {
                    BlobSourcePlan::validate_reply(&[blob], &plans)?;
                    let plan = &plans[0];
                    // Each reader negotiates its own exact authorization before
                    // sharing an in-flight verified transfer. An empty plan
                    // cannot borrow another request's owner grant.
                    let result = if operation == OwnerRead::Retained
                        && destination.is_none()
                        && !plan.sources.is_empty()
                    {
                        let peer_stats = stats.as_deref_mut().map(|stats| &mut stats.peer);
                        let read = self
                            .retained_reads
                            .retrieve(blob, deadline, move || async move {
                                self.try_result_target(plan, deadline, None, peer_stats)
                                    .await?
                                    .map(|(timing, target)| Ok((timing, target.into_file()?)))
                                    .transpose()
                            })
                            .await;
                        if let Some(stats) = stats.as_deref_mut() {
                            stats.retained_wait += read.wait;
                            stats.retained_shared = read.shared;
                        }
                        read.result?
                            .map(|(timing, file)| (timing, ResultTarget::File(file)))
                    } else {
                        self.try_result_target(
                            plan,
                            deadline,
                            destination.clone(),
                            stats.as_deref_mut().map(|stats| &mut stats.peer),
                        )
                        .await?
                    };
                    if let Some((timing, file)) = result {
                        self.check_action()?;
                        if let Some(stats) = stats.as_deref_mut() {
                            stats.decode = timing;
                        }
                        return Ok(file);
                    }
                }
                Err(error) if super::retryable_transport_error(&error) => {
                    debug!("native owner source discovery failed: {error:#}");
                }
                Err(error) => return Err(error),
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            anyhow::ensure!(
                !remaining.is_zero(),
                "native worker-owned content unavailable"
            );
            let sleeping = Instant::now();
            tokio::time::sleep(delay.min(remaining)).await;
            if let Some(stats) = stats.as_deref_mut() {
                stats.retry_sleep += sleeping.elapsed();
            }
            delay = (delay * 2).min(Duration::from_millis(200));
        }
    }
}

#[cfg(feature = "dist-client")]
async fn download_file(
    client: &NativeCacheClient,
    ticket: Ticket,
    blob: BlobRef,
    plan: Option<&BlobSourcePlan>,
    publication: &tokio::sync::Mutex<Option<Instant>>,
    destination: ResultTarget,
    stats: &mut BlobDeliveryStats,
) -> Result<()> {
    let deadline = Instant::now() + client.timeout;
    if let Some(plan) = plan
        && plan.blob == blob
        && let Some((timing, _)) = client
            .try_result_target(
                plan,
                deadline,
                Some(destination.clone()),
                Some(&mut stats.peer),
            )
            .await?
    {
        stats.decode = timing;
        return Ok(());
    }
    let started = Instant::now();
    {
        // Failed direct reads share one publication wait. Every subsequent
        // source negotiation remains metadata-only.
        let mut pending = publication.lock().await;
        if let Some(deadline) = *pending {
            client.await_result_commit_async(ticket, deadline).await?;
            *pending = None;
        }
    }
    stats.publication_wait += started.elapsed();
    client
        .download_owner_target(
            OwnerRead::Result,
            ticket,
            blob,
            Some(destination),
            Instant::now() + client.timeout,
            Some(stats),
        )
        .await
        .map(|_| ())
}

#[cfg(all(test, feature = "dist-client"))]
mod tests {
    use super::*;
    use std::ops::Bound;

    #[test]
    fn delivery_trace_identifies_the_exact_requested_content() {
        let bytes = b"distinct artifact";
        let blob = BlobRef {
            id: ContentId::of(bytes),
            size: bytes.len() as u64,
        };
        let expected = blob.id.to_hex();
        for name in ["result_blob_delivery", "retained_blob_delivery"] {
            let mut span =
                crate::latency_trace::LatencySpan::standalone("sccache-client", name, 1, 2);
            BlobDeliveryStats::default().annotate(&mut span, blob);
            let attributes: BTreeMap<_, _> = span.attributes.into_iter().collect();
            assert_eq!(attributes["sccache.content.id"], expected);
            assert_eq!(
                attributes["sccache.result.logical_bytes"],
                blob.size.to_string()
            );
        }
    }

    fn retained_fixture(bytes: &[u8]) -> Result<VerifiedFile> {
        use std::io::Write;
        let mut file = ProtectedFile::open(tempfile::tempfile)?;
        file.write_all(bytes)?;
        Ok((DecodeTiming::default(), Arc::new(file)))
    }

    #[tokio::test]
    async fn concurrent_retained_reads_share_bytes_but_not_cursors() -> Result<()> {
        use std::io::Read;
        let reads = RetainedReads::default();
        let data = b"verified artifact";
        let blob = BlobRef {
            id: ContentId::of(data),
            size: data.len() as u64,
        };
        let deadline = Instant::now() + Duration::from_secs(5);
        let (release, gate) = tokio::sync::oneshot::channel::<()>();
        let mut first = Box::pin(reads.retrieve(blob, deadline, || async {
            gate.await?;
            Ok(Some(retained_fixture(data)?))
        }));
        assert!(futures::poll!(first.as_mut()).is_pending());
        let mut second = Box::pin(reads.retrieve(blob, deadline, || async {
            anyhow::bail!("duplicate concurrent content transfer")
        }));
        assert!(futures::poll!(second.as_mut()).is_pending());
        // Unrelated content remains available while this transfer is pending.
        let other_data = b"other";
        let other = BlobRef {
            id: ContentId::of(other_data),
            size: other_data.len() as u64,
        };
        let unrelated = reads
            .retrieve(other, deadline, || async {
                Ok(Some(retained_fixture(other_data)?))
            })
            .await
            .result?
            .context("unrelated content missing")?
            .1;
        let mut bytes = Vec::new();
        retained_reader(&unrelated)?.read_to_end(&mut bytes)?;
        assert_eq!(bytes, other_data);
        release
            .send(())
            .map_err(|()| anyhow::anyhow!("leader dropped"))?;
        let (first, second) = tokio::join!(first, second);
        let first = first.result?.context("first content missing")?.1;
        let second = second.result?.context("second content missing")?.1;
        let mut left = RetainedFile::new(first)?;
        let mut right = RetainedFile::new(second)?;
        // A new consumer joining after the network transfer completed
        // still shares the verified bytes while these readers are alive.
        let late = reads
            .retrieve(blob, deadline, || async {
                anyhow::bail!("duplicate transfer during an active read")
            })
            .await
            .result?
            .context("late reader missing content")?
            .1;
        let mut late = RetainedFile::new(late)?;
        let mut prefix = [0; 4];
        left.read_exact(&mut prefix)?;
        assert_eq!(&prefix, b"veri");
        bytes.clear();
        right.read_to_end(&mut bytes)?;
        assert_eq!(bytes, data);
        bytes.clear();
        left.read_to_end(&mut bytes)?;
        assert_eq!(bytes, &data[4..]);
        bytes.clear();
        late.read_to_end(&mut bytes)?;
        assert_eq!(bytes, data);
        drop((left, right, late));
        let missing = reads.retrieve(blob, deadline, || async { Ok(None) }).await;
        assert!(
            missing.result?.is_none(),
            "historical payload remained pinned"
        );
        Ok(())
    }

    #[tokio::test]
    async fn cancelled_retained_transfer_does_not_poison_other_readers() -> Result<()> {
        use std::io::Read;
        let reads = RetainedReads::default();
        let data = b"second attempt";
        let blob = BlobRef {
            id: ContentId::of(data),
            size: data.len() as u64,
        };
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut first = Box::pin(reads.retrieve(blob, deadline, std::future::pending));
        assert!(futures::poll!(first.as_mut()).is_pending());
        let mut second = Box::pin(reads.retrieve(blob, deadline, || async {
            Ok(Some(retained_fixture(data)?))
        }));
        assert!(futures::poll!(second.as_mut()).is_pending());
        drop(first);
        let file = second
            .await
            .result?
            .context("cancelled leader blocked waiter")?
            .1;
        let mut bytes = Vec::new();
        RetainedFile::new(file)?.read_to_end(&mut bytes)?;
        assert_eq!(bytes, data);
        // No resident payload cache: a later independent request revalidates
        // delivery instead of pinning every historical intermediate.
        let missing = reads.retrieve(blob, deadline, || async { Ok(None) }).await;
        assert!(missing.result?.is_none());
        Ok(())
    }

    #[cfg(feature = "dist-server")]
    async fn local_delivery_identity() -> Result<(
        tempfile::TempDir,
        std::net::TcpListener,
        std::net::SocketAddr,
        std::sync::Arc<sccache_cluster_identity::PeerCredentials>,
        crate::build_runtime::PeerId,
    )> {
        use sccache_cluster_identity::{
            ClusterCa, Identity, PeerConfig, PeerCredentials, TlsCredentials,
        };
        use std::sync::Arc;
        let root = tempfile::tempdir()?;
        let ca = ClusterCa::open(&root.path().join("ca-key.pem"))?;
        let ca_path = root.path().join("trust.pem");
        std::fs::write(&ca_path, ca.certificate().to_pem()?)?;
        let scheduler_id = Identity::open(&root.path().join("scheduler.pem"))?.id()?;
        let directory = root.path().join("client");
        std::fs::create_dir(&directory)?;
        let identity = Identity::open(&directory.join("key.pem"))?;
        let client_id = identity.id()?;
        let leaf = ca.issue(&identity.request()?, Role::Node, 1)?;
        TlsCredentials::new(identity, leaf, ca.certificate().clone(), Role::Node)?
            .persist(&directory.join("leaf.der"))?;
        // Reserve an address without accepting any connection. The successful
        // read therefore cannot have traversed the worker HTTPS transport.
        let unavailable = std::net::TcpListener::bind("127.0.0.1:0")?;
        let address = unavailable.local_addr()?;
        let peer = Arc::new(
            PeerCredentials::open(
                PeerConfig {
                    directory,
                    ca_certificate: ca_path,
                    scheduler_id,
                },
                address,
                Role::Node,
                || anyhow::bail!("persisted client identity should not re-enroll"),
            )
            .await?,
        );
        Ok((root, unavailable, address, peer, client_id))
    }

    #[cfg(feature = "dist-server")]
    #[test]
    fn retained_raw_content_preserves_verified_read_only_inode() -> Result<()> {
        use crate::dist::WorkerBlobSource;
        use std::{io::Read, os::unix::fs::MetadataExt};
        let root = tempfile::tempdir()?;
        let path = root.path().join("resident");
        let bytes = b"resident immutable content";
        std::fs::write(&path, bytes)?;
        let file = std::fs::File::open(&path)?;
        let expected = file.metadata()?;
        let blob = BlobRef {
            id: ContentId::of(bytes),
            size: bytes.len() as u64,
        };
        let file = local_verified_content(
            WorkerBlobSource::Physical(file, BlobEncoding::Raw),
            blob,
            None,
        )?
        .into_file()?;
        assert_eq!(file.metadata()?.ino(), expected.ino());
        assert_eq!(file.metadata()?.dev(), expected.dev());
        std::fs::remove_file(&path)?;
        let mut received = Vec::new();
        (&*file).read_to_end(&mut received)?;
        assert_eq!(received, bytes);
        std::fs::write(&path, b"corrupt immutable content")?;
        assert!(
            local_verified_content(
                WorkerBlobSource::Physical(std::fs::File::open(path)?, BlobEncoding::Raw),
                blob,
                None
            )
            .is_err()
        );
        Ok(())
    }

    #[cfg(feature = "dist-server")]
    #[test]
    fn local_raw_result_delivery_preserves_private_destination() -> Result<()> {
        use crate::dist::WorkerBlobSource;
        let root = tempfile::tempdir()?;
        let path = root.path().join("resident");
        let output = root.path().join("output");
        let bytes = b"immutable local result";
        std::fs::write(&path, bytes)?;
        std::fs::write(&output, b"old longer result to replace")?;
        let blob = BlobRef {
            id: ContentId::of(bytes),
            size: bytes.len() as u64,
        };
        let destination = Arc::new(ProtectedFile::open(|| {
            std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(&output)
        })?);
        local_verified_content(
            WorkerBlobSource::Physical(std::fs::File::open(&path)?, BlobEncoding::Raw),
            blob,
            Some(ResultTarget::File(Arc::clone(&destination))),
        )?;
        assert_eq!(std::fs::read(&output)?, bytes);
        std::fs::write(&output, b"caller mutation")?;
        assert_eq!(std::fs::read(&path)?, bytes);
        std::fs::write(&path, b"invalid local result")?;
        assert!(
            local_verified_content(
                WorkerBlobSource::Physical(std::fs::File::open(&path)?, BlobEncoding::Raw),
                blob,
                Some(ResultTarget::File(destination)),
            )
            .is_err()
        );
        Ok(())
    }

    #[cfg(feature = "dist-server")]
    #[tokio::test]
    async fn services_using_one_peer_reuse_connections_and_route_evidence() -> Result<()> {
        use crate::dist::cluster::PeerTransport;
        use std::sync::Arc;
        let (_root, _unavailable, address, peer, _) = local_delivery_identity().await?;
        let transport = PeerTransport::new(peer);
        let url = url::Url::parse(&format!("https://{address}"))?;
        let cache = NativeCacheClient::new(&url, transport.clone(), Duration::from_secs(2), 1024)?;
        let (_, control_routes) = transport.into_parts();
        let worker = crate::build_runtime::PeerId::from_digest([7; 32]);
        let route = Route::unbound(address);
        let connection = control_routes.endpoint(worker, Role::Node, route)?;
        let reused = cache.routes.endpoint(worker, Role::Node, route)?;
        assert!(
            Arc::ptr_eq(&connection, &reused),
            "duplicate connection pools for a single peer"
        );
        let routes = sccache_peer_identity::RouteSet::new(address, []);
        control_routes.failed(worker, Role::Node, route);
        assert!(
            cache
                .routes
                .delivery_routes(worker, Role::Node, &routes, Transfer::DownloadCas(1024))
                .is_empty()
        );
        Ok(())
    }

    #[cfg(feature = "dist-server")]
    #[tokio::test]
    async fn cached_package_lookup_and_acquisition_need_no_scheduler_route() -> Result<()> {
        use crate::{
            build_runtime::{
                ArchiveLength, NativeStore, PackageCompression, PackageDecoder, PackageIdentity,
                PackageImportLimits,
            },
            dist::{cluster::PeerTransport, http::PackageService, native::PackageLocator},
        };
        use sha2::{Digest, Sha256};
        use std::sync::Arc;
        let (root, _unavailable, address, peer, sender) = local_delivery_identity().await?;
        let store = NativeStore::open(&root.path().join("cas"))?;
        let config: crate::config::server::Config =
            toml::from_str(crate::config::WORKER_CONFIG_FIXTURE)?;
        let mut config = config.native_worker;
        let limits = PackageImportLimits {
            retain_original: true,
            max_concurrent_imports: 2,
            max_archive_bytes: 1 << 20,
            max_entries: 100,
            max_expanded_bytes: 4 << 20,
            max_tar_bytes: 5 << 20,
            max_metadata_bytes: 1 << 20,
            decoder_memory_bytes: 512 << 20,
            decoder_timeout_secs: 120,
        };
        config.package_import = Some(limits);
        let mut tar = tar::Builder::new(Vec::new());
        let mut header = tar::Header::new_gnu();
        header.set_mode(0o644);
        header.set_size(4);
        header.set_cksum();
        tar.append_data(&mut header, "package/content", &b"data"[..])?;
        let archive = tar.into_inner()?;
        let identity = PackageIdentity {
            sha256: Sha256::digest(&archive).into(),
            compression: PackageCompression::Tar,
        };
        let verified = store.import_package(
            identity,
            ArchiveLength::Exact(archive.len() as u64),
            limits.policy()?,
            &archive[..],
            PackageDecoder::InProcess,
        )?;
        let expected = verified.receipt();
        let service =
            Arc::new(PackageService::new(store, &config)?.context("missing package service")?);
        let local = super::super::LocalContent::new(
            sender,
            |_, _, _| Ok(None),
            None,
            Some(Box::new(move |client| {
                anyhow::ensure!(client == sender, "wrong local package principal");
                Ok(Some(Arc::clone(&service)))
            })),
            None,
            None,
        );
        let client = NativeCacheClient::new(
            &url::Url::parse(&format!("https://{address}"))?,
            PeerTransport::new(peer),
            Duration::from_secs(2),
            1 << 20,
        )?
        .with_local_content(local)?;
        let result = client
            .lookup_package(identity)
            .await?
            .context("local package not found")?;
        assert_eq!(result, expected);
        let result = client
            .acquire_package(&PackageLocator {
                identity,
                expected_size: Some(archive.len() as u64),
                upstream: "repo".into(),
                path: "package.tar".into(),
            })
            .await?;
        assert!(result.reused);
        assert_eq!(result.package, expected);
        Ok(())
    }

    #[cfg(feature = "dist-server")]
    async fn assert_local_destination_terminal(
        client: &NativeCacheClient,
        mut with_alternate: BlobSourcePlan,
        address: std::net::SocketAddr,
    ) -> Result<()> {
        let read_only = tempfile::NamedTempFile::new()?;
        let read_only = Arc::new(ProtectedFile::open(|| File::open(read_only.path()))?);
        let original = read_only
            .set_len(0)
            .err()
            .context("read-only fixture accepted truncation")?;
        with_alternate.sources.push(BlobSource {
            peer: crate::build_runtime::PeerId::from_digest([9; 32]),
            routes: sccache_peer_identity::RouteSet::new(address, []),
            token: "alternate".into(),
        });
        let mut stats = PeerDownloadStats::default();
        let error = client
            .try_result_target(
                &with_alternate,
                Instant::now() + Duration::from_secs(2),
                Some(ResultTarget::File(read_only)),
                Some(&mut stats),
            )
            .await
            .err()
            .context("read-only destination accepted")?;
        assert!(error.is::<BlobDestinationError>(), "{error:#}");
        assert_eq!(
            error
                .downcast_ref::<std::io::Error>()
                .and_then(std::io::Error::raw_os_error),
            original.raw_os_error()
        );
        assert_eq!(
            stats.attempts, 0,
            "local sink failure must not trigger a network transfer"
        );
        Ok(())
    }

    #[cfg(feature = "dist-server")]
    fn local_result_source(
        client_id: crate::build_runtime::PeerId,
        blob: BlobRef,
        source: std::sync::Arc<[u8]>,
    ) -> crate::dist::native::LocalContent {
        use crate::build_runtime::wire::BlobRecipient;
        use crate::dist::{WorkerBlobSource, native::LocalContent};
        use std::{io::Write, sync::Arc};
        LocalContent::new(
            client_id,
            move |requested, recipient, grant| {
                if requested != blob || recipient != BlobRecipient::Node(client_id) {
                    return Ok(None);
                }
                match grant {
                    "physical" => {
                        let mut file = tempfile::tempfile()?;
                        file.write_all(source.as_ref())?;
                        std::io::Seek::rewind(&mut file)?;
                        Ok(Some(WorkerBlobSource::Physical(file, BlobEncoding::Raw)))
                    }
                    "projected" => Ok(Some(WorkerBlobSource::Logical(Box::new(
                        std::io::Cursor::new(Arc::clone(&source)),
                    )))),
                    "corrupt" => Ok(Some(WorkerBlobSource::Logical(Box::new(
                        std::io::Cursor::new(b"wrong"),
                    )))),
                    _ => Ok(None),
                }
            },
            None,
            None,
            None,
            None,
        )
    }

    // The local path must work without any listening worker network endpoint,
    // yet still reject a wrong grant or corrupted stored content.
    #[cfg(feature = "dist-server")]
    #[tokio::test]
    async fn local_result_delivery_verifies_content_without_a_network_route() -> Result<()> {
        use std::{os::unix::fs::FileExt, sync::Arc};
        let (_root, _unavailable, address, peer, client_id) = local_delivery_identity().await?;
        let peer_id = client_id;
        let contents = b"exact worker-owned result bytes".repeat(1 << 16);
        let payload: Arc<[u8]> = contents.into();
        let blob = BlobRef {
            id: ContentId::of(payload.as_ref()),
            size: u64::try_from(payload.len())?,
        };
        let local = local_result_source(client_id, blob, Arc::clone(&payload));
        let client = NativeCacheClient::new(
            &url::Url::parse(&format!("https://{address}"))?,
            crate::dist::cluster::PeerTransport::new(peer),
            Duration::from_secs(2),
            1024,
        )?
        .with_local_content(local.clone())?;
        let plan = |token: &str| BlobSourcePlan {
            blob,
            sources: vec![BlobSource {
                peer: peer_id,
                routes: sccache_peer_identity::RouteSet::new(address, []),
                token: token.to_owned(),
            }],
        };
        let mut destination = Arc::new(ProtectedFile::open(tempfile::tempfile)?);
        for grant in ["physical", "projected"] {
            let mut stats = PeerDownloadStats::default();
            let result = client
                .try_result_target(
                    &plan(grant),
                    Instant::now() + Duration::from_secs(2),
                    Some(ResultTarget::File(Arc::clone(&destination))),
                    Some(&mut stats),
                )
                .await?;
            assert!(result.is_some(), "authorized local content did not resolve");
            let mut bytes = vec![0; payload.len()];
            destination.read_exact_at(&mut bytes, 0)?;
            assert_eq!(bytes.as_slice(), payload.as_ref());
            assert_eq!(stats.local_bytes, blob.size);
            assert_eq!(stats.attempts, 0);
        }
        let rates = local.rates();
        assert!(rates.read_bytes_per_second.is_some_and(|rate| rate > 0));
        assert!(rates.write_bytes_per_second.is_none());
        assert_local_destination_terminal(&client, plan("physical"), address).await?;
        for grant in ["missing", "corrupt"] {
            destination = Arc::new(ProtectedFile::open(tempfile::tempfile)?);
            assert!(
                client
                    .try_local_content(
                        &plan(grant),
                        Instant::now() + Duration::from_secs(2),
                        Some(ResultTarget::File(Arc::clone(&destination)))
                    )
                    .await?
                    .is_none()
            );
        }
        assert_eq!(
            local.rates(),
            rates,
            "failed reads must not affect service estimates"
        );
        local.close();
        assert!(
            client
                .try_local_content(
                    &plan("physical"),
                    Instant::now() + Duration::from_secs(2),
                    Some(ResultTarget::File(Arc::clone(&destination))),
                )
                .await?
                .is_none(),
            "a stale client capability must not reopen worker content after shutdown"
        );
        Ok(())
    }

    #[cfg(feature = "dist-server")]
    #[tokio::test]
    async fn local_job_observation_acknowledges_without_a_network_route() -> Result<()> {
        use crate::build_runtime::wire::{
            NativeJobPhase, NativeRunRequest, NativeRunResult, WorkerAllocation,
        };
        use std::{
            ops::ControlFlow,
            sync::{
                Arc,
                atomic::{AtomicBool, Ordering},
            },
        };
        let (_root, _unavailable, address, peer, sender) = local_delivery_identity().await?;
        let worker = sender;
        let acknowledged = Arc::new(AtomicBool::new(false));
        let observed = Arc::clone(&acknowledged);
        let local = super::super::LocalContent::new(
            worker,
            |_, _, _| Ok(None),
            None,
            None,
            Some(Box::new(move |client, allocation, operation| {
                anyhow::ensure!(
                    client == sender && allocation.job == 42 && allocation.auth == "grant",
                    "invalid allocation"
                );
                Ok(match operation {
                    NativeRunRequest::Poll => NativeRunResult::Stored,
                    NativeRunRequest::Acknowledge => {
                        observed.store(true, Ordering::SeqCst);
                        NativeRunResult::Acknowledged
                    }
                })
            })),
            Some(Box::new(move |client, allocation, _after| {
                anyhow::ensure!(
                    client == sender && allocation.job == 42 && allocation.auth == "grant",
                    "invalid allocation"
                );
                Ok(Box::pin(async { Some(NativeJobPhase::Terminal) }))
            })),
        );
        let client = NativeCacheClient::new(
            &url::Url::parse(&format!("https://{address}"))?,
            crate::dist::cluster::PeerTransport::new(peer),
            Duration::from_secs(2),
            1024,
        )?
        .with_local_content(local)?;
        let mut allocation = WorkerAllocation {
            peer: worker,
            worker_name: None,
            routes: sccache_peer_identity::RouteSet::new(address, []),
            job: 42,
            auth: "bad".into(),
        };
        assert!(
            client
                .observe_worker(
                    &allocation,
                    std::time::Instant::now() + Duration::from_secs(2),
                    1024,
                    None
                )
                .await
                .is_err()
        );
        assert!(!acknowledged.load(Ordering::SeqCst));
        allocation.auth = "grant".into();
        assert!(matches!(
            client
                .observe_worker(
                    &allocation,
                    std::time::Instant::now() + Duration::from_secs(2),
                    1024,
                    None
                )
                .await?,
            ControlFlow::Continue(NativeRunResult::Stored)
        ));
        assert!(acknowledged.load(Ordering::SeqCst));
        Ok(())
    }

    #[cfg(feature = "dist-server")]
    fn test_ingress(
        store: &crate::build_runtime::NativeStore,
    ) -> Result<std::sync::Arc<crate::build_runtime::TreeIngress>> {
        use crate::build_runtime::{TreeIngress, TreeIngressLimits};
        Ok(std::sync::Arc::new(TreeIngress::new(
            store.clone(),
            TreeIngressLimits {
                idle_timeout: Duration::from_secs(30),
                metadata_bytes: 64 * 1024,
                concurrent_uploads: 2,
                uploads_per_tree: 1,
            },
        )?))
    }

    #[cfg(feature = "dist-server")]
    fn verify_ingress_blob(
        store: &crate::build_runtime::NativeStore,
        blob: BlobRef,
        expected: &[u8],
    ) -> Result<()> {
        use std::io::Read;
        let mut read = Vec::new();
        store
            .open_available_blob(blob)?
            .context("missing committed blob")?
            .read_to_end(&mut read)?;
        assert_eq!(read, expected);
        Ok(())
    }

    #[cfg(feature = "dist-server")]
    #[tokio::test]
    async fn local_ingress_publishes_verified_trees_without_a_network_route() -> Result<()> {
        use crate::build_runtime::{
            NativeInputRejected, NativeLeaseRejected, NativeStore,
            wire::{RoutedTreeOffer, Ticket},
        };
        use std::{io::Write, sync::Arc};
        let (root, _unavailable, address, peer, sender) = local_delivery_identity().await?;
        let worker = sender;
        let store = NativeStore::open(&root.path().join("cas"))?;
        let ingress = test_ingress(&store)?;
        let service = Arc::clone(&ingress);
        let local = super::super::LocalContent::new(
            worker,
            |_, _, _| Ok(None),
            Some(Box::new(move |_| Ok(Some(Arc::clone(&service))))),
            None,
            None,
            None,
        );
        let client = NativeCacheClient::new(
            &url::Url::parse(&format!("https://{address}"))?,
            crate::dist::cluster::PeerTransport::new(peer),
            Duration::from_secs(2),
            64 * 1024,
        )?
        .with_local_content(local.clone())?;
        let offer = |bytes: &[u8], owner| -> Result<(RoutedTreeOffer, BlobRef)> {
            let blob = BlobRef {
                id: ContentId::of(bytes),
                size: bytes.len() as u64,
            };
            let manifest = NativeStore::blob_retention_manifest(blob)?;
            let tree = ingress.offer(Ticket(rand::random()), owner, manifest)?;
            Ok((
                RoutedTreeOffer {
                    ticket: tree.ticket,
                    id: tree.id,
                    missing: tree.missing,
                    worker,
                    routes: sccache_peer_identity::RouteSet::new(address, []),
                },
                blob,
            ))
        };
        let contents = b"input read directly into the worker CAS".repeat(1 << 16);
        let (routed, blob) = offer(&contents, sender)?;
        let other = crate::build_runtime::PeerId::from_digest([8; 32]);
        let (wrong_sender, _) = offer(&contents, other)?;
        assert!(
            client
                .upload_origin_input(&wrong_sender, blob, &contents[..])
                .unwrap_err()
                .is::<NativeLeaseRejected>()
        );
        assert!(
            client
                .upload_origin_input(&routed, blob, &vec![0; contents.len()][..])
                .unwrap_err()
                .is::<NativeInputRejected>()
        );
        assert!(local.rates().write_bytes_per_second.is_none());
        client.upload_origin_input(&routed, blob, &contents[..])?;
        let rates = local.rates();
        assert!(rates.write_bytes_per_second.is_some_and(|rate| rate > 0));
        assert!(rates.read_bytes_per_second.is_none());
        // A replay can finish before consuming any bytes, including after commit.
        client.upload_origin_input(&routed, blob, std::io::empty())?;
        assert_eq!(ingress.commit(routed.ticket).await?, routed.id);
        verify_ingress_blob(&store, blob, &contents)?;
        assert_eq!(
            local.rates(),
            rates,
            "replayed uploads must not affect service estimates"
        );
        let stored = b"raw file descriptor ingress";
        let (routed, blob) = offer(stored, sender)?;
        let mut file = tempfile::tempfile()?;
        file.write_all(stored)?;
        // The upload owns the complete file, not its current cursor.
        client
            .upload_stored_file_async(&routed, blob, BlobEncoding::Raw, file)
            .await?;
        assert_eq!(ingress.commit(routed.ticket).await?, routed.id);
        verify_ingress_blob(&store, blob, stored)?;
        let (routed, blob) = offer(b"unadmitted after close", sender)?;
        local.close();
        assert!(
            client
                .upload_origin_input(&routed, blob, &b"unadmitted after close"[..])
                .unwrap_err()
                .is::<NativeLeaseRejected>()
        );
        assert!(ingress.commit(routed.ticket).await.is_err());
        Ok(())
    }

    #[test]
    fn download_observations_keep_failed_attempt_costs_and_only_verified_route() {
        let peer = crate::build_runtime::PeerId::from_digest([3; 32]);
        let route = crate::dist::cluster_routes::Route::unbound(std::net::SocketAddr::from((
            [127, 0, 0, 1],
            10501,
        )));
        let mut stats = PeerDownloadStats::default();
        stats.pass(true);
        stats.pass(false);
        stats.header::<()>(
            Duration::from_millis(100),
            route,
            &Err(anyhow::anyhow!("timeout")),
        );
        stats.body(
            Duration::from_millis(200),
            &Err::<(), _>(anyhow::anyhow!("source rejected")),
            (peer, route, None),
        );
        assert!(stats.route.is_none());
        assert_eq!(stats.wire_bytes, None);
        stats.header(Duration::from_millis(20), route, &Ok(Some(())));
        stats.body(
            Duration::from_millis(30),
            &Ok(()),
            (peer, route, Some(1234)),
        );
        assert_eq!(stats.passes, 2);
        assert_eq!(stats.empty_passes, 1);
        assert_eq!(stats.header_errors, 1);
        assert_eq!(stats.body_errors, 1);
        assert_eq!(stats.last_header_failure, Some(route));
        assert_eq!(stats.attempts, 2);
        assert_eq!(stats.headers, Duration::from_millis(120));
        assert_eq!(stats.body, Duration::from_millis(230));
        assert_eq!(stats.route, Some((peer, route)));
        assert_eq!(stats.wire_bytes, Some(1234));
    }

    #[test]
    fn result_source_batches_do_not_depend_on_digest_traversal_order() -> Result<()> {
        let count = MAX_SOURCE_BATCH * 3 + 17;
        let declared = (0..count)
            .map(|index| Ok((ContentId::of(&index.to_le_bytes()), u64::try_from(index)?)))
            .collect::<Result<BTreeMap<_, _>>>()?;
        assert_eq!(declared.len(), count);

        let descending = declared
            .iter()
            .rev()
            .map(|(&id, &size)| BlobRef { id, size })
            .collect::<Vec<_>>();
        let mut planned = BTreeMap::new();
        let mut cursor = Bound::Unbounded;
        let mut batches = 0;
        for blob in descending.iter().copied() {
            let batch = take_source_batch(&declared, &planned, &mut cursor, blob);
            if batch.is_empty() {
                assert!(planned.contains_key(&blob.id));
                continue;
            }
            batches += 1;
            assert_eq!(batch.first(), Some(&blob));
            assert!(batch.len() <= MAX_SOURCE_BATCH);
            for item in batch {
                assert_eq!(declared.get(&item.id), Some(&item.size));
                assert!(planned.insert(item.id, None).is_none());
            }
        }
        assert_eq!(planned.len(), count);
        assert_eq!(batches, count.div_ceil(MAX_SOURCE_BATCH));

        // Repeated content must not trigger another lookup; after expiry the
        // declared closure can be planned anew.
        for blob in descending.iter().copied() {
            assert_eq!(
                take_source_batch(&declared, &planned, &mut cursor, blob),
                [] as [BlobRef; 0]
            );
        }
        planned.clear();
        cursor = Bound::Unbounded;
        assert_eq!(
            take_source_batch(
                &declared,
                &planned,
                &mut cursor,
                *descending.first().context("test closure is empty")?,
            )
            .len(),
            MAX_SOURCE_BATCH
        );
        Ok(())
    }
}
