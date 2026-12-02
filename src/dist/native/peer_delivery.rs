//! A receiver negotiates exact content against its authorized lease. The same
//! peer transport serves committed results and worker input closures.
use anyhow::{Context, Result};
use bincode::Options;
use sccache_cluster_identity::Role;
use std::{
    collections::BTreeMap,
    future::Future,
    time::{Duration, Instant},
};

use super::{BlobSourceRequest, NativeCacheClient, codec};
use crate::{
    build_runtime::{
        BlobEncoding, BlobRef, ContentId,
        wire::{BlobSource, BlobSourcePlan, MAX_BLOB_SOURCES, MAX_SOURCE_BATCH, Ticket},
    },
    dist::{
        cluster::AsyncResponseReader,
        cluster_routes::{MeasuredReader, Transfer},
    },
};

impl NativeCacheClient {
    pub(in crate::dist) fn source_plans(
        &self,
        ticket: Ticket,
        blobs: &[BlobRef],
    ) -> BTreeMap<ContentId, BlobSourcePlan> {
        self.source_plans_for("blob_sources", ticket, blobs)
    }

    pub(super) fn retained_source_plans(
        &self,
        group: Ticket,
        blobs: &[BlobRef],
    ) -> BTreeMap<ContentId, BlobSourcePlan> {
        self.source_plans_for("retain_sources", group, blobs)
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
        let mut plans = BTreeMap::new();
        for batch in blobs.chunks(MAX_SOURCE_BATCH) {
            let reply: Result<Vec<BlobSourcePlan>> = self
                .control_with_timeout_async(
                    operation,
                    &BlobSourceRequest {
                        ticket,
                        blobs: batch.to_vec(),
                    },
                    self.timeout,
                )
                .await;
            match reply {
                Ok(reply) => {
                    for plan in reply {
                        if batch.contains(&plan.blob)
                            && plan.sources.len() <= MAX_BLOB_SOURCES
                            && plan.sources.iter().all(|source| source.routes.valid())
                        {
                            plans.insert(plan.blob.id, plan);
                        }
                    }
                }
                Err(error) => debug!("native peer source discovery unavailable: {error:#}"),
            }
        }
        plans
    }

    fn direct_candidates<'a>(
        &self,
        plan: &'a BlobSourcePlan,
        routes: Option<&sccache_peer_identity::RouteSet>,
    ) -> Vec<(u128, &'a BlobSource)> {
        if plan.sources.is_empty() {
            return Vec::new();
        }
        let transfer = Transfer::DownloadCas(plan.blob.size);
        // A scheduler miss requires another acquisition and relay; prefer a peer.
        let scheduler_cost = routes.map_or(u128::MAX, |routes| {
            self.routes
                .estimated_cost(self.peer.scheduler_id(), Role::Scheduler, routes, transfer)
                .unwrap_or_else(|| {
                    50_000_000 + u128::from(plan.blob.size) * 1_000_000_000 / (16 << 20)
                })
        });
        let mut candidates = plan
            .sources
            .iter()
            .filter_map(|source| {
                let cost = self.routes.estimated_cost(
                    source.peer,
                    Role::Worker,
                    &source.routes,
                    transfer,
                )?;
                (cost <= scheduler_cost).then_some((cost, source))
            })
            .collect::<Vec<_>>();
        candidates.sort_by_key(|(cost, _)| *cost);
        candidates
    }

    pub(super) async fn plan_prefetch(
        &self,
        plans: &BTreeMap<ContentId, BlobSourcePlan>,
        blobs: &[BlobRef],
    ) -> Vec<BlobRef> {
        self.routes
            .probe_routes_async(
                plans
                    .values()
                    .flat_map(|plan| {
                        plan.sources
                            .iter()
                            .map(|source| (source.peer, Role::Worker, &source.routes))
                    })
                    .collect(),
            )
            .await;
        let routes = if plans
            .values()
            .any(|plan| plan.scheduler_present && !plan.sources.is_empty())
        {
            Some(self.cache_routes())
        } else {
            None
        };
        blobs
            .iter()
            .copied()
            .filter(|blob| {
                plans.get(&blob.id).is_none_or(|plan| {
                    self.direct_candidates(
                        plan,
                        if plan.scheduler_present {
                            routes.as_ref()
                        } else {
                            None
                        },
                    )
                    .is_empty()
                })
            })
            .collect()
    }

    /// Synchronous compiler/IPC sinks remain at the synchronous boundary.
    /// Routing, HTTP bodies and worker CAS consumers use the same async path.
    pub(in crate::dist) fn try_peer_blob<T>(
        &self,
        plan: &BlobSourcePlan,
        mut consume: impl FnMut(
            tokio_util::io::SyncIoBridge<MeasuredReader<AsyncResponseReader>>,
            BlobEncoding,
        ) -> Result<T>,
    ) -> Option<T> {
        crate::http_client::io_runtime()
            .ok()?
            .block_on(self.try_peer_blob_async(plan, |reader, encoding| {
                let reader = tokio_util::io::SyncIoBridge::new(reader);
                std::future::ready(tokio::task::block_in_place(|| consume(reader, encoding)))
            }))
    }

    /// The consumer verifies before success. A rejected transfer starts with
    /// a fresh consumer, and never exposes its unverified prefix.
    pub(super) async fn try_peer_blob_async<T, F, Fut>(
        &self,
        plan: &BlobSourcePlan,
        mut consume: F,
    ) -> Option<T>
    where
        F: FnMut(MeasuredReader<AsyncResponseReader>, BlobEncoding) -> Fut,
        Fut: Future<Output = Result<T>>,
    {
        if plan.sources.is_empty() {
            return None;
        }
        self.routes
            .probe_routes_async(
                plan.sources
                    .iter()
                    .map(|source| (source.peer, Role::Worker, &source.routes))
                    .collect(),
            )
            .await;
        let cache_routes = if plan.scheduler_present {
            Some(self.cache_routes())
        } else {
            None
        };
        let blob = plan.blob;
        let started = Instant::now();
        for (cost, source) in self.direct_candidates(plan, cache_routes.as_ref()) {
            let budget =
                self.timeout
                    .min(Duration::from_secs(5).saturating_add(Duration::from_nanos(
                        u64::try_from(cost.saturating_mul(4)).unwrap_or(u64::MAX),
                    )));
            for address in self.routes.ordered_transfer(
                source.peer,
                Role::Worker,
                &source.routes,
                Transfer::DownloadCas(blob.size),
            ) {
                let remaining = budget.saturating_sub(started.elapsed());
                if remaining.is_zero() {
                    break;
                }
                let attempt = Instant::now();
                match self
                    .receive_peer_blob(blob, source, address, remaining)
                    .await
                {
                    Ok(Some((reader, encoding))) => {
                        let encoded_length = reader.content_length();
                        let (mut connection, evidence) = reader.connection_evidence();
                        match consume(reader, encoding).await {
                            Ok(value) => {
                                if connection.reported.is_some() {
                                    connection.quality = evidence
                                        .map_or(connection.quality, |sample| sample.quality());
                                    self.routes.verified_download(
                                        source.peer,
                                        address,
                                        connection,
                                        blob.size,
                                        encoded_length,
                                        attempt.elapsed(),
                                    );
                                }
                                return Some(value);
                            }
                            Err(error) => {
                                self.routes.failed(source.peer, Role::Worker, address);
                                debug!("native peer content rejected: {error:#}");
                            }
                        }
                    }

                    Ok(None) => break,
                    Err(error) => {
                        self.routes.failed(source.peer, Role::Worker, address);
                        debug!("native direct content delivery failed: {error:#}");
                    }
                }
            }
        }
        None
    }

    async fn receive_peer_blob(
        &self,
        blob: BlobRef,
        source: &BlobSource,
        address: crate::dist::cluster_routes::Route,
        remaining: Duration,
    ) -> Result<Option<(MeasuredReader<AsyncResponseReader>, BlobEncoding)>> {
        let client = self.routes.endpoint(source.peer, Role::Worker, address)?;
        let response = client
            .request(http::Method::POST, crate::dist::http::paths::WORKER_BLOB)?
            .bearer_auth(&source.token)
            .header(http::header::CONTENT_TYPE, "application/octet-stream")
            .timeout(remaining)
            .body(codec().serialize(&blob)?)
            .send()
            .await?;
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
        let reader =
            self.routes
                .measure_response_async(source.peer, Role::Worker, address, response);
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
        crate::http_client::io_runtime()?.block_on(self.await_result_commit_async(ticket, deadline))
    }

    async fn await_result_commit_async(
        &self,
        ticket: Ticket,
        deadline: Instant,
    ) -> Result<crate::build_runtime::ResultManifest> {
        wait_for_commit(
            super::transport::RequestDeadline::at(tokio::time::Instant::from_std(deadline)),
            |budget| async move {
                self.control_with_timeout_async(
                    "status",
                    &super::StatusRequest {
                        ticket,
                        preview: false,
                    },
                    budget,
                )
                .await
            },
        )
        .await
    }
}

#[cfg(feature = "dist-client")]
async fn wait_for_commit<F, Fut>(
    deadline: super::transport::RequestDeadline,
    mut status: F,
) -> Result<crate::build_runtime::ResultManifest>
where
    F: FnMut(Duration) -> Fut + Send,
    Fut: Future<Output = Result<crate::build_runtime::wire::NativeStatus>> + Send,
{
    use super::observation::POLL_RPC_LIMIT;
    use crate::build_runtime::wire::NativeStatus;
    let mut delay = Duration::from_millis(10);
    loop {
        let request = deadline.capped(POLL_RPC_LIMIT);
        let budget = request
            .remaining()
            .context("native publication deadline exceeded")?;
        match request.run(status(budget)).await {
            Ok(NativeStatus::Ready(manifest)) => return Ok(manifest),
            Ok(NativeStatus::Failed) => anyhow::bail!("native result publication failed"),
            Ok(NativeStatus::Compiling | NativeStatus::Negotiated(_)) => {}
            Err(error) if super::retryable_transport_error(&error) => {}
            Err(error) => return Err(error),
        }
        tokio::time::sleep(
            delay.min(
                deadline
                    .remaining()
                    .context("native publication deadline exceeded")?,
            ),
        )
        .await;
        delay = (delay * 2).min(Duration::from_millis(100));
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
    ) -> Self {
        Self {
            client,
            ticket,
            declared,
            plans: BTreeMap::new(),
            cursor: std::ops::Bound::Unbounded,
            obtained: Instant::now(),
            publication_deadline,
            delivered: std::collections::BTreeSet::new(),
            observation: crate::build_runtime::wire::ClientDeliveryObservation::default(),
        }
    }

    fn refresh(&mut self, blob: BlobRef) {
        if self.obtained.elapsed() >= Duration::from_secs(45) {
            self.plans.clear();
            self.cursor = std::ops::Bound::Unbounded;
            self.obtained = Instant::now();
        }
        let batch = take_source_batch(self.declared, &self.plans, &mut self.cursor, blob);
        if batch.is_empty() {
            return;
        }
        let mut plans = self.client.source_plans(self.ticket, &batch);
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

    fn record(&mut self, blob: BlobRef, direct: bool) {
        if self.delivered.insert(blob.id) {
            self.observation.unique_blobs += 1;
            if direct {
                self.observation.direct_bytes += blob.size;
            } else {
                self.observation.scheduler_bytes += blob.size;
            }
        }
    }

    pub(super) fn download_batch(
        &mut self,
        files: &mut [(BlobRef, std::fs::File)],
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
                Ok((
                    *blob,
                    self.plans.get(&blob.id).and_then(Option::as_ref),
                    std::sync::Arc::new(file.try_clone()?),
                ))
            })
            .collect::<Result<Vec<_>>>()?;
        let client = self.client;
        let ticket = self.ticket;
        let runtime = crate::http_client::io_runtime()?;
        let width =
            std::num::NonZeroUsize::new(RESULT_BATCH_WIDTH).context("zero result batch width")?;
        let completed =
            runtime.block_on(super::map_bounded(jobs, width, |(blob, plan, file)| {
                let publication = &publication;
                async move {
                    // Global cap on active synchronous verification consumers.
                    // All network waits and route decisions remain on the reactor.
                    let _permit = RESULT_DOWNLOAD_SLOTS.acquire().await?;
                    check()?;
                    let direct =
                        download_file(client, ticket, blob, plan, publication, file).await?;
                    check()?;
                    Ok((blob, direct))
                }
            }))?;
        self.publication_deadline = publication.into_inner();
        for (blob, direct) in completed {
            self.record(blob, direct);
        }
        Ok(())
    }
}

/// A fixed host-wide ceiling for active decode/write consumers, shared
/// across actions. Per-action batching is smaller to leave other builds room.
#[cfg(feature = "dist-client")]
static RESULT_DOWNLOAD_SLOTS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(32);

#[cfg(feature = "dist-client")]
async fn verify_file(
    reader: MeasuredReader<AsyncResponseReader>,
    encoding: BlobEncoding,
    blob: BlobRef,
    file: std::sync::Arc<std::fs::File>,
) -> Result<()> {
    // Bridge only the existing synchronous CAS decoder/write sink, using
    // the shared runtime's blocking pool rather than one thread per request.
    let reader = tokio_util::io::SyncIoBridge::new(reader);
    tokio::task::spawn_blocking(move || {
        super::client::reset_file(&file)?;
        crate::build_runtime::transfer_native_blob(reader, std::io::sink(), &*file, blob, encoding)
    })
    .await?
}

#[cfg(feature = "dist-client")]
async fn download_file(
    client: &NativeCacheClient,
    ticket: Ticket,
    blob: BlobRef,
    plan: Option<&BlobSourcePlan>,
    publication: &tokio::sync::Mutex<Option<Instant>>,
    destination: std::sync::Arc<std::fs::File>,
) -> Result<bool> {
    if let Some(plan) = plan
        && client
            .try_peer_blob_async(plan, |reader, encoding| {
                verify_file(reader, encoding, blob, std::sync::Arc::clone(&destination))
            })
            .await
            .is_some()
    {
        return Ok(true);
    }
    let pending = *publication.lock().await;
    if let Some(deadline) = pending {
        let timeout = client
            .timeout
            .min(deadline.saturating_duration_since(Instant::now()));
        if !timeout.is_zero() {
            match client
                .try_download_response_async(ticket, blob, timeout)
                .await
            {
                Ok(Some((reader, encoding))) => {
                    verify_file(reader, encoding, blob, destination).await?;
                    return Ok(false);
                }
                Ok(None) => {}
                Err(error) if super::retryable_transport_error(&error) => {
                    debug!("retrying provisional scheduler delivery after commit: {error:#}");
                }
                Err(error) => return Err(error),
            }
        }
        // Only one failed direct transfer needs to wait for publication.
        let mut pending = publication.lock().await;
        if let Some(deadline) = *pending {
            client.await_result_commit_async(ticket, deadline).await?;
            *pending = None;
        }
    }
    let (reader, encoding) = client
        .try_download_response_async(ticket, blob, client.timeout)
        .await?
        .context("native content not yet available")?;
    verify_file(reader, encoding, blob, destination).await?;
    Ok(false)
}

#[cfg(all(test, feature = "dist-client"))]
mod tests {
    use super::*;
    use std::ops::Bound;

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

#[cfg(all(test, feature = "dist-client"))]
mod publication_tests {
    use super::super::transport::RequestDeadline;
    use super::*;
    use crate::build_runtime::{ResultManifest, wire::NativeStatus};

    #[tokio::test(start_paused = true)]
    async fn publication_wait_retries_transport_failure_and_requires_commit() -> Result<()> {
        let manifest = ResultManifest {
            outputs: BTreeMap::new(),
            stdout: None,
            stderr: None,
        };
        let mut calls = 0;
        let result = wait_for_commit(RequestDeadline::new(Duration::from_secs(1))?, |_| {
            calls += 1;
            std::future::ready(match calls {
                1 => Ok(NativeStatus::Negotiated(manifest.clone())),
                2 => Err(std::io::Error::from(std::io::ErrorKind::ConnectionReset).into()),
                _ => Ok(NativeStatus::Ready(manifest.clone())),
            })
        })
        .await?;
        assert_eq!(calls, 3);
        assert_eq!(result, manifest);
        Ok(())
    }
}
