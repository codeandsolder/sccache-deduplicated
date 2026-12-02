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

    fn direct_candidates<'a>(&self, plan: &'a BlobSourcePlan) -> Vec<(u128, &'a BlobSource)> {
        if plan.sources.is_empty() {
            return Vec::new();
        }
        let transfer = Transfer::DownloadCas(plan.blob.size);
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
                Some((cost, source))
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
        blobs
            .iter()
            .copied()
            .filter(|blob| {
                plans
                    .get(&blob.id)
                    .is_none_or(|plan| self.direct_candidates(plan).is_empty())
            })
            .collect()
    }

    /// Synchronous compiler/IPC sinks remain at the synchronous boundary.
    /// Routing, HTTP bodies and worker CAS consumers use the same async path.
    pub(in crate::dist) fn try_peer_blob<T>(
        &self,
        plan: &BlobSourcePlan,
        consume: impl FnMut(
            tokio_util::io::SyncIoBridge<MeasuredReader<AsyncResponseReader>>,
            BlobEncoding,
        ) -> Result<T>,
    ) -> Option<T> {
        self.try_peer_blob_until(plan, Instant::now() + self.timeout, consume)
    }

    pub(super) fn try_peer_blob_until<T>(
        &self,
        plan: &BlobSourcePlan,
        deadline: Instant,
        mut consume: impl FnMut(
            tokio_util::io::SyncIoBridge<MeasuredReader<AsyncResponseReader>>,
            BlobEncoding,
        ) -> Result<T>,
    ) -> Option<T> {
        crate::http_client::io_runtime()
            .ok()?
            .block_on(
                self.try_peer_blob_async(plan, deadline, |reader, encoding| {
                    let reader = tokio_util::io::SyncIoBridge::new(reader);
                    std::future::ready(tokio::task::block_in_place(|| consume(reader, encoding)))
                }),
            )
    }

    /// The consumer verifies before success. A rejected transfer starts with
    /// a fresh consumer, and never exposes its unverified prefix.
    pub(super) async fn try_peer_blob_async<T, F, Fut>(
        &self,
        plan: &BlobSourcePlan,
        deadline: Instant,
        mut consume: F,
    ) -> Option<T>
    where
        F: FnMut(MeasuredReader<AsyncResponseReader>, BlobEncoding) -> Fut,
        Fut: Future<Output = Result<T>>,
    {
        if plan.sources.is_empty() {
            return None;
        }
        tokio::time::timeout_at(
            deadline.into(),
            self.routes.probe_routes_async(
                plan.sources
                    .iter()
                    .map(|source| (source.peer, Role::Worker, &source.routes))
                    .collect(),
            ),
        )
        .await
        .ok()?;
        let blob = plan.blob;
        let started = Instant::now();
        for (cost, source) in self.direct_candidates(plan) {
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
                let remaining = budget
                    .saturating_sub(started.elapsed())
                    .min(deadline.saturating_duration_since(Instant::now()));
                if remaining.is_zero() {
                    break;
                }
                let attempt = Instant::now();
                match self
                    .receive_peer_blob(
                        blob,
                        source,
                        address,
                        remaining,
                        crate::dist::http::paths::WORKER_BLOB,
                    )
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

    /// Receive the original compressed archive, not a secondary CAS
    /// encoding. The exact source is pinned by the scheduler's owner lease.
    pub(super) async fn receive_peer_archive(
        &self,
        source: &BlobSource,
        blob: BlobRef,
        deadline: Instant,
    ) -> Result<MeasuredReader<AsyncResponseReader>> {
        self.routes.prime(source.peer, Role::Worker, &source.routes);
        let mut last = None;
        for address in self.routes.ordered_transfer(
            source.peer,
            Role::Worker,
            &source.routes,
            Transfer::DownloadWire(blob.size),
        ) {
            let remaining = deadline
                .saturating_duration_since(Instant::now())
                .min(self.timeout);
            anyhow::ensure!(!remaining.is_zero(), "original archive deadline exceeded");
            match self
                .receive_peer_blob(
                    blob,
                    source,
                    address,
                    remaining,
                    crate::dist::http::paths::WORKER_ARCHIVE,
                )
                .await
            {
                Ok(Some((reader, BlobEncoding::Raw))) => return Ok(reader),
                Ok(Some(_)) => anyhow::bail!("worker original archive is not raw"),
                Ok(None) => anyhow::bail!("worker original archive unavailable"),
                Err(error) => {
                    self.routes.failed(source.peer, Role::Worker, address);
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
        remaining: Duration,
        path: &str,
    ) -> Result<Option<(MeasuredReader<AsyncResponseReader>, BlobEncoding)>> {
        let client = self.routes.endpoint(source.peer, Role::Worker, address)?;
        let response = client
            .request(http::Method::POST, path)?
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
        crate::http_client::io_runtime()?.block_on(wait_for_commit(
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
        ))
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

    fn wait_for_commit(&mut self) -> Result<()> {
        if let Some(deadline) = self.publication_deadline.take() {
            self.client.await_result_commit(self.ticket, deadline)?;
        }
        Ok(())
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

    fn record(&mut self, blob: BlobRef) {
        if self.delivered.insert(blob.id) {
            self.observation.unique_blobs += 1;
            self.observation.direct_bytes += blob.size;
        }
    }

    pub(super) fn download(
        &mut self,
        blob: BlobRef,
        destination: &mut super::client::BlobSink<'_>,
    ) -> Result<()> {
        use super::client::BlobSink;
        use std::io::{self, Seek};
        anyhow::ensure!(
            self.declared.get(&blob.id) == Some(&blob.size),
            "undeclared native result blob"
        );
        self.refresh(blob);
        if let Some(plan) = self.plans.get(&blob.id).and_then(Option::as_ref) {
            // Only IPC needs a separate spool: its frame cannot be rewound
            // after a failed peer transfer. File and memory staging can.
            let mut spool = matches!(destination, BlobSink::Stream(_))
                .then(tempfile::tempfile)
                .transpose()?;
            let direct = {
                let mut target = spool
                    .as_mut()
                    .map_or_else(|| destination.reborrow(), BlobSink::File);
                self.client
                    .try_peer_blob(plan, |reader, encoding| {
                        target.reset()?;
                        crate::build_runtime::transfer_native_blob(
                            reader,
                            io::sink(),
                            &mut target,
                            blob,
                            encoding,
                        )
                    })
                    .is_some()
            };
            if direct {
                if let Some(mut file) = spool {
                    file.rewind()?;
                    io::copy(&mut file, &mut *destination)?;
                }
                self.record(blob);
                return Ok(());
            }
            if !matches!(destination, BlobSink::Stream(_)) {
                destination.reset()?;
            }
        }
        self.wait_for_commit()?;
        // Obtain a fresh exact owner plan after publication or a stale
        // route. No result request may retrieve payloads from the scheduler.
        let mut file = self
            .client
            .download_owner("blob_sources", self.ticket, blob)?;
        io::copy(&mut file, destination)?;
        self.record(blob);
        Ok(())
    }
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
