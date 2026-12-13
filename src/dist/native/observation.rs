//! Observe assigned worker jobs on the shared asynchronous HTTP reactor.

use std::{future::Future, ops::ControlFlow, time::Duration};

use anyhow::{Context, Result, ensure};

use tokio::time::Instant;

use super::{
    NativeCacheClient, StatusRequest, codec, decode_response_async, retryable_transport_error,
    transport::RequestDeadline,
};
use crate::build_runtime::{
    ResultManifest,
    wire::{
        JobWatch, MESH_WATCH_JOB, NativeJobPhase, NativeRunRequest, NativeRunResult, NativeStatus,
        PublicationState, Ticket, WorkerAllocation,
    },
};
use crate::dist::JobId;

pub(super) type Observation = ControlFlow<ResultManifest, NativeRunResult>;
pub(super) const POLL_RPC_LIMIT: Duration = Duration::from_secs(5);
const ACK_RPC_LIMIT: Duration = Duration::from_millis(250);

async fn observe_until_terminal<W, WF, R, RF, P>(
    deadline: Instant,
    mut watch: W,
    mut rpc: R,
    preview: P,
) -> Result<Observation>
where
    W: FnMut(Option<NativeJobPhase>, RequestDeadline) -> WF + Send,
    WF: Future<Output = Result<Option<NativeJobPhase>>> + Send,
    R: FnMut(NativeRunRequest, Duration) -> RF + Send,
    RF: Future<Output = Result<NativeRunResult>> + Send,
    P: Future<Output = Result<Option<ResultManifest>>> + Send,
{
    let deadline = RequestDeadline::at(deadline);
    let worker = async {
        let mut observed = None;
        loop {
            let phase = deadline.run(watch(observed, deadline)).await?;
            match phase {
                None => return Ok(ControlFlow::Continue(NativeRunResult::JobNotFound)),
                Some(NativeJobPhase::Terminal) => break,
                Some(phase) => {
                    ensure!(
                        Some(phase) != observed,
                        "worker returned an unchanged phase"
                    );
                    observed = Some(phase);
                }
            }
        }
        let mut backoff = Duration::from_millis(100);
        let result = loop {
            let request = deadline.capped(POLL_RPC_LIMIT);
            match request
                .run(rpc(NativeRunRequest::Poll, request.remaining()?))
                .await
            {
                Ok(result) => break result,
                Err(error) if retryable_transport_error(&error) => {
                    tokio::time::sleep(backoff.min(deadline.remaining()?)).await;
                    backoff = (backoff * 2).min(Duration::from_secs(2));
                }
                Err(error) => return Err(error),
            }
        };
        acknowledge_terminal(deadline, result, &mut rpc).await
    };
    tokio::pin!(worker);
    tokio::select! {
        biased;
        result = &mut worker => result,
        result = deadline.run(preview) => match result {
            Ok(Some(manifest)) => Ok(ControlFlow::Break(manifest)),
            _ => worker.await,
        },
    }
}

async fn acknowledge_terminal<R, RF>(
    deadline: RequestDeadline,
    result: NativeRunResult,
    rpc: &mut R,
) -> Result<Observation>
where
    R: FnMut(NativeRunRequest, Duration) -> RF + Send,
    RF: Future<Output = Result<NativeRunResult>> + Send,
{
    ensure!(
        !matches!(
            result,
            NativeRunResult::Pending(_) | NativeRunResult::Acknowledged
        ),
        "worker returned a nonterminal receipt"
    );
    // A failed/lost acknowledgement cannot invalidate a known terminal result.
    let acknowledgement = deadline.capped(ACK_RPC_LIMIT);
    if !matches!(result, NativeRunResult::JobNotFound)
        && let Ok(budget) = acknowledgement.remaining()
    {
        let _ = acknowledgement
            .run(rpc(NativeRunRequest::Acknowledge, budget))
            .await;
    }
    Ok(ControlFlow::Continue(result))
}

impl NativeCacheClient {
    /// Observe a scheduler-dispatched worker job over its authenticated HTTPS endpoint.
    /// Successful outputs are delivered separately.
    /// # Errors
    /// Returns an error for a rejected job, invalid certificate, transport failure,
    /// expired deadline, or oversized failure response.
    pub fn run_worker(
        &self,
        allocation: &WorkerAllocation,
        timeout: Duration,
        max_response_bytes: u64,
    ) -> Result<NativeRunResult> {
        let deadline = std::time::Instant::now()
            .checked_add(timeout)
            .context("native worker deadline overflow")?;
        match crate::http_client::io_runtime()?.block_on(self.observe_worker(
            allocation,
            deadline,
            max_response_bytes,
            None,
        ))? {
            ControlFlow::Continue(result) => Ok(result),
            ControlFlow::Break(_) => anyhow::bail!("unexpected worker publication preview"),
        }
    }

    pub(super) async fn observe_worker(
        &self,
        allocation: &WorkerAllocation,
        deadline: std::time::Instant,
        max_response_bytes: u64,
        preview_ticket: Option<Ticket>,
    ) -> Result<Observation> {
        ensure!(
            max_response_bytes > 0 && max_response_bytes < u64::MAX,
            "invalid native run limits"
        );
        ensure!(
            allocation.routes.valid(),
            "invalid worker route advertisement"
        );
        let deadline = Instant::from_std(deadline);
        let limit = max_response_bytes
            .checked_add(64)
            .context("native response limit overflow")?;
        RequestDeadline::at(deadline).remaining()?;
        #[cfg(all(target_os = "linux", feature = "dist-client", feature = "dist-server"))]
        let local = self.has_local_worker(allocation.peer);
        #[cfg(not(all(target_os = "linux", feature = "dist-client", feature = "dist-server")))]
        let local = false;
        if !local {
            self.routes.prime(
                allocation.peer,
                sccache_cluster_identity::Role::Node,
                &allocation.routes,
            );
        }
        Box::pin(observe_until_terminal(
            deadline,
            |after, deadline| async move {
                #[cfg(all(target_os = "linux", feature = "dist-client", feature = "dist-server"))]
                if let Some((local, sender)) = self.local_worker(allocation.peer)? {
                    return Ok(local.watch(sender, allocation, after)?.await);
                }
                self.mesh_watch(
                    allocation.peer,
                    sccache_cluster_identity::Role::Node,
                    &allocation.routes,
                    MESH_WATCH_JOB,
                    &JobWatch {
                        job: allocation.job,
                        auth: allocation.auth.clone(),
                        after,
                    },
                    deadline,
                )
                .await
            },
            |operation, budget| self.worker_rpc(allocation, operation, limit, budget),
            async move {
                let Some(ticket) = preview_ticket else {
                    return std::future::pending().await;
                };
                let deadline = RequestDeadline::at(deadline);
                if self.watch_publication(ticket, true, deadline).await? == PublicationState::Failed
                {
                    return Ok(None);
                }
                let status = self
                    .control_with_timeout_async(
                        "status",
                        &StatusRequest {
                            ticket,
                            preview: true,
                        },
                        deadline.remaining()?,
                    )
                    .await?;
                Ok(match status {
                    NativeStatus::Negotiated(manifest) | NativeStatus::Ready(manifest) => {
                        Some(manifest)
                    }
                    _ => None,
                })
            },
        ))
        .await
    }

    async fn worker_rpc(
        &self,
        allocation: &WorkerAllocation,
        operation: NativeRunRequest,
        limit: u64,
        budget: Duration,
    ) -> Result<NativeRunResult> {
        #[cfg(all(target_os = "linux", feature = "dist-client", feature = "dist-server"))]
        if let Some((local, sender)) = self.local_worker(allocation.peer)? {
            let local = local.clone();
            let allocation = allocation.clone();
            return tokio::task::spawn_blocking(move || {
                let result = local.run(sender, &allocation, operation)?;
                // Preserve the maximum response budget without allocating a wire buffer.
                ensure!(
                    codec().encoded_size(&result)? <= limit,
                    "native worker response exceeds limit"
                );
                Ok(result)
            })
            .await?;
        }
        let role = sccache_cluster_identity::Role::Node;
        let deadline = RequestDeadline::new(budget)?;
        let body = bytes::Bytes::from(codec().encode(&operation)?);
        let mut last_error = None;
        for address in self
            .routes
            .ordered_for_request(
                allocation.peer,
                role,
                &allocation.routes,
                None,
                &[],
                deadline.remaining()?,
            )
            .await
        {
            let transport = self.routes.endpoint(allocation.peer, role, address)?;
            let response = transport
                .request(
                    http::Method::POST,
                    &crate::dist::http::paths::worker_execution(JobId(allocation.job)),
                )?
                .bearer_auth(&allocation.auth)
                .header(http::header::CONTENT_TYPE, "application/octet-stream")
                .timeout(deadline.remaining()?)
                .body(body.clone())
                .send()
                .await;
            match response {
                Err(error) if error.is_connect() => {
                    self.routes.failed(allocation.peer, role, address);
                    last_error = Some(error);
                }
                result => {
                    let result = async {
                        let response = result?;
                        if response.status() == http::StatusCode::GONE {
                            return Ok(NativeRunResult::JobNotFound);
                        }
                        decode_response_async(response.error_for_status()?, limit).await
                    }
                    .await;
                    if let Err(error) = &result
                        && let Some(error) = error.downcast_ref::<wreq::Error>()
                    {
                        self.routes
                            .note_http_failure(allocation.peer, role, address, error);
                    }
                    return result;
                }
            }
        }
        Err(last_error.context("no worker route available")?.into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::future::{pending, ready};

    async fn watch_phase(
        mut receiver: tokio::sync::watch::Receiver<NativeJobPhase>,
        after: Option<NativeJobPhase>,
    ) -> Result<Option<NativeJobPhase>> {
        loop {
            let current = *receiver.borrow_and_update();
            if Some(current) != after {
                return Ok(Some(current));
            }
            if receiver.changed().await.is_err() {
                return Ok(None);
            }
        }
    }

    #[tokio::test(start_paused = true)]
    async fn local_observer_waits_for_phase_changes_without_polling() -> Result<()> {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let (sender, receiver) = tokio::sync::watch::channel(NativeJobPhase::Executing);
        let calls = AtomicUsize::new(0);
        let observe = observe_until_terminal(
            Instant::now() + Duration::from_secs(60),
            |after, _| watch_phase(receiver.clone(), after),
            |operation, _| {
                calls.fetch_add(1, Ordering::Relaxed);
                ready(Ok(match operation {
                    NativeRunRequest::Poll => NativeRunResult::Stored,
                    NativeRunRequest::Acknowledge => NativeRunResult::Acknowledged,
                }))
            },
            pending(),
        );
        let drive = async {
            tokio::time::sleep(Duration::from_secs(10)).await;
            assert_eq!(calls.load(Ordering::Relaxed), 0);
            sender.send_replace(NativeJobPhase::AwaitingPublication);
            tokio::time::sleep(Duration::from_secs(10)).await;
            assert_eq!(calls.load(Ordering::Relaxed), 0);
            sender.send_replace(NativeJobPhase::Terminal);
        };
        let (result, ()) = tokio::join!(observe, drive);
        assert_eq!(result?, ControlFlow::Continue(NativeRunResult::Stored));
        assert_eq!(calls.load(Ordering::Relaxed), 2);
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn local_observer_detects_removed_job() -> Result<()> {
        let (sender, receiver) = tokio::sync::watch::channel(NativeJobPhase::Executing);
        drop(sender);
        let result = observe_until_terminal(
            Instant::now() + Duration::from_secs(60),
            |after, _| watch_phase(receiver.clone(), after),
            |_, _| ready(Err(anyhow::anyhow!("unexpected worker RPC"))),
            pending(),
        )
        .await?;
        assert_eq!(result, ControlFlow::Continue(NativeRunResult::JobNotFound));
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn pending_subscription_obeys_action_deadline() {
        let deadline = Instant::now() + Duration::from_millis(12);
        let result =
            observe_until_terminal(deadline, |_, _| pending(), |_, _| pending(), pending()).await;
        assert!(result.is_err());
        assert!((deadline..=deadline + Duration::from_millis(1)).contains(&Instant::now()));
    }

    #[tokio::test(start_paused = true)]
    async fn terminal_result_survives_acknowledgement_timeout() -> Result<()> {
        let deadline = Instant::now() + Duration::from_millis(12);
        let result = observe_until_terminal(
            deadline,
            |_, _| ready(Ok(Some(NativeJobPhase::Terminal))),
            |operation, _| async move {
                match operation {
                    NativeRunRequest::Poll => Ok(NativeRunResult::Stored),
                    NativeRunRequest::Acknowledge => pending().await,
                }
            },
            pending(),
        )
        .await?;
        assert_eq!(result, ControlFlow::Continue(NativeRunResult::Stored));
        assert!((deadline..=deadline + Duration::from_millis(1)).contains(&Instant::now()));
        Ok(())
    }

    #[tokio::test]
    async fn negotiated_publication_does_not_acknowledge_active_job() -> Result<()> {
        let manifest = ResultManifest {
            exit_code: 0,
            outputs: std::collections::BTreeMap::new(),
            stdout: None,
            stderr: None,
        };
        let result = observe_until_terminal(
            Instant::now() + Duration::from_secs(1),
            |after, _| async move {
                if after.is_none() {
                    Ok(Some(NativeJobPhase::Publishing))
                } else {
                    pending().await
                }
            },
            |_, _| async { anyhow::bail!("active job has no terminal receipt") },
            ready(Ok(Some(manifest.clone()))),
        )
        .await?;
        assert_eq!(result, ControlFlow::Break(manifest));
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn lost_receipt_response_can_be_retrieved_without_restarting_job() -> Result<()> {
        let mut first = true;
        let result = observe_until_terminal(
            Instant::now() + Duration::from_secs(1),
            |_, _| ready(Ok(Some(NativeJobPhase::Terminal))),
            |operation, _| {
                ready(match operation {
                    NativeRunRequest::Poll if std::mem::take(&mut first) => {
                        Err(std::io::Error::from(std::io::ErrorKind::ConnectionReset).into())
                    }
                    NativeRunRequest::Poll => Ok(NativeRunResult::Stored),
                    NativeRunRequest::Acknowledge => Ok(NativeRunResult::Acknowledged),
                })
            },
            pending(),
        )
        .await?;
        assert_eq!(result, ControlFlow::Continue(NativeRunResult::Stored));
        Ok(())
    }
}
