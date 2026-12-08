//! Observe assigned worker jobs on the shared asynchronous HTTP reactor.

use std::{future::Future, ops::ControlFlow, time::Duration};

use anyhow::{Context, Result, ensure};
use bincode::Options;
use tokio::time::Instant;

use super::{
    NativeCacheClient, StatusRequest, codec, decode_response_async, retryable_transport_error,
    transport::RequestDeadline,
};
use crate::build_runtime::{
    ResultManifest,
    wire::{
        NativeJobPhase, NativeRunRequest, NativeRunResult, NativeStatus, Ticket, WorkerAllocation,
    },
};
use crate::dist::JobId;

pub(super) type Observation = ControlFlow<ResultManifest, NativeRunResult>;
pub(super) const POLL_RPC_LIMIT: Duration = Duration::from_secs(5);
const ACK_RPC_LIMIT: Duration = Duration::from_millis(250);

async fn observe_until_terminal<R, RF, P, PF>(
    deadline: Instant,
    mut rpc: R,
    mut preview: P,
) -> Result<Observation>
where
    R: FnMut(NativeRunRequest, Duration) -> RF + Send,
    RF: Future<Output = Result<NativeRunResult>> + Send,
    P: FnMut(Duration) -> PF + Send,
    PF: Future<Output = Result<Option<ResultManifest>>> + Send,
{
    let deadline = RequestDeadline::at(deadline);
    let mut idle = Duration::from_millis(5);
    loop {
        let request = deadline.capped(POLL_RPC_LIMIT);
        let budget = request.remaining()?;
        match request.run(rpc(NativeRunRequest::Poll, budget)).await {
            Ok(NativeRunResult::Pending(phase)) => {
                if phase == NativeJobPhase::Publishing {
                    let request = deadline.capped(POLL_RPC_LIMIT);
                    let budget = request.remaining()?;
                    if let Ok(Some(manifest)) = request.run(preview(budget)).await {
                        return Ok(ControlFlow::Break(manifest));
                    }
                }
            }
            Ok(NativeRunResult::Acknowledged) => {
                anyhow::bail!("unexpected native worker acknowledgement")
            }
            Ok(result) => {
                return acknowledge_terminal(deadline, result, &mut rpc).await;
            }
            Err(error) if retryable_transport_error(&error) => {
                debug!("retrying native worker status: {error:#}");
            }
            Err(error) => return Err(error),
        }
        tokio::time::sleep(idle.min(deadline.remaining()?)).await;
        idle = (idle * 2).min(Duration::from_millis(100));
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

#[cfg(all(target_os = "linux", feature = "dist-client", feature = "dist-server"))]
async fn wait_phase(
    mut phase: tokio::sync::watch::Receiver<NativeJobPhase>,
    predicate: impl Fn(NativeJobPhase) -> bool,
) -> Option<NativeJobPhase> {
    loop {
        let current = *phase.borrow_and_update();
        if predicate(current) {
            return Some(current);
        }
        if phase.changed().await.is_err() {
            return None;
        }
    }
}

#[cfg(all(target_os = "linux", feature = "dist-client", feature = "dist-server"))]
async fn observe_local_until_terminal<R, RF, P, PF>(
    deadline: Instant,
    phase: tokio::sync::watch::Receiver<NativeJobPhase>,
    mut rpc: R,
    mut preview: P,
    preview_enabled: bool,
) -> Result<Observation>
where
    R: FnMut(NativeRunRequest, Duration) -> RF + Send,
    RF: Future<Output = Result<NativeRunResult>> + Send,
    P: FnMut(Duration) -> PF + Send,
    PF: Future<Output = Result<Option<ResultManifest>>> + Send,
{
    let deadline = RequestDeadline::at(deadline);
    let watch = phase.clone();
    let worker = async {
        let terminal = deadline
            .run(async { Ok(wait_phase(phase, |phase| phase == NativeJobPhase::Terminal).await) })
            .await?;
        if terminal.is_none() {
            return Ok(ControlFlow::Continue(NativeRunResult::JobNotFound));
        }
        let request = deadline.capped(POLL_RPC_LIMIT);
        let result = request
            .run(rpc(NativeRunRequest::Poll, request.remaining()?))
            .await?;
        acknowledge_terminal(deadline, result, &mut rpc).await
    };
    let publication = async {
        if !preview_enabled
            || wait_phase(watch, |phase| {
                matches!(phase, NativeJobPhase::Publishing | NativeJobPhase::Terminal)
            })
            .await
                != Some(NativeJobPhase::Publishing)
        {
            return std::future::pending().await;
        }
        // The scheduler is still a separate service. Retry its authoritative
        // preview while publishing without rereading the worker reservation.
        loop {
            let request = deadline.capped(POLL_RPC_LIMIT);
            if let Ok(Some(manifest)) = request.run(preview(request.remaining()?)).await {
                return Ok(ControlFlow::Break(manifest));
            }
            tokio::time::sleep(Duration::from_millis(100).min(deadline.remaining()?)).await;
        }
    };
    tokio::pin!(worker, publication);
    tokio::select! {
        biased;
        result = &mut worker => result,
        result = &mut publication => result,
    }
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
        let preview = |budget| async move {
            let Some(ticket) = preview_ticket else {
                return Ok(None);
            };
            let status = self
                .control_with_timeout_async(
                    "status",
                    &StatusRequest {
                        ticket,
                        preview: true,
                    },
                    budget,
                )
                .await?;
            if let NativeStatus::Negotiated(manifest) = status {
                Ok(Some(manifest))
            } else {
                Ok(None)
            }
        };
        let rpc = |operation, budget| self.worker_rpc(allocation, operation, limit, budget);
        #[cfg(all(target_os = "linux", feature = "dist-client", feature = "dist-server"))]
        if let Some((local, sender)) = self.local_worker(allocation.peer)? {
            let local = local.clone();
            let assignment = allocation.clone();
            let watch = RequestDeadline::at(deadline)
                .run(async move {
                    tokio::task::spawn_blocking(move || local.watch(sender, &assignment)).await?
                })
                .await?;
            let Some(watch) = watch else {
                return Ok(ControlFlow::Continue(NativeRunResult::JobNotFound));
            };
            return observe_local_until_terminal(
                deadline,
                watch,
                rpc,
                preview,
                preview_ticket.is_some(),
            )
            .await;
        }
        // Only remote observation requires route discovery and periodic RPCs.
        self.routes.prime(
            allocation.peer,
            sccache_cluster_identity::Role::Worker,
            &allocation.routes,
        );
        observe_until_terminal(deadline, rpc, preview).await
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
                    codec().serialized_size(&result)? <= limit,
                    "native worker response exceeds limit"
                );
                Ok(result)
            })
            .await?;
        }
        let role = sccache_cluster_identity::Role::Worker;
        let deadline = RequestDeadline::new(budget)?;
        let body = bytes::Bytes::from(codec().serialize(&operation)?);
        let mut last_error = None;
        for address in self
            .routes
            .ordered(allocation.peer, role, &allocation.routes)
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
                result => return decode_response_async(result?.error_for_status()?, limit).await,
            }
        }
        Err(last_error.context("no worker route available")?.into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        future::{pending, ready},
        io,
    };

    #[cfg(all(target_os = "linux", feature = "dist-client", feature = "dist-server"))]
    #[tokio::test(start_paused = true)]
    async fn local_observer_waits_for_phase_changes_without_polling() -> Result<()> {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let (sender, receiver) = tokio::sync::watch::channel(NativeJobPhase::Executing);
        let calls = AtomicUsize::new(0);
        let observe = observe_local_until_terminal(
            Instant::now() + Duration::from_secs(60),
            receiver,
            |operation, _| {
                calls.fetch_add(1, Ordering::Relaxed);
                ready(Ok(match operation {
                    NativeRunRequest::Poll => NativeRunResult::Stored,
                    NativeRunRequest::Acknowledge => NativeRunResult::Acknowledged,
                }))
            },
            |_| ready(Ok(None)),
            false,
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

    #[cfg(all(target_os = "linux", feature = "dist-client", feature = "dist-server"))]
    #[tokio::test(start_paused = true)]
    async fn local_observer_detects_removed_job() -> Result<()> {
        let (sender, receiver) = tokio::sync::watch::channel(NativeJobPhase::Executing);
        drop(sender);
        let result = observe_local_until_terminal(
            Instant::now() + Duration::from_secs(60),
            receiver,
            |_, _| ready(Err(anyhow::anyhow!("unexpected worker RPC"))),
            |_| ready(Ok(None)),
            false,
        )
        .await?;
        assert_eq!(result, ControlFlow::Continue(NativeRunResult::JobNotFound));
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn hanging_poll_respects_absolute_deadline() {
        let start = Instant::now();
        let deadline = start + Duration::from_millis(12);
        let result = observe_until_terminal(deadline, |_, _| pending(), |_| ready(Ok(None))).await;
        assert!(result.is_err());
        assert!((deadline..=deadline + Duration::from_millis(1)).contains(&Instant::now()));
    }

    #[tokio::test(start_paused = true)]
    async fn hanging_preview_respects_absolute_deadline() {
        let deadline = Instant::now() + Duration::from_millis(12);
        let result = observe_until_terminal(
            deadline,
            |_, _| ready(Ok(NativeRunResult::Pending(NativeJobPhase::Publishing))),
            |_| pending(),
        )
        .await;
        assert!(result.is_err());
        assert!((deadline..=deadline + Duration::from_millis(1)).contains(&Instant::now()));
    }

    #[tokio::test(start_paused = true)]
    async fn terminal_result_survives_acknowledgement_timeout() -> Result<()> {
        let deadline = Instant::now() + Duration::from_millis(12);
        let result = observe_until_terminal(
            deadline,
            |operation, _| async move {
                match operation {
                    NativeRunRequest::Poll => Ok(NativeRunResult::Stored),
                    NativeRunRequest::Acknowledge => pending().await,
                }
            },
            |_| ready(Ok(None)),
        )
        .await?;
        assert_eq!(result, ControlFlow::Continue(NativeRunResult::Stored));
        assert!((deadline..=deadline + Duration::from_millis(1)).contains(&Instant::now()));
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn negotiated_publication_does_not_acknowledge_active_job() -> Result<()> {
        let manifest = ResultManifest {
            outputs: std::collections::BTreeMap::new(),
            stdout: None,
            stderr: None,
        };
        let mut requests = Vec::new();
        let result = observe_until_terminal(
            Instant::now() + Duration::from_secs(1),
            |operation, _| {
                requests.push(operation);
                ready(Ok(NativeRunResult::Pending(NativeJobPhase::Publishing)))
            },
            |_| ready(Ok(Some(manifest.clone()))),
        )
        .await?;
        assert_eq!(result, ControlFlow::Break(manifest));
        assert_eq!(requests, [NativeRunRequest::Poll]);
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn transient_poll_failure_recovers_without_replaying_execution() -> Result<()> {
        let mut requests = Vec::new();
        let result = observe_until_terminal(
            Instant::now() + Duration::from_secs(1),
            |operation, _| {
                requests.push(operation);
                ready(if requests.len() == 1 {
                    Err(io::Error::from(io::ErrorKind::ConnectionReset).into())
                } else {
                    Ok(NativeRunResult::JobNotFound)
                })
            },
            |_| ready(Ok(None)),
        )
        .await?;
        assert_eq!(result, ControlFlow::Continue(NativeRunResult::JobNotFound));
        assert_eq!(requests, [NativeRunRequest::Poll, NativeRunRequest::Poll]);
        Ok(())
    }
}
