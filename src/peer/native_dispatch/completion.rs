//! Completion acknowledgement is independent of compiler and publication slots.
use super::{Instant, JobId, JobState, PoisonError, Shared, UpdateJobStateResult};
use sccache::dist::ServerOutgoing;
use std::{sync::Arc, time::Duration};
use tokio::{task::JoinSet, time::Instant as AsyncInstant};
use tokio_util::sync::CancellationToken;

// Completion acknowledgments share the reliable control lane with lease
// renewal and other lifecycle traffic. Keep at least three quarters of its
// 64 transport credits available to those operations.
const CONCURRENCY: usize = 16;

type Report = (JobId, Instant, anyhow::Result<UpdateJobStateResult>);
pub(super) type Request = (JobId, Instant, Arc<dyn ServerOutgoing>);

fn due(shared: &Shared, slots: usize) -> (Vec<Request>, Option<Instant>) {
    let now = Instant::now();
    let mut state = shared
        .reservations
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    let reports = state.due_reports(now, slots);
    drop(state);
    reports
}

fn acknowledge(shared: &Shared, (id, generation, result): Report) {
    let mut state = shared
        .reservations
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    if !state
        .receipts
        .get(&id)
        .is_some_and(|receipt| receipt.completed_at == generation && receipt.reporter.is_some())
    {
        return;
    }
    if matches!(result, Ok(UpdateJobStateResult::Success)) {
        state.reconcile_reporter(id);
    } else {
        state.retry_report(id, generation, Instant::now());
    }
    drop(state);
    if matches!(result, Ok(UpdateJobStateResult::Success)) {
        shared.queue_changed.send_replace(());
    }
    match result {
        Ok(UpdateJobStateResult::Success) => {}
        Ok(UpdateJobStateResult::Fail { msg }) => {
            debug!("Native job {id} completion not acknowledged: {msg}");
        }
        Err(error) => debug!("Native job {id} completion not acknowledged: {error:#}"),
    }
}

async fn wait_until(next: Option<Instant>) {
    match next {
        Some(at) => tokio::time::sleep_until(AsyncInstant::from_std(at)).await,
        None => std::future::pending().await,
    }
}

pub(super) fn spawn_completion_reporter(
    runtime: &tokio::runtime::Handle,
    shared: &Arc<Shared>,
    stop: CancellationToken,
) -> tokio::task::JoinHandle<()> {
    let shared = Arc::clone(shared);
    runtime.spawn(async move {
        let mut active = JoinSet::new();
        loop {
            let changed = shared.completion_changed.notified();
            let (ready, next) = due(&shared, CONCURRENCY - active.len());
            for (id, generation, reporter) in ready {
                active.spawn(async move {
                    (
                        id,
                        generation,
                        reporter.do_update_job_state(id, JobState::Complete).await,
                    )
                });
            }
            tokio::select! {
                () = stop.cancelled() => break,
                () = changed => {},
                () = wait_until(next), if active.len() < CONCURRENCY => {},
                result = active.join_next(), if !active.is_empty() => {
                    if let Some(Ok(report)) = result { acknowledge(&shared, report); }
                }
            }
        }
        active.shutdown().await;
    })
}
