//! Completion acknowledgement is independent of compiler and publication slots.
use super::{
    Instant, JobId, JobState, PoisonError, RESULT_RETENTION, Shared, UpdateJobStateResult,
};
use sccache::dist::ServerOutgoing;
use std::{sync::Arc, time::Duration};
use tokio::{task::JoinSet, time::Instant as AsyncInstant};
use tokio_util::sync::CancellationToken;

const CONCURRENCY: usize = 16;

type Report = (JobId, Instant, anyhow::Result<UpdateJobStateResult>);
type Request = (JobId, Instant, Arc<dyn ServerOutgoing>);

fn due(shared: &Shared, slots: usize) -> (Vec<Request>, Option<Instant>) {
    let now = Instant::now();
    let mut state = shared
        .reservations
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    state.reap(now, RESULT_RETENTION);
    let mut ready = Vec::new();
    let mut next = None;
    for (&id, receipt) in &mut state.receipts {
        if let (Some(at), Some(reporter)) = (receipt.next_report, &receipt.reporter) {
            if at <= now && ready.len() < slots {
                receipt.next_report = None;
                ready.push((id, receipt.completed_at, Arc::clone(reporter)));
            } else if slots > ready.len() {
                next = Some(next.map_or(at, |previous: Instant| previous.min(at)));
            }
        }
    }
    drop(state);
    (ready, next)
}

fn acknowledge(shared: &Shared, (id, generation, result): Report) {
    let mut state = shared
        .reservations
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    let Some(receipt) = state
        .receipts
        .get_mut(&id)
        .filter(|receipt| receipt.completed_at == generation)
    else {
        return;
    };
    if matches!(result, Ok(UpdateJobStateResult::Success)) {
        receipt.reporter = None;
    } else {
        receipt.next_report = Some(Instant::now() + receipt.retry_delay);
        receipt.retry_delay = (receipt.retry_delay * 2).min(Duration::from_secs(2));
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
