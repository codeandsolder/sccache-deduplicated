//! Shared bounded asynchronous native operations.

use anyhow::Result;
use std::future::Future;

/// Bounded independent acquisitions, with no thread per transfer. After an
/// error, stop submitting new work but drain already owned operations.
/// Results are returned in completion order.
/// # Errors
/// Returns the first observed operation error, after draining all active operations.
pub async fn map_bounded<T, U, F, Fut, I>(
    requests: I,
    width: std::num::NonZeroUsize,
    mut operation: F,
) -> Result<Vec<U>>
where
    T: Send,
    U: Send,
    I: IntoIterator<Item = T> + Send,
    I::IntoIter: Send,
    F: FnMut(T) -> Fut + Send,
    Fut: Future<Output = Result<U>> + Send,
{
    use futures::{StreamExt, stream::FuturesUnordered};
    let mut requests = requests.into_iter();
    let mut active = FuturesUnordered::new();
    for request in requests.by_ref().take(width.get()) {
        active.push(operation(request));
    }
    let mut values = Vec::new();
    let mut failure = None;
    while let Some(result) = active.next().await {
        match result {
            Ok(value) => values.push(value),
            Err(error) => {
                failure.get_or_insert(error);
            }
        }
        if failure.is_none()
            && let Some(request) = requests.next()
        {
            active.push(operation(request));
        }
    }
    failure.map_or(Ok(values), Err)
}

#[cfg(test)]
mod tests {
    use super::*;
    use anyhow::Context;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[tokio::test]
    async fn package_mapping_runs_bounded_parallel_work() -> Result<()> {
        use tokio::sync::Barrier;
        let barrier = Barrier::new(2);
        let active = AtomicUsize::new(0);
        let peak = AtomicUsize::new(0);
        let mut result = map_bounded(
            0..6,
            std::num::NonZeroUsize::MIN.saturating_add(1),
            |value| {
                let (active, peak, barrier) = (&active, &peak, &barrier);
                async move {
                    let concurrent = active.fetch_add(1, Ordering::SeqCst) + 1;
                    peak.fetch_max(concurrent, Ordering::SeqCst);
                    if value < 2 {
                        barrier.wait().await;
                    }
                    active.fetch_sub(1, Ordering::SeqCst);
                    Ok(value)
                }
            },
        )
        .await?;
        result.sort_unstable();
        assert_eq!(result, [0, 1, 2, 3, 4, 5]);
        assert_eq!(peak.load(Ordering::SeqCst), 2);
        Ok(())
    }

    #[tokio::test]
    async fn failed_batch_drains_active_acquisitions_without_admitting_more() -> Result<()> {
        let started = AtomicUsize::new(0);
        let completed = AtomicUsize::new(0);
        let both_started = tokio::sync::Barrier::new(2);
        let failed = tokio::sync::Notify::new();
        let result = map_bounded(
            0..8,
            std::num::NonZeroUsize::new(2).context("width")?,
            |index| {
                let started = &started;
                let completed = &completed;
                let both_started = &both_started;
                let failed = &failed;
                async move {
                    started.fetch_add(1, Ordering::Relaxed);
                    both_started.wait().await;
                    if index == 0 {
                        failed.notify_one();
                        anyhow::bail!("acquisition failed");
                    }
                    failed.notified().await;
                    tokio::task::yield_now().await;
                    completed.fetch_add(1, Ordering::Relaxed);
                    Ok(index)
                }
            },
        )
        .await;
        assert!(result.is_err());
        assert_eq!(started.load(Ordering::Relaxed), 2);
        assert_eq!(completed.load(Ordering::Relaxed), 1);
        Ok(())
    }
}
