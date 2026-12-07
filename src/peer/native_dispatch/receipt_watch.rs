//! Retain diagnostics until the consumer acknowledges them or the scheduler
//! confirms that the exact action lease has ended. A connection failure is
//! not release evidence. Shard watches to bound work when new receipts arrive.
use super::{JobId, PoisonError, Shared};
use futures::{StreamExt as _, stream::FuturesUnordered};
use sccache::{build_runtime::wire::ReceiptClaim, dist::ServerOutgoing};
use std::{collections::HashSet, sync::Arc, time::Duration};
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;

pub(super) const SHARDS: usize = 64;

pub(super) fn shard(id: JobId) -> usize {
    usize::try_from(id.0 % SHARDS as u64).unwrap_or_default()
}

type Claims = (Arc<dyn ServerOutgoing>, Vec<ReceiptClaim>);

fn claims(shared: &Shared, index: usize) -> Vec<Claims> {
    let reservations = shared
        .reservations
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    let mut groups: Vec<Claims> = Vec::new();
    for (&id, receipt) in &reservations.receipts {
        if shard(id) != index || receipt.owner_released {
            continue;
        }
        let claim = ReceiptClaim {
            job: id.0,
            ticket: receipt.ticket,
        };
        if let Some((_, claims)) = groups
            .iter_mut()
            .find(|(owner, _)| Arc::ptr_eq(owner, &receipt.owner))
        {
            claims.push(claim);
        } else {
            groups.push((Arc::clone(&receipt.owner), vec![claim]));
        }
    }
    drop(reservations);
    groups
}

async fn observe_group((owner, claims): Claims) -> Vec<ReceiptClaim> {
    let expected: HashSet<_> = claims.iter().copied().collect();
    let mut delay = Duration::from_millis(100);
    loop {
        match owner.watch_receipt_release(claims.clone()).await {
            Ok(released)
                if !released.is_empty()
                    && released.iter().all(|claim| expected.contains(claim)) =>
            {
                return released;
            }
            Ok(_) => warn!("invalid scheduler receipt-release response"),
            Err(error) => debug!("receipt ownership watch interrupted: {error:#}"),
        }
        tokio::time::sleep(delay).await;
        delay = (delay * 2).min(Duration::from_secs(5));
    }
}

async fn watch(shared: &Shared, index: usize, stop: &CancellationToken) {
    let mut changes = shared.receipt_changes[index].subscribe();
    loop {
        changes.borrow_and_update();
        let mut pending = claims(shared, index)
            .into_iter()
            .map(observe_group)
            .collect::<FuturesUnordered<_>>();
        if pending.is_empty() {
            tokio::select! {
                () = stop.cancelled() => return,
                _ = changes.changed() => continue,
            }
        }
        let released = tokio::select! {
            () = stop.cancelled() => return,
            _ = changes.changed() => continue,
            released = pending.next() => released,
        };
        drop(pending);
        if let Some(released) = released {
            let mut reservations = shared
                .reservations
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let diagnostics: Vec<_> = released
                .into_iter()
                .filter_map(|claim| reservations.release(claim))
                .collect();
            drop(reservations);
            drop(diagnostics);
            shared.queue_changed.send_replace(());
        }
    }
}

pub(super) fn spawn(
    runtime: &tokio::runtime::Handle,
    shared: &Arc<Shared>,
    stop: CancellationToken,
) -> tokio::task::JoinHandle<()> {
    let shared = Arc::clone(shared);
    runtime.spawn(async move {
        let mut watchers = JoinSet::new();
        for index in 0..SHARDS {
            let shared = Arc::clone(&shared);
            let stop = stop.clone();
            watchers.spawn(async move {
                watch(&shared, index, &stop).await;
            });
        }
        while let Some(result) = watchers.join_next().await {
            if let Err(error) = result {
                error!("receipt watcher failed: {error}");
            }
        }
    })
}
