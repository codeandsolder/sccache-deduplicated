//! Receipt membership is published at the mutation that owns it. Each owner
//! has one independent, connection-owned subscription; lease watches survive
//! unrelated additions, releases, and cancellation of the event read.
use super::{PoisonError, Shared};
use anyhow::{Result, ensure};
use sccache::{
    build_runtime::wire::{ReceiptClaim, ReceiptWatchDelta},
    dist::{ReceiptSubscription, ServerOutgoing},
};
use std::{
    collections::{HashMap, HashSet, hash_map::Entry},
    sync::Arc,
    time::Duration,
};
use tokio::{sync::mpsc, task::JoinSet};
use tokio_util::sync::CancellationToken;

#[derive(Clone, Copy)]
pub(super) enum Change {
    Add(ReceiptClaim),
    Remove(ReceiptClaim),
}

pub(super) struct Event {
    pub owner: Arc<dyn ServerOutgoing>,
    pub change: Change,
}

#[derive(Default)]
struct Delta {
    added: HashSet<ReceiptClaim>,
    removed: HashSet<ReceiptClaim>,
}

impl Delta {
    fn apply(&mut self, live: &mut HashSet<ReceiptClaim>, change: Change) {
        match change {
            Change::Add(claim) if live.insert(claim) => {
                if !self.removed.remove(&claim) {
                    self.added.insert(claim);
                }
            }
            Change::Remove(claim) if live.remove(&claim) => {
                if !self.added.remove(&claim) {
                    self.removed.insert(claim);
                }
            }
            _ => {}
        }
    }

    fn drain(
        live: &mut HashSet<ReceiptClaim>,
        first: Change,
        changes: &mut mpsc::UnboundedReceiver<Change>,
    ) -> Self {
        let mut delta = Self::default();
        delta.apply(live, first);
        while let Ok(change) = changes.try_recv() {
            delta.apply(live, change);
        }
        delta
    }

    async fn send(self, subscription: &dyn ReceiptSubscription) -> Result<()> {
        if self.added.is_empty() && self.removed.is_empty() {
            return Ok(());
        }
        subscription
            .update(ReceiptWatchDelta {
                added: self.added.into_iter().collect(),
                removed: self.removed.into_iter().collect(),
            })
            .await
    }
}

async fn observe(
    shared: &Shared,
    subscription: &dyn ReceiptSubscription,
    live: &mut HashSet<ReceiptClaim>,
    changes: &mut mpsc::UnboundedReceiver<Change>,
    delay: &mut Duration,
) -> Result<()> {
    while !live.is_empty() {
        tokio::select! {
            change = changes.recv() => {
                let Some(change) = change else { return Ok(()) };
                Delta::drain(live, change, changes).send(subscription).await?;
            }
            released = subscription.released() => {
                let released = released?;
                ensure!(
                    !released.is_empty() && released.iter().all(|claim| live.contains(claim)),
                    "invalid scheduler receipt-release response"
                );
                let diagnostics = {
                    let mut reservations = shared.reservations.lock()
                        .unwrap_or_else(PoisonError::into_inner);
                    released.iter().filter_map(|&claim| reservations.release(claim))
                        .collect::<Vec<_>>()
                };
                drop(diagnostics);
                shared.queue_changed.send_replace(());
                let mut delta = Delta::default();
                for claim in released {
                    delta.apply(live, Change::Remove(claim));
                }
                // New local membership may already be queued while the release
                // was arriving. Apply it alongside the release acknowledgment.
                while let Ok(change) = changes.try_recv() {
                    delta.apply(live, change);
                }
                delta.send(subscription).await?;
            }
        }
        *delay = Duration::from_millis(100);
    }
    Ok(())
}

async fn watch(
    shared: &Shared,
    owner: Arc<dyn ServerOutgoing>,
    mut changes: mpsc::UnboundedReceiver<Change>,
) {
    let mut live = HashSet::new();
    let mut delay = Duration::from_millis(100);
    loop {
        while live.is_empty() {
            let Some(change) = changes.recv().await else {
                return;
            };
            Delta::drain(&mut live, change, &mut changes);
        }
        let result = match owner
            .open_receipt_subscription(live.iter().copied().collect())
            .await
        {
            Ok(subscription) => {
                observe(
                    shared,
                    subscription.as_ref(),
                    &mut live,
                    &mut changes,
                    &mut delay,
                )
                .await
            }
            Err(error) => Err(error),
        };
        if let Err(error) = result {
            debug!("receipt ownership subscription interrupted: {error:#}");
            let retry = tokio::time::sleep(delay);
            tokio::pin!(retry);
            while !live.is_empty() {
                tokio::select! {
                    () = &mut retry => break,
                    change = changes.recv() => {
                        let Some(change) = change else { return };
                        Delta::drain(&mut live, change, &mut changes);
                    }
                }
            }
            delay = (delay * 2).min(Duration::from_secs(5));
        }
    }
}

struct Owner {
    changes: mpsc::UnboundedSender<Change>,
    count: usize,
}

pub(super) fn spawn(
    runtime: &tokio::runtime::Handle,
    shared: &Arc<Shared>,
    mut events: mpsc::UnboundedReceiver<Event>,
    stop: CancellationToken,
) -> tokio::task::JoinHandle<()> {
    let shared = Arc::clone(shared);
    runtime.spawn(async move {
        let mut owners = HashMap::<usize, Owner>::new();
        let mut watchers = JoinSet::new();
        loop {
            tokio::select! {
                () = stop.cancelled() => break,
                event = events.recv() => {
                    let Some(Event { owner, change }) = event else { break };
                    let key = Arc::as_ptr(&owner).cast::<()>() as usize;
                    match change {
                        Change::Add(_) => {
                            let group = owners.entry(key).or_insert_with(|| {
                                let (changes, receiver) = mpsc::unbounded_channel();
                                let shared = Arc::clone(&shared);
                                watchers.spawn(async move { watch(&shared, owner, receiver).await });
                                Owner { changes, count: 0 }
                            });
                            group.count += 1;
                            let _ = group.changes.send(change);
                        }
                        Change::Remove(_) => {
                            if let Entry::Occupied(mut entry) = owners.entry(key) {
                                let group = entry.get_mut();
                                let _ = group.changes.send(change);
                                group.count -= 1;
                                if group.count == 0 {
                                    entry.remove();
                                }
                            }
                        }
                    }
                }
                result = watchers.join_next(), if !watchers.is_empty() => {
                    if let Some(Err(error)) = result {
                        error!("receipt watcher failed: {error}");
                    }
                }
            }
        }
        watchers.shutdown().await;
    })
}
