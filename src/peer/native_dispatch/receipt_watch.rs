//! Receipt membership is journaled at the mutation that owns it. A disconnected
//! subscriber retains only the authoritative live set and a bounded coalescing
//! journal, not one message for every past completion.
use super::{PoisonError, Shared};
use anyhow::{Result, ensure};
use sccache::{
    build_runtime::wire::{MAX_RECEIPT_EVENT_BATCH, ReceiptClaim, ReceiptWatchDelta},
    dist::{NativeQueueSnapshot, ReceiptSubscription, ServerOutgoing},
};
use std::{
    collections::{BTreeMap, HashMap, HashSet, hash_map::Entry},
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{sync::Notify, task::JoinSet};
use tokio_util::sync::CancellationToken;

const MAX_JOURNAL: usize = NativeQueueSnapshot::MAX_CAPACITY as usize;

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
struct Membership {
    live: HashSet<ReceiptClaim>,
    // None means the incremental baseline has been superseded by churn.
    pending: Option<BTreeMap<(bool, ReceiptClaim), ()>>,
}

impl Membership {
    fn record(&mut self, change: Change) {
        let (claim, added) = match change {
            Change::Add(claim) if self.live.insert(claim) => (claim, true),
            Change::Remove(claim) if self.live.remove(&claim) => (claim, false),
            _ => return,
        };
        if let Some(pending) = &mut self.pending {
            // Retire old claims before admitting new ones, including at the
            // exact subscription capacity limit.
            if pending.remove(&(!added, claim)).is_none() {
                pending.insert((added, claim), ());
            }
            if pending.len() > MAX_JOURNAL {
                self.pending = None;
            }
        }
    }

    fn snapshot(&mut self) -> Vec<ReceiptClaim> {
        self.pending = Some(BTreeMap::new());
        self.live.iter().copied().collect()
    }

    fn next(&mut self) -> Option<Mutation> {
        if self.live.is_empty() {
            return Some(Mutation::Closed);
        }
        let Some(pending) = &mut self.pending else {
            return Some(Mutation::Reset);
        };
        if pending.is_empty() {
            return None;
        }
        let mut delta = ReceiptWatchDelta::default();
        for _ in 0..MAX_RECEIPT_EVENT_BATCH {
            let Some(((added, claim), ())) = pending.pop_first() else {
                break;
            };
            if added {
                delta.added.push(claim);
            } else {
                delta.removed.push(claim);
            }
        }
        Some(Mutation::Delta(delta))
    }
}

enum Mutation {
    Closed,
    Reset,
    Delta(ReceiptWatchDelta),
}

struct Owner {
    requester: Arc<dyn ServerOutgoing>,
    state: Mutex<Membership>,
    changed: Notify,
    closed: CancellationToken,
}

impl Owner {
    fn snapshot(&self) -> Vec<ReceiptClaim> {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .snapshot()
    }

    fn empty(&self) -> bool {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .live
            .is_empty()
    }

    async fn next(&self) -> Mutation {
        loop {
            let changed = self.changed.notified();
            tokio::pin!(changed);
            let _ = changed.as_mut().enable();
            let mutation = self
                .state
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .next();
            if let Some(mutation) = mutation {
                return mutation;
            }
            changed.await;
        }
    }
}

#[derive(Default)]
struct Owners {
    live: HashMap<usize, Arc<Owner>>,
    pending: BTreeMap<usize, Arc<Owner>>,
}

#[derive(Default)]
pub(super) struct Journal {
    owners: Mutex<Owners>,
    changed: Notify,
}

impl Journal {
    pub(super) fn record(&self, Event { owner, change }: Event) {
        let key = Arc::as_ptr(&owner).cast::<()>() as usize;
        let mut owners = self.owners.lock().unwrap_or_else(PoisonError::into_inner);
        let group = match owners.live.entry(key) {
            Entry::Occupied(entry) => Arc::clone(entry.get()),
            Entry::Vacant(entry) if matches!(change, Change::Add(_)) => {
                let group = Arc::new(Owner {
                    requester: owner,
                    state: Mutex::default(),
                    changed: Notify::new(),
                    closed: CancellationToken::new(),
                });
                entry.insert(Arc::clone(&group));
                owners.pending.insert(key, Arc::clone(&group));
                self.changed.notify_one();
                group
            }
            Entry::Vacant(_) => return,
        };
        let mut state = group.state.lock().unwrap_or_else(PoisonError::into_inner);
        state.record(change);
        if state.live.is_empty() {
            owners.live.remove(&key);
            owners.pending.remove(&key);
            group.closed.cancel();
        }
        drop(state);
        drop(owners);
        group.changed.notify_one();
    }

    async fn next(&self) -> Arc<Owner> {
        loop {
            let changed = self.changed.notified();
            tokio::pin!(changed);
            let _ = changed.as_mut().enable();
            let pending = self
                .owners
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .pending
                .pop_first();
            if let Some((_, owner)) = pending {
                return owner;
            }
            changed.await;
        }
    }
}

async fn update(
    subscription: &dyn ReceiptSubscription,
    sent: &mut HashSet<ReceiptClaim>,
    mut delta: ReceiptWatchDelta,
) -> Result<()> {
    delta.added.retain(|&claim| sent.insert(claim));
    delta.removed.retain(|claim| sent.remove(claim));
    if delta.added.is_empty() && delta.removed.is_empty() {
        return Ok(());
    }
    subscription.update(delta).await
}

async fn acknowledge(
    shared: &Shared,
    subscription: &dyn ReceiptSubscription,
    sent: &mut HashSet<ReceiptClaim>,
    released: Vec<ReceiptClaim>,
) -> Result<()> {
    ensure!(
        !released.is_empty()
            && released.len() <= MAX_RECEIPT_EVENT_BATCH
            && released.iter().all(|claim| sent.contains(claim)),
        "invalid scheduler receipt-release response"
    );
    let diagnostics = {
        let mut reservations = shared
            .reservations
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let diagnostics = released
            .iter()
            .filter_map(|&claim| reservations.release(claim))
            .collect::<Vec<_>>();
        drop(reservations);
        diagnostics
    };
    drop(diagnostics);
    shared.queue_changed.send_replace(());
    update(
        subscription,
        sent,
        ReceiptWatchDelta {
            added: Vec::new(),
            removed: released,
        },
    )
    .await
}

async fn observe(
    shared: &Shared,
    owner: &Owner,
    subscription: &dyn ReceiptSubscription,
    mut sent: HashSet<ReceiptClaim>,
    delay: &mut Duration,
) -> Result<()> {
    loop {
        tokio::select! {
            mutation = owner.next() => match mutation {
                Mutation::Closed | Mutation::Reset => return Ok(()),
                Mutation::Delta(delta) => update(subscription, &mut sent, delta).await?,
            },
            released = subscription.released() => acknowledge(shared, subscription, &mut sent, released?).await?,
        }
        *delay = Duration::from_millis(100);
    }
}

async fn watch(shared: &Shared, owner: Arc<Owner>) {
    let mut delay = Duration::from_millis(100);
    loop {
        let claims = owner.snapshot();
        if claims.is_empty() {
            return;
        }
        let sent = claims.iter().copied().collect();
        let result = match owner.requester.open_receipt_subscription(claims).await {
            Ok(subscription) => {
                observe(shared, &owner, subscription.as_ref(), sent, &mut delay).await
            }
            Err(error) => Err(error),
        };
        if let Err(error) = result {
            debug!("receipt ownership subscription interrupted: {error:#}");
            if owner.empty() {
                return;
            }
            tokio::time::sleep(delay).await;
            delay = (delay * 2).min(Duration::from_secs(5));
        }
    }
}

pub(super) fn spawn(
    runtime: &tokio::runtime::Handle,
    shared: &Arc<Shared>,
    journal: Arc<Journal>,
    stop: CancellationToken,
) -> tokio::task::JoinHandle<()> {
    let shared = Arc::clone(shared);
    runtime.spawn(async move {
        let mut watchers = JoinSet::new();
        loop {
            tokio::select! {
                () = stop.cancelled() => break,
                owner = journal.next() => {
                    let shared = Arc::clone(&shared);
                    watchers.spawn(async move {
                        let closed = owner.closed.clone();
                        tokio::select! {
                            () = closed.cancelled() => {},
                            () = watch(&shared, owner) => {},
                        }
                    });
                }
                result = watchers.join_next(), if !watchers.is_empty() => {
                    if let Some(Err(error)) = result { error!("receipt watcher failed: {error}"); }
                }
            }
        }
        watchers.shutdown().await;
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use sccache::build_runtime::wire::Ticket;

    fn claim(job: u64) -> ReceiptClaim {
        ReceiptClaim {
            job,
            ticket: Ticket([0; 32]),
        }
    }

    #[test]
    fn journal_coalesces_churn_and_bounds_each_update() {
        let mut state = Membership::default();
        state.record(Change::Add(claim(0)));
        assert_eq!(state.snapshot(), vec![claim(0)]);
        for id in 1..=MAX_JOURNAL as u64 + 1 {
            state.record(Change::Add(claim(id)));
            state.record(Change::Remove(claim(id)));
        }
        assert!(state.next().is_none());
        for id in 1..=MAX_RECEIPT_EVENT_BATCH as u64 + 1 {
            state.record(Change::Add(claim(id)));
        }
        let Some(Mutation::Delta(first)) = state.next() else {
            unreachable!("missing delta")
        };
        assert_eq!(first.added.len(), MAX_RECEIPT_EVENT_BATCH);
        let Some(Mutation::Delta(second)) = state.next() else {
            unreachable!("missing delta")
        };
        assert_eq!(
            second.added,
            vec![claim(MAX_RECEIPT_EVENT_BATCH as u64 + 1)]
        );
        assert!(state.next().is_none());
    }

    #[test]
    fn disconnected_churn_resets_to_exact_live_membership() {
        let mut state = Membership::default();
        for id in 0..MAX_JOURNAL as u64 {
            state.record(Change::Add(claim(id)));
        }
        state.snapshot();
        for id in 0..MAX_JOURNAL as u64 - 1 {
            state.record(Change::Remove(claim(id)));
        }
        for id in MAX_JOURNAL as u64..MAX_JOURNAL as u64 + 2 {
            state.record(Change::Add(claim(id)));
        }
        assert!(matches!(state.next(), Some(Mutation::Reset)));
        let expected = HashSet::from([
            claim(MAX_JOURNAL as u64 - 1),
            claim(MAX_JOURNAL as u64),
            claim(MAX_JOURNAL as u64 + 1),
        ]);
        assert_eq!(
            state.snapshot().into_iter().collect::<HashSet<_>>(),
            expected
        );
        assert!(state.next().is_none());
    }
}
