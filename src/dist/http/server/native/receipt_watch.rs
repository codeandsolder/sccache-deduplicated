//! The open RPC owns the subscription and all exact lease observers.
//! Updates and release reads use the same authenticated mesh link; dropping
//! the open RPC cancels every observer, including on transport loss.
use anyhow::{Context, Result, ensure};
use futures::{
    FutureExt as _, StreamExt as _,
    future::{AbortHandle, Abortable, BoxFuture},
    stream::FuturesUnordered,
};
use sccache_cluster_identity::{
    ClusterListener, PeerId, Role,
    mesh::{Lane, ServiceRegistration},
};
use std::{
    collections::{BTreeMap, HashMap, hash_map::Entry},
    future::Future,
    sync::{Arc, Mutex, PoisonError},
};
use tokio::sync::{Notify, Semaphore, SemaphorePermit, mpsc, oneshot};
use tokio_util::sync::CancellationToken;

use crate::build_runtime::{
    NativeSessions,
    wire::{
        MAX_RECEIPT_EVENT_BATCH, MESH_RECEIPT_EVENTS, MESH_RECEIPT_REGISTERED,
        MESH_UPDATE_RECEIPTS, MESH_WATCH_RECEIPTS, ReceiptClaim, ReceiptWatchDelta,
        ReceiptWatchOpen, ReceiptWatchUpdate, Ticket,
    },
};

const MAX_CLAIMS: usize = crate::dist::NativeQueueSnapshot::MAX_CAPACITY as usize;
static WATCH_BUDGET: Semaphore = Semaphore::const_new(262_144);

type Key = (PeerId, [u8; 16], Ticket);
type Update = (ReceiptWatchDelta, oneshot::Sender<()>);
type Observation = BoxFuture<'static, (ReceiptClaim, Option<Result<()>>)>;

#[derive(Default)]
struct ReleaseQueue {
    sequence: u64,
    ordered: BTreeMap<u64, ReceiptClaim>,
    by_claim: HashMap<ReceiptClaim, u64>,
}

impl ReleaseQueue {
    fn insert(&mut self, claim: ReceiptClaim) -> Result<()> {
        if let Entry::Vacant(entry) = self.by_claim.entry(claim) {
            self.sequence = self
                .sequence
                .checked_add(1)
                .context("receipt event sequence exhausted")?;
            entry.insert(self.sequence);
            self.ordered.insert(self.sequence, claim);
        }
        Ok(())
    }

    fn remove(&mut self, claim: &ReceiptClaim) {
        if let Some(sequence) = self.by_claim.remove(claim) {
            self.ordered.remove(&sequence);
        }
    }

    fn batch(&self) -> Vec<ReceiptClaim> {
        self.ordered
            .values()
            .take(MAX_RECEIPT_EVENT_BATCH)
            .copied()
            .collect()
    }
}

struct Subscription {
    updates: mpsc::Sender<Update>,
    releases: Mutex<ReleaseQueue>,
    changed: Notify,
    closed: CancellationToken,
}

impl Subscription {
    async fn released(&self) -> Result<Vec<ReceiptClaim>> {
        loop {
            let changed = self.changed.notified();
            tokio::pin!(changed);
            let _ = changed.as_mut().enable();
            let released: Vec<_> = self
                .releases
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .batch();
            if !released.is_empty() {
                return Ok(released);
            }
            tokio::select! {
                () = self.closed.cancelled() => anyhow::bail!("receipt subscription closed"),
                () = changed => {},
            }
        }
    }

    async fn update(&self, delta: ReceiptWatchDelta) -> Result<()> {
        ensure!(
            delta.added.len().saturating_add(delta.removed.len()) <= MAX_RECEIPT_EVENT_BATCH,
            "receipt update exceeds batch limit"
        );
        let (ack, result) = oneshot::channel();
        self.updates.send((delta, ack)).await?;
        result
            .await
            .context("receipt subscription update interrupted")
    }
}

#[derive(Default)]
struct Hub {
    subscriptions: Mutex<HashMap<Key, Arc<Subscription>>>,
}

struct Open<'a> {
    hub: &'a Hub,
    key: Key,
    subscription: Arc<Subscription>,
}

impl Drop for Open<'_> {
    fn drop(&mut self) {
        self.subscription.closed.cancel();
        self.hub
            .subscriptions
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&self.key);
    }
}

impl Hub {
    fn open(&self, key: Key, subscription: Arc<Subscription>) -> Result<Open<'_>> {
        let mut subscriptions = self
            .subscriptions
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let Entry::Vacant(slot) = subscriptions.entry(key) else {
            anyhow::bail!("duplicate receipt subscription");
        };
        slot.insert(Arc::clone(&subscription));
        drop(subscriptions);
        Ok(Open {
            hub: self,
            key,
            subscription,
        })
    }

    fn get(&self, key: Key) -> Result<Arc<Subscription>> {
        self.subscriptions
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&key)
            .cloned()
            .context("unknown or closed receipt subscription")
    }
}

struct ClaimWatch {
    abort: Option<AbortHandle>,
    _budget: Arc<SemaphorePermit<'static>>,
}

#[derive(Default)]
struct Claims {
    members: HashMap<ReceiptClaim, ClaimWatch>,
    pending: FuturesUnordered<Observation>,
}

impl Claims {
    fn update<F, Fut>(
        &mut self,
        subscription: &Subscription,
        delta: ReceiptWatchDelta,
        observe: &F,
    ) -> Result<()>
    where
        F: Fn(ReceiptClaim) -> Fut,
        Fut: Future<Output = Result<()>> + Send + 'static,
    {
        ensure!(
            delta.added.len() <= MAX_CLAIMS && delta.removed.len() <= MAX_CLAIMS,
            "invalid receipt update size"
        );
        {
            let mut releases = subscription
                .releases
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            for claim in delta.removed {
                if let Some(watch) = self.members.remove(&claim)
                    && let Some(handle) = watch.abort
                {
                    handle.abort();
                }
                releases.remove(&claim);
            }
        }
        // Drain completed/cancelled observations before allocating replacements.
        for _ in 0..MAX_RECEIPT_EVENT_BATCH {
            let Some(Some((claim, result))) = self.pending.next().now_or_never() else {
                break;
            };
            self.observe(subscription, claim, result)?;
        }
        for claim in delta.added {
            if self.members.contains_key(&claim) {
                continue;
            }
            ensure!(
                self.members.len() < MAX_CLAIMS,
                "receipt subscription exceeds capacity"
            );
            let budget = Arc::new(WATCH_BUDGET.try_acquire()?);
            let pending_budget = Arc::clone(&budget);
            let (handle, registration) = AbortHandle::new_pair();
            let future = observe(claim);
            self.pending.push(Box::pin(async move {
                let result = Abortable::new(future, registration).await.ok();
                drop(pending_budget);
                (claim, result)
            }));
            self.members.insert(
                claim,
                ClaimWatch {
                    abort: Some(handle),
                    _budget: budget,
                },
            );
        }
        Ok(())
    }

    fn observe(
        &mut self,
        subscription: &Subscription,
        claim: ReceiptClaim,
        result: Option<Result<()>>,
    ) -> Result<()> {
        // Removed observers report cancellation, never release. A claim's
        // job and ticket are immutable; the worker does not re-add removals.
        let Some(result) = result else { return Ok(()) };
        if let Some(watch) = self.members.get_mut(&claim)
            && watch.abort.take().is_some()
        {
            result?;
            subscription
                .releases
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .insert(claim)?;
            subscription.changed.notify_waiters();
        }
        Ok(())
    }
}

async fn run<F, Fut>(
    subscription: &Subscription,
    mut updates: mpsc::Receiver<Update>,
    claims: &mut Claims,
    observe: F,
) -> Result<()>
where
    F: Fn(ReceiptClaim) -> Fut + Send + Sync,
    Fut: Future<Output = Result<()>> + Send + 'static,
{
    loop {
        tokio::select! {
            result = claims.pending.next(), if !claims.pending.is_empty() => {
                if let Some((claim, result)) = result {
                    claims.observe(subscription, claim, result)?;
                }
            }
            update = updates.recv() => {
                let Some((delta, ack)) = update else { break };
                claims.update(subscription, delta, &observe)?;
                let _ = ack.send(());
            }
        }
    }
    Ok(())
}

pub(super) fn register(
    tls: &ClusterListener,
    sessions: &Arc<NativeSessions>,
) -> Result<[ServiceRegistration; 3]> {
    let hub = Arc::new(Hub::default());
    let open_hub = Arc::clone(&hub);
    let sessions = Arc::downgrade(sessions);
    let open = tls.mesh().register_connected(
        MESH_WATCH_RECEIPTS,
        Lane::Ordinary,
        move |peer, link, body| {
            let hub = Arc::clone(&open_hub);
            let sessions = sessions.clone();
            async move {
                ensure!(
                    peer.role == Role::Node,
                    "receipt ownership requires worker identity"
                );
                let request: ReceiptWatchOpen = sccache_cluster_identity::mesh::decode(&body)?;
                let sessions = sessions
                    .upgrade()
                    .context("native cache is shutting down")?;
                let (updates, receiver) = mpsc::channel(1);
                let subscription = Arc::new(Subscription {
                    updates,
                    releases: Mutex::default(),
                    changed: Notify::new(),
                    closed: CancellationToken::new(),
                });
                let observe = move |claim| {
                    let sessions = Arc::clone(&sessions);
                    async move { sessions.wait_receipt_release(claim, peer.id).await }
                };
                let mut claims = Claims::default();
                claims.update(
                    &subscription,
                    ReceiptWatchDelta {
                        added: request.claims,
                        removed: Vec::new(),
                    },
                    &observe,
                )?;
                let _open = hub.open(
                    (peer.id, link.info().connection, request.subscription),
                    Arc::clone(&subscription),
                )?;
                // Registration is acknowledged only after all initial observers
                // and the exact physical-link hub entry exist. The original
                // open RPC still owns cancellation of every observer.
                tokio::time::timeout(
                    sccache_timing::timeouts().cluster_control(),
                    link.call_control(
                        MESH_RECEIPT_REGISTERED,
                        sccache_cluster_identity::mesh::encode(&request.subscription)?,
                    ),
                )
                .await??;
                run(&subscription, receiver, &mut claims, observe).await?;
                drop(claims);
                Ok(Vec::new())
            }
        },
    )?;
    let update_hub = Arc::clone(&hub);
    let update = tls.mesh().register_connected(
        MESH_UPDATE_RECEIPTS,
        Lane::Ordinary,
        move |peer, link, body| {
            let hub = Arc::clone(&update_hub);
            async move {
                ensure!(
                    peer.role == Role::Node,
                    "receipt ownership requires worker identity"
                );
                let request: ReceiptWatchUpdate = sccache_cluster_identity::mesh::decode(&body)?;
                hub.get((peer.id, link.info().connection, request.subscription))?
                    .update(request.delta)
                    .await?;
                Ok(Vec::new())
            }
        },
    )?;
    let events = tls.mesh().register_connected(
        MESH_RECEIPT_EVENTS,
        Lane::Ordinary,
        move |peer, link, body| {
            let hub = Arc::clone(&hub);
            async move {
                ensure!(
                    peer.role == Role::Node,
                    "receipt ownership requires worker identity"
                );
                let id: Ticket = sccache_cluster_identity::mesh::decode(&body)?;
                let released = hub
                    .get((peer.id, link.info().connection, id))?
                    .released()
                    .await?;
                sccache_cluster_identity::mesh::encode(&released)
            }
        },
    )?;
    Ok([open, update, events])
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{collections::HashSet, time::Duration};

    #[tokio::test]
    async fn membership_deltas_preserve_other_live_lease_observers() -> Result<()> {
        let claim = |job| ReceiptClaim {
            job,
            ticket: Ticket([u8::try_from(job).unwrap(); 32]),
        };
        let first = claim(1);
        let second = claim(2);
        let (updates, receiver) = mpsc::channel(1);
        let subscription = Arc::new(Subscription {
            updates,
            releases: Mutex::default(),
            changed: Notify::new(),
            closed: CancellationToken::new(),
        });
        let (started, mut starts) = mpsc::unbounded_channel();
        let (release, releases) = tokio::sync::watch::channel(HashSet::new());
        let actor = Arc::clone(&subscription);
        let task = tokio_util::task::AbortOnDropHandle::new(tokio::spawn(async move {
            let observe = move |claim| {
                let started = started.clone();
                let mut releases = releases.clone();
                async move {
                    started.send(claim)?;
                    loop {
                        if releases.borrow_and_update().contains(&claim) {
                            return Ok(());
                        }
                        releases.changed().await?;
                    }
                }
            };
            let mut claims = Claims::default();
            claims.update(
                &actor,
                ReceiptWatchDelta {
                    added: vec![first],
                    removed: Vec::new(),
                },
                &observe,
            )?;
            let result = run(&actor, receiver, &mut claims, observe).await;
            drop(claims);
            result
        }));
        let wait = Duration::from_secs(2);
        assert_eq!(
            tokio::time::timeout(wait, starts.recv()).await?,
            Some(first)
        );
        subscription
            .update(ReceiptWatchDelta {
                added: vec![second],
                removed: Vec::new(),
            })
            .await?;
        assert_eq!(
            tokio::time::timeout(wait, starts.recv()).await?,
            Some(second)
        );
        {
            let read = subscription.released();
            tokio::pin!(read);
            assert!(futures::poll!(read.as_mut()).is_pending());
        }
        release.send_replace(HashSet::from([first]));
        assert_eq!(
            tokio::time::timeout(wait, subscription.released()).await??,
            vec![first]
        );
        // A lost event response is replayable until the exact removal arrives.
        assert_eq!(subscription.released().await?, vec![first]);
        subscription
            .update(ReceiptWatchDelta {
                added: Vec::new(),
                removed: vec![first],
            })
            .await?;
        release.send_replace(HashSet::from([first, second]));
        assert_eq!(
            tokio::time::timeout(wait, subscription.released()).await??,
            vec![second]
        );
        assert!(
            starts.try_recv().is_err(),
            "an existing lease observer was restarted"
        );
        drop(task);
        Ok(())
    }
}
