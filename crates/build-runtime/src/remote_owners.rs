//! Scheduler-side worker lease handles. A durable receipt is not a cache hit
//! until a worker has confirmed and pinned its exact content closure.
use std::{
    collections::BTreeMap,
    fmt,
    future::Future,
    pin::Pin,
    sync::{
        Arc, Mutex, Weak,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

use anyhow::{Context, Result, anyhow, ensure};

use crate::{
    ContentId, PeerId, ResultId, ResultManifest,
    wire::{LeaseRenewal, OwnerLeaseReply, OwnerLeaseRequest, Ticket},
};

/// Transport is authenticated as the configured scheduler and routed to an
/// exact worker identity. No physical store or local fallback is involved.
pub type OwnerLeaseFuture<'a> = Pin<Box<dyn Future<Output = Result<OwnerLeaseReply>> + Send + 'a>>;

pub trait OwnerLeaseTransport: Send + Sync {
    /// Live workers are discovery hints, not proof of content residency.
    /// # Errors
    /// Discovery state could not be read.
    fn live_workers(&self) -> Result<Vec<PeerId>>;
    fn request(&self, worker: PeerId, request: OwnerLeaseRequest) -> OwnerLeaseFuture<'_>;
}

/// A worker's explicit negative lease response, distinct from transport or
/// malformed-protocol failures. Missing content is represented by None.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OwnerLeaseError {
    Expired,
    Capacity,
}

impl fmt::Display for OwnerLeaseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Expired => "worker owner lease expired",
            Self::Capacity => "worker owner lease metadata capacity exceeded",
        })
    }
}

impl std::error::Error for OwnerLeaseError {}

#[derive(Clone, Copy)]
struct Window {
    expires: Instant,
    renew_at: Instant,
}

impl Window {
    fn from_reply(sent: Instant, reply: LeaseRenewal) -> Result<Self> {
        ensure!(!reply.valid_for.is_zero(), "invalid worker lease lifetime");
        let expires = sent
            .checked_add(reply.valid_for)
            .context("worker lease deadline overflow")?;
        if expires <= Instant::now() {
            return Err(OwnerLeaseError::Expired.into());
        }
        Ok(Self {
            expires,
            renew_at: sent + reply.valid_for / 3,
        })
    }
}

/// One remotely maintained group. Retaining many results on a worker does
/// not increase renewal traffic: a single RPC covers the entire group.
/// Last local reference releases the group; expiry also bounds lost replies.
pub struct RemoteOwnerGroup {
    worker: PeerId,
    ticket: Ticket,
    transport: Arc<dyn OwnerLeaseTransport>,
    window: Mutex<Option<Window>>,
    runtime: tokio::runtime::Handle,
    release_on_drop: AtomicBool,
}

impl RemoteOwnerGroup {
    /// Acquire a result and create its owner group in one worker RPC.
    /// No empty remote group is created if the result is unavailable.
    ///
    /// # Errors
    /// Transport, invalid reply, capacity, or already-expired lease.
    pub async fn open(
        transport: Arc<dyn OwnerLeaseTransport>,
        worker: PeerId,
        manifest: ResultManifest,
    ) -> Result<Option<RemoteResult>> {
        let runtime = tokio::runtime::Handle::try_current()?;
        let result = manifest.id()?;
        let blobs = manifest.blobs()?;
        let owner = Arc::new(Self {
            worker,
            ticket: Ticket(rand::random()),
            transport,
            window: Mutex::new(None),
            runtime,
            release_on_drop: AtomicBool::new(true),
        });
        let sent = Instant::now();
        match owner
            .transport
            .request(
                worker,
                OwnerLeaseRequest::Acquire {
                    group: owner.ticket,
                    create: true,
                    result,
                    manifest: manifest.clone(),
                },
            )
            .await?
        {
            OwnerLeaseReply::Acquired(renewal) => {
                *owner
                    .window
                    .lock()
                    .map_err(|_| anyhow!("worker owner lease poisoned"))? =
                    Some(Window::from_reply(sent, renewal)?);
                owner.runtime.spawn(Self::maintain(Arc::downgrade(&owner)));
                Ok(Some(RemoteResult {
                    owner,
                    result,
                    manifest,
                    blobs,
                }))
            }
            OwnerLeaseReply::Unavailable => {
                owner.release_on_drop.store(false, Ordering::Relaxed);
                Ok(None)
            }
            OwnerLeaseReply::Capacity => {
                owner.release_on_drop.store(false, Ordering::Relaxed);
                Err(OwnerLeaseError::Capacity.into())
            }
            reply => Err(owner.negative(reply)),
        }
    }

    /// The authenticated worker that owns these pins.
    #[must_use]
    pub const fn worker(&self) -> PeerId {
        self.worker
    }

    fn window(&self) -> Result<Window> {
        self.window
            .lock()
            .map_err(|_| anyhow!("worker owner lease poisoned"))?
            .filter(|window| window.expires > Instant::now())
            .ok_or_else(|| OwnerLeaseError::Expired.into())
    }

    /// Conservative locally confirmed validity. No positive assumption is
    /// made after a missed renewal or worker restart.
    #[must_use]
    pub fn valid(&self) -> bool {
        self.window().is_ok()
    }

    fn invalidate(&self) {
        *self
            .window
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
    }

    fn observe(&self, sent: Instant, renewal: LeaseRenewal) -> Result<()> {
        let observed = Window::from_reply(sent, renewal)?;
        let mut current = self
            .window
            .lock()
            .map_err(|_| anyhow!("worker owner lease poisoned"))?;
        let window = current.as_mut().ok_or(OwnerLeaseError::Expired)?;
        // Out-of-order replies must never shorten a more recent proof or
        // revive a group explicitly invalidated by an expired reply.
        if observed.expires > window.expires {
            *window = observed;
        }
        Ok(())
    }

    fn negative(&self, reply: OwnerLeaseReply) -> anyhow::Error {
        if reply == OwnerLeaseReply::Expired {
            self.invalidate();
        }
        reply_error(reply)
    }

    /// Acquire a result using its complete immutable closure. The returned
    /// handle shares the group's lifetime; dropping one result does not
    /// release other retained results.
    ///
    /// # Errors
    /// Invalid manifest, lease expiry, capacity or transport failure.
    pub async fn acquire(
        self: &Arc<Self>,
        manifest: ResultManifest,
    ) -> Result<Option<RemoteResult>> {
        self.window()?;
        let result = manifest.id()?;
        let blobs = manifest.blobs()?;
        let sent = Instant::now();
        match self
            .transport
            .request(
                self.worker,
                OwnerLeaseRequest::Acquire {
                    group: self.ticket,
                    create: false,
                    result,
                    manifest: manifest.clone(),
                },
            )
            .await?
        {
            OwnerLeaseReply::Acquired(renewal) => {
                self.observe(sent, renewal)?;
                Ok(Some(RemoteResult {
                    owner: Arc::clone(self),
                    result,
                    manifest,
                    blobs,
                }))
            }
            OwnerLeaseReply::Unavailable => Ok(None),
            reply => Err(self.negative(reply)),
        }
    }

    async fn renew(&self) -> Result<()> {
        self.window()?;
        let sent = Instant::now();
        match self
            .transport
            .request(self.worker, OwnerLeaseRequest::Renew { group: self.ticket })
            .await?
        {
            OwnerLeaseReply::Renewed(renewal) => self.observe(sent, renewal),
            reply => Err(self.negative(reply)),
        }
    }

    async fn maintain(owner: Weak<Self>) {
        let mut retry_at = None;
        loop {
            let Some(group) = owner.upgrade() else { return };
            let Ok(window) = group.window() else { return };
            let due = retry_at.unwrap_or(window.renew_at).min(window.expires);
            drop(group);
            tokio::time::sleep_until(due.into()).await;
            let Some(group) = owner.upgrade() else { return };
            let Ok(window) = group.window() else { return };
            // Acquisitions can extend a group while its renewal sleeps.
            if Instant::now() < window.renew_at {
                retry_at = None;
                continue;
            }
            match group.renew().await {
                Ok(()) => retry_at = None,
                Err(error) => {
                    log::debug!("worker owner lease renewal failed: {error:#}");
                    if !group.valid() {
                        return;
                    }
                    retry_at = Some(Instant::now() + Duration::from_millis(100));
                }
            }
        }
    }
}

impl Drop for RemoteOwnerGroup {
    fn drop(&mut self) {
        if !*self.release_on_drop.get_mut() {
            return;
        }
        let transport = Arc::clone(&self.transport);
        let worker = self.worker;
        let group = self.ticket;
        // A lost release cannot retain content indefinitely: the worker
        // enforces expiry even after a scheduler crash.
        self.runtime.spawn(async move {
            match transport
                .request(worker, OwnerLeaseRequest::Release { group })
                .await
            {
                Ok(OwnerLeaseReply::Released | OwnerLeaseReply::Expired) => {}
                Ok(reply) => log::debug!("worker owner lease release rejected: {reply:?}"),
                Err(error) => log::debug!("worker owner lease release failed: {error:#}"),
            }
        });
    }
}

fn reply_error(reply: OwnerLeaseReply) -> anyhow::Error {
    match reply {
        OwnerLeaseReply::Expired => OwnerLeaseError::Expired.into(),
        OwnerLeaseReply::Capacity => OwnerLeaseError::Capacity.into(),
        _ => anyhow!("unexpected worker owner lease reply: {reply:?}"),
    }
}

/// Proof that a particular worker has acquired the exact declared result.
/// No local file handles, action aliases or scheduler CAS copy are required.
pub struct RemoteResult {
    owner: Arc<RemoteOwnerGroup>,
    result: ResultId,
    manifest: ResultManifest,
    blobs: BTreeMap<ContentId, u64>,
}

impl RemoteResult {
    #[must_use]
    pub const fn id(&self) -> ResultId {
        self.result
    }

    #[must_use]
    pub const fn manifest(&self) -> &ResultManifest {
        &self.manifest
    }

    #[must_use]
    pub const fn blobs(&self) -> &BTreeMap<ContentId, u64> {
        &self.blobs
    }

    #[must_use]
    pub fn worker(&self) -> PeerId {
        self.owner.worker()
    }

    #[must_use]
    pub fn valid(&self) -> bool {
        self.owner.valid()
    }

    /// Clone the shared remote retention group for subsequent acquisitions.
    #[must_use]
    pub fn group(&self) -> Arc<RemoteOwnerGroup> {
        Arc::clone(&self.owner)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::AtomicUsize;

    use super::*;
    use crate::{ActionFingerprint, ActionMode, Artifact, NativeStore, OwnerLeases};

    struct LocalWorker {
        peer: PeerId,
        service: OwnerLeases,
        renewals: AtomicUsize,
        released: tokio::sync::Notify,
        // A response delay can exceed its entire advertised lease lifetime.
        delay_open: Duration,
    }

    impl OwnerLeaseTransport for LocalWorker {
        fn live_workers(&self) -> Result<Vec<PeerId>> {
            Ok(vec![self.peer])
        }
        fn request(&self, worker: PeerId, request: OwnerLeaseRequest) -> OwnerLeaseFuture<'_> {
            Box::pin(async move {
                ensure!(worker == self.peer, "wrong test worker");
                let open = matches!(request, OwnerLeaseRequest::Acquire { create: true, .. });
                let release = matches!(request, OwnerLeaseRequest::Release { .. });
                if matches!(request, OwnerLeaseRequest::Renew { .. }) {
                    self.renewals.fetch_add(1, Ordering::Relaxed);
                }
                let reply = self.service.handle(request)?;
                if open && !self.delay_open.is_zero() {
                    tokio::time::sleep(self.delay_open).await;
                }
                if release {
                    self.released.notify_one();
                }
                Ok(reply)
            })
        }
    }

    fn worker(
        store: NativeStore,
        lifetime: Duration,
        delay_open: Duration,
    ) -> Result<Arc<LocalWorker>> {
        Ok(Arc::new(LocalWorker {
            peer: PeerId::from_digest([1; 32]),
            service: OwnerLeases::new(store, lifetime, 4096)?,
            renewals: AtomicUsize::new(0),
            released: tokio::sync::Notify::new(),
            delay_open,
        }))
    }

    fn publish(
        store: &NativeStore,
        marker: &str,
        data: &[u8],
    ) -> Result<(ActionFingerprint, ResultManifest)> {
        let fingerprint = ActionFingerprint {
            schema: marker.into(),
            components: BTreeMap::new(),
        };
        let stage = store.stage(data)?;
        let manifest = ResultManifest {
            outputs: BTreeMap::from([(
                "obj".into(),
                Artifact::File {
                    blob: stage.reference(),
                    mode: None,
                },
            )]),
            stdout: None,
            stderr: None,
        };
        store.publish(&fingerprint, &manifest, vec![stage], ActionMode::Refresh)?;
        Ok((fingerprint, manifest))
    }

    #[tokio::test]
    async fn one_group_keeps_multiple_exact_results_and_releases_last_reference() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = NativeStore::open(dir.path())?;
        let (first, original) = publish(&store, "first", b"first")?;
        let (second, other) = publish(&store, "second", b"second")?;
        let worker = worker(store.clone(), Duration::from_secs(60), Duration::ZERO)?;
        let transport: Arc<dyn OwnerLeaseTransport> = worker.clone();
        let a = RemoteOwnerGroup::open(transport, worker.peer, original.clone())
            .await?
            .context("missing first result")?;
        let group = a.group();
        let b = group
            .acquire(other.clone())
            .await?
            .context("missing second result")?;
        assert_eq!(a.id(), original.id()?);
        assert_eq!(b.worker(), worker.peer);
        store.evict(first.key()?)?;
        store.evict(second.key()?)?;
        store.collect_garbage(32)?;
        let first_blob = original.outputs["obj"].test_file_blob();
        let second_blob = other.outputs["obj"].test_file_blob();
        assert!(store.open_available_physical(first_blob)?.is_some());
        assert!(store.open_available_physical(second_blob)?.is_some());
        group.renew().await?;
        assert_eq!(worker.renewals.load(Ordering::Relaxed), 1);
        drop(group);
        drop(a);
        assert!(b.valid());
        drop(b);
        tokio::time::timeout(Duration::from_secs(5), worker.released.notified()).await?;
        store.collect_garbage(32)?;
        assert!(store.open_available_physical(first_blob)?.is_none());
        assert!(store.open_available_physical(second_blob)?.is_none());
        Ok(())
    }

    #[tokio::test]
    async fn missing_content_and_expired_groups_never_become_hits() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = NativeStore::open(dir.path())?;
        let (action, manifest) = publish(&store, "test", b"data")?;
        let worker = worker(store.clone(), Duration::from_secs(60), Duration::ZERO)?;
        let transport: Arc<dyn OwnerLeaseTransport> = worker.clone();
        let missing = ResultManifest {
            outputs: BTreeMap::from([(
                "obj".into(),
                Artifact::File {
                    blob: crate::BlobRef {
                        id: ContentId::of(b"missing"),
                        size: 7,
                    },
                    mode: None,
                },
            )]),
            stdout: None,
            stderr: None,
        };
        assert!(
            RemoteOwnerGroup::open(Arc::clone(&transport), worker.peer, missing.clone())
                .await?
                .is_none()
        );
        let retained = RemoteOwnerGroup::open(transport, worker.peer, manifest.clone())
            .await?
            .context("missing resident result")?;
        let group = retained.group();
        store.evict(action.key()?)?;
        store.collect_garbage(32)?;
        assert!(group.acquire(missing).await?.is_none());
        // Simulate worker-side group loss while the scheduler has a local
        // positive deadline (e.g. a worker restart).
        worker.service.handle(OwnerLeaseRequest::Release {
            group: group.ticket,
        })?;
        let error = group
            .renew()
            .await
            .expect_err("lost group must reject renewal");
        assert!(matches!(
            error.downcast_ref::<OwnerLeaseError>(),
            Some(OwnerLeaseError::Expired)
        ));
        assert!(!group.valid());
        assert!(group.acquire(manifest).await.is_err());
        Ok(())
    }

    #[tokio::test]
    async fn delayed_open_does_not_extend_the_worker_deadline() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = NativeStore::open(dir.path())?;
        let (_, manifest) = publish(&store, "test", b"data")?;
        let worker = worker(store, Duration::from_millis(5), Duration::from_millis(50))?;
        let transport: Arc<dyn OwnerLeaseTransport> = worker.clone();
        let result = RemoteOwnerGroup::open(transport, worker.peer, manifest).await;
        assert!(matches!(result, Err(error) if error.is::<OwnerLeaseError>()));
        tokio::time::timeout(Duration::from_secs(5), worker.released.notified()).await?;
        Ok(())
    }
}
