//! Scheduler metadata for direct worker tree ingestion. No CAS handle.
use std::{
    collections::BTreeMap,
    future::Future,
    pin::Pin,
    sync::{
        Arc, Mutex, MutexGuard, OnceLock,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

use anyhow::{Context, Result, anyhow, ensure};
use sccache_peer_identity::RouteSet;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use crate::{
    BlobRef, NativeLeaseRejected, NativeServiceBusy, OwnerDirectory, PackageCatalog, PeerId,
    RemoteTree, TreeId, TreeManifest, VerifiedOwnerManifest,
    lease_window::LeaseWindow,
    wire::{
        LeaseRenewal, RoutedTreeOffer, Ticket, TreeIngressReply, TreeIngressRequest, TreeOffer,
    },
};

pub type TreeIngressFuture<'a> =
    Pin<Box<dyn Future<Output = Result<TreeIngressReply>> + Send + 'a>>;

pub type PackageCatalogFuture<'a> =
    Pin<Box<dyn Future<Output = Result<PackageCatalog>> + Send + 'a>>;

/// Share a canonical immutable control body across workers and routes.
/// Only request bytes are cached, never worker replies or lease state.
pub struct SharedControlRequest<T> {
    value: T,
    encoded: OnceLock<sccache_binary_codec::Result<bytes::Bytes>>,
}

impl<T: serde::Serialize> SharedControlRequest<T> {
    pub(crate) const fn new(value: T) -> Self {
        Self {
            value,
            encoded: OnceLock::new(),
        }
    }

    #[must_use = "the value describes the exact request"]
    pub const fn value(&self) -> &T {
        &self.value
    }

    /// Return the exact wire body, sharing its allocation across retries.
    /// # Errors
    /// The request exceeds the metadata encoding limit.
    pub fn encoded(&self) -> sccache_binary_codec::Result<bytes::Bytes> {
        self.encoded
            .get_or_init(|| {
                sccache_binary_codec::encoding()
                    .encode(self.value())
                    .map(bytes::Bytes::from)
            })
            .clone()
    }
}

/// Immutable package catalog request shared across placement attempts.
pub type PackageCatalogQuery = SharedControlRequest<Vec<BlobRef>>;
/// Immutable sender-bound tree offer shared across worker candidates.
pub type TreeOfferRequest = SharedControlRequest<TreeIngressRequest>;

/// Authenticated scheduler-to-worker control, never a body relay.
pub trait TreeIngressTransport: Send + Sync {
    /// # Errors
    /// Worker route registry unavailable.
    fn workers(&self) -> Result<BTreeMap<PeerId, RouteSet>>;
    fn ingress(&self, worker: PeerId, request: TreeIngressRequest) -> TreeIngressFuture<'_>;
    /// In-process transports consume the typed request; network transports
    /// share its canonical body across every candidate and route.
    fn offer<'a>(&'a self, worker: PeerId, request: &'a TreeOfferRequest) -> TreeIngressFuture<'a> {
        self.ingress(worker, request.value().clone())
    }

    fn package_catalog(
        &self,
        worker: PeerId,
        query: Arc<PackageCatalogQuery>,
    ) -> PackageCatalogFuture<'_>;
}

struct RemoteTicket {
    worker: PeerId,
    ticket: Ticket,
    transport: Arc<dyn TreeIngressTransport>,
    runtime: tokio::runtime::Handle,
    release_on_drop: AtomicBool,
}

impl Drop for RemoteTicket {
    fn drop(&mut self) {
        if !self.release_on_drop.load(Ordering::Acquire) {
            return;
        }
        let transport = Arc::clone(&self.transport);
        let worker = self.worker;
        let ticket = self.ticket;
        // A lost response may have installed the worker ticket. Release is
        // idempotent and expiration is the backstop on a lost route.
        self.runtime.spawn(async move {
            if let Err(error) = transport
                .ingress(worker, TreeIngressRequest::Release { ticket })
                .await
            {
                log::debug!("worker ingress release: {error:#}");
            }
        });
    }
}

struct Entry {
    remote: RemoteTicket,
    routes: RouteSet,
    sender: PeerId,
    manifest: Arc<VerifiedOwnerManifest<TreeManifest>>,
    window: Mutex<Option<LeaseWindow>>,
    lifetime: Duration,
    committed: AtomicBool,
    _session: Arc<OwnedSemaphorePermit>,
    _metadata: OwnedSemaphorePermit,
}

impl Entry {
    fn live(&self) -> bool {
        self.window
            .lock()
            .is_ok_and(|proof| proof.is_some_and(|window| window.live(Instant::now())))
    }

    fn authorize(&self, sender: PeerId) -> Result<()> {
        ensure!(self.sender == sender, NativeLeaseRejected::Unauthorized);
        self.check_live()
    }

    fn invalidate(&self) {
        *self
            .window
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
    }

    async fn request(&self, request: TreeIngressRequest) -> Result<TreeIngressReply> {
        let result = self
            .remote
            .transport
            .ingress(self.remote.worker, request)
            .await;
        // A definitive rejection from the worker overrides every previous
        // positive proof. Transport failures or capacity do not revoke it.
        if result
            .as_ref()
            .is_err_and(anyhow::Error::is::<NativeLeaseRejected>)
        {
            self.invalidate();
        }
        result
    }
}

fn validate_offer(
    offer: &TreeOffer,
    ticket: Ticket,
    manifest: &VerifiedOwnerManifest<TreeManifest>,
) -> Result<()> {
    ensure!(
        offer.ticket == ticket && offer.id == manifest.id(),
        "invalid worker tree offer identity"
    );
    crate::validate_blob_subset(manifest.blobs(), &offer.missing)
        .context("invalid worker tree offer content")
}

impl Entry {
    fn check_live(&self) -> Result<()> {
        ensure!(self.live(), NativeLeaseRejected::Expired);
        Ok(())
    }

    fn check_ticket(&self, ticket: Ticket) -> Result<()> {
        ensure!(
            ticket == self.remote.ticket,
            NativeLeaseRejected::Unauthorized
        );
        self.check_live()
    }

    async fn refresh(&self) -> Result<Vec<BlobRef>> {
        self.check_live()?;
        let sent = Instant::now();
        let reply = self
            .request(TreeIngressRequest::Refresh {
                ticket: self.remote.ticket,
            })
            .await?;
        let TreeIngressReply::Offered { offer, lease } = reply else {
            return Err(anyhow!("unexpected worker input offer reply"));
        };
        validate_offer(&offer, self.remote.ticket, &self.manifest)?;
        self.confirm_renewal(LeaseWindow::new(sent, lease.valid_for.min(self.lifetime))?)?;
        Ok(offer.missing)
    }

    async fn renew_worker(&self, ticket: Ticket) -> Result<LeaseWindow> {
        self.check_ticket(ticket)?;
        self.request_renewal().await
    }

    async fn request_renewal(&self) -> Result<LeaseWindow> {
        let sent = Instant::now();
        let TreeIngressReply::Renewed(lease) = self
            .request(TreeIngressRequest::Renew {
                ticket: self.remote.ticket,
            })
            .await?
        else {
            return Err(anyhow!("unexpected worker ingress renewal"));
        };
        LeaseWindow::new(sent, lease.valid_for.min(self.lifetime))
    }

    // Only the owning registry/handle may apply a confirmed reply. An older
    // response cannot shorten a newer proof. The worker must have processed
    // the request while the ticket was live; a fresh proof can outlast the
    // previous conservative local deadline.
    fn confirm_renewal(&self, observed: LeaseWindow) -> Result<LeaseRenewal> {
        let mut current = self
            .window
            .lock()
            .map_err(|_| anyhow!("remote ingress lease poisoned"))?;
        let now = Instant::now();
        let window = LeaseWindow::observe(&mut current, observed, now)
            .ok_or(NativeLeaseRejected::Expired)?;
        drop(current);
        Ok(LeaseRenewal {
            valid_for: window.expires.saturating_duration_since(now),
        })
    }

    async fn commit_worker(&self, ticket: Ticket) -> Result<Option<LeaseWindow>> {
        self.check_ticket(ticket)?;
        let TreeIngressReply::Committed(id) =
            self.request(TreeIngressRequest::Commit { ticket }).await?
        else {
            return Err(anyhow!("unexpected worker ingress commit reply"));
        };
        ensure!(
            id == self.manifest.id(),
            "worker committed a different tree"
        );
        // Publication can take longer than the old conservative deadline.
        // The worker touches the ticket on commit, but this reply doesn't
        // advertise a lifetime. Request a fresh proof only when necessary.
        if self.live() {
            Ok(None)
        } else {
            Ok(Some(self.request_renewal().await?))
        }
    }

    fn confirm_commit(&self, renewal: Option<LeaseWindow>) -> Result<()> {
        if let Some(expires) = renewal {
            self.confirm_renewal(expires)?;
        }
        self.check_live()?;
        self.committed.store(true, Ordering::Release);
        Ok(())
    }
}

/// A short-lived sender-bound worker ingestion lease for a demanded input.
/// Only the worker stores bytes. The scheduler retains this metadata handle
/// until the receiving action has established its own local content pin.
pub struct RemoteInputOffer {
    entry: Arc<Entry>,
    routed: RoutedTreeOffer,
}

impl RemoteInputOffer {
    pub(crate) fn committed(&self) -> bool {
        self.entry.committed.load(Ordering::Acquire)
    }

    pub(crate) fn live(&self) -> bool {
        self.entry.live()
    }

    // Observing a live worker offer returns only its still-missing stages.
    // Unlike initial admission, observation cannot recreate a retired ticket.
    // Lost body acknowledgements therefore never reopen an already staged source.
    pub(crate) async fn refresh(&self) -> Result<RoutedTreeOffer> {
        let mut routed = self.routed.clone();
        routed.missing = self.entry.refresh().await?;
        Ok(routed)
    }

    pub(crate) fn initial(&self) -> RoutedTreeOffer {
        self.routed.clone()
    }

    pub(crate) async fn renew(&self, ticket: Ticket) -> Result<LeaseRenewal> {
        ensure!(ticket == self.routed.ticket, NativeLeaseRejected::Expired);
        let expires = self.entry.renew_worker(ticket).await?;
        self.entry.confirm_renewal(expires)
    }

    pub(crate) async fn commit(&self, ticket: Ticket) -> Result<()> {
        ensure!(ticket == self.routed.ticket, NativeLeaseRejected::Expired);
        let renewal = self.entry.commit_worker(ticket).await?;
        self.entry.confirm_commit(renewal)
    }
}

/// Bounded scheduler leases for explicit tree uploads. Only immutable metadata,
/// sender identities, worker routes and confirmed lifetimes are held here.
pub struct RemoteTreeOffers {
    owners: OwnerDirectory,
    transport: Arc<dyn TreeIngressTransport>,
    catalog: Arc<crate::ResultCatalog>,
    retirement_slots: Semaphore,
    retirement_cursors: Mutex<BTreeMap<PeerId, crate::ContentId>>,
    lifetime: Duration,
    sessions: Arc<Semaphore>,
    metadata: Arc<Semaphore>,
    metadata_capacity: usize,
    entries: Mutex<BTreeMap<Ticket, Arc<Reservation>>>,
}

// The origin learns this capability before any worker ingress is opened.
// The registry owns the slot from reservation until close, including while
// manifest admission is in flight. One attempt may install worker state.
struct Reservation {
    sender: PeerId,
    expires: Instant,
    session: Arc<OwnedSemaphorePermit>,
    admission: tokio::sync::Mutex<()>,
    active: Mutex<Option<Arc<Entry>>>,
}

impl Reservation {
    fn active(&self) -> Result<Option<Arc<Entry>>> {
        Ok(self
            .active
            .lock()
            .map_err(|_| anyhow!("remote tree reservation poisoned"))?
            .clone())
    }

    fn live(&self) -> bool {
        self.active.lock().is_ok_and(|active| {
            active
                .as_ref()
                .map_or_else(|| self.expires > Instant::now(), |entry| entry.live())
        })
    }

    fn retire(&self) -> Option<Arc<Entry>> {
        let entry = self
            .active
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
        if let Some(entry) = &entry {
            entry.invalidate();
        }
        entry
    }
}

// An interrupted first admission must not leave a reusable ticket: a late
// worker release from that attempt could otherwise revoke its replacement.
struct PendingOffer<'a> {
    offers: &'a RemoteTreeOffers,
    ticket: Ticket,
    reservation: &'a Arc<Reservation>,
    armed: bool,
}

impl Drop for PendingOffer<'_> {
    fn drop(&mut self) {
        if self.armed
            && let Ok(mut entries) = self.offers.entries()
            && entries
                .get(&self.ticket)
                .is_some_and(|entry| Arc::ptr_eq(entry, self.reservation))
        {
            let removed = entries.remove(&self.ticket);
            drop(entries);
            if let Some(removed) = removed {
                drop(removed.retire());
            }
        }
    }
}

const fn retirement_request(retirement: &crate::store::Retirement) -> TreeIngressRequest {
    TreeIngressRequest::IncrementalRetire {
        family: retirement.family,
        expected: retirement.target.head,
    }
}

impl RemoteTreeOffers {
    /// # Errors
    /// Invalid lease or metadata capacity.
    pub fn new(
        owners: OwnerDirectory,
        catalog: Arc<crate::ResultCatalog>,
        transport: Arc<dyn TreeIngressTransport>,
        lifetime: Duration,
        max_sessions: usize,
        max_metadata_bytes: usize,
    ) -> Result<Self> {
        ensure!(
            !lifetime.is_zero()
                && Instant::now().checked_add(lifetime).is_some()
                && (1..=Semaphore::MAX_PERMITS).contains(&max_sessions)
                && (1..=Semaphore::MAX_PERMITS).contains(&max_metadata_bytes),
            "invalid remote tree offer capacity"
        );
        Ok(Self {
            owners,
            transport,
            catalog,
            retirement_slots: Semaphore::new(4),
            retirement_cursors: Mutex::default(),
            lifetime,
            sessions: Arc::new(Semaphore::new(max_sessions)),
            metadata: Arc::new(Semaphore::new(max_metadata_bytes)),
            metadata_capacity: max_metadata_bytes,
            entries: Mutex::default(),
        })
    }

    /// Live worker routes for package provisioning; not a residency claim.
    /// # Errors
    /// Worker route registry unavailable.
    pub fn workers(&self) -> Result<BTreeMap<PeerId, RouteSet>> {
        self.transport.workers()
    }

    /// Bounded concurrent advisory discovery. Unreachable workers cannot
    /// prevent ordinary exact-blob delivery or hold up allocation indefinitely.
    pub(crate) async fn package_catalogs(
        &self,
        requester: Option<PeerId>,
        query: Arc<PackageCatalogQuery>,
        budget: Duration,
    ) -> Vec<(PeerId, PackageCatalog)> {
        if query.value().is_empty() {
            return Vec::new();
        }
        let Ok(workers) = self.workers() else {
            return Vec::new();
        };
        let mut workers = workers
            .into_keys()
            .filter(|worker| Some(*worker) != requester);
        let mut active = tokio::task::JoinSet::new();
        let mut catalogs = Vec::new();
        let deadline = tokio::time::Instant::now() + budget;
        loop {
            while active.len() < 4 {
                let Some(worker) = workers.next() else {
                    break;
                };
                let transport = Arc::clone(&self.transport);
                let query = Arc::clone(&query);
                active
                    .spawn(async move { (worker, transport.package_catalog(worker, query).await) });
            }
            if active.is_empty() {
                break;
            }
            match tokio::time::timeout_at(deadline, active.join_next()).await {
                Ok(Some(Ok((worker, Ok(catalog))))) => catalogs.push((worker, catalog)),
                Ok(Some(Ok((_, Err(error))))) => {
                    log::debug!("worker package catalog unavailable: {error:#}");
                }
                Ok(Some(Err(error))) => log::debug!("package catalog task failed: {error:#}"),
                _ => break,
            }
        }
        catalogs.sort_unstable_by_key(|(worker, _)| *worker);
        catalogs
    }

    /// Discover a compatible, currently leased advisory tree on another worker.
    /// No scheduler-owned body cache or enduring residency claim.
    pub(crate) async fn incremental_seed(
        &self,
        requester: PeerId,
        identity: crate::IncrementalIdentity,
        budget: Duration,
    ) -> Option<RemoteTree> {
        let mut workers = self
            .workers()
            .ok()?
            .into_keys()
            .filter(|worker| *worker != requester);
        let mut active = tokio::task::JoinSet::new();
        let deadline = tokio::time::Instant::now() + budget;
        loop {
            while active.len() < 4 {
                let Some(worker) = workers.next() else { break };
                let transport = Arc::clone(&self.transport);
                let owners = self.owners.clone();
                active.spawn(async move {
                    let TreeIngressReply::IncrementalHead(Some(manifest)) = transport
                        .ingress(worker, TreeIngressRequest::IncrementalHead(identity))
                        .await?
                    else {
                        return Ok::<_, anyhow::Error>(None);
                    };
                    let verified = VerifiedOwnerManifest::new(Arc::unwrap_or_clone(manifest))?;
                    owners.acquire_on(worker, verified).await
                });
            }
            if active.is_empty() {
                return None;
            }
            match tokio::time::timeout_at(deadline, active.join_next()).await {
                Ok(Some(Ok(Ok(Some(seed))))) => return Some(seed),
                Ok(Some(Ok(Err(error)))) => log::debug!("incremental owner unavailable: {error:#}"),
                Ok(Some(Err(error))) => log::debug!("incremental owner task failed: {error:#}"),
                Ok(Some(Ok(Ok(None)))) => {}
                _ => return None,
            }
        }
    }

    /// Observe all reachable heads without fetching their manifests.
    pub(crate) async fn incremental_predecessors(
        &self,
        requester: PeerId,
        family: crate::ContentId,
        budget: Duration,
    ) -> Vec<crate::IncrementalPredecessor> {
        let catalog = Arc::clone(&self.catalog);
        let mut known: BTreeMap<_, _> =
            match tokio::task::spawn_blocking(move || catalog.incremental_known(family)).await {
                Ok(Ok(heads)) => heads
                    .into_iter()
                    .map(|previous| (previous.worker, previous.head))
                    .collect(),
                Ok(Err(error)) => {
                    log::warn!("incremental head directory unavailable: {error:#}");
                    BTreeMap::new()
                }
                Err(error) => {
                    log::warn!("incremental head directory task failed: {error:#}");
                    BTreeMap::new()
                }
            };
        known.remove(&requester);
        if let Ok(workers) = self.workers() {
            let requests = workers
                .into_keys()
                .filter(|worker| *worker != requester)
                .map(|worker| (worker, TreeIngressRequest::IncrementalStamp(family)));
            for (worker, reply) in self.incremental_controls(requests, budget).await {
                if let TreeIngressReply::IncrementalStamp(head) = reply {
                    if let Some(head) = head {
                        known.insert(worker, head);
                    } else {
                        known.remove(&worker);
                    }
                }
            }
        }
        known
            .into_iter()
            .map(|(worker, head)| crate::IncrementalPredecessor { worker, head })
            .collect()
    }

    /// Retire only explicit predecessors, after verifying the successful
    /// producer still advertises the successor. Record the notice durably
    /// before contacting any target; reconnects can retry unacknowledged work.
    pub(crate) async fn supersede_incremental(
        &self,
        producer: PeerId,
        notice: crate::IncrementalSupersession,
        budget: Duration,
    ) -> Result<usize> {
        let deadline = tokio::time::Instant::now() + budget;
        let Some(notice) = self
            .record_incremental_publication(producer, notice, deadline)
            .await?
        else {
            return Ok(0);
        };
        self.dispatch_incremental_retirements(producer, notice, deadline)
            .await
    }

    async fn record_incremental_publication(
        &self,
        producer: PeerId,
        notice: crate::IncrementalSupersession,
        deadline: tokio::time::Instant,
    ) -> Result<Option<crate::IncrementalSupersession>> {
        let unique: std::collections::BTreeSet<_> = notice
            .predecessors
            .iter()
            .map(|previous| previous.worker)
            .collect();
        ensure!(
            unique.len() == notice.predecessors.len() && !unique.contains(&producer),
            "invalid incremental predecessor list"
        );
        let reply = tokio::time::timeout_at(
            deadline,
            self.transport.ingress(
                producer,
                TreeIngressRequest::IncrementalStamp(notice.identity.family),
            ),
        )
        .await??;
        if reply != TreeIngressReply::IncrementalStamp(Some(notice.successor)) {
            return Ok(None);
        }
        let catalog = Arc::clone(&self.catalog);
        tokio::task::spawn_blocking(move || {
            catalog.incremental_publish(producer, &notice)?;
            Ok(Some(notice))
        })
        .await?
    }

    async fn dispatch_incremental_retirements(
        &self,
        producer: PeerId,
        notice: crate::IncrementalSupersession,
        deadline: tokio::time::Instant,
    ) -> Result<usize> {
        let retirements = notice
            .predecessors
            .into_iter()
            .map(|target| crate::store::Retirement {
                family: notice.identity.family,
                target,
                producer,
                successor: notice.successor,
            })
            .collect::<Vec<_>>();
        let requests = retirements
            .iter()
            .map(|retirement| (retirement.target.worker, retirement_request(retirement)));
        let replies = self
            .incremental_controls(
                requests,
                deadline.saturating_duration_since(tokio::time::Instant::now()),
            )
            .await;
        let mut retired = 0;
        for (worker, reply) in replies {
            if let TreeIngressReply::IncrementalRetired(removed) = reply
                && let Some(retirement) = retirements
                    .iter()
                    .find(|notice| notice.target.worker == worker)
            {
                self.ack_retirement(*retirement).await?;
                retired += usize::from(removed);
            }
        }
        Ok(retired)
    }

    async fn ack_retirement(&self, retirement: crate::store::Retirement) -> Result<()> {
        let catalog = Arc::clone(&self.catalog);
        tokio::task::spawn_blocking(move || catalog.incremental_ack(retirement)).await?
    }

    /// Heartbeat-triggered reconciliation. No worker queries are performed
    /// for a peer without a pending announcement or retirement notice.
    pub(crate) async fn reconcile_incremental(
        &self,
        worker: PeerId,
        announced_pending: bool,
        budget: Duration,
    ) -> Result<()> {
        let Ok(_slot) = self.retirement_slots.try_acquire() else {
            return Ok(());
        };
        let deadline = tokio::time::Instant::now() + budget;
        if announced_pending {
            // Reserve half the budget for retiring predecessors even when
            // this worker also has a large backlog of publications.
            let publication_deadline = tokio::time::Instant::now() + budget / 2;
            if let Err(error) = self
                .pull_incremental_announcements(worker, publication_deadline)
                .await
            {
                log::debug!("incremental publication reconciliation unavailable: {error:#}");
            }
        }
        self.retry_incremental_retirements(worker, deadline).await
    }

    async fn pull_incremental_announcements(
        &self,
        worker: PeerId,
        deadline: tokio::time::Instant,
    ) -> Result<()> {
        loop {
            let reply = tokio::time::timeout_at(
                deadline,
                self.transport
                    .ingress(worker, TreeIngressRequest::IncrementalAnnouncement),
            )
            .await??;
            let TreeIngressReply::IncrementalAnnouncement(notice) = reply else {
                anyhow::bail!("unexpected incremental announcement reply");
            };
            let Some(notice) = notice else { return Ok(()) };
            let family = notice.identity.family;
            let successor = notice.successor;
            // Do not acknowledge until the scheduler has durably processed
            // the notice. If the source has already changed, its compare-
            // and-ack will preserve the newer notice.
            let recorded = self
                .record_incremental_publication(worker, notice, deadline)
                .await?;
            let reply = tokio::time::timeout_at(
                deadline,
                self.transport.ingress(
                    worker,
                    TreeIngressRequest::IncrementalAnnounced { family, successor },
                ),
            )
            .await??;
            ensure!(
                reply == TreeIngressReply::IncrementalAnnounced,
                "unexpected incremental acknowledgement reply"
            );
            if let Some(recorded) = recorded {
                self.dispatch_incremental_retirements(worker, recorded, deadline)
                    .await?;
            }
        }
    }

    async fn retry_incremental_retirements(
        &self,
        worker: PeerId,
        deadline: tokio::time::Instant,
    ) -> Result<()> {
        let catalog = Arc::clone(&self.catalog);
        let cursor = self
            .retirement_cursors
            .lock()
            .map_err(|_| anyhow!("incremental retirement cursor poisoned"))?
            .get(&worker)
            .copied();
        let pending =
            tokio::task::spawn_blocking(move || catalog.incremental_pending(worker, cursor, 32))
                .await??;
        if pending.is_empty() {
            self.retirement_cursors
                .lock()
                .map_err(|_| anyhow!("incremental retirement cursor poisoned"))?
                .remove(&worker);
            return Ok(());
        }
        for retirement in pending {
            if tokio::time::Instant::now() >= deadline {
                break;
            }
            self.retirement_cursors
                .lock()
                .map_err(|_| anyhow!("incremental retirement cursor poisoned"))?
                .insert(worker, retirement.family);
            let result = tokio::time::timeout_at(deadline, async {
                // A different current head (or an already retired one) can
                // acknowledge this notice without needing a live successor.
                let current = self
                    .transport
                    .ingress(
                        worker,
                        TreeIngressRequest::IncrementalStamp(retirement.family),
                    )
                    .await?;
                if let TreeIngressReply::IncrementalStamp(head) = current {
                    if head != Some(retirement.target.head) {
                        return Ok::<_, anyhow::Error>(true);
                    }
                } else {
                    return Ok(false);
                }
                let source = self
                    .transport
                    .ingress(
                        retirement.producer,
                        TreeIngressRequest::IncrementalStamp(retirement.family),
                    )
                    .await?;
                let TreeIngressReply::IncrementalStamp(Some(head)) = source else {
                    return Ok(false);
                };
                if head != retirement.successor {
                    return Ok(false);
                }
                let reply = self
                    .transport
                    .ingress(worker, retirement_request(&retirement))
                    .await?;
                Ok(matches!(reply, TreeIngressReply::IncrementalRetired(_)))
            })
            .await;
            match result {
                Ok(Ok(true)) => self.ack_retirement(retirement).await?,
                Ok(Ok(false)) => {}
                Ok(Err(error)) => {
                    log::debug!("incremental retirement retry unavailable: {error:#}");
                }
                Err(_) => break,
            }
        }
        Ok(())
    }

    async fn incremental_controls(
        &self,
        requests: impl Iterator<Item = (PeerId, TreeIngressRequest)> + Send,
        budget: Duration,
    ) -> Vec<(PeerId, TreeIngressReply)> {
        let mut requests = requests;
        let mut active = tokio::task::JoinSet::new();
        let mut replies = Vec::new();
        let deadline = tokio::time::Instant::now() + budget;
        loop {
            while active.len() < 4 {
                let Some((worker, request)) = requests.next() else {
                    break;
                };
                let transport = Arc::clone(&self.transport);
                active.spawn(async move { (worker, transport.ingress(worker, request).await) });
            }
            if active.is_empty() {
                break;
            }
            match tokio::time::timeout_at(deadline, active.join_next()).await {
                Ok(Some(Ok((worker, Ok(reply))))) => replies.push((worker, reply)),
                Ok(Some(Ok((_, Err(error))))) => {
                    log::debug!("incremental peer control unavailable: {error:#}");
                }
                Ok(Some(Err(error))) => {
                    log::debug!("incremental peer control task failed: {error:#}");
                }
                _ => break,
            }
        }
        replies.sort_unstable_by_key(|(worker, _)| *worker);
        replies
    }

    pub(crate) async fn pin_archive(
        &self,
        worker: PeerId,
        blob: BlobRef,
    ) -> Result<Option<RemoteTree>> {
        let manifest = crate::NativeStore::blob_retention_manifest(blob)?;
        self.owners
            .acquire_on(worker, crate::VerifiedOwnerManifest::new(manifest)?)
            .await
    }

    fn entries(&self) -> Result<MutexGuard<'_, BTreeMap<Ticket, Arc<Reservation>>>> {
        self.entries
            .lock()
            .map_err(|_| anyhow!("remote tree offers poisoned"))
    }

    fn reservation(&self, ticket: Ticket, sender: PeerId) -> Result<Arc<Reservation>> {
        let reservation = self
            .entries()?
            .get(&ticket)
            .cloned()
            .ok_or(NativeLeaseRejected::Expired)?;
        ensure!(
            reservation.sender == sender,
            NativeLeaseRejected::Unauthorized
        );
        Ok(reservation)
    }

    fn current_reservation(
        &self,
        ticket: Ticket,
        reservation: &Arc<Reservation>,
    ) -> Result<MutexGuard<'_, BTreeMap<Ticket, Arc<Reservation>>>> {
        let entries = self.entries()?;
        ensure!(
            entries
                .get(&ticket)
                .is_some_and(|current| Arc::ptr_eq(current, reservation))
                && reservation.live(),
            NativeLeaseRejected::Expired
        );
        Ok(entries)
    }

    fn get(&self, ticket: Ticket, sender: PeerId) -> Result<Arc<Entry>> {
        let entry = self
            .reservation(ticket, sender)?
            .active()?
            .ok_or(NativeLeaseRejected::Expired)?;
        entry.authorize(sender)?;
        Ok(entry)
    }

    /// Reserve a sender-bound ticket before accepting an explicit manifest.
    /// # Errors
    /// Exhausted reservation capacity or registry failure.
    pub fn reserve(&self, sender: PeerId) -> Result<Ticket> {
        self.reap()?;
        let session = Arc::new(
            Arc::clone(&self.sessions)
                .try_acquire_owned()
                .map_err(|_| NativeServiceBusy)?,
        );
        let reservation = Arc::new(Reservation {
            sender,
            expires: Instant::now() + self.lifetime,
            session,
            admission: tokio::sync::Mutex::new(()),
            active: Mutex::default(),
        });
        let mut entries = self.entries()?;
        let ticket = Ticket(rand::random());
        ensure!(
            !entries.contains_key(&ticket),
            "remote tree ticket collision"
        );
        entries.insert(ticket, reservation);
        drop(entries);
        Ok(ticket)
    }

    /// # Errors
    /// Invalid or oversized metadata, unavailable worker, or storage pressure.
    pub async fn offer(
        &self,
        ticket: Ticket,
        sender: PeerId,
        verified: Arc<VerifiedOwnerManifest<TreeManifest>>,
    ) -> Result<RoutedTreeOffer> {
        self.reap()?;
        let reservation = self.reservation(ticket, sender)?;
        let admission = reservation.admission.lock().await;
        drop(self.current_reservation(ticket, &reservation)?);
        let active = reservation.active()?;
        if let Some(entry) = active.as_ref() {
            ensure!(
                entry.manifest.id() == verified.id(),
                NativeLeaseRejected::Unauthorized
            );
            let missing = entry.refresh().await?;
            drop(self.current_entry(ticket, entry)?);
            let routed = RoutedTreeOffer {
                ticket,
                id: verified.id(),
                missing,
                worker: entry.remote.worker,
                routes: entry.routes.clone(),
            };
            drop(active);
            drop(admission);
            drop(reservation);
            return Ok(routed);
        }
        drop(active);
        let mut pending = PendingOffer {
            offers: self,
            ticket,
            reservation: &reservation,
            armed: true,
        };
        let (routed, entry) = {
            let id = verified.id();
            let mut candidates = crate::ranked_worker_routes(self.transport.workers()?, &id.0);
            ensure!(!candidates.is_empty(), NativeServiceBusy);
            let warm = self.owners.discover(None, &verified).await?.into_lease();
            if let Some(owner) = warm.as_ref()
                && let Some(index) = candidates
                    .iter()
                    .position(|(peer, _)| *peer == owner.worker())
            {
                candidates[..=index].rotate_right(1);
            }
            // Do not cancel a transmitted worker open on origin cancellation:
            // a release must not overtake that open. The membership check
            // below fences installation and releases any late worker lease.
            drop(self.current_reservation(ticket, &reservation)?);
            self.create_offer(
                sender,
                verified,
                candidates,
                Some((ticket, &reservation)),
                Arc::clone(&reservation.session),
            )
            .await?
        };
        let entries = self.current_reservation(ticket, &reservation)?;
        *reservation
            .active
            .lock()
            .map_err(|_| anyhow!("remote tree reservation poisoned"))? = Some(entry);
        pending.armed = false;
        drop(pending);
        drop(entries);
        drop(admission);
        drop(reservation);
        Ok(routed)
    }

    /// Create an action-scoped ingestion lease on the worker that needs the
    /// content. The returned handle, not the explicit-offer registry, owns
    /// its lifetime; dropping the last handle releases the worker's pin.
    pub(crate) async fn offer_input(
        &self,
        worker: PeerId,
        sender: PeerId,
        manifest: TreeManifest,
    ) -> Result<RemoteInputOffer> {
        let worker_routes = self
            .transport
            .workers()?
            .remove(&worker)
            .filter(RouteSet::valid)
            .ok_or(NativeServiceBusy)?;
        let (routed, entry) = self
            .create_offer(
                sender,
                VerifiedOwnerManifest::new(manifest)?,
                vec![(worker, worker_routes)],
                None,
                Arc::new(
                    Arc::clone(&self.sessions)
                        .try_acquire_owned()
                        .map_err(|_| NativeServiceBusy)?,
                ),
            )
            .await?;
        Ok(RemoteInputOffer { entry, routed })
    }

    async fn create_offer(
        &self,
        sender: PeerId,
        manifest: Arc<VerifiedOwnerManifest<TreeManifest>>,
        candidates: Vec<(PeerId, RouteSet)>,
        reservation: Option<(Ticket, &Arc<Reservation>)>,
        session: Arc<OwnedSemaphorePermit>,
    ) -> Result<(RoutedTreeOffer, Arc<Entry>)> {
        let id = manifest.id();
        let blobs = manifest.blobs();
        let charge = manifest
            .encoded_size()
            .checked_add(u64::try_from(blobs.len())?.saturating_mul(128))
            .and_then(|bytes| bytes.checked_add(512))
            .context("remote tree metadata overflow")?;
        let charge = u32::try_from(charge).context("remote tree metadata too large")?;
        ensure!(
            charge as usize <= self.metadata_capacity,
            "remote tree metadata exceeds capacity"
        );
        let metadata = Arc::clone(&self.metadata)
            .try_acquire_many_owned(charge)
            .map_err(|_| NativeServiceBusy)?;
        // A ticket names a reservation on its particular worker. Keep the
        // same exact offer for each candidate, while each RemoteTicket owns
        // its own worker-specific release on failure or cancellation.
        let ticket = reservation.map_or_else(|| Ticket(rand::random()), |(ticket, _)| ticket);
        let request = TreeOfferRequest::new(TreeIngressRequest::Offer {
            ticket,
            sender,
            manifest: manifest.shared_manifest(),
        });
        let mut last = None;
        for (worker, routes) in candidates {
            if let Some((ticket, reservation)) = reservation {
                drop(self.current_reservation(ticket, reservation)?);
            }
            let remote = RemoteTicket {
                worker,
                ticket,
                transport: Arc::clone(&self.transport),
                runtime: tokio::runtime::Handle::try_current()?,
                release_on_drop: AtomicBool::new(true),
            };
            let sent = Instant::now();
            let reply = remote.transport.offer(worker, &request).await;
            let (offer, lease) = match reply {
                Ok(TreeIngressReply::Offered { offer, lease }) => (offer, lease),
                Ok(_) => return Err(anyhow!("unexpected worker tree offer reply")),
                Err(error) => {
                    last = Some(error);
                    continue;
                }
            };
            validate_offer(&offer, remote.ticket, &manifest)?;
            let window = LeaseWindow::new(sent, lease.valid_for.min(self.lifetime))?;
            ensure!(window.live(Instant::now()), NativeLeaseRejected::Expired);
            let routed = RoutedTreeOffer {
                ticket: offer.ticket,
                id,
                missing: offer.missing,
                worker,
                routes: routes.clone(),
            };
            let entry = Arc::new(Entry {
                remote,
                routes,
                sender,
                manifest,
                window: Mutex::new(Some(window)),
                lifetime: self.lifetime,
                committed: AtomicBool::new(false),
                _session: session,
                _metadata: metadata,
            });
            return Ok((routed, entry));
        }
        Err(last.unwrap_or_else(|| NativeServiceBusy.into()))
    }

    /// # Errors
    /// Expired or unauthorized ticket, incomplete transfer, worker failure.
    pub async fn commit(
        &self,
        ticket: Ticket,
        sender: PeerId,
    ) -> Result<Arc<VerifiedOwnerManifest<TreeManifest>>> {
        let entry = self.get(ticket, sender)?;
        let renewal = entry.commit_worker(ticket).await?;
        let entries = self.current_entry(ticket, &entry)?;
        entry.confirm_commit(renewal)?;
        drop(entries);
        Ok(Arc::clone(&entry.manifest))
    }

    // Keep the membership guard through the short state transition. A
    // concurrent close or reap must not restore a removed ticket.
    fn current_entry(
        &self,
        ticket: Ticket,
        entry: &Arc<Entry>,
    ) -> Result<MutexGuard<'_, BTreeMap<Ticket, Arc<Reservation>>>> {
        let entries = self.entries()?;
        ensure!(
            entries
                .get(&ticket)
                .and_then(|current| current.active().ok().flatten())
                .is_some_and(|current| Arc::ptr_eq(&current, entry)),
            NativeLeaseRejected::Expired
        );
        Ok(entries)
    }

    /// # Errors
    /// Expired or unauthorized ticket, worker failure.
    pub async fn renew(&self, ticket: Ticket, sender: PeerId) -> Result<LeaseRenewal> {
        let entry = self.get(ticket, sender)?;
        let expires = entry.renew_worker(ticket).await?;
        let entries = self.current_entry(ticket, &entry)?;
        let renewal = entry.confirm_renewal(expires)?;
        drop(entries);
        drop(entry);
        Ok(renewal)
    }

    fn remove(&self, ticket: Ticket, sender: PeerId) -> Result<Option<Arc<Reservation>>> {
        let mut entries = self.entries()?;
        if let Some(reservation) = entries.get(&ticket) {
            ensure!(
                reservation.sender == sender,
                NativeLeaseRejected::Unauthorized
            );
        }
        Ok(entries.remove(&ticket))
    }

    /// Cancel an unclaimed or abandoned reservation without blocking the
    /// reliable control lane on worker I/O. The remote ticket owns cleanup.
    /// # Errors
    /// Unauthorized ticket or registry failure.
    pub fn abandon(&self, ticket: Ticket, sender: PeerId) -> Result<()> {
        let removed = self.remove(ticket, sender)?;
        drop(removed.and_then(|reservation| reservation.retire()));
        Ok(())
    }

    /// # Errors
    /// Unauthorized ticket or failed worker release.
    pub async fn close(&self, ticket: Ticket, sender: PeerId) -> Result<()> {
        let reservation = self
            .remove(ticket, sender)?
            .ok_or(NativeLeaseRejected::Expired)?;
        let Some(entry) = reservation.retire() else {
            return Ok(());
        };
        drop(reservation);
        let reply = entry
            .request(TreeIngressRequest::Release { ticket })
            .await?;
        ensure!(
            reply == TreeIngressReply::Released,
            "unexpected worker ingress release"
        );
        entry.remote.release_on_drop.store(false, Ordering::Release);
        Ok(())
    }

    /// An admitted, live publication supplies its immutable metadata even
    /// when the general manifest cache has evicted its entry.
    /// # Errors
    /// Registry failure.
    pub fn manifest(&self, id: TreeId) -> Result<Option<Arc<VerifiedOwnerManifest<TreeManifest>>>> {
        let entries = self.entries()?;
        Ok(entries
            .values()
            .filter_map(|reservation| reservation.active().ok().flatten())
            .find(|entry| {
                entry.manifest.id() == id && entry.committed.load(Ordering::Acquire) && entry.live()
            })
            .map(|entry| Arc::clone(&entry.manifest)))
    }

    pub(crate) fn count(&self) -> Result<usize> {
        Ok(self.entries()?.len())
    }

    /// # Errors
    /// Registry failure.
    pub fn reap(&self) -> Result<usize> {
        let mut entries = self.entries()?;
        let expired: Vec<_> = entries
            .iter()
            .filter_map(|(&ticket, entry)| (!entry.live()).then_some(ticket))
            .collect();
        let removed: Vec<_> = expired
            .iter()
            .filter_map(|ticket| entries.remove(ticket))
            .collect();
        drop(entries);
        for reservation in removed {
            drop(reservation.retire());
        }
        Ok(expired.len())
    }
}

#[cfg(test)]
mod tests;
