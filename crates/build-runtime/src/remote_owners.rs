//! Scheduler-side exact worker closure leases and owner discovery.
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    fmt,
    future::Future,
    pin::Pin,
    sync::{
        Arc, Mutex, OnceLock, Weak,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

use anyhow::{Context, Result, anyhow, ensure};

use crate::{
    BlobRef, ContentId, OwnerProjection, PackageIdentity, PeerId, ResultId, ResultManifest,
    RetainedPackage, TreeId, TreeManifest,
    lease_window::LeaseWindow,
    wire::{LeaseRenewal, OwnerLeaseReply, OwnerLeaseRequest, OwnerObject, Ticket},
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

mod sealed {
    pub trait Sealed {}
    impl Sealed for crate::ResultManifest {}
    impl Sealed for crate::TreeManifest {}
    impl Sealed for crate::RetainedPackage {}
}

/// Typed immutable metadata accepted by the worker owner protocol.
/// Implementations are closed to canonical immutable objects.
pub trait OwnerManifest: sealed::Sealed + Clone + Send + Sync + 'static {
    type Id: Copy + fmt::Debug + Eq + Send + Sync + 'static;
    type Summary: fmt::Debug + Eq + Send + Sync + 'static;
    /// # Errors
    /// Malformed manifest or inconsistent content references.
    fn verified_identity(&self) -> Result<(Self::Id, BTreeMap<ContentId, u64>, u64)>;
    /// Derive the immutable type-specific accounting from the verified closure.
    /// # Errors
    /// The materialized or distinct byte count overflows.
    fn summarize(&self, blobs: &BTreeMap<ContentId, u64>) -> Result<Self::Summary>;
    fn object(manifest: Arc<Self>, id: Self::Id) -> OwnerObject;
    /// Content-affinity key used only for discovery order.
    fn placement_key(id: Self::Id) -> [u8; 32];
}

/// Byte accounting for a verified immutable result.
#[derive(Debug, PartialEq, Eq)]
pub struct ResultSizes {
    logical: u64,
    distinct: u64,
}

impl OwnerManifest for ResultManifest {
    type Id = ResultId;
    type Summary = ResultSizes;

    fn verified_identity(&self) -> Result<(Self::Id, BTreeMap<ContentId, u64>, u64)> {
        let (id, size) = self.identity_with_size()?;
        Ok((id, self.blobs()?, size))
    }

    fn summarize(&self, blobs: &BTreeMap<ContentId, u64>) -> Result<Self::Summary> {
        Ok(ResultSizes {
            logical: self.logical_bytes()?,
            distinct: blobs
                .values()
                .copied()
                .try_fold(0_u64, u64::checked_add)
                .context("native result distinct size overflow")?,
        })
    }

    fn object(manifest: Arc<Self>, id: Self::Id) -> OwnerObject {
        OwnerObject::Result { id, manifest }
    }

    fn placement_key(id: Self::Id) -> [u8; 32] {
        id.0
    }
}

impl OwnerManifest for TreeManifest {
    type Id = TreeId;
    type Summary = u64;

    fn summarize(&self, blobs: &BTreeMap<ContentId, u64>) -> Result<Self::Summary> {
        blobs
            .values()
            .copied()
            .try_fold(0_u64, u64::checked_add)
            .context("native tree distinct size overflow")
    }

    fn verified_identity(&self) -> Result<(Self::Id, BTreeMap<ContentId, u64>, u64)> {
        self.identity_blobs_and_size()
    }

    fn object(manifest: Arc<Self>, id: Self::Id) -> OwnerObject {
        OwnerObject::Tree { id, manifest }
    }

    fn placement_key(id: Self::Id) -> [u8; 32] {
        id.0
    }
}

impl OwnerManifest for RetainedPackage {
    type Id = PackageIdentity;
    type Summary = ();

    fn summarize(&self, _: &BTreeMap<ContentId, u64>) -> Result<Self::Summary> {
        Ok(())
    }

    fn verified_identity(&self) -> Result<(Self::Id, BTreeMap<ContentId, u64>, u64)> {
        let identity = self.receipt.source.identity;
        Ok((
            identity,
            self.verified_blobs(identity)?,
            sccache_binary_codec::encoding().encoded_size(self)?,
        ))
    }

    fn object(manifest: Arc<Self>, _id: Self::Id) -> OwnerObject {
        OwnerObject::Package(manifest)
    }

    fn placement_key(id: Self::Id) -> [u8; 32] {
        id.sha256
    }
}

/// Verified immutable owner metadata. Verification happens once at the local
/// trust boundary; each probe shares the same manifest and content closure.
#[derive(Debug, PartialEq, Eq)]
pub struct VerifiedOwnerManifest<M: OwnerManifest> {
    manifest: Arc<M>,
    id: M::Id,
    blobs: Arc<BTreeMap<ContentId, u64>>,
    summary: M::Summary,
    encoded_size: u64,
}

impl<M: OwnerManifest> VerifiedOwnerManifest<M> {
    /// # Errors
    /// Malformed manifest or inconsistent content references.
    pub fn new(manifest: M) -> Result<Arc<Self>> {
        let (id, blobs, encoded_size) = manifest.verified_identity()?;
        let summary = manifest.summarize(&blobs)?;
        Ok(Arc::new(Self {
            manifest: Arc::new(manifest),
            id,
            blobs: Arc::new(blobs),
            summary,
            encoded_size,
        }))
    }

    pub(crate) const fn encoded_size(&self) -> u64 {
        self.encoded_size
    }

    #[must_use = "the identity binds the verified manifest"]
    pub const fn id(&self) -> M::Id {
        self.id
    }

    #[must_use = "the manifest describes the verified content"]
    pub fn manifest(&self) -> &M {
        &self.manifest
    }

    /// Share the immutable manifest for another local protocol request.
    #[must_use = "the returned manifest shares the verified metadata"]
    pub(crate) fn shared_manifest(&self) -> Arc<M> {
        Arc::clone(&self.manifest)
    }

    #[must_use = "the closure describes every verified content reference"]
    pub fn blobs(&self) -> &BTreeMap<ContentId, u64> {
        &self.blobs
    }

    pub(crate) fn shared_blobs(&self) -> Arc<BTreeMap<ContentId, u64>> {
        Arc::clone(&self.blobs)
    }
}

impl VerifiedOwnerManifest<TreeManifest> {
    pub(crate) const fn distinct_bytes(&self) -> u64 {
        self.summary
    }
}

impl VerifiedOwnerManifest<ResultManifest> {
    pub(crate) const fn logical_bytes(&self) -> u64 {
        self.summary.logical
    }

    pub(crate) const fn distinct_bytes(&self) -> u64 {
        self.summary.distinct
    }

    /// The complete closure was already validated, including aliases across
    /// outputs. Selection needs only the requested content, never another
    /// tree validation or a rebuild of the entire result closure.
    pub(crate) fn selected_content(&self, selected: &BTreeSet<String>) -> (usize, u64) {
        let manifest = self.manifest();
        if manifest.outputs.keys().all(|name| selected.contains(name)) {
            return (self.blobs.len(), self.distinct_bytes());
        }
        let blobs: BTreeMap<_, _> = selected
            .iter()
            .filter_map(|name| manifest.outputs.get(name))
            .flat_map(crate::Artifact::file_blobs)
            .chain(manifest.stdout)
            .chain(manifest.stderr)
            .map(|blob| (blob.id, blob.size))
            .collect();
        (blobs.len(), blobs.values().sum())
    }
}

/// One remotely maintained group.
///
/// Retaining many results on a worker does
/// not increase renewal traffic: a single RPC covers the entire group.
/// Last local reference releases the group; expiry also bounds lost replies.
pub struct RemoteOwnerGroup {
    worker: PeerId,
    ticket: Ticket,
    transport: Arc<dyn OwnerLeaseTransport>,
    window: Mutex<Option<LeaseWindow>>,
    runtime: tokio::runtime::Handle,
    release_on_drop: AtomicBool,
    result_search: OnceLock<Arc<ResultSearch>>,
}

impl RemoteOwnerGroup {
    /// Acquire an exact closure and create its owner group in one worker RPC.
    /// No empty remote group is created if the closure is unavailable.
    ///
    /// # Errors
    /// Transport, invalid reply, capacity, or already-expired lease.
    pub async fn open<M: OwnerManifest>(
        transport: Arc<dyn OwnerLeaseTransport>,
        worker: PeerId,
        manifest: Arc<VerifiedOwnerManifest<M>>,
    ) -> Result<Option<RemoteLease<M>>> {
        let runtime = tokio::runtime::Handle::try_current()?;
        let owner = Arc::new(Self {
            worker,
            ticket: Ticket(rand::random()),
            transport,
            window: Mutex::new(None),
            runtime,
            release_on_drop: AtomicBool::new(true),
            result_search: OnceLock::new(),
        });
        let lease = owner.acquire_object(manifest, true).await?;
        if lease.is_some() {
            owner.runtime.spawn(Self::maintain(Arc::downgrade(&owner)));
        }
        Ok(lease)
    }

    /// The authenticated worker that owns these pins.
    #[must_use = "the peer identifies the data owner"]
    pub const fn worker(&self) -> PeerId {
        self.worker
    }

    fn window(&self) -> Result<LeaseWindow> {
        self.window
            .lock()
            .map_err(|_| anyhow!("worker owner lease poisoned"))?
            .filter(|window| window.live(Instant::now()))
            .ok_or_else(|| OwnerLeaseError::Expired.into())
    }

    /// Conservative locally confirmed validity. No positive assumption is
    /// made after a missed renewal or worker restart.
    #[must_use = "expired leases must not authorize delivery"]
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
        let observed = LeaseWindow::new(sent, renewal.valid_for)?;
        let mut current = self
            .window
            .lock()
            .map_err(|_| anyhow!("worker owner lease poisoned"))?;
        ensure!(
            LeaseWindow::observe(&mut current, observed, Instant::now()).is_some(),
            OwnerLeaseError::Expired
        );
        drop(current);
        Ok(())
    }

    fn negative(&self, reply: &OwnerLeaseReply) -> anyhow::Error {
        if *reply == OwnerLeaseReply::Expired {
            self.invalidate();
        }
        reply_error(reply)
    }

    /// Acquire an object using its complete immutable closure. The returned
    /// handle shares the group's lifetime; dropping one object does not
    /// release other retained objects.
    ///
    /// # Errors
    /// Invalid manifest, lease expiry, capacity or transport failure.
    pub async fn acquire<M: OwnerManifest>(
        self: &Arc<Self>,
        manifest: Arc<VerifiedOwnerManifest<M>>,
    ) -> Result<Option<RemoteLease<M>>> {
        self.acquire_object(manifest, false).await
    }

    async fn acquire_object<M: OwnerManifest>(
        self: &Arc<Self>,
        manifest: Arc<VerifiedOwnerManifest<M>>,
        create: bool,
    ) -> Result<Option<RemoteLease<M>>> {
        if !create {
            self.window()?;
        }
        let sent = Instant::now();
        match self
            .transport
            .request(
                self.worker,
                OwnerLeaseRequest::Acquire {
                    group: self.ticket,
                    create,
                    object: M::object(Arc::clone(&manifest.manifest), manifest.id),
                },
            )
            .await?
        {
            OwnerLeaseReply::Acquired(renewal) => {
                if create {
                    // Only the first successful request may establish a
                    // lease. Later replies cannot resurrect a revoked group.
                    let window = LeaseWindow::new(sent, renewal.valid_for)?;
                    ensure!(window.live(Instant::now()), OwnerLeaseError::Expired);
                    *self
                        .window
                        .lock()
                        .map_err(|_| anyhow!("worker owner lease poisoned"))? = Some(window);
                } else {
                    self.observe(sent, renewal)?;
                }
                Ok(Some(RemoteLease {
                    owner: Arc::clone(self),
                    manifest,
                }))
            }
            OwnerLeaseReply::Unavailable => {
                if create {
                    self.release_on_drop.store(false, Ordering::Relaxed);
                }
                Ok(None)
            }
            reply => {
                // Capacity on creation proves no group was created. For
                // extension it must not suppress release of existing pins.
                if create && reply == OwnerLeaseReply::Capacity {
                    self.release_on_drop.store(false, Ordering::Relaxed);
                }
                Err(self.negative(&reply))
            }
        }
    }

    /// Request link-facing views of already retained exact originals in one RPC.
    /// No client-provided derivation or projected digest is accepted.
    ///
    /// # Errors
    /// Invalid reply, expired lease or transport failure.
    pub async fn project_archives(&self, originals: Vec<BlobRef>) -> Result<Vec<OwnerProjection>> {
        self.window()?;
        ensure!(
            !originals.is_empty() && originals.len() <= crate::wire::MAX_ARCHIVE_PROJECTION_BATCH,
            "invalid archive projection batch"
        );
        let count = originals.len();
        match self
            .transport
            .request(
                self.worker,
                OwnerLeaseRequest::ProjectArchives {
                    group: self.ticket,
                    originals,
                },
            )
            .await?
        {
            OwnerLeaseReply::Projections(outcomes) => {
                ensure!(
                    outcomes.len() == count,
                    "worker projection response count mismatch"
                );
                if outcomes.contains(&OwnerProjection::Expired) {
                    self.invalidate();
                    return Err(OwnerLeaseError::Expired.into());
                }
                self.window()?;
                Ok(outcomes)
            }
            reply => Err(self.negative(&reply)),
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
            reply => Err(self.negative(&reply)),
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

fn reply_error(reply: &OwnerLeaseReply) -> anyhow::Error {
    match reply {
        OwnerLeaseReply::Expired => OwnerLeaseError::Expired.into(),
        OwnerLeaseReply::Capacity => OwnerLeaseError::Capacity.into(),
        _ => anyhow!("unexpected worker owner lease reply: {reply:?}"),
    }
}

/// Proof that a particular worker has acquired the exact declared closure.
/// No local file handles, action aliases or scheduler CAS copy are required.
pub struct RemoteLease<M: OwnerManifest> {
    owner: Arc<RemoteOwnerGroup>,
    manifest: Arc<VerifiedOwnerManifest<M>>,
}

pub type RemoteResult = RemoteLease<ResultManifest>;
pub type RemoteTree = RemoteLease<TreeManifest>;
pub type RemotePackage = RemoteLease<RetainedPackage>;

impl<M: OwnerManifest> RemoteLease<M> {
    #[must_use = "the identifier binds the exact immutable manifest"]
    pub fn id(&self) -> M::Id {
        self.manifest.id()
    }

    #[must_use = "the manifest describes the leased content"]
    pub fn manifest(&self) -> &M {
        self.manifest.manifest()
    }

    #[must_use = "the closure determines which blobs may be requested"]
    pub fn blobs(&self) -> &BTreeMap<ContentId, u64> {
        self.manifest.blobs()
    }

    #[must_use = "the peer identifies the data owner"]
    pub fn worker(&self) -> PeerId {
        self.owner.worker()
    }

    #[must_use = "expired leases must not authorize delivery"]
    pub fn valid(&self) -> bool {
        self.owner.valid()
    }

    /// Reuse local verification when independently acquiring the same object.
    #[must_use = "retain the verified immutable owner metadata"]
    pub fn verified_manifest(&self) -> Arc<VerifiedOwnerManifest<M>> {
        Arc::clone(&self.manifest)
    }

    /// Clone the shared remote retention group for subsequent acquisitions.
    #[must_use = "retain the shared remote owner lease"]
    pub fn group(&self) -> Arc<RemoteOwnerGroup> {
        Arc::clone(&self.owner)
    }
}

// A weak index follows the lifetime of active searches and actual remote
// pins. Neither successful nor negative availability keeps a group alive.
type ResultSearches = Mutex<BTreeMap<ResultId, Weak<ResultSearch>>>;

type ResultAttempt = tokio::sync::OnceCell<OwnerDiscovery<ResultManifest>>;

#[derive(Default)]
struct ResultSearchState {
    owner: Weak<RemoteOwnerGroup>,
    attempt: Weak<ResultAttempt>,
}

enum ResultSelection {
    Owner(Arc<RemoteOwnerGroup>),
    Attempt(Arc<ResultAttempt>),
}

struct ResultSearch {
    id: ResultId,
    index: Weak<ResultSearches>,
    state: Mutex<ResultSearchState>,
}

impl ResultSearch {
    fn select(&self) -> Result<ResultSelection> {
        let mut state = self
            .state
            .lock()
            .map_err(|_| anyhow!("result owner search poisoned"))?;
        if let Some(owner) = state.owner.upgrade()
            && owner.valid()
        {
            return Ok(ResultSelection::Owner(owner));
        }
        // Only callers joining an unfinished search share its negative
        // observation. A later request always starts a fresh search.
        if let Some(attempt) = state.attempt.upgrade()
            && attempt.get().is_none()
        {
            return Ok(ResultSelection::Attempt(attempt));
        }
        let attempt = Arc::new(ResultAttempt::new());
        state.attempt = Arc::downgrade(&attempt);
        drop(state);
        Ok(ResultSelection::Attempt(attempt))
    }

    fn remember(&self, owner: &Arc<RemoteOwnerGroup>) -> Result<()> {
        self.state
            .lock()
            .map_err(|_| anyhow!("result owner search poisoned"))?
            .owner = Arc::downgrade(owner);
        Ok(())
    }

    fn forget(&self, owner: &Arc<RemoteOwnerGroup>) -> Result<()> {
        let mut state = self
            .state
            .lock()
            .map_err(|_| anyhow!("result owner search poisoned"))?;
        if std::ptr::eq(state.owner.as_ptr(), Arc::as_ptr(owner)) {
            state.owner = Weak::new();
        }
        drop(state);
        Ok(())
    }
}

impl Drop for ResultSearch {
    fn drop(&mut self) {
        if let Some(index) = self.index.upgrade()
            && let Ok(mut searches) = index.lock()
            && searches
                .get(&self.id)
                .is_some_and(|slot| std::ptr::eq(slot.as_ptr(), self))
        {
            searches.remove(&self.id);
        }
    }
}

/// Shared metadata-only owner discovery for all immutable manifest types.
///
/// # Examples
///
/// Owner discovery requires an authenticated transport in production. This
/// example connects the actual worker lease service directly in-process;
/// it does not open a listener or require credentials or a mounted tree.
///
/// ```
/// use sccache_build::{OwnerDirectory, PeerId, VerifiedOwnerManifest};
/// use std::{sync::Arc, time::Duration};
/// # use sccache_build::{NativeStore, OwnerLeaseFuture, OwnerLeaseTransport, OwnerLeases};
/// # use sccache_build::wire::OwnerLeaseRequest;
/// # struct InProcess { id: PeerId, leases: OwnerLeases }
/// # impl OwnerLeaseTransport for InProcess {
/// #     fn live_workers(&self) -> anyhow::Result<Vec<PeerId>> { Ok(vec![self.id]) }
/// #     fn request(&self, worker: PeerId, request: OwnerLeaseRequest) -> OwnerLeaseFuture<'_> {
/// #         Box::pin(async move {
/// #             anyhow::ensure!(worker == self.id, "unknown example worker");
/// #             self.leases.handle(request)
/// #         })
/// #     }
/// # }
/// # let directory = tempfile::tempdir()?;
/// # let store = NativeStore::open(directory.path())?;
/// # let staged = store.stage(b"toolchain input".as_slice())?;
/// # let manifest = NativeStore::blob_retention_manifest(staged.reference())?;
/// # store.publish_tree(&manifest, vec![staged])?;
/// # let worker = PeerId::from_digest([7; 32]);
/// # let transport = Arc::new(InProcess {
/// #     id: worker, leases: OwnerLeases::new(store, Duration::from_secs(30), 1 << 20)?,
/// # });
/// # tokio::runtime::Builder::new_current_thread().enable_all().build()?.block_on(async {
/// let owners = OwnerDirectory::new(transport, Duration::from_millis(5), 1)?;
/// let verified = VerifiedOwnerManifest::new(manifest)?;
/// let lease = owners.discover(Some(worker), &verified).await?.into_lease()
///     .ok_or_else(|| anyhow::anyhow!("no complete owner"))?;
/// assert_eq!(lease.worker(), worker);
/// assert_eq!(lease.id(), verified.id());
/// assert!(lease.valid());
///
/// // A retained group remains live independently of any one object handle.
/// let group = lease.group();
/// drop(lease);
/// let again = group.acquire(verified).await?
///     .ok_or_else(|| anyhow::anyhow!("closure unavailable"))?;
/// assert!(again.valid());
/// drop(group);
/// assert!(again.valid());
/// # Ok::<(), anyhow::Error>(())
/// # })?;
/// # Ok::<(), anyhow::Error>(())
/// ```
#[derive(Clone)]
pub struct OwnerDirectory {
    transport: Arc<dyn OwnerLeaseTransport>,
    hedge_delay: Duration,
    max_parallel_probes: usize,
    result_searches: Arc<ResultSearches>,
}

/// Exhaustive negative observations from one exact owner search. A live
/// worker is a discovery hint, not proof that its content still exists.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct OwnerMissEvidence {
    pub live_workers: usize,
    pub preferred_worker: Option<PeerId>,
    pub preferred_live: Option<bool>,
    pub missing_content: usize,
    pub capacity: usize,
    pub expired: usize,
    pub probe_errors: usize,
    pub task_errors: usize,
}

pub enum OwnerDiscovery<M: OwnerManifest> {
    Hit(RemoteLease<M>),
    Unavailable(OwnerMissEvidence),
}

impl<M: OwnerManifest> OwnerDiscovery<M> {
    #[must_use = "a hit carries the acquired exact owner lease"]
    pub fn into_lease(self) -> Option<RemoteLease<M>> {
        match self {
            Self::Hit(lease) => Some(lease),
            Self::Unavailable(_) => None,
        }
    }
}

impl OwnerDirectory {
    /// # Errors
    /// Zero parallel discovery capacity.
    pub fn new(
        transport: Arc<dyn OwnerLeaseTransport>,
        hedge_delay: Duration,
        max_parallel_probes: usize,
    ) -> Result<Self> {
        ensure!(
            max_parallel_probes > 0,
            "owner probe parallelism must be nonzero"
        );
        Ok(Self {
            transport,
            hedge_delay,
            max_parallel_probes,
            result_searches: Arc::default(),
        })
    }

    fn result_search(&self, id: ResultId) -> Result<Arc<ResultSearch>> {
        let mut searches = self
            .result_searches
            .lock()
            .map_err(|_| anyhow!("result owner search index poisoned"))?;
        if let Some(search) = searches.get(&id).and_then(Weak::upgrade) {
            return Ok(search);
        }
        let search = Arc::new(ResultSearch {
            id,
            index: Arc::downgrade(&self.result_searches),
            state: Mutex::default(),
        });
        searches.insert(id, Arc::downgrade(&search));
        drop(searches);
        Ok(search)
    }

    /// Coalesce concurrent searches for the same verified immutable result.
    /// Each delivery retains its own lease handle; only the underlying remote
    /// pin is shared. Concurrent readers can share an unfinished negative
    /// search, but completed misses never authorize subsequent decisions.
    ///
    /// # Errors
    /// Owner search or transport failure.
    pub(crate) async fn discover_result(
        &self,
        preferred: Option<PeerId>,
        manifest: &Arc<VerifiedOwnerManifest<ResultManifest>>,
    ) -> Result<OwnerDiscovery<ResultManifest>> {
        let search = self.result_search(manifest.id())?;
        loop {
            let owner = match search.select()? {
                ResultSelection::Owner(owner) => owner,
                ResultSelection::Attempt(attempt) => {
                    let result = attempt
                        .get_or_try_init(async || {
                            let result = self.discover(preferred, manifest).await?;
                            if let OwnerDiscovery::Hit(lease) = &result {
                                lease
                                    .owner
                                    .result_search
                                    .get_or_init(|| Arc::clone(&search));
                                search.remember(&lease.owner)?;
                            }
                            Ok::<_, anyhow::Error>(result)
                        })
                        .await?;
                    match result {
                        OwnerDiscovery::Hit(lease) => lease.group(),
                        OwnerDiscovery::Unavailable(evidence) => {
                            return Ok(OwnerDiscovery::Unavailable(*evidence));
                        }
                    }
                }
            };
            if owner.valid() && self.transport.live_workers()?.contains(&owner.worker()) {
                return Ok(OwnerDiscovery::Hit(RemoteLease {
                    owner,
                    manifest: Arc::clone(manifest),
                }));
            }
            search.forget(&owner)?;
        }
    }

    /// Discover and pin one complete exact owner, preferring the last known
    /// owner but allowing any reachable worker with the entire closure.
    /// # Errors
    /// Worker discovery failure or invalid manifest.
    pub async fn discover<M: OwnerManifest>(
        &self,
        preferred: Option<PeerId>,
        manifest: &Arc<VerifiedOwnerManifest<M>>,
    ) -> Result<OwnerDiscovery<M>> {
        let mut candidates = self.transport.live_workers()?;
        candidates.sort_unstable();
        candidates.dedup();
        let mut evidence = OwnerMissEvidence {
            live_workers: candidates.len(),
            preferred_worker: preferred,
            preferred_live: preferred.map(|peer| candidates.binary_search(&peer).is_ok()),
            ..OwnerMissEvidence::default()
        };
        let preferred = preferred
            .and_then(|worker| candidates.iter().position(|&peer| peer == worker))
            .map(|index| candidates.remove(index));
        // The last known owner remains the hedge leader. Other probes
        // spread across the fleet according to the same content-affinity
        // policy used for provisioning.
        crate::owner_ranking::rank_workers(
            &mut candidates,
            &M::placement_key(manifest.id()),
            |peer| *peer,
        );
        let mut candidates = VecDeque::from(candidates);
        let mut active = tokio::task::JoinSet::new();
        if let Some(worker) = preferred {
            self.start_probe(&mut active, worker, manifest);
            if let Ok(Some(outcome)) =
                tokio::time::timeout(self.hedge_delay, active.join_next()).await
                && let Some(lease) = probe_result(outcome, &mut evidence)
            {
                return Ok(OwnerDiscovery::Hit(lease));
            }
        }
        loop {
            while active.len() < self.max_parallel_probes {
                let Some(worker) = candidates.pop_front() else {
                    break;
                };
                self.start_probe(&mut active, worker, manifest);
            }
            let Some(outcome) = active.join_next().await else {
                return Ok(OwnerDiscovery::Unavailable(evidence));
            };
            if let Some(lease) = probe_result(outcome, &mut evidence) {
                // Dropping outstanding probes aborts their futures; their
                // owner guards release any ambiguously created worker groups.
                return Ok(OwnerDiscovery::Hit(lease));
            }
        }
    }

    fn start_probe<M: OwnerManifest>(
        &self,
        active: &mut tokio::task::JoinSet<Result<Option<RemoteLease<M>>>>,
        worker: PeerId,
        manifest: &Arc<VerifiedOwnerManifest<M>>,
    ) {
        let transport = Arc::clone(&self.transport);
        let manifest = Arc::clone(manifest);
        active.spawn(async move {
            RemoteOwnerGroup::open(transport, worker, manifest)
                .await
                .with_context(|| format!("owner probe {worker:?}"))
        });
    }

    /// Acquire a new exact immutable closure on a specified worker.
    ///
    /// # Errors
    /// Owner lease or transport failure.
    pub async fn acquire_on<M: OwnerManifest>(
        &self,
        worker: PeerId,
        manifest: Arc<VerifiedOwnerManifest<M>>,
    ) -> Result<Option<RemoteLease<M>>> {
        RemoteOwnerGroup::open(Arc::clone(&self.transport), worker, manifest).await
    }
}

fn probe_result<M: OwnerManifest>(
    outcome: Result<Result<Option<RemoteLease<M>>>, tokio::task::JoinError>,
    evidence: &mut OwnerMissEvidence,
) -> Option<RemoteLease<M>> {
    match outcome {
        Ok(Ok(Some(lease))) => Some(lease),
        Ok(Ok(None)) => {
            evidence.missing_content += 1;
            None
        }
        Ok(Err(error)) => {
            match error.downcast_ref::<OwnerLeaseError>() {
                Some(OwnerLeaseError::Capacity) => evidence.capacity += 1,
                Some(OwnerLeaseError::Expired) => evidence.expired += 1,
                None => evidence.probe_errors += 1,
            }
            log::debug!("native exact owner unavailable: {error:#}");
            None
        }
        Err(error) => {
            evidence.task_errors += 1;
            log::warn!("native owner probe task failed: {error:#}");
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::AtomicUsize;

    use super::*;
    use crate::{Artifact, NativeStore, OwnerLeases, owner_test_support::publish};

    struct LocalWorker {
        peer: PeerId,
        service: OwnerLeases,
        opens: AtomicUsize,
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
                if open {
                    self.opens.fetch_add(1, Ordering::Relaxed);
                }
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
            opens: AtomicUsize::new(0),
            renewals: AtomicUsize::new(0),
            released: tokio::sync::Notify::new(),
            delay_open,
        }))
    }

    struct NegativeFleet;

    impl OwnerLeaseTransport for NegativeFleet {
        fn live_workers(&self) -> Result<Vec<PeerId>> {
            Ok([1, 2, 3, 4, 1]
                .map(|byte| PeerId::from_digest([byte; 32]))
                .to_vec())
        }

        fn request(&self, worker: PeerId, request: OwnerLeaseRequest) -> OwnerLeaseFuture<'_> {
            Box::pin(async move {
                if matches!(request, OwnerLeaseRequest::Release { .. }) {
                    return Ok(OwnerLeaseReply::Released);
                }
                if worker == PeerId::from_digest([1; 32]) {
                    Ok(OwnerLeaseReply::Unavailable)
                } else if worker == PeerId::from_digest([2; 32]) {
                    Ok(OwnerLeaseReply::Capacity)
                } else if worker == PeerId::from_digest([3; 32]) {
                    Ok(OwnerLeaseReply::Expired)
                } else {
                    Err(anyhow!("simulated transport failure"))
                }
            })
        }
    }

    #[tokio::test]
    async fn negative_owner_evidence_counts_unique_workers_and_probe_outcomes() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = NativeStore::open(dir.path())?;
        let (_, manifest) = publish(&store, "test", b"data")?;
        let verified = VerifiedOwnerManifest::new(manifest)?;
        let directory = OwnerDirectory::new(Arc::new(NegativeFleet), Duration::from_secs(1), 2)?;
        for (preferred, live) in [(1, true), (9, false)] {
            let OwnerDiscovery::Unavailable(evidence) = directory
                .discover(Some(PeerId::from_digest([preferred; 32])), &verified)
                .await?
            else {
                anyhow::bail!("unexpected exact owner");
            };
            assert_eq!(
                evidence,
                OwnerMissEvidence {
                    live_workers: 4,
                    preferred_worker: Some(PeerId::from_digest([preferred; 32])),
                    preferred_live: Some(live),
                    missing_content: 1,
                    capacity: 1,
                    expired: 1,
                    probe_errors: 1,
                    task_errors: 0,
                }
            );
        }
        Ok(())
    }

    #[tokio::test]
    async fn concurrent_missing_result_searches_share_probes_but_later_publication_is_found()
    -> Result<()> {
        let dir = tempfile::tempdir()?;
        let source = NativeStore::open(&dir.path().join("source"))?;
        let destination = NativeStore::open(&dir.path().join("destination"))?;
        let (_, manifest) = publish(&source, "shared", b"object")?;
        let verified = VerifiedOwnerManifest::new(manifest.clone())?;
        let worker = worker(
            destination.clone(),
            Duration::from_secs(60),
            Duration::from_millis(10),
        )?;
        let owners = OwnerDirectory::new(worker.clone(), Duration::from_millis(5), 1)?;
        let acquire = || owners.discover_result(Some(worker.peer), &verified);
        let (first, second, third) = tokio::join!(acquire(), acquire(), acquire());
        for result in [first?, second?, third?] {
            let OwnerDiscovery::Unavailable(evidence) = result else {
                anyhow::bail!("unexpected resident result");
            };
            assert_eq!(evidence.missing_content, 1);
            assert_eq!(evidence.live_workers, 1);
        }
        assert_eq!(worker.opens.load(Ordering::Relaxed), 1);
        let (_, published) = publish(&destination, "shared", b"object")?;
        assert_eq!(published, manifest);
        let hit = acquire()
            .await?
            .into_lease()
            .context("newly available result must be found")?;
        assert!(hit.valid());
        assert_eq!(worker.opens.load(Ordering::Relaxed), 2);
        Ok(())
    }

    #[tokio::test]
    async fn concurrent_result_deliveries_share_one_remote_pin_and_recover_after_loss() -> Result<()>
    {
        let dir = tempfile::tempdir()?;
        let store = NativeStore::open(dir.path())?;
        let (action, manifest) = publish(&store, "shared", b"object")?;
        let verified = VerifiedOwnerManifest::new(manifest.clone())?;
        let worker = worker(
            store.clone(),
            Duration::from_secs(60),
            Duration::from_millis(10),
        )?;
        let owners = OwnerDirectory::new(worker.clone(), Duration::from_millis(5), 1)?;
        let acquire = || owners.discover_result(Some(worker.peer), &verified);
        let (first, second, third) = tokio::join!(acquire(), acquire(), acquire());
        let first = first?.into_lease().context("missing first result")?;
        let second = second?.into_lease().context("missing second result")?;
        let third = third?.into_lease().context("missing third result")?;
        assert_eq!(worker.opens.load(Ordering::Relaxed), 1);
        assert!(Arc::ptr_eq(&first.group(), &second.group()));
        assert!(Arc::ptr_eq(&second.group(), &third.group()));
        drop(first);
        assert!(second.valid() && third.valid());
        let lost = second.group();
        worker
            .service
            .handle(OwnerLeaseRequest::Release { group: lost.ticket })?;
        assert!(lost.renew().await.is_err());
        assert!(!third.valid());
        let replacement = acquire()
            .await?
            .into_lease()
            .context("missing replacement")?;
        assert_eq!(worker.opens.load(Ordering::Relaxed), 2);
        assert!(!Arc::ptr_eq(&lost, &replacement.group()));
        drop(lost);
        drop(second);
        drop(third);
        store.evict(action.key()?)?;
        store.collect_garbage(32)?;
        let blob = manifest.outputs["obj"].test_file_blob();
        assert!(store.open_available_physical(blob)?.is_some());
        drop(replacement);
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                worker.released.notified().await;
                store.collect_garbage(32)?;
                if store.open_available_physical(blob)?.is_none() {
                    break Ok::<_, anyhow::Error>(());
                }
            }
        })
        .await??;
        assert!(acquire().await?.into_lease().is_none());
        Ok(())
    }

    #[tokio::test]
    async fn one_group_keeps_multiple_exact_results_and_releases_last_reference() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = NativeStore::open(dir.path())?;
        let (first, original) = publish(&store, "first", b"first")?;
        let (second, other) = publish(&store, "second", b"second")?;
        let worker = worker(store.clone(), Duration::from_secs(60), Duration::ZERO)?;
        let transport: Arc<dyn OwnerLeaseTransport> = worker.clone();
        let verified = VerifiedOwnerManifest::new(original.clone())?;
        let a = RemoteOwnerGroup::open(transport, worker.peer, Arc::clone(&verified))
            .await?
            .context("missing first result")?;
        assert_eq!(a.manifest(), &original);
        let OwnerObject::Result { manifest, .. } =
            ResultManifest::object(Arc::clone(&verified.manifest), verified.id())
        else {
            anyhow::bail!("incorrect verified owner object");
        };
        assert_eq!(manifest.as_ref(), &original);
        let group = a.group();
        let b = group
            .acquire(VerifiedOwnerManifest::new(other.clone())?)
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
            exit_code: 0,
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
            RemoteOwnerGroup::open(
                Arc::clone(&transport),
                worker.peer,
                VerifiedOwnerManifest::new(missing.clone())?
            )
            .await?
            .is_none()
        );
        let retained = RemoteOwnerGroup::open(
            transport,
            worker.peer,
            VerifiedOwnerManifest::new(manifest.clone())?,
        )
        .await?
        .context("missing resident result")?;
        let group = retained.group();
        store.evict(action.key()?)?;
        store.collect_garbage(32)?;
        assert!(
            group
                .acquire(VerifiedOwnerManifest::new(missing)?)
                .await?
                .is_none()
        );
        // Simulate worker-side group loss while the scheduler has a local
        // positive deadline (e.g. a worker restart).
        worker.service.handle(OwnerLeaseRequest::Release {
            group: group.ticket,
        })?;
        let error = group
            .acquire(VerifiedOwnerManifest::new(manifest.clone())?)
            .await
            .err()
            .context("lost group must reject acquisition")?;
        assert_eq!(
            error.downcast_ref::<OwnerLeaseError>(),
            Some(&OwnerLeaseError::Expired)
        );
        assert!(!group.valid());
        assert!(
            group
                .acquire(VerifiedOwnerManifest::new(manifest)?)
                .await
                .is_err()
        );
        Ok(())
    }

    #[tokio::test]
    async fn capacity_rejection_does_not_release_or_leak_existing_owner_pins() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = NativeStore::open(dir.path())?;
        let (action, manifest) = publish(&store, "retained", b"first")?;
        let (_, other) = publish(&store, "additional", b"second")?;
        // One group and one result with one blob fit, but neither an
        // additional group nor another result fits in the same budget.
        let worker = Arc::new(LocalWorker {
            peer: PeerId::from_digest([1; 32]),
            service: OwnerLeases::new(store.clone(), Duration::from_secs(60), 1536)?,
            opens: AtomicUsize::new(0),
            renewals: AtomicUsize::new(0),
            released: tokio::sync::Notify::new(),
            delay_open: Duration::ZERO,
        });
        let transport: Arc<dyn OwnerLeaseTransport> = worker.clone();
        let blob = manifest.outputs["obj"].test_file_blob();
        let first = RemoteOwnerGroup::open(
            Arc::clone(&transport),
            worker.peer,
            VerifiedOwnerManifest::new(manifest)?,
        )
        .await?
        .context("missing initial owner")?;
        let group = first.group();
        let additional = VerifiedOwnerManifest::new(other)?;
        for result in [
            RemoteOwnerGroup::open(transport, worker.peer, Arc::clone(&additional)).await,
            group.acquire(Arc::clone(&additional)).await,
        ] {
            let error = result
                .err()
                .context("unexpected acquisition within full budget")?;
            assert_eq!(
                error.downcast_ref::<OwnerLeaseError>(),
                Some(&OwnerLeaseError::Capacity)
            );
        }
        assert!(first.valid());
        store.evict(action.key()?)?;
        store.collect_garbage(32)?;
        assert!(store.open_available_physical(blob)?.is_some());
        // Dropping the last handle must still release the original pins
        // after the rejected extension.
        drop(group);
        drop(first);
        tokio::time::timeout(Duration::from_secs(5), worker.released.notified()).await?;
        store.collect_garbage(32)?;
        assert!(store.open_available_physical(blob)?.is_none());
        Ok(())
    }

    #[tokio::test]
    async fn delayed_open_does_not_extend_the_worker_deadline() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = NativeStore::open(dir.path())?;
        let (_, manifest) = publish(&store, "test", b"data")?;
        let worker = worker(store, Duration::from_millis(5), Duration::from_millis(50))?;
        let transport: Arc<dyn OwnerLeaseTransport> = worker.clone();
        let result = RemoteOwnerGroup::open(
            transport,
            worker.peer,
            VerifiedOwnerManifest::new(manifest)?,
        )
        .await;
        assert!(matches!(result, Err(error) if error.is::<OwnerLeaseError>()));
        tokio::time::timeout(Duration::from_secs(5), worker.released.notified()).await?;
        Ok(())
    }
}
