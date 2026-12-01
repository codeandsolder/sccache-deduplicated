//! Expiring native cache sessions, independent of transport and worker selection.

use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    fs::File,
    sync::{
        Arc, Mutex, MutexGuard, Weak,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

use crate::{remote_ingress::RemoteInputOffer, store::PackagePreparation};
use anyhow::{Context, Result, anyhow, bail, ensure};
use bincode::Options;

use crate::{
    ActionMode, ArchiveLength, BlobEncoding, BlobRef, ContentId, NativeStore, OwnerAdmission,
    OwnerCompilePermit, OwnerResults, PackageArchive, PackageArchiveLease, PackageIdentity,
    PackageImportLimits, PackageTransferCost, RemoteResult, RemoteTreeOffers, ResultManifest,
    TreeId, TreeIngressTransport, TreeManifest, VerifiedPackage,
    wire::{
        ActionRequest, ClientDeliveryObservation, DeliverySelection, InputDemand, InputPoll,
        NativeAdmission, NativeStatus, Publisher, ScheduleReply, Ticket, TreeRead,
        WorkerAllocation,
    },
};

/// Explicit admission and resource bounds for the native protocol.
#[derive(Debug, Clone, Copy)]
pub struct SessionLimits {
    pub idle_timeout: Duration,
    pub max_sessions: usize,
    pub max_result_bytes: u64,
    pub max_result_blobs: usize,
    pub max_tree_bytes: u64,
    pub max_tree_blobs: usize,
    pub max_concurrent_uploads: usize,
    pub max_total_uploads: usize,
    pub max_manifest_cache_bytes: usize,
    pub peer_discovery_timeout: Duration,
}

impl SessionLimits {
    /// Validate limits before starting the service.
    ///
    /// # Errors
    /// Returns an error for zero or unusable limits.
    pub fn validate(self) -> Result<()> {
        ensure!(
            !self.idle_timeout.is_zero()
                && Instant::now().checked_add(self.idle_timeout).is_some()
                && self.peer_discovery_timeout <= self.idle_timeout,
            "invalid session timeout"
        );
        ensure!(
            self.max_sessions > 0
                && self.max_result_blobs > 0
                && self.max_result_bytes > 0
                && self.max_tree_blobs > 0
                && self.max_tree_bytes > 0
                && self.max_concurrent_uploads > 0
                && self.max_total_uploads > 0
                && self.max_manifest_cache_bytes > 0,
            "native limits must be nonzero"
        );
        Ok(())
    }

    fn check_blobs(self, kind: Kind, blobs: &BTreeMap<ContentId, u64>) -> Result<()> {
        let (max_bytes, max_blobs) = match kind {
            Kind::Action => (self.max_result_bytes, self.max_result_blobs),
            Kind::Tree => (self.max_tree_bytes, self.max_tree_blobs),
        };
        ensure!(
            blobs.len() <= max_blobs,
            "native manifest blob limit exceeded"
        );
        let bytes = blobs.values().try_fold(0_u64, |sum, &size| {
            sum.checked_add(size)
                .context("native manifest size overflow")
        })?;
        ensure!(bytes <= max_bytes, "native manifest byte limit exceeded");
        Ok(())
    }
}

struct InputManifest {
    manifest: TreeManifest,
    blobs: Arc<BTreeMap<ContentId, u64>>,
}

struct CachedManifest {
    input: Arc<InputManifest>,
    bytes: usize,
    used: Instant,
}

#[derive(Default)]
struct ManifestCatalog {
    entries: HashMap<TreeId, CachedManifest>,
    // Weak entries allow live actions to share trees even after the bounded
    // idle cache evicts them. They never own manifests or blob maps.
    live: HashMap<TreeId, Weak<InputManifest>>,
    sweep_at: usize,
    bytes: usize,
}

impl ManifestCatalog {
    fn get(&mut self, id: TreeId) -> Option<Arc<InputManifest>> {
        if let Some(entry) = self.entries.get_mut(&id) {
            entry.used = Instant::now();
            return Some(Arc::clone(&entry.input));
        }
        let input = self.live.get(&id).and_then(Weak::upgrade);
        if input.is_none() {
            self.live.remove(&id);
        }
        input
    }

    fn remember(&mut self, id: TreeId, input: Arc<InputManifest>, bytes: usize, limit: usize) {
        if self.live.len() >= self.sweep_at {
            self.live.retain(|_, entry| entry.strong_count() > 0);
            self.sweep_at = self.live.len().saturating_mul(2).max(64);
        }
        self.live.insert(id, Arc::downgrade(&input));
        if bytes > limit {
            return;
        }
        if let Some(previous) = self.entries.remove(&id) {
            self.bytes -= previous.bytes;
        }
        while self.bytes > limit - bytes {
            let Some((&oldest, _)) = self.entries.iter().min_by_key(|(_, entry)| entry.used) else {
                break;
            };
            if let Some(removed) = self.entries.remove(&oldest) {
                self.bytes -= removed.bytes;
            }
        }
        self.entries.insert(
            id,
            CachedManifest {
                input,
                bytes,
                used: Instant::now(),
            },
        );
        self.bytes += bytes;
    }
}

struct PendingAction {
    request: ActionRequest,
    permit: OwnerCompilePermit,
    inputs: BTreeMap<TreeId, Arc<InputManifest>>,
    inputs_staged: bool,
    demands: BTreeMap<ContentId, (TreeId, Arc<Backfill>)>,
    unavailable: BTreeSet<(TreeId, ContentId)>,
    origin: Arc<()>,
    result: Option<ResultManifest>,
}

impl PendingAction {
    async fn publish(self, publisher: Publisher) -> Result<Ready> {
        let Publisher::Worker { peer, .. } = publisher else {
            bail!("action publication requires an assigned worker");
        };
        let manifest = self.result.context("missing result declaration")?;
        let lease = self.permit.publish(peer, manifest).await?;
        Ok(Ready::Result(Arc::new(lease)))
    }
}

struct TreeDelivery {
    action: Ticket,
    id: TreeId,
    input: Arc<InputManifest>,
    packages: BTreeMap<ContentId, PackageArchiveLease>,
}

/// A missing input is shared by actions on the same receiving worker.
/// Cross-worker reuse is a direct peer transfer, not a scheduler content pin.
struct Backfill {
    blob: BlobRef,
    requester: crate::PeerId,
    state: Mutex<BackfillState>,
}

#[derive(Default)]
struct BackfillState {
    claim: Option<BackfillClaim>,
    complete: bool,
}

type ClaimedOffer = Arc<tokio::sync::Mutex<Option<RemoteInputOffer>>>;

struct BackfillClaim {
    ticket: Ticket,
    expires: Instant,
    origin: Weak<()>,
    offer: ClaimedOffer,
}

impl BackfillClaim {
    fn live(&self, now: Instant) -> bool {
        self.expires > now && self.origin.strong_count() > 0
    }
}

impl Backfill {
    fn lock(&self) -> Result<MutexGuard<'_, BackfillState>> {
        self.state
            .lock()
            .map_err(|_| anyhow!("native backfill lock poisoned"))
    }

    fn current(&self, ticket: Ticket, offer: &ClaimedOffer) -> Result<bool> {
        let state = self.lock()?;
        Ok(!state.complete
            && state.claim.as_ref().is_some_and(|claim| {
                claim.ticket == ticket
                    && claim.live(Instant::now())
                    && Arc::ptr_eq(&claim.offer, offer)
            }))
    }
}

enum InputSelection {
    Complete,
    Waiting,
    Claimed {
        demand: InputDemand,
        flight: Arc<Backfill>,
        offer: ClaimedOffer,
    },
}

enum Ready {
    Result(Arc<RemoteResult>),
    Tree(Box<TreeDelivery>),
}

impl Ready {
    fn committed(&self) -> Result<ResultManifest> {
        let Self::Result(lease) = self else {
            bail!("input delivery tickets cannot be committed");
        };
        ensure!(lease.valid(), NativeLeaseRejected::Expired);
        Ok(lease.manifest().clone())
    }
}

enum Phase {
    Pending(Box<PendingAction>),
    Publishing(Option<ResultManifest>),
    Ready(Ready),
    Failed,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Action,
    Tree,
}

struct AllocationIntent {
    declaration: [u8; 32],
    requester: crate::PeerId,
    selection: DeliverySelection,
}

impl AllocationIntent {
    fn matches(
        &self,
        declaration: [u8; 32],
        requester: crate::PeerId,
        selection: &DeliverySelection,
    ) -> bool {
        self.declaration == declaration
            && self.requester == requester
            && &self.selection == selection
    }
}

struct DelegatedAllocation {
    declaration: [u8; 32],
    worker: WorkerAllocation,
    requester: crate::PeerId,
    selection: DeliverySelection,
    allocation_started: Instant,
    delivery_reported: bool,
}

/// An authenticated receipt for a committed remote action. The scheduler
/// owns the elapsed clock; client timing and byte counts are advisory.
#[derive(Debug, Clone, Copy)]
pub struct DeliveryReceipt {
    pub worker: crate::PeerId,
    pub job: u64,
    pub requester: crate::PeerId,
    pub profile: ContentId,
    pub result_bytes: u64,
    pub elapsed: Duration,
    pub observation: ClientDeliveryObservation,
}

struct Session {
    allocating: Option<Arc<AllocationIntent>>,
    allocation: Option<DelegatedAllocation>,
    expires: Instant,
    publisher: Publisher,
    kind: Kind,
    phase: Phase,
}

impl Session {
    fn negotiated_result(&self) -> Option<&ResultManifest> {
        // Only delegated worker actions have a negotiated result preview.
        self.allocation.as_ref()?;
        match &self.phase {
            Phase::Pending(action) => action.result.as_ref(),
            Phase::Publishing(manifest) => manifest.as_ref(),
            _ => None,
        }
    }
}

type SharedSession = Arc<Mutex<Session>>;

enum CommitStart {
    Ready(ResultManifest),
    Pending {
        session: SharedSession,
        pending: Box<PendingAction>,
    },
}

// The allocation claim owns no mutex guard. Failure or unwinding releases
// only its own intent, never a later retry.
struct AllocationClaim {
    session: SharedSession,
    intent: Arc<AllocationIntent>,
}

impl Drop for AllocationClaim {
    fn drop(&mut self) {
        if let Ok(mut state) = self.session.lock()
            && state
                .allocating
                .as_ref()
                .is_some_and(|current| Arc::ptr_eq(current, &self.intent))
        {
            state.allocating = None;
        }
    }
}

/// A replayed allocation or the exclusive right to dispatch a new action.
pub enum SchedulePreparation {
    Replay(ScheduleReply),
    Dispatch(ScheduleReservation),
}

/// Owns a scheduling intent across asynchronous remote assignment.
/// Dropping the reservation releases the intent without changing publisher.
pub struct ScheduleReservation {
    claim: AllocationClaim,
    blobs: BTreeMap<ContentId, u64>,
    trees: Vec<Arc<InputManifest>>,
    allocation_started: Instant,
    idle_timeout: Duration,
}

impl ScheduleReservation {
    /// Move the exact union into worker transport and share the immutable
    /// per-tree closures with the scheduler's placement state.
    #[must_use = "placement must use the admitted input closure"]
    pub fn placement_inputs(
        &mut self,
    ) -> (BTreeMap<ContentId, u64>, Vec<Arc<BTreeMap<ContentId, u64>>>) {
        (
            std::mem::take(&mut self.blobs),
            self.trees
                .iter()
                .map(|tree| Arc::clone(&tree.blobs))
                .collect(),
        )
    }

    /// Install the delegated publisher after the worker acknowledges.
    ///
    /// # Errors
    /// Returns an error if the client cancelled the allocation or state is poisoned.
    pub fn finish(self, reply: ScheduleReply) -> Result<ScheduleReply> {
        let mut state = NativeSessions::lock(&self.claim.session)?;
        ensure!(
            state
                .allocating
                .as_ref()
                .is_some_and(|current| Arc::ptr_eq(current, &self.claim.intent))
                && matches!(state.phase, Phase::Pending(_)),
            "native allocation cancelled before acknowledgement"
        );
        state.allocating = None;
        if let ScheduleReply::Assigned(allocation) = &reply {
            state.allocation = Some(DelegatedAllocation {
                declaration: self.claim.intent.declaration,
                worker: allocation.clone(),
                requester: self.claim.intent.requester,
                selection: self.claim.intent.selection.clone(),
                allocation_started: self.allocation_started,
                delivery_reported: false,
            });
            state.publisher = Publisher::Worker {
                peer: allocation.peer,
                job: allocation.job,
            };
        }
        state.expires = Instant::now() + self.idle_timeout;
        drop(state);
        Ok(reply)
    }
}

/// Owns short-lived compile, upload and download capabilities.
///
/// Filesystem and database operations happen outside the session map lock.
/// Independent uploads stream without holding their session lock.
pub struct NativeSessions {
    store: NativeStore,
    results: OwnerResults,
    tree_offers: RemoteTreeOffers,
    admission_counters: telemetry::AdmissionCounters,
    limits: SessionLimits,
    sessions: Mutex<HashMap<Ticket, SharedSession>>,
    retained: retention::RetentionGroups,
    active_uploads: Arc<AtomicUsize>,
    backfills: Mutex<HashMap<(crate::PeerId, ContentId), Weak<Backfill>>>,
    manifests: Mutex<ManifestCatalog>,
    live_traces: live::LiveTraces,
}

/// A definitive lease rejection, distinct from a busy or unavailable service.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NativeLeaseRejected {
    Expired,
    Unauthorized,
}

impl std::fmt::Display for NativeLeaseRejected {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Expired => "unknown or expired native lease",
            Self::Unauthorized => "native lease owner mismatch",
        })
    }
}

impl std::error::Error for NativeLeaseRejected {}

/// A bounded service slot is occupied. Clients can retry without changing
/// identities or starting additional downloads.
#[derive(Debug)]
pub struct NativeServiceBusy;

impl std::fmt::Display for NativeServiceBusy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("native service capacity exceeded")
    }
}

impl std::error::Error for NativeServiceBusy {}

/// The origin supplied complete bytes that do not match the requested content.
/// This source locator should be declined rather than retried.
#[derive(Debug)]
pub struct NativeInputRejected;

impl std::fmt::Display for NativeInputRejected {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("native input bytes rejected")
    }
}

impl std::error::Error for NativeInputRejected {}

impl NativeInputRejected {
    /// Distinguish invalid source bytes from retryable interrupted ingestion.
    #[must_use]
    pub fn classify(error: anyhow::Error) -> anyhow::Error {
        use crate::store::BlobIntegrityError;
        match error.downcast_ref::<BlobIntegrityError>() {
            Some(BlobIntegrityError::Digest) => error.context(NativeInputRejected),
            Some(BlobIntegrityError::Length { expected, actual }) if actual > expected => {
                error.context(NativeInputRejected)
            }
            // Short/truncated bodies and local storage failures leave the
            // claim retryable; another source may still satisfy it.
            _ => {
                log::debug!("native backfill publication interrupted: {error:#}");
                error.context(NativeServiceBusy)
            }
        }
    }
}

/// An authorized input is being requested from its submitting client.
#[derive(Debug)]
pub struct NativeContentPending;

impl std::fmt::Display for NativeContentPending {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("native input content pending")
    }
}

impl std::error::Error for NativeContentPending {}

impl NativeSessions {
    /// Initialize a scheduler-owned native service.
    ///
    /// # Errors
    /// Returns an error for invalid limits.
    pub fn new(
        store: NativeStore,
        results: OwnerResults,
        transport: Arc<dyn TreeIngressTransport>,
        limits: SessionLimits,
    ) -> Result<Self> {
        limits.validate()?;
        let tree_offers = RemoteTreeOffers::new(
            results.owners().clone(),
            transport,
            limits.idle_timeout,
            limits.max_sessions,
            limits.max_manifest_cache_bytes,
        )?;
        Ok(Self {
            store,
            results,
            tree_offers,
            admission_counters: telemetry::AdmissionCounters::default(),
            limits,
            sessions: Mutex::new(HashMap::new()),
            retained: retention::RetentionGroups::default(),
            active_uploads: Arc::new(AtomicUsize::new(0)),
            backfills: Mutex::new(HashMap::new()),
            manifests: Mutex::new(ManifestCatalog::default()),
            live_traces: live::LiveTraces::default(),
        })
    }

    /// Record a complete bounded client snapshot, replacing its previous report.
    /// # Errors
    /// Invalid observation or exceeded reporter capacity.
    pub fn report_live_traces(
        &self,
        peer: crate::PeerId,
        report: crate::wire::LiveTraceBatch,
    ) -> Result<()> {
        self.live_traces.report(peer, report, Instant::now())
    }

    /// Observe current, unexpired request reports.
    /// # Errors
    /// The live observation registry is poisoned.
    pub fn live_traces(&self) -> Result<crate::wire::LiveTraceSnapshot> {
        self.live_traces.snapshot(Instant::now())
    }

    #[must_use = "the input store contains tree and package content"]
    pub fn store(&self) -> &NativeStore {
        &self.store
    }

    /// Scheduler-authoritative metadata counters, independent of input storage.
    #[must_use]
    pub const fn results(&self) -> &OwnerResults {
        &self.results
    }

    /// Resolve an original archive without fetching or decoding it again.
    /// Warm lookups do not wait for unrelated cold downloads.
    /// # Errors
    /// Returns an error for invalid metadata or storage failure.
    pub fn lookup_package(
        &self,
        identity: PackageIdentity,
        limits: PackageImportLimits,
    ) -> Result<Option<VerifiedPackage>> {
        self.store().lookup_package(identity, limits.policy()?)
    }

    /// Claim an original package and its shared upload capacity before
    /// receiving bytes. A cache hit needs neither an upload nor a decoder.
    ///
    /// # Errors
    /// Returns an error for a busy service, invalid metadata or storage failure.
    pub fn prepare_package(
        &self,
        identity: PackageIdentity,
        length: ArchiveLength,
        limits: PackageImportLimits,
    ) -> Result<PackagePreparation<impl Send + 'static + use<>>> {
        self.store()
            .prepare_package(identity, length, limits, || self.upload_slot())
    }

    /// Live authenticated worker routes, without payload ownership.
    /// # Errors
    /// Worker registry unavailable.
    pub fn workers(&self) -> Result<BTreeMap<crate::PeerId, sccache_peer_identity::RouteSet>> {
        self.tree_offers.workers()
    }

    fn sessions(&self) -> Result<MutexGuard<'_, HashMap<Ticket, SharedSession>>> {
        self.sessions
            .lock()
            .map_err(|_| anyhow!("native session map poisoned"))
    }

    fn lock(session: &SharedSession) -> Result<MutexGuard<'_, Session>> {
        session
            .lock()
            .map_err(|_| anyhow!("native session poisoned"))
    }

    fn deadline(&self) -> Instant {
        Instant::now() + self.limits.idle_timeout
    }

    fn get(&self, ticket: Ticket) -> Result<SharedSession> {
        self.sessions()?
            .get(&ticket)
            .cloned()
            .ok_or_else(|| NativeLeaseRejected::Expired.into())
    }

    fn register(&self, kind: Kind, publisher: Publisher, phase: Phase) -> Result<Ticket> {
        let mut sessions = self.sessions()?;
        ensure!(
            sessions.len() < self.limits.max_sessions,
            "native session capacity exceeded"
        );
        let ticket = loop {
            let candidate = Ticket(rand::random());
            if !sessions.contains_key(&candidate) {
                break candidate;
            }
        };
        sessions.insert(
            ticket,
            Arc::new(Mutex::new(Session {
                allocating: None,
                allocation: None,
                expires: self.deadline(),
                publisher,
                kind,
                phase,
            })),
        );
        drop(sessions);
        Ok(ticket)
    }

    fn touch(&self, session: &mut Session) -> Result<()> {
        if session.allocating.is_none() && session.expires <= Instant::now() {
            return Err(NativeLeaseRejected::Expired.into());
        }
        if let Phase::Ready(Ready::Result(lease)) = &session.phase {
            if !lease.valid() {
                return Err(NativeLeaseRejected::Expired.into());
            }
        }
        session.expires = self.deadline();
        Ok(())
    }

    fn authorize(&self, session: &mut Session, publisher: Publisher) -> Result<()> {
        if session.allocating.is_some() {
            return Err(NativeServiceBusy.into());
        }
        if session.publisher != publisher {
            return Err(NativeLeaseRejected::Unauthorized.into());
        }
        self.touch(session)
    }

    fn authorize_reader(&self, session: &mut Session, reader: Publisher) -> Result<()> {
        let expected = match session.kind {
            Kind::Action => Publisher::Client,
            Kind::Tree => session.publisher,
        };
        if reader != expected {
            return Err(NativeLeaseRejected::Unauthorized.into());
        }
        self.touch(session)
    }

    /// Reap expired sessions and release their pins and compile permits.
    ///
    /// # Errors
    /// Returns an error if the session map is poisoned.
    pub fn reap(&self) -> Result<usize> {
        let now = Instant::now();
        let (count, expired) = {
            let mut map = self.sessions()?;
            let before = map.len();
            let mut expired = Vec::new();
            // Never wait on another session's I/O while holding the global map.
            map.retain(|_, shared| match shared.try_lock() {
                Ok(mut state) => {
                    if state.expires <= now
                        && state.allocating.is_none()
                        && !matches!(state.phase, Phase::Publishing(_))
                    {
                        expired.push(std::mem::replace(&mut state.phase, Phase::Failed));
                        false
                    } else {
                        true
                    }
                }
                Err(std::sync::TryLockError::WouldBlock) => true,
                Err(std::sync::TryLockError::Poisoned(error)) => {
                    expired.push(std::mem::replace(
                        &mut error.into_inner().phase,
                        Phase::Failed,
                    ));
                    false
                }
            });
            (before - map.len(), expired)
        };
        // Release permits even if an expired upload still owns a session Arc.
        drop(expired);
        self.reap_backfills(now)?;
        Ok(count + self.retained.reap(now)? + self.tree_offers.reap()?)
    }

    // A canceled origin can leave an upload claim alive in a flight shared
    // by other actions. Reclaim those slots even if none of the remaining
    // origins polls that particular blob again.
    fn reap_backfills(&self, now: Instant) -> Result<()> {
        let flights = {
            let mut map = self
                .backfills
                .lock()
                .map_err(|_| anyhow!("native backfill map poisoned"))?;
            let mut live = Vec::new();
            map.retain(|_, flight| {
                flight.upgrade().is_some_and(|flight| {
                    live.push(flight);
                    true
                })
            });
            live
        };
        for flight in flights {
            let mut pending = flight.lock()?;
            if pending.claim.as_ref().is_some_and(|claim| !claim.live(now)) {
                pending.claim = None;
            }
        }
        Ok(())
    }

    fn input_manifest(
        &self,
        id: TreeId,
        declared: Option<TreeManifest>,
    ) -> Result<Option<Arc<InputManifest>>> {
        let cached = self
            .manifests
            .lock()
            .map_err(|_| anyhow!("native manifest catalog poisoned"))?
            .get(id);
        if let Some(input) = cached {
            ensure!(
                declared
                    .as_ref()
                    .is_none_or(|manifest| manifest == &input.manifest),
                "input manifest differs from validated declaration"
            );
            return Ok(Some(input));
        }
        let manifest = if let Some(manifest) = declared {
            ensure!(manifest.id()? == id, "input manifest identity mismatch");
            manifest
        } else if let Some(manifest) = self.tree_offers.manifest(id)? {
            manifest
        } else if let Some(manifest) = self.store().lookup_tree_manifest(id)? {
            manifest
        } else {
            return Ok(None);
        };
        let blobs = manifest.blobs()?;
        self.limits.check_blobs(Kind::Tree, &blobs)?;
        let serialized =
            usize::try_from(bincode::DefaultOptions::new().serialized_size(&manifest)?)?;
        let bytes = serialized
            .saturating_add(size_of::<InputManifest>())
            .saturating_add(
                manifest
                    .entries
                    .len()
                    .saturating_mul(size_of::<(crate::TreePath, crate::TreeEntry)>())
                    .saturating_mul(2),
            )
            .saturating_add(
                blobs
                    .len()
                    .saturating_mul(size_of::<(ContentId, u64)>())
                    .saturating_mul(2),
            );
        let input = Arc::new(InputManifest {
            manifest,
            blobs: Arc::new(blobs),
        });
        let mut catalog = self
            .manifests
            .lock()
            .map_err(|_| anyhow!("native manifest catalog poisoned"))?;
        // Simultaneous admissions may decode the same immutable tree.
        // Share the first live entry instead of replacing its Arc.
        if let Some(existing) = catalog.get(id) {
            ensure!(
                existing.manifest == input.manifest,
                "input manifest differs from validated declaration"
            );
            return Ok(Some(existing));
        }
        catalog.remember(
            id,
            Arc::clone(&input),
            bytes,
            self.limits.max_manifest_cache_bytes,
        );
        drop(catalog);
        Ok(Some(input))
    }

    /// Admit an action from verified manifest identities, without requiring
    /// its entire content closure in the scheduler CAS.
    ///
    /// # Errors
    /// Returns an error for invalid inputs, missing trees, capacity exhaustion
    /// or storage failure.
    pub async fn admit(
        self: &Arc<Self>,
        trace: Option<crate::wire::TraceContext>,
        request: ActionRequest,
        publisher: Publisher,
        mode: ActionMode,
        declared: BTreeMap<TreeId, TreeManifest>,
    ) -> Result<NativeAdmission> {
        let result = self
            .admit_inner(trace, request, publisher, mode, declared)
            .await;
        self.admission_counters.record(mode, &result);
        result
    }

    async fn admit_inner(
        self: &Arc<Self>,
        trace: Option<crate::wire::TraceContext>,
        request: ActionRequest,
        publisher: Publisher,
        mode: ActionMode,
        declared: BTreeMap<TreeId, TreeManifest>,
    ) -> Result<NativeAdmission> {
        self.reap()?;
        let fingerprint = request.action_fingerprint()?;
        match self.results.admit(trace, fingerprint, mode).await? {
            OwnerAdmission::InFlight(producer) => Ok(NativeAdmission::InFlight { producer }),
            OwnerAdmission::Hit(lease) => {
                request.validate_result(lease.manifest())?;
                self.validate_result_limits(lease.manifest())?;
                ensure!(lease.valid(), NativeLeaseRejected::Expired);
                let manifest = lease.manifest().clone();
                let ticket = self.register(
                    Kind::Action,
                    publisher,
                    Phase::Ready(Ready::Result(Arc::new(lease))),
                )?;
                Ok(NativeAdmission::Hit { ticket, manifest })
            }
            OwnerAdmission::Compile(permit) => {
                let sessions = Arc::clone(self);
                tokio::task::spawn_blocking(move || {
                    sessions.prepare_pending_action(request, publisher, declared, permit)
                })
                .await?
            }
        }
    }

    fn prepare_pending_action(
        &self,
        request: ActionRequest,
        publisher: Publisher,
        mut declared: BTreeMap<TreeId, TreeManifest>,
        permit: OwnerCompilePermit,
    ) -> Result<NativeAdmission> {
        ensure!(
            declared.keys().all(|id| request.input_trees.contains(id)),
            "undeclared input manifest"
        );
        let mut inputs = BTreeMap::new();
        let mut missing = BTreeSet::new();
        for &id in &request.input_trees {
            if let Some(input) = self.input_manifest(id, declared.remove(&id))? {
                inputs.insert(id, input);
            } else {
                missing.insert(id);
            }
        }
        if !missing.is_empty() {
            return Ok(NativeAdmission::MissingInputs { trees: missing });
        }
        let packages = inputs
            .iter()
            .map(|(&id, input)| (id, &input.manifest))
            .collect();
        let composed = request.root.recipe.compose(&packages)?;
        request.root.verify(composed.id()?)?;
        self.limits.check_blobs(Kind::Tree, &composed.blobs()?)?;
        let pending = PendingAction {
            request,
            permit,
            inputs,
            inputs_staged: false,
            demands: BTreeMap::new(),
            unavailable: BTreeSet::new(),
            origin: Arc::new(()),
            result: None,
        };
        let ticket = self.register(Kind::Action, publisher, Phase::Pending(Box::new(pending)))?;
        Ok(NativeAdmission::Compile { ticket })
    }

    /// Allocate one scheduler job for a pending action, or replay the
    /// original allocation after a lost response. A short-lived intent
    /// serializes assignment without holding the session lock across I/O.
    /// Duplicate requests and early worker verification receive a retryable
    /// busy result until the publisher has been installed.
    ///
    /// # Errors
    /// Returns an error if the declaration differs, the ticket is not pending,
    /// or allocation fails.
    pub fn prepare_schedule(
        &self,
        ticket: Ticket,
        request: &ActionRequest,
        requester: crate::PeerId,
        selection: DeliverySelection,
    ) -> Result<SchedulePreparation> {
        let declaration =
            crate::identity::typed_digest(b"sccache-native-allocation-declaration-v1\0", request)?;
        let session = self.get(ticket)?;
        let mut state = Self::lock(&session)?;
        if !matches!(state.phase, Phase::Publishing(_)) {
            self.touch(&mut state)?;
        }
        // Assignment starts independently of the response reaching the
        // origin. Replay survives execution, publication and failure.
        if let Some(allocation) = &state.allocation {
            ensure!(
                allocation.declaration == declaration
                    && allocation.requester == requester
                    && allocation.selection == selection,
                "allocation declaration differs from admission"
            );
            return Ok(SchedulePreparation::Replay(ScheduleReply::Assigned(
                allocation.worker.clone(),
            )));
        }
        if let Some(intent) = &state.allocating {
            ensure!(
                intent.matches(declaration, requester, &selection),
                "allocation declaration differs from admission"
            );
            return Err(NativeServiceBusy.into());
        }
        let publisher = state.publisher;
        let Phase::Pending(pending) = &state.phase else {
            bail!("native ticket is no longer pending");
        };
        let action = &**pending;
        ensure!(
            &action.request == request,
            "allocation declaration differs from admission"
        );
        ensure!(
            publisher == Publisher::Client && action.result.is_none(),
            "native action already has a publisher"
        );
        ensure!(
            selection
                .outputs
                .iter()
                .all(|name| request.required_outputs.contains_key(name)
                    || request.optional_outputs.contains_key(name)),
            "undeclared selected output"
        );
        let inputs = action.inputs.clone();
        let trees = action
            .request
            .input_trees
            .iter()
            .map(|id| {
                inputs
                    .get(id)
                    .cloned()
                    .context("missing admitted input manifest")
            })
            .collect::<Result<Vec<_>>>()?;
        let intent = Arc::new(AllocationIntent {
            declaration,
            requester,
            selection,
        });
        state.allocating = Some(Arc::clone(&intent));
        drop(state);
        let claim = AllocationClaim {
            session: Arc::clone(&session),
            intent,
        };
        let mut blobs = BTreeMap::new();
        for tree in inputs.values() {
            for (&id, &size) in tree.blobs.iter() {
                ensure!(
                    blobs
                        .insert(id, size)
                        .is_none_or(|previous| previous == size),
                    "inconsistent input blob length"
                );
            }
        }
        Ok(SchedulePreparation::Dispatch(ScheduleReservation {
            claim,
            blobs,
            trees,
            allocation_started: Instant::now(),
            idle_timeout: self.limits.idle_timeout,
        }))
    }

    /// Verify that the executing worker received the admitted declaration.
    ///
    /// # Errors
    /// Returns an error for unauthorized, expired or mismatched actions.
    pub fn verify_execution(
        &self,
        ticket: Ticket,
        publisher: Publisher,
        request: &ActionRequest,
    ) -> Result<()> {
        ensure!(
            matches!(publisher, Publisher::Worker { .. }),
            "native action execution requires a scheduler-assigned worker"
        );
        let session = self.get(ticket)?;
        let mut state = Self::lock(&session)?;
        self.authorize(&mut state, publisher)?;
        let Phase::Pending(pending) = &state.phase else {
            bail!("native action no longer pending");
        };
        let action = &**pending;
        ensure!(
            &action.request == request,
            "execution declaration differs from admission"
        );
        drop(state);
        Ok(())
    }

    /// Renew a live compilation lease from its authenticated publisher.
    ///
    /// # Errors
    /// Returns an error if the ticket expired or belongs to another publisher.
    pub fn renew(&self, ticket: Ticket, publisher: Publisher) -> Result<crate::wire::LeaseRenewal> {
        let session = self.get(ticket)?;
        let mut state = Self::lock(&session)?;
        if publisher == Publisher::Client && state.allocating.is_some() {
            self.touch(&mut state)
        } else if publisher == Publisher::Client
            && (matches!(state.phase, Phase::Ready(_)) || state.negotiated_result().is_some())
        {
            self.authorize_reader(&mut state, publisher)
        } else {
            self.authorize(&mut state, publisher)
        }?;
        Ok(crate::wire::LeaseRenewal {
            valid_for: self.limits.idle_timeout,
        })
    }

    fn upload_slot(&self) -> Result<UploadSlot> {
        let limit = self.limits.max_total_uploads;
        let mut active = self.active_uploads.load(Ordering::Acquire);
        loop {
            if active >= limit {
                return Err(NativeServiceBusy.into());
            }
            match self.active_uploads.compare_exchange_weak(
                active,
                active + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    return Ok(UploadSlot(Arc::clone(&self.active_uploads)));
                }
                Err(observed) => active = observed,
            }
        }
    }

    fn validate_result_limits(&self, manifest: &ResultManifest) -> Result<()> {
        self.limits.check_blobs(Kind::Action, &manifest.blobs()?)?;
        ensure!(
            manifest.logical_bytes()? <= self.limits.max_result_bytes,
            "native result logical byte limit exceeded"
        );
        Ok(())
    }

    /// Declare a successful worker-owned result. This metadata-only
    /// negotiation lets the client start direct delivery while the exact
    /// worker lease and durable receipt are being established.
    /// # Errors
    /// Unauthorized ticket, changed declaration or invalid result.
    pub fn begin(
        &self,
        ticket: Ticket,
        publisher: Publisher,
        manifest: ResultManifest,
    ) -> Result<()> {
        ensure!(
            matches!(publisher, Publisher::Worker { .. }),
            "native action execution requires a scheduler-assigned worker"
        );
        self.validate_result_limits(&manifest)?;
        let session = self.get(ticket)?;
        let mut state = Self::lock(&session)?;
        self.authorize(&mut state, publisher)?;
        match &mut state.phase {
            Phase::Pending(pending) => {
                let action = &mut **pending;
                action.request.validate_output_contract(&manifest)?;
                if let Some(previous) = &action.result {
                    ensure!(
                        previous == &manifest,
                        "result manifest changed after negotiation"
                    );
                } else {
                    action.result = Some(manifest);
                }
            }
            Phase::Publishing(Some(previous)) => ensure!(
                previous == &manifest,
                "result manifest changed during publication"
            ),
            Phase::Ready(Ready::Result(lease)) => {
                ensure!(lease.valid(), NativeLeaseRejected::Expired);
                ensure!(
                    lease.manifest() == &manifest,
                    "result already committed with different manifest"
                );
            }
            _ => bail!("native session is not accepting a result"),
        }
        Ok(())
    }

    /// Negotiate worker-owned explicit tree ingestion, not scheduler storage.
    /// # Errors
    /// Invalid or oversized manifest, worker unavailability or storage pressure.
    pub async fn offer_remote_tree(
        &self,
        sender: crate::PeerId,
        manifest: TreeManifest,
    ) -> Result<crate::wire::RoutedTreeOffer> {
        self.limits.check_blobs(Kind::Tree, &manifest.blobs()?)?;
        self.tree_offers.offer(sender, manifest).await
    }

    /// # Errors
    /// Expired or unauthorized ticket, incomplete or failed worker publication.
    pub async fn commit_remote_tree(
        &self,
        ticket: Ticket,
        sender: crate::PeerId,
    ) -> Result<TreeId> {
        let manifest = self.tree_offers.commit(ticket, sender).await?;
        let id = manifest.id()?;
        self.input_manifest(id, Some(manifest))?;
        Ok(id)
    }

    /// # Errors
    /// Expired or unauthorized worker ingress lease.
    pub async fn renew_remote_tree(
        &self,
        ticket: Ticket,
        sender: crate::PeerId,
    ) -> Result<crate::wire::LeaseRenewal> {
        self.tree_offers.renew(ticket, sender).await
    }

    /// # Errors
    /// Expired or unauthorized worker ingress lease.
    pub async fn close_remote_tree(&self, ticket: Ticket, sender: crate::PeerId) -> Result<()> {
        self.tree_offers.close(ticket, sender).await
    }

    /// Open a tree delivery lease. Executors can only fetch a declared input of
    /// their currently delegated action.
    ///
    /// # Errors
    /// Returns an error for unauthorized, missing or invalid trees.
    pub fn open_tree(
        &self,
        id: TreeId,
        reader: Publisher,
        action_ticket: Ticket,
    ) -> Result<TreeRead> {
        ensure!(
            matches!(reader, Publisher::Worker { .. }),
            "native action input delivery requires a scheduler-assigned worker"
        );
        self.reap()?;
        let action = self.get(action_ticket)?;
        let mut state = Self::lock(&action)?;
        self.authorize(&mut state, reader)?;
        let Phase::Pending(pending) = &state.phase else {
            bail!("native executor action no longer pending");
        };
        let action = &**pending;
        ensure!(
            !action.inputs_staged && action.request.input_trees.contains(&id),
            "tree is not an available input of this action"
        );
        let input = Arc::clone(
            action
                .inputs
                .get(&id)
                .context("missing admitted input manifest")?,
        );
        let manifest = input.manifest.clone();
        drop(state);
        let ticket = self.register(
            Kind::Tree,
            reader,
            Phase::Ready(Ready::Tree(Box::new(TreeDelivery {
                action: action_ticket,
                id,
                input,
                packages: BTreeMap::new(),
            }))),
        )?;
        Ok(TreeRead { ticket, manifest })
    }

    /// Negotiate compressed originals for an already authorized worker tree
    /// delivery. Requests cannot name blobs outside that tree.
    /// # Errors
    /// Returns an error for unauthorized or invalid delivery requests.
    pub fn plan_packages(
        &self,
        ticket: Ticket,
        reader: Publisher,
        missing: &[BlobRef],
        max_archive_bytes: u64,
        cost: PackageTransferCost,
    ) -> Result<Vec<PackageArchive>> {
        cost.validate()?;
        ensure!(
            matches!(reader, Publisher::Worker { .. }),
            "package delivery requires a worker"
        );
        let session = self.get(ticket)?;
        let mut state = Self::lock(&session)?;
        self.authorize_reader(&mut state, reader)?;
        let Phase::Ready(Ready::Tree(delivery)) = &mut state.phase else {
            bail!("package delivery requires a tree ticket");
        };
        let blobs = &delivery.input.blobs;
        ensure!(
            missing.len() <= blobs.len()
                && missing
                    .iter()
                    .all(|blob| blobs.get(&blob.id) == Some(&blob.size)),
            "package request contains undeclared content"
        );
        // Bounded archive count per request. Remaining content is fetched by
        // the ordinary exact-blob protocol.
        let packages = self
            .store()
            .plan_package_downloads(missing, 8, max_archive_bytes, cost)?;
        let offers = packages.iter().map(PackageArchiveLease::archive).collect();
        delivery.packages = packages
            .into_iter()
            .map(|lease| (lease.archive().blob.id, lease))
            .collect();
        drop(state);
        Ok(offers)
    }

    fn begin_commit(&self, ticket: Ticket, publisher: Publisher) -> Result<CommitStart> {
        ensure!(
            matches!(publisher, Publisher::Worker { .. }),
            "native action publication requires a scheduler-assigned worker"
        );
        let session = self.get(ticket)?;
        let mut state = Self::lock(&session)?;
        self.authorize(&mut state, publisher)?;
        ensure!(
            state.kind == Kind::Action,
            "native ticket has wrong publication kind"
        );
        match &mut state.phase {
            Phase::Ready(lease) => return Ok(CommitStart::Ready(lease.committed()?)),
            Phase::Pending(pending) => {
                ensure!(pending.result.is_some(), "missing result declaration")
            }
            Phase::Publishing(_) => return Err(NativeServiceBusy.into()),
            _ => bail!("native session cannot commit"),
        }
        let preview = state.negotiated_result().cloned();
        let Phase::Pending(pending) =
            std::mem::replace(&mut state.phase, Phase::Publishing(preview))
        else {
            bail!("native phase changed");
        };
        drop(state);
        Ok(CommitStart::Pending { session, pending })
    }

    fn finish_commit(
        &self,
        session: &SharedSession,
        result: Result<Ready>,
    ) -> Result<ResultManifest> {
        let mut state = Self::lock(session)?;
        state.expires = self.deadline();
        let reply = match result {
            Ok(lease) => {
                let reply = lease.committed();
                state.phase = Phase::Ready(lease);
                reply
            }
            Err(error) => {
                state.phase = Phase::Failed;
                Err(error)
            }
        };
        drop(state);
        reply
    }

    /// Commit a negotiated result after exact worker owner acquisition.
    /// # Errors
    /// Invalid lease, incomplete worker closure or metadata failure.
    pub async fn commit_async(
        self: &Arc<Self>,
        ticket: Ticket,
        publisher: Publisher,
    ) -> Result<ResultManifest> {
        let sessions = Arc::clone(self);
        // Keep the session transition alive independently of a disconnected
        // response waiter. A queued publication must never strand Publishing.
        tokio::spawn(async move {
            match sessions.begin_commit(ticket, publisher)? {
                CommitStart::Ready(reply) => Ok(reply),
                CommitStart::Pending { session, pending } => {
                    let result = pending.publish(publisher).await;
                    sessions.finish_commit(&session, result)
                }
            }
        })
        .await?
    }

    /// Observe the result of a client-owned action ticket.
    ///
    /// # Errors
    /// Returns an error for unknown or expired tickets.
    pub fn status(&self, ticket: Ticket) -> Result<NativeStatus> {
        self.status_with_preview(ticket, false)
    }

    /// Request a provisional result manifest once the producing worker has
    /// negotiated it. Ordinary status polling does not resend this metadata.
    ///
    /// # Errors
    /// Returns an error for unknown or expired tickets.
    pub fn status_with_preview(&self, ticket: Ticket, preview: bool) -> Result<NativeStatus> {
        let session = self.get(ticket)?;
        let mut state = Self::lock(&session)?;
        ensure!(state.kind == Kind::Action, "native ticket is not an action");
        if matches!(state.phase, Phase::Ready(_) | Phase::Failed) {
            self.touch(&mut state)?;
        } else if !matches!(state.phase, Phase::Publishing(_)) {
            ensure!(
                state.allocating.is_some() || state.expires > Instant::now(),
                "native ticket expired"
            );
        }
        Ok(match &state.phase {
            Phase::Pending(_) | Phase::Publishing(_) if preview => state
                .negotiated_result()
                .map_or(NativeStatus::Compiling, |manifest| {
                    NativeStatus::Negotiated(manifest.clone())
                }),
            Phase::Pending(_) | Phase::Publishing(_) => NativeStatus::Compiling,
            Phase::Ready(Ready::Result(lease)) => {
                ensure!(lease.valid(), NativeLeaseRejected::Expired);
                NativeStatus::Ready(lease.manifest().clone())
            }
            Phase::Ready(Ready::Tree(_)) => bail!("native action has a tree result"),
            Phase::Failed => NativeStatus::Failed,
        })
    }

    /// Authorize exact content delivery under a live result or input-tree
    /// lease. Return the known producer and current scheduler residency.
    ///
    /// # Errors
    /// Returns an error for expired tickets, invalid leases or undeclared content.
    pub fn authorize_blob_sources(
        &self,
        ticket: Ticket,
        reader: Publisher,
        blobs: &[BlobRef],
    ) -> Result<(Option<crate::PeerId>, Vec<bool>)> {
        ensure!(
            !blobs.is_empty() && blobs.len() <= crate::wire::MAX_SOURCE_BATCH,
            "invalid content source batch"
        );
        let session = self.get(ticket)?;
        let mut state = Self::lock(&session)?;
        self.authorize_reader(&mut state, reader)?;
        let declared = |manifest: &BTreeMap<ContentId, u64>| {
            blobs
                .iter()
                .all(|blob| manifest.get(&blob.id) == Some(&blob.size))
        };
        let producer = state
            .allocation
            .as_ref()
            .map(|allocation| allocation.worker.peer);
        match &state.phase {
            Phase::Ready(Ready::Result(lease)) => {
                ensure!(lease.valid(), NativeLeaseRejected::Expired);
                ensure!(declared(lease.blobs()), "undeclared result source");
                return Ok((Some(lease.worker()), vec![false; blobs.len()]));
            }
            Phase::Ready(Ready::Tree(delivery)) => {
                ensure!(declared(&delivery.input.blobs), "undeclared input source");
            }
            _ => {
                let preview = state
                    .negotiated_result()
                    .context("native delivery not ready")?;
                ensure!(
                    declared(&preview.blobs()?),
                    "undeclared negotiated result source"
                );
                return Ok((producer, vec![false; blobs.len()]));
            }
        };
        drop(state);
        Ok((None, self.store().available_blobs(blobs)?))
    }

    /// Open declared content for transport. Generated raw ZFS files are
    /// temporarily encoded for efficient wire transfer; original package
    /// archives are returned byte-for-byte.
    ///
    /// # Errors
    /// Returns an error for unknown tickets, unavailable or undeclared content.
    pub fn download(
        &self,
        ticket: Ticket,
        reader: Publisher,
        id: ContentId,
    ) -> Result<NativeDownload> {
        let session = self.get(ticket)?;
        let mut state = Self::lock(&session)?;
        self.authorize_reader(&mut state, reader)?;
        ensure!(state.kind == Kind::Tree, "result content is worker-owned");
        let Phase::Ready(lease) = &mut state.phase else {
            bail!("native content not available");
        };
        match lease {
            Ready::Result(_) => bail!("result content is worker-owned"),
            Ready::Tree(delivery) => {
                if let Some(package) = delivery.packages.get(&id) {
                    return Ok(NativeDownload {
                        file: package.open_file()?,
                        encoding: BlobEncoding::Raw,
                        logical_size: package.archive().blob.size,
                        original_archive: true,
                    });
                }
                let size = *delivery
                    .input
                    .blobs
                    .get(&id)
                    .context("undeclared input blob")?;
                let blob = BlobRef { id, size };
                // This residual path is only for scheduler-provisioned
                // package content. Missing raw inputs are never relayed.
                let Some(file) = self.store().open_available_physical(blob)? else {
                    return Err(NativeContentPending.into());
                };
                Ok(NativeDownload::blob(file, size))
            }
        }
    }

    /// Register only the exact content the assigned worker still lacks.
    /// No filesystem reservation or body storage is created on the scheduler.
    ///
    /// # Errors
    /// Invalid lease, undeclared or duplicate content, or registry failure.
    pub fn request_inputs(
        &self,
        ticket: Ticket,
        reader: Publisher,
        missing: Vec<BlobRef>,
    ) -> Result<()> {
        let session = self.get(ticket)?;
        let (action, tree, input) = {
            let mut state = Self::lock(&session)?;
            self.authorize_reader(&mut state, reader)?;
            let Phase::Ready(Ready::Tree(delivery)) = &state.phase else {
                bail!("input prefetch requires a tree delivery");
            };
            (delivery.action, delivery.id, Arc::clone(&delivery.input))
        };
        let mut blobs = BTreeSet::new();
        for blob in &missing {
            ensure!(
                input.blobs.get(&blob.id) == Some(&blob.size) && blobs.insert(blob.id),
                "undeclared or duplicate input prefetch"
            );
        }
        let session = self.get(action)?;
        let mut state = Self::lock(&session)?;
        self.authorize(&mut state, reader)?;
        let Phase::Pending(pending) = &mut state.phase else {
            bail!("native action no longer pending");
        };
        let action = &mut **pending;
        ensure!(
            !action.inputs_staged,
            "native input staging already finished"
        );
        let Publisher::Worker {
            peer: requester, ..
        } = reader
        else {
            bail!("backfill requires a worker");
        };
        let mut flights = self
            .backfills
            .lock()
            .map_err(|_| anyhow!("native backfill map poisoned"))?;
        for blob in missing {
            if let Some((_, flight)) = action.demands.get(&blob.id) {
                if !flight.lock()?.complete {
                    continue;
                }
            }
            let key = (requester, blob.id);
            let existing = flights.get(&key).and_then(Weak::upgrade);
            let flight = if let Some(flight) =
                existing.filter(|flight| flight.lock().is_ok_and(|state| !state.complete))
            {
                ensure!(flight.blob == blob, "conflicting requested blob length");
                flight
            } else {
                let flight = Arc::new(Backfill {
                    blob,
                    requester,
                    state: Mutex::default(),
                });
                flights.insert(key, Arc::downgrade(&flight));
                flight
            };
            action.demands.insert(blob.id, (tree, flight));
        }
        Ok(())
    }

    /// The worker has locally pinned the requested content. Retire the
    /// sender-bound worker ingress lease only after this confirmation.
    ///
    /// # Errors
    /// Invalid action delivery lease or undeclared content receipt.
    pub fn input_received(&self, ticket: Ticket, reader: Publisher, blob: BlobRef) -> Result<()> {
        let session = self.get(ticket)?;
        let (action, id) = {
            let mut state = Self::lock(&session)?;
            self.authorize_reader(&mut state, reader)?;
            let Phase::Ready(Ready::Tree(delivery)) = &state.phase else {
                bail!("input receipt requires a tree delivery");
            };
            ensure!(
                delivery.input.blobs.get(&blob.id) == Some(&blob.size),
                "undeclared received input"
            );
            (delivery.action, blob.id)
        };
        let session = self.get(action)?;
        let mut state = Self::lock(&session)?;
        self.authorize(&mut state, reader)?;
        let Phase::Pending(pending) = &mut state.phase else {
            return Ok(());
        };
        if let Some((_, flight)) = pending.demands.remove(&id) {
            let mut state = flight.lock()?;
            state.complete = true;
            state.claim = None;
        }
        Ok(())
    }

    /// The executor has pinned all input trees and no longer needs origin
    /// transfers. Release unconsumed claims before entering the CPU queue.
    ///
    /// # Errors
    /// Returns an error for an invalid or unauthorized action ticket.
    pub fn inputs_staged(&self, ticket: Ticket, publisher: Publisher) -> Result<()> {
        ensure!(
            matches!(publisher, Publisher::Worker { .. }),
            "native action execution requires a scheduler-assigned worker"
        );
        let session = self.get(ticket)?;
        let mut state = Self::lock(&session)?;
        self.authorize(&mut state, publisher)?;
        let Phase::Pending(pending) = &mut state.phase else {
            bail!("native action no longer pending");
        };
        let action = &mut **pending;
        if !action.inputs_staged {
            // A flight can remain live through another action even when
            // this action no longer needs it. Release only our own claim.
            for (_, flight) in action.demands.values() {
                let mut pending = flight.lock()?;
                if pending
                    .claim
                    .as_ref()
                    .is_some_and(|claim| claim.ticket == ticket)
                {
                    pending.claim = None;
                }
            }
            action.demands.clear();
            action.unavailable.clear();
            action.inputs_staged = true;
        }
        drop(state);
        Ok(())
    }

    fn authorize_origin(&self, state: &mut Session, sender: crate::PeerId) -> Result<()> {
        self.authorize_reader(state, Publisher::Client)?;
        if let Some(allocation) = &state.allocation {
            ensure!(
                allocation.requester == sender,
                NativeLeaseRejected::Unauthorized
            );
        } else if matches!(state.phase, Phase::Pending(_)) {
            return Err(NativeLeaseRejected::Unauthorized.into());
        }
        Ok(())
    }

    fn select_input(&self, ticket: Ticket, sender: crate::PeerId) -> Result<InputSelection> {
        let session = self.get(ticket)?;
        let mut state = Self::lock(&session)?;
        self.authorize_origin(&mut state, sender)?;
        let Phase::Pending(pending) = &state.phase else {
            return Ok(InputSelection::Complete);
        };
        let action = &**pending;
        if action.inputs_staged {
            return Ok(InputSelection::Complete);
        }
        let now = Instant::now();
        let mut candidate = None;
        for (tree, flight) in action.demands.values() {
            if action.unavailable.contains(&(*tree, flight.blob.id)) {
                continue;
            }
            let mut pending = flight.lock()?;
            if pending.claim.as_ref().is_some_and(|claim| !claim.live(now)) {
                pending.claim = None;
            }
            if pending.complete {
                continue;
            }
            if let Some(claim) = &mut pending.claim {
                if claim.ticket == ticket {
                    claim.expires = self.deadline();
                    return Ok(InputSelection::Claimed {
                        demand: InputDemand {
                            tree: *tree,
                            blob: flight.blob,
                        },
                        flight: Arc::clone(flight),
                        offer: Arc::clone(&claim.offer),
                    });
                }
            } else if candidate.is_none() {
                candidate = Some((*tree, flight));
            }
        }
        if let Some((tree, flight)) = candidate {
            let mut pending = flight.lock()?;
            if !pending.complete && pending.claim.is_none() {
                let offer = Arc::new(tokio::sync::Mutex::new(None));
                pending.claim = Some(BackfillClaim {
                    ticket,
                    expires: self.deadline(),
                    origin: Arc::downgrade(&action.origin),
                    offer: Arc::clone(&offer),
                });
                return Ok(InputSelection::Claimed {
                    demand: InputDemand {
                        tree,
                        blob: flight.blob,
                    },
                    flight: Arc::clone(flight),
                    offer,
                });
            }
        }
        Ok(InputSelection::Waiting)
    }

    /// Poll a sender-bound offer on the exact worker needing this input.
    /// No scheduler session or registry mutex is held across worker RPCs.
    ///
    /// # Errors
    /// Invalid origin, expired action, or worker ingress failure.
    pub async fn poll_input(&self, ticket: Ticket, sender: crate::PeerId) -> Result<InputPoll> {
        let (demand, flight, offer) = match self.select_input(ticket, sender)? {
            InputSelection::Complete => return Ok(InputPoll::Complete),
            InputSelection::Waiting => return Ok(InputPoll::Waiting),
            InputSelection::Claimed {
                demand,
                flight,
                offer,
            } => (demand, flight, offer),
        };
        let mut current = offer.lock().await;
        if !flight.current(ticket, &offer)? {
            return Ok(InputPoll::Waiting);
        }
        if current
            .as_ref()
            .is_some_and(|offer| offer.committed() && offer.live())
        {
            return Ok(InputPoll::Waiting);
        }
        let routed = if let Some(previous) = current.as_ref().filter(|offer| offer.live()) {
            match previous.refresh().await {
                Ok(routed) => routed,
                Err(error) if error.is::<NativeLeaseRejected>() => {
                    *current = None;
                    return Err(NativeServiceBusy.into());
                }
                Err(error) => return Err(error),
            }
        } else {
            *current = None;
            let manifest = NativeStore::blob_retention_manifest(demand.blob)?;
            let new = self
                .tree_offers
                .offer_input(flight.requester, sender, manifest)
                .await?;
            let routed = new.initial();
            *current = Some(new);
            routed
        };
        if !flight.current(ticket, &offer)? {
            return Ok(InputPoll::Waiting);
        }
        Ok(InputPoll::Demand {
            input: demand,
            offer: routed,
        })
    }

    /// Commit the verified upload on its receiving worker. Replays are
    /// harmless, including a receipt that races the worker's local pin.
    ///
    /// # Errors
    /// Unauthorized origin/offer, incomplete worker transfer or storage failure.
    pub async fn complete_input(
        &self,
        ticket: Ticket,
        sender: crate::PeerId,
        demand: InputDemand,
        remote: Ticket,
    ) -> Result<()> {
        let Some(claim) = self.input_claim(ticket, sender, demand)? else {
            return Ok(());
        };
        let current = claim.lock().await;
        current
            .as_ref()
            .ok_or(NativeLeaseRejected::Expired)?
            .commit(remote)
            .await
    }

    fn input_claim(
        &self,
        ticket: Ticket,
        sender: crate::PeerId,
        demand: InputDemand,
    ) -> Result<Option<ClaimedOffer>> {
        let session = self.get(ticket)?;
        let mut state = Self::lock(&session)?;
        self.authorize_origin(&mut state, sender)?;
        let Phase::Pending(pending) = &state.phase else {
            return Ok(None);
        };
        let Some((tree, flight)) = pending.demands.get(&demand.blob.id) else {
            return Ok(None);
        };
        ensure!(
            *tree == demand.tree && flight.blob == demand.blob,
            "input commit differs from demand"
        );
        let mut state = flight.lock()?;
        if state.complete {
            return Ok(None);
        }
        let claim = state
            .claim
            .as_mut()
            .filter(|claim| claim.ticket == ticket && claim.live(Instant::now()))
            .ok_or(NativeLeaseRejected::Unauthorized)?;
        claim.expires = self.deadline();
        Ok(Some(Arc::clone(&claim.offer)))
    }

    /// Keep a sender-bound worker transfer alive while its origin streams bytes.
    pub async fn renew_input(
        &self,
        ticket: Ticket,
        sender: crate::PeerId,
        demand: InputDemand,
        remote: Ticket,
    ) -> Result<crate::wire::LeaseRenewal> {
        let Some(claim) = self.input_claim(ticket, sender, demand)? else {
            return Ok(crate::wire::LeaseRenewal {
                valid_for: self.limits.idle_timeout,
            });
        };
        let current = claim.lock().await;
        current
            .as_ref()
            .ok_or(NativeLeaseRejected::Expired)?
            .renew(remote)
            .await
    }

    /// Release a claim when the original file cannot be reopened. Other
    /// declared source trees, live origins and peers may still satisfy it.
    ///
    /// # Errors
    /// Returns an error for an invalid ticket or unclaimed input.
    pub fn input_unavailable(
        &self,
        ticket: Ticket,
        sender: crate::PeerId,
        demand: InputDemand,
    ) -> Result<()> {
        let InputDemand {
            tree: declined,
            blob,
        } = demand;
        let session = self.get(ticket)?;
        let mut state = Self::lock(&session)?;
        self.authorize_origin(&mut state, sender)?;
        let Phase::Pending(pending) = &mut state.phase else {
            return Ok(());
        };
        let action = &mut **pending;
        ensure!(
            action
                .inputs
                .get(&declined)
                .is_some_and(|input| input.blobs.get(&blob.id) == Some(&blob.size)),
            "undeclared unavailable input"
        );
        // Replayed declines must not consume the claim for an alternate
        // source tree or a different origin.
        if action.unavailable.contains(&(declined, blob.id)) {
            return Ok(());
        }
        let Some((tree, flight)) = action.demands.get_mut(&blob.id) else {
            // The worker can finish a download before the decline arrives.
            return Ok(());
        };
        ensure!(
            *tree == declined && flight.blob == blob,
            "unavailable input differs from demand"
        );
        let mut pending = flight.lock()?;
        // An expired claim may already belong to another origin. Do not
        // disturb it; this notification applies only to our source.
        if pending
            .claim
            .as_ref()
            .is_some_and(|claim| claim.ticket == ticket)
        {
            pending.claim = None;
        }
        action.unavailable.insert((declined, blob.id));
        if let Some((&alternate, _)) = action.inputs.iter().find(|(id, input)| {
            input.blobs.get(&blob.id) == Some(&blob.size)
                && !action.unavailable.contains(&(**id, blob.id))
        }) {
            *tree = alternate;
        }
        drop(pending);
        drop(state);
        Ok(())
    }

    /// Record the receiver's successful staging receipt once, while the
    /// result lease still proves both publication and allocation ownership.
    ///
    /// # Errors
    /// Returns an error for an expired/uncommitted ticket, another requester,
    /// or counts exceeding the verified manifest.
    pub fn record_client_delivery(
        &self,
        ticket: Ticket,
        requester: crate::PeerId,
        observation: ClientDeliveryObservation,
    ) -> Result<Option<DeliveryReceipt>> {
        let session = self.get(ticket)?;
        let mut state = Self::lock(&session)?;
        self.authorize_reader(&mut state, Publisher::Client)?;
        let Phase::Ready(Ready::Result(lease)) = &state.phase else {
            bail!("native delivery is not committed");
        };
        let Some(allocation) = state.allocation.as_ref() else {
            return Ok(None);
        };
        ensure!(
            requester == allocation.requester,
            "native delivery requester differs from allocation"
        );
        let selected = lease
            .manifest()
            .selected_blobs(&allocation.selection.outputs)?;
        let selected_size = selected
            .values()
            .copied()
            .try_fold(0_u64, u64::checked_add)
            .context("selected size overflow")?;
        let declared = lease.manifest().blobs()?;
        let size = declared
            .values()
            .copied()
            .try_fold(0_u64, u64::checked_add)
            .context("result size overflow")?;
        let bytes = observation.direct_bytes;
        ensure!(
            bytes <= observation.selected_bytes
                && observation.selected_bytes == selected_size
                && observation.unique_blobs <= u64::try_from(selected.len())?
                && (observation.unique_blobs != 0 || bytes == 0),
            "delivery exceeds result manifest"
        );
        let Some(allocation) = state.allocation.as_mut() else {
            return Ok(None);
        };
        if allocation.delivery_reported {
            return Ok(None);
        }
        let elapsed = allocation.allocation_started.elapsed();
        ensure!(
            Duration::from_nanos(observation.staging_nanoseconds)
                <= elapsed.saturating_add(Duration::from_secs(1)),
            "invalid delivery duration"
        );
        allocation.delivery_reported = true;
        let receipt = DeliveryReceipt {
            worker: allocation.worker.peer,
            job: allocation.worker.job,
            requester,
            profile: allocation.selection.profile,
            result_bytes: size,
            elapsed,
            observation,
        };
        drop(state);
        Ok(Some(receipt))
    }

    /// Release a delivery ticket, or cancel an unfinished action.
    ///
    /// # Errors
    /// Returns an error for unauthorized tickets or publication already in progress.
    pub fn close(&self, ticket: Ticket, reader: Publisher) -> Result<()> {
        let session = self.get(ticket)?;
        let previous = {
            let mut state = Self::lock(&session)?;
            self.authorize_reader(&mut state, reader)?;
            ensure!(
                !matches!(state.phase, Phase::Publishing(_)),
                "native publication in progress"
            );
            state.expires = Instant::now();
            state.allocating = None;
            std::mem::replace(&mut state.phase, Phase::Failed)
        };
        let removed = self.sessions()?.remove(&ticket);
        drop(removed);
        drop(previous);
        Ok(())
    }

    /// Fail an action from its authenticated publisher, releasing its permit.
    ///
    /// # Errors
    /// Returns an error for unauthorized tickets or completed publication.
    pub fn fail(&self, ticket: Ticket, publisher: Publisher) -> Result<()> {
        let session = self.get(ticket)?;
        let mut state = Self::lock(&session)?;
        self.authorize(&mut state, publisher)?;
        ensure!(
            matches!(state.phase, Phase::Pending(_) | Phase::Failed),
            "native action already publishing or committed"
        );
        let previous = std::mem::replace(&mut state.phase, Phase::Failed);
        drop(state);
        drop(previous);
        Ok(())
    }
}

struct UploadSlot(Arc<AtomicUsize>);

impl Drop for UploadSlot {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

mod live;
mod retention;
mod telemetry;
pub use telemetry::{AdmissionStats, ManifestStatus, SessionStatus, TicketStatus};

#[cfg(test)]
mod tests;

/// Open, authorized physical content. Transport chooses wire encoding without
/// rewriting the complete object or scanning its compressed frame index.
#[derive(Debug)]
pub struct NativeDownload {
    pub file: File,
    pub encoding: BlobEncoding,
    pub logical_size: u64,
    pub original_archive: bool,
}

impl NativeDownload {
    fn blob((file, encoding): (File, BlobEncoding), logical_size: u64) -> Self {
        Self {
            file,
            encoding,
            logical_size,
            original_archive: false,
        }
    }
}
