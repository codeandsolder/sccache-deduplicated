//! Expiring native cache sessions, independent of transport and worker selection.

use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    sync::{Arc, Mutex, MutexGuard, Weak},
    time::{Duration, Instant},
};

use crate::remote_ingress::{PackageCatalogQuery, RemoteInputOffer};
use anyhow::{Context, Result, anyhow, bail, ensure};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, watch};

use crate::{
    ActionKey, BlobRef, ContentId, NativeStore, OwnerCompilePermit, OwnerMissEvidence,
    OwnerResults, PackageCatalog, RemoteResult, RemoteTree, RemoteTreeOffers, ResultManifest,
    TreeId, TreeIngressTransport, TreeManifest, VerifiedOwnerManifest,
    wire::{
        ActionRequest, ArchiveSelection, ClientDeliveryObservation, DeliverySelection, InputDemand,
        InputPoll, MAX_PACKAGE_OWNER_ASSOCIATIONS, MAX_PACKAGE_PINS, NativeAdmission, NativeStatus,
        PackageDiscovery, Publisher, RecomputeConstraint, RecomputeQuote, RecomputeWitness,
        ScheduleReply, Ticket, TreeDeliveryTarget, TreeRead, WorkerAllocation,
    },
};

type ResolvedInputs = Arc<BTreeMap<TreeId, Arc<InputManifest>>>;
type InputResolution = std::result::Result<ResolvedInputs, BTreeSet<TreeId>>;

/// Exact owner observations at the admission boundary, not wire authority.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AdmissionOwnerEvidence {
    Hit {
        result: crate::ResultId,
        worker: crate::PeerId,
        logical_bytes: u64,
        blobs: usize,
    },
    Unavailable {
        previous: crate::ResultId,
        evidence: OwnerMissEvidence,
    },
}

/// Completed scheduler decision, including evidence not sent over the wire.
#[derive(Debug)]
pub struct AdmissionDecision {
    action: ActionKey,
    reply: NativeAdmission,
    reason: AdmissionReason,
    owner: Option<AdmissionOwnerEvidence>,
    negotiation_elapsed: Option<Duration>,
}

impl AdmissionDecision {
    #[must_use = "Identifies the action that received this decision"]
    pub const fn action(&self) -> ActionKey {
        self.action
    }

    #[must_use = "Classifies the actual scheduler decision"]
    pub const fn reason(&self) -> AdmissionReason {
        self.reason
    }

    #[must_use = "Identifies the actual owner or explains unsuccessful discovery"]
    pub const fn owner(&self) -> Option<AdmissionOwnerEvidence> {
        self.owner
    }

    /// Elapsed time since the first missing-input reply, on a continuation.
    #[must_use = "Observes manifest negotiation latency"]
    pub const fn negotiation_elapsed(&self) -> Option<Duration> {
        self.negotiation_elapsed
    }

    #[must_use = "Contains the admission reply for the requester"]
    pub const fn reply(&self) -> &NativeAdmission {
        &self.reply
    }

    #[must_use = "Contains the admission reply for the requester"]
    pub fn into_reply(self) -> NativeAdmission {
        self.reply
    }
}

/// Read-only placement inputs for a live result.
///
/// Newly compiled selected content may not be byte-identical to
/// the hit, so quote its complete selected fraction rather than only misses.
pub struct PreparedRecompute {
    pub witness: RecomputeWitness,
    pub placement: Arc<PlacementInputs>,
    pub remote_fraction: u64,
    inputs: ResolvedInputs,
    request: ActionRequest,
    selection: DeliverySelection,
    ticket: Ticket,
    requester: crate::PeerId,
}

struct StoredRecomputeQuote {
    token: Ticket,
    quote: RecomputeQuote,
    expires: Instant,
    prepared: Box<PreparedRecompute>,
}

pub enum RecomputePreparation {
    Ready(Box<PreparedRecompute>),
    MissingInputs { trees: BTreeSet<TreeId> },
    Unavailable,
}

/// Explicit admission and resource bounds for the native protocol.
#[derive(Debug, Clone, Copy)]
pub struct SessionLimits {
    pub idle_timeout: Duration,
    /// Independent limit for each admission, active-action, required delivery,
    /// and advisory delivery pool. Each action can own at most one live
    /// delivery of each class.
    pub max_sessions: usize,
    pub max_result_bytes: u64,
    pub max_result_blobs: usize,
    pub max_tree_bytes: u64,
    pub max_tree_blobs: usize,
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
                && self.max_sessions <= Semaphore::MAX_PERMITS
                && self.max_result_blobs > 0
                && self.max_result_bytes > 0
                && self.max_tree_blobs > 0
                && self.max_tree_bytes > 0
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

type TreeBlobClosure = Arc<BTreeMap<ContentId, u64>>;

type InputManifest = VerifiedOwnerManifest<TreeManifest>;

#[cfg(test)]
#[derive(Default)]
struct InputPreparationCounts {
    root_compositions: std::sync::atomic::AtomicUsize,
    root_identities: std::sync::atomic::AtomicUsize,
    placement_closures: std::sync::atomic::AtomicUsize,
    placement_entries: std::sync::atomic::AtomicUsize,
}

/// Immutable placement metadata for exactly one verified input tree set.
///
/// A scheduling attempt borrows this preparation; worker availability,
/// package coverage and forecasts are deliberately not part of it.
pub struct PlacementInputs {
    blobs: Arc<BTreeMap<ContentId, u64>>,
    trees: Arc<[TreeBlobClosure]>,
    query: Arc<PackageCatalogQuery>,
}

impl PlacementInputs {
    #[must_use = "the verified union is shared by placement attempts"]
    pub const fn blobs(&self) -> &Arc<BTreeMap<ContentId, u64>> {
        &self.blobs
    }

    #[must_use = "the verified tree closures are shared by placement attempts"]
    pub const fn trees(&self) -> &Arc<[TreeBlobClosure]> {
        &self.trees
    }

    fn prepare(
        inputs: &ResolvedInputs,
        #[cfg(test)] counts: &InputPreparationCounts,
    ) -> Result<Self> {
        #[cfg(test)]
        counts
            .placement_closures
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let mut blobs = BTreeMap::new();
        let mut trees = Vec::with_capacity(inputs.len());
        for tree in inputs.values() {
            for (&id, &size) in tree.blobs() {
                #[cfg(test)]
                counts
                    .placement_entries
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                ensure!(
                    blobs
                        .insert(id, size)
                        .is_none_or(|previous| previous == size),
                    "inconsistent input blob length"
                );
            }
            trees.push(tree.shared_blobs());
        }
        let query = Arc::new(PackageCatalogQuery::new(
            blobs
                .iter()
                .map(|(&id, &size)| BlobRef { id, size })
                .collect(),
        ));
        Ok(Self {
            blobs: Arc::new(blobs),
            trees: trees.into(),
            query,
        })
    }
}

fn input_manifest_bytes(input: &InputManifest) -> Result<usize> {
    let manifest = input.manifest();
    let blobs = input.blobs();
    let serialized = usize::try_from(sccache_binary_codec::encoding().encoded_size(manifest)?)?;
    let bytes = serialized
        .saturating_add(size_of::<InputManifest>())
        .saturating_add(size_of::<TreeManifest>())
        .saturating_add(size_of::<BTreeMap<ContentId, u64>>())
        .saturating_add(6 * size_of::<usize>())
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
    Ok(bytes)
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

mod dependency;

struct PendingAction {
    dependency: Option<dependency::DependencyState>,
    recompute: Option<RecomputeConstraint>,
    request: ActionRequest,
    permit: OwnerCompilePermit,
    inputs: ResolvedInputs,
    prepared_placement: Option<Arc<PlacementInputs>>,
    inputs_staged: bool,
    demands: BTreeMap<ContentId, (TreeId, Arc<Backfill>)>,
    unavailable: BTreeSet<(TreeId, ContentId)>,
    origin: Arc<()>,
    result: Option<ResultManifest>,
    early: early::EarlyPublications,
}

impl PendingAction {
    async fn publish(self, publisher: Publisher, timeout: Duration) -> Result<Ready> {
        let Publisher::Worker { peer, .. } = publisher else {
            bail!("action publication requires an assigned worker");
        };
        let manifest = self.result.context("missing result declaration")?;
        let lease = if let Some(dependency) = self.dependency {
            let fingerprint = self
                .request
                .resolved_dependencies(dependency.evidence())?
                .action_fingerprint()?;
            self.permit
                .publish_discovery(
                    peer,
                    dependency
                        .discovery
                        .context("missing dependency discovery")?,
                    fingerprint,
                    manifest,
                    timeout,
                )
                .await?
        } else {
            self.permit.publish(peer, manifest).await?
        };
        Ok(Ready::Result(Arc::new(lease)))
    }
}

struct TreeDelivery {
    incremental: Option<RemoteTree>,
    action: Ticket,
    origin: crate::PeerId,
    input: Arc<InputManifest>,
    packages: BTreeMap<ContentId, RemoteTree>,
    package_offers: BTreeMap<ContentId, (u64, BTreeSet<crate::PeerId>)>,
}

fn validate_archive_selections(
    delivery: &TreeDelivery,
    selected: &[ArchiveSelection],
) -> Result<()> {
    let mut ids = BTreeSet::new();
    for selection in selected {
        ensure!(
            ids.insert(selection.blob.id)
                && delivery
                    .package_offers
                    .get(&selection.blob.id)
                    .is_some_and(|(size, owners)| *size == selection.blob.size
                        && owners.contains(&selection.owner)),
            "undeclared or duplicate package selection"
        );
    }
    ensure!(
        delivery
            .packages
            .keys()
            .chain(ids.iter())
            .copied()
            .collect::<BTreeSet<_>>()
            .len()
            <= MAX_PACKAGE_PINS,
        "too many retained package pins"
    );
    Ok(())
}

/// A missing input is shared by actions on the same receiving worker.
/// Cross-worker reuse is a direct peer transfer, not a scheduler content pin.
struct Backfill {
    blob: BlobRef,
    requester: crate::PeerId,
    state: Mutex<BackfillState>,
    changes: watch::Sender<()>,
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
    Dependency(Box<crate::wire::DependencyDemand>),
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
    TreeAbsent,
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
    Admitting(admission::AdmissionState),
    TreeOpening(Option<tokio::sync::oneshot::Sender<()>>),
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

#[derive(Clone, Copy)]
struct TreeReservation {
    action: Ticket,
    target: TreeDeliveryTarget,
}

#[derive(Default)]
struct DeliveryTickets {
    required: Option<Ticket>,
    advisory: Option<Ticket>,
}

impl DeliveryTickets {
    const fn slot(&mut self, target: TreeDeliveryTarget) -> &mut Option<Ticket> {
        match target {
            TreeDeliveryTarget::Required(_) => &mut self.required,
            TreeDeliveryTarget::Incremental => &mut self.advisory,
        }
    }

    fn take(&mut self) -> impl Iterator<Item = Ticket> + use<> {
        [self.required.take(), self.advisory.take()]
            .into_iter()
            .flatten()
    }
}

/// Exclusive optional discovery claim. Cancellation resets only this attempt;
/// retiring the reservation changes the phase and drops its cancellation sender.
struct TreeOpenClaim(SharedSession);

impl Drop for TreeOpenClaim {
    fn drop(&mut self) {
        if let Ok(mut state) = self.0.lock()
            && let Phase::TreeOpening(attempt) = &mut state.phase
        {
            attempt.take();
        }
    }
}

struct Session {
    tree_reservation: Option<TreeReservation>,
    deliveries: DeliveryTickets,
    /// A hit ticket is bound to the exact admitted action, never an arbitrary spec.
    hit_action: Option<ActionKey>,
    capacity: Option<OwnedSemaphorePermit>,
    admission_owner: Option<crate::PeerId>,
    claimed: bool,
    admission_wait: Option<crate::FlightObservation>,
    recompute_identity: Option<ContentId>,
    recompute_quote: Option<Box<StoredRecomputeQuote>>,
    replica_offered: bool,
    worker_lost: bool,
    allocating: Option<Arc<AllocationIntent>>,
    allocation: Option<DelegatedAllocation>,
    expires: Instant,
    publisher: Publisher,
    kind: Kind,
    phase: Phase,
    changes: watch::Sender<()>,
}

impl Session {
    fn negotiated_result(&self) -> Option<&ResultManifest> {
        // Only delegated worker actions have a negotiated result preview.
        self.allocation.as_ref()?;
        match &self.phase {
            Phase::Pending(action) if action.dependency.is_none() => action.result.as_ref(),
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

impl AllocationClaim {
    fn prepare_placement(
        &self,
        inputs: &ResolvedInputs,
        prepared: Option<Arc<PlacementInputs>>,
        #[cfg(test)] counts: &InputPreparationCounts,
    ) -> Result<Arc<PlacementInputs>> {
        if let Some(placement) = prepared {
            return Ok(placement);
        }
        let placement = Arc::new(PlacementInputs::prepare(
            inputs,
            #[cfg(test)]
            counts,
        )?);
        // Publish even when the HTTP caller has cancelled the blocking
        // preparation future. Our claim excludes another preparation.
        let mut state = NativeSessions::lock(&self.session)?;
        ensure!(
            state
                .allocating
                .as_ref()
                .is_some_and(|current| Arc::ptr_eq(current, &self.intent)),
            NativeLeaseRejected::Expired
        );
        let Phase::Pending(action) = &mut state.phase else {
            return Err(NativeLeaseRejected::Expired.into());
        };
        action.prepared_placement = Some(Arc::clone(&placement));
        drop(state);
        Ok(placement)
    }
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
            state.changes.send_replace(());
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
    recompute: Option<RecomputeConstraint>,
    claim: AllocationClaim,
    placement: Arc<PlacementInputs>,
    allocation_started: Instant,
    idle_timeout: Duration,
}

impl ScheduleReservation {
    /// A comparison-based reservation must stay on the selected worker and
    /// be re-priced at dispatch, without joining the ordinary compile queue.
    #[must_use = "dispatch must honor the comparison constraint"]
    pub const fn recompute_constraint(&self) -> Option<RecomputeConstraint> {
        self.recompute
    }

    /// Share the verified union, per-tree closures and package query across
    /// allocation attempts without transferring ownership out of the action.
    #[must_use = "placement must use the admitted input closure"]
    pub const fn placement_inputs(&self) -> &Arc<PlacementInputs> {
        &self.placement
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
        if let ScheduleReply::Assigned(allocation) = &reply {
            ensure!(
                self.recompute
                    .is_none_or(|constraint| allocation.peer == constraint.worker),
                "recompute allocation differs from quoted worker"
            );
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
            // Successful assignment ends the preparation's useful lifetime:
            // all later schedule calls replay the allocation without placement.
            if let Phase::Pending(action) = &mut state.phase {
                action.prepared_placement = None;
            }
        }
        state.allocating = None;
        state.expires = Instant::now() + self.idle_timeout;
        state.changes.send_replace(());
        drop(state);
        Ok(reply)
    }
}

/// Scheduler-owned capabilities that must not be revoked by maintenance.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct MaintenanceLeases {
    pub actions_and_admissions: usize,
    pub build_retention_groups: usize,
    pub tree_offers: usize,
}

impl MaintenanceLeases {
    #[must_use = "maintenance must preserve outstanding capabilities"]
    pub const fn is_empty(self) -> bool {
        self.actions_and_admissions == 0
            && self.build_retention_groups == 0
            && self.tree_offers == 0
    }
}

/// Owns short-lived compile, upload and download capabilities.
///
/// Filesystem and database operations happen outside the session map lock.
/// Independent uploads stream without holding their session lock.
pub struct NativeSessions {
    results: OwnerResults,
    tree_offers: RemoteTreeOffers,
    admission_counters: telemetry::AdmissionCounters,
    limits: SessionLimits,
    sessions: Mutex<HashMap<Ticket, SharedSession>>,
    admission_slots: Arc<Semaphore>,
    negotiation_bytes: Arc<std::sync::atomic::AtomicUsize>,
    session_slots: Arc<Semaphore>,
    required_delivery_slots: Arc<Semaphore>,
    advisory_delivery_slots: Arc<Semaphore>,
    retained: retention::RetentionGroups,
    backfills: Mutex<HashMap<(crate::PeerId, ContentId), Weak<Backfill>>>,
    manifests: Mutex<ManifestCatalog>,
    live_traces: live::LiveTraces,
    #[cfg(test)]
    preparation_counts: InputPreparationCounts,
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

/// The authorized upload has already been verified and staged. An immutable
/// replay can acknowledge the existing receipt without consuming its body.
#[derive(Debug)]
pub struct NativeUploadAlreadyStaged;

impl std::fmt::Display for NativeUploadAlreadyStaged {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("native content already staged")
    }
}

impl std::error::Error for NativeUploadAlreadyStaged {}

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

/// Whether the receiver consumes a caller-owned reader or a remote body.
#[derive(Clone, Copy)]
pub enum NativeInputSource {
    Local,
    Transport,
}

impl NativeInputRejected {
    /// Distinguish invalid source bytes from retryable interrupted ingestion.
    #[must_use = "use the classified error to select retry or rejection"]
    pub fn classify(error: anyhow::Error, source: NativeInputSource) -> anyhow::Error {
        use crate::BlobIntegrityError;
        if error.is::<crate::LocalUploadError>() || error.is::<crate::BlobDestinationError>() {
            return error;
        }
        let incomplete = |error: anyhow::Error| match source {
            NativeInputSource::Local => error.context(crate::LocalUploadError),
            NativeInputSource::Transport => error.context(NativeServiceBusy),
        };
        match error.downcast_ref::<BlobIntegrityError>() {
            Some(BlobIntegrityError::Digest) => error.context(Self),
            Some(BlobIntegrityError::Length { expected, actual }) if actual > expected => {
                error.context(Self)
            }
            Some(BlobIntegrityError::Length { expected, actual }) if actual < expected => {
                incomplete(error)
            }
            _ if error
                .downcast_ref::<std::io::Error>()
                .is_some_and(|error| error.kind() == std::io::ErrorKind::UnexpectedEof) =>
            {
                incomplete(error)
            }
            // Only a witnessed interrupted body or short verified length
            // justifies retry. Unknown receiver failures retain their cause.
            _ => error,
        }
    }
}

impl NativeSessions {
    /// Initialize a scheduler-owned native service.
    ///
    /// # Errors
    /// Returns an error for invalid limits.
    pub fn new(
        results: OwnerResults,
        transport: Arc<dyn TreeIngressTransport>,
        limits: SessionLimits,
    ) -> Result<Self> {
        limits.validate()?;
        let tree_offers = RemoteTreeOffers::new(
            results.owners().clone(),
            results.catalog(),
            transport,
            limits.idle_timeout,
            limits.max_sessions,
            limits.max_manifest_cache_bytes,
        )?;
        Ok(Self {
            results,
            tree_offers,
            admission_counters: telemetry::AdmissionCounters::default(),
            limits,
            sessions: Mutex::new(HashMap::new()),
            admission_slots: Arc::new(Semaphore::new(limits.max_sessions)),
            negotiation_bytes: Arc::default(),
            session_slots: Arc::new(Semaphore::new(limits.max_sessions)),
            required_delivery_slots: Arc::new(Semaphore::new(limits.max_sessions)),
            advisory_delivery_slots: Arc::new(Semaphore::new(limits.max_sessions)),
            retained: retention::RetentionGroups::default(),
            backfills: Mutex::new(HashMap::new()),
            manifests: Mutex::new(ManifestCatalog::default()),
            live_traces: live::LiveTraces::default(),
            #[cfg(test)]
            preparation_counts: InputPreparationCounts::default(),
        })
    }

    /// Count all registered capabilities, including idle build retention and
    /// unpublished admission tickets. Expired entries remain counted until
    /// the reaper releases them. The caller must fence concurrent admission
    /// before interpreting zero as a maintenance barrier.
    /// # Errors
    /// An ownership registry is unavailable.
    pub fn maintenance_leases(&self) -> Result<MaintenanceLeases> {
        let actions_and_admissions = self.sessions()?.len();
        let build_retention_groups = self.retained.count()?;
        let tree_offers = self.tree_offers.count()?;
        Ok(MaintenanceLeases {
            actions_and_admissions,
            build_retention_groups,
            tree_offers,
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

    /// Scheduler-authoritative metadata counters, independent of input storage.
    #[must_use = "result ownership is required for cache admission"]
    pub const fn results(&self) -> &OwnerResults {
        &self.results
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

    /// Check the authenticated node that admitted an action, independently of
    /// the delegated executor. Tickets are not bearer authority.
    ///
    /// # Errors
    /// Returns an error when the ticket is missing or belongs to another node.
    pub fn check_action_origin(&self, ticket: Ticket, owner: crate::PeerId) -> Result<()> {
        let session = self.get(ticket)?;
        let state = Self::lock(&session)?;
        ensure!(
            state.kind == Kind::Action && state.admission_owner == Some(owner),
            NativeLeaseRejected::Unauthorized
        );
        drop(state);
        Ok(())
    }

    fn register(
        &self,
        kind: Kind,
        publisher: Publisher,
        phase: Phase,
        hit_action: Option<ActionKey>,
        admission_owner: Option<crate::PeerId>,
    ) -> Result<Ticket> {
        self.register_session(kind, publisher, phase, hit_action, admission_owner, None)
    }

    fn register_session(
        &self,
        kind: Kind,
        publisher: Publisher,
        phase: Phase,
        hit_action: Option<ActionKey>,
        admission_owner: Option<crate::PeerId>,
        tree_reservation: Option<TreeReservation>,
    ) -> Result<Ticket> {
        let slots = match tree_reservation.map(|reservation| reservation.target) {
            Some(TreeDeliveryTarget::Required(_)) => &self.required_delivery_slots,
            Some(TreeDeliveryTarget::Incremental) => &self.advisory_delivery_slots,
            None if admission_owner.is_some() => &self.admission_slots,
            None => &self.session_slots,
        };
        let capacity = Arc::clone(slots)
            .try_acquire_owned()
            .map_err(|_| NativeServiceBusy)?;
        let mut sessions = self.sessions()?;
        let ticket = loop {
            let candidate = Ticket(rand::random());
            if !sessions.contains_key(&candidate) {
                break candidate;
            }
        };
        sessions.insert(
            ticket,
            Arc::new(Mutex::new(Session {
                tree_reservation,
                deliveries: DeliveryTickets::default(),
                hit_action,
                capacity: Some(capacity),
                admission_owner,
                claimed: false,
                admission_wait: None,
                recompute_identity: None,
                recompute_quote: None,
                replica_offered: false,
                worker_lost: false,
                allocating: None,
                allocation: None,
                expires: if admission_owner.is_some() {
                    Instant::now()
                        + self
                            .limits
                            .idle_timeout
                            .min(sccache_timing::timeouts().scheduler_admission_idle())
                } else {
                    self.deadline()
                },
                publisher,
                kind,
                phase,
                changes: watch::channel(()).0,
            })),
        );
        drop(sessions);
        Ok(ticket)
    }

    fn touch(&self, session: &mut Session) -> Result<()> {
        if session.allocating.is_none() && session.expires <= Instant::now() {
            return Err(NativeLeaseRejected::Expired.into());
        }
        if let Phase::Ready(Ready::Result(lease)) = &session.phase
            && !lease.valid()
        {
            return Err(NativeLeaseRejected::Expired.into());
        }
        if !matches!(&session.phase, Phase::Admitting(admission) if admission.negotiating()) {
            session.expires = self.deadline();
        }
        session.claimed = true;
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

    fn authorize_worker(&self, session: &mut Session, publisher: Publisher) -> Result<()> {
        ensure!(
            matches!(publisher, Publisher::Worker { .. }),
            NativeLeaseRejected::Unauthorized
        );
        self.authorize(session, publisher)
    }

    fn pending_worker<'a>(
        &self,
        session: &'a mut Session,
        publisher: Publisher,
    ) -> Result<&'a mut PendingAction> {
        self.authorize_worker(session, publisher)?;
        match &mut session.phase {
            Phase::Pending(action) => Ok(action),
            _ => bail!("native worker action no longer pending"),
        }
    }

    fn tree_reader<'a>(
        &self,
        session: &'a mut Session,
        reader: Publisher,
    ) -> Result<&'a mut TreeDelivery> {
        self.authorize_reader(session, reader)?;
        match &mut session.phase {
            Phase::Ready(Ready::Tree(delivery)) => Ok(delivery),
            _ => bail!("native tree delivery no longer active"),
        }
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
        let mut expired_quotes = Vec::new();
        let (count, expired) = {
            let mut map = self.sessions()?;
            let before = map.len();
            let mut expired = Vec::new();
            // Never wait on another session's I/O while holding the global map.
            map.retain(|_, shared| match shared.try_lock() {
                Ok(mut state) => {
                    if state
                        .recompute_quote
                        .as_ref()
                        .is_some_and(|quote| quote.expires <= now || state.expires <= now)
                    {
                        expired_quotes.extend(state.recompute_quote.take());
                    }
                    if state.expires <= now
                        && state.allocating.is_none()
                        && !matches!(state.phase, Phase::Publishing(_))
                        && !(matches!(&state.phase, Phase::Admitting(admission) if admission.active())
                            && state.admission_wait.is_some())
                    {
                        expired.push((
                            state.capacity.take(),
                            std::mem::replace(&mut state.phase, Phase::Failed),
                            state.deliveries.take().collect::<Vec<_>>(),
                        ));
                        state.changes.send_replace(());
                        false
                    } else {
                        true
                    }
                }
                Err(std::sync::TryLockError::WouldBlock) => true,
                Err(std::sync::TryLockError::Poisoned(error)) => {
                    let mut state = error.into_inner();
                    expired_quotes.extend(state.recompute_quote.take());
                    expired.push((
                        state.capacity.take(),
                        std::mem::replace(&mut state.phase, Phase::Failed),
                        state.deliveries.take().collect::<Vec<_>>(),
                    ));
                    state.changes.send_replace(());
                    false
                }
            });
            (before - map.len(), expired)
        };
        // Release permits even if an expired upload still owns a session Arc.
        let mut retired = 0;
        for (capacity, phase, children) in expired {
            drop(phase);
            retired += self.retire_tree_children(children)?;
            drop(capacity);
        }
        drop(expired_quotes);
        self.reap_backfills(now)?;
        Ok(count + retired + self.retained.reap(now)? + self.tree_offers.reap()?)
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
                flight.changes.send_replace(());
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
                    .is_none_or(|manifest| manifest == input.manifest()),
                "input manifest differs from validated declaration"
            );
            return Ok(Some(input));
        }
        let input = if let Some(manifest) = declared {
            let input = InputManifest::new(manifest)?;
            ensure!(input.id() == id, "input manifest identity mismatch");
            input
        } else if let Some(input) = self.tree_offers.manifest(id)? {
            input
        } else {
            return Ok(None);
        };
        Ok(Some(self.remember_input_manifest(input)?))
    }

    fn remember_input_manifest(&self, input: Arc<InputManifest>) -> Result<Arc<InputManifest>> {
        let id = input.id();
        let manifest = input.manifest();
        let existing = self
            .manifests
            .lock()
            .map_err(|_| anyhow!("native manifest catalog poisoned"))?
            .get(id);
        if let Some(existing) = existing {
            ensure!(
                Arc::ptr_eq(&existing, &input) || existing.manifest() == manifest,
                "input manifest differs from validated declaration"
            );
            return Ok(existing);
        }
        let blobs = input.blobs();
        self.limits.check_blobs(Kind::Tree, blobs)?;
        let bytes = input_manifest_bytes(&input)?;
        let mut catalog = self
            .manifests
            .lock()
            .map_err(|_| anyhow!("native manifest catalog poisoned"))?;
        // Simultaneous admissions may decode the same immutable tree.
        // Share the first live entry instead of replacing its Arc.
        if let Some(existing) = catalog.get(id) {
            ensure!(
                Arc::ptr_eq(&existing, &input) || existing.manifest() == input.manifest(),
                "input manifest differs from validated declaration"
            );
            return Ok(existing);
        }
        catalog.remember(
            id,
            Arc::clone(&input),
            bytes,
            self.limits.max_manifest_cache_bytes,
        );
        drop(catalog);
        Ok(input)
    }

    fn resolve_action_inputs(
        &self,
        request: &ActionRequest,
        declared: BTreeMap<TreeId, TreeManifest>,
    ) -> Result<InputResolution> {
        self.resolve_action_inputs_with(request, declared, None, |_| Ok(()))
    }

    fn resolve_action_inputs_with(
        &self,
        request: &ActionRequest,
        declared: BTreeMap<TreeId, TreeManifest>,
        pinned: Option<&ResolvedInputs>,
        validate_root: impl FnOnce(&TreeManifest) -> Result<()>,
    ) -> Result<InputResolution> {
        let mut inputs = pinned
            .into_iter()
            .flat_map(|inputs| inputs.iter())
            .filter(|(id, _)| request.input_trees.contains(id))
            .map(|(&id, input)| (id, Arc::clone(input)))
            .collect();
        let missing = self.collect_action_inputs(request, declared, &mut inputs, |_| {})?;
        if !missing.is_empty() {
            return Ok(Err(missing));
        }
        Ok(Ok(self.validate_action_inputs(
            request,
            inputs,
            pinned.is_some(),
            validate_root,
        )?))
    }

    fn collect_action_inputs(
        &self,
        request: &ActionRequest,
        mut declared: BTreeMap<TreeId, TreeManifest>,
        inputs: &mut BTreeMap<TreeId, Arc<InputManifest>>,
        mut accepted: impl FnMut(TreeId),
    ) -> Result<BTreeSet<TreeId>> {
        ensure!(
            declared.keys().all(|id| request.input_trees.contains(id)),
            "undeclared input manifest"
        );
        let mut missing = BTreeSet::new();
        for &id in &request.input_trees {
            if let Some(input) = inputs.get(&id) {
                // A transport replay may repeat an already accepted immutable
                // declaration. It cannot change or replace the verified tree.
                ensure!(
                    declared
                        .remove(&id)
                        .is_none_or(|manifest| &manifest == input.manifest()),
                    "input manifest differs from validated declaration"
                );
            } else if let Some(input) = self.input_manifest(id, declared.remove(&id))? {
                inputs.insert(id, input);
                accepted(id);
            } else {
                missing.insert(id);
            }
        }
        Ok(missing)
    }

    fn validate_action_inputs(
        &self,
        request: &ActionRequest,
        inputs: BTreeMap<TreeId, Arc<InputManifest>>,
        continuation: bool,
        validate_root: impl FnOnce(&TreeManifest) -> Result<()>,
    ) -> Result<ResolvedInputs> {
        let packages = inputs
            .iter()
            .map(|(&id, input)| (id, input.manifest()))
            .collect();
        if continuation {
            log::debug!(target: "native_runtime_observation", "scheduler continuation root composition");
        }
        #[cfg(test)]
        self.preparation_counts
            .root_compositions
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let composed = request.root.recipe.compose_verified(&packages)?;
        #[cfg(test)]
        self.preparation_counts
            .root_identities
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        if continuation {
            log::debug!(target: "native_runtime_observation", "scheduler continuation root identity and blob closure");
        }
        let (root_id, blobs) = composed.identity_and_blobs()?;
        request.root.verify(root_id)?;
        self.limits.check_blobs(Kind::Tree, &blobs)?;
        validate_root(&composed)?;
        Ok(Arc::new(inputs))
    }

    /// Prepare a read-only comparison against a live hit. Exact missing
    /// output references must be a subset of the selected result closure.
    /// Input declarations are resolved with the same limits and root checks
    /// as ordinary admission, but no compile flight or worker is reserved.
    ///
    /// # Errors
    /// Expired/mismatched hit, invalid manifest or metadata failure.
    pub async fn prepare_recompute_quote(
        self: &Arc<Self>,
        ticket: Ticket,
        requester: crate::PeerId,
        request: ActionRequest,
        selection: DeliverySelection,
        missing: BTreeMap<ContentId, u64>,
        declared: BTreeMap<TreeId, TreeManifest>,
    ) -> Result<RecomputePreparation> {
        let key = request.action_fingerprint()?.key()?;
        let lease = {
            let session = self.get(ticket)?;
            let mut state = Self::lock(&session)?;
            ensure!(
                state.admission_owner == Some(requester),
                NativeLeaseRejected::Unauthorized
            );
            self.authorize_reader(&mut state, Publisher::Client)?;
            ensure!(
                state.hit_action == Some(key),
                "recomputation does not match the admitted hit action"
            );
            let Phase::Ready(Ready::Result(lease)) = &state.phase else {
                bail!("recomputation requires a live hit");
            };
            let lease = Arc::clone(lease);
            drop(state);
            lease
        };
        ensure!(
            selection
                .outputs
                .iter()
                .all(|name| request.required_outputs.contains_key(name)
                    || request.optional_outputs.contains_key(name)),
            "undeclared selected output"
        );
        let selected_blobs = lease.manifest().selected_blobs(&selection.outputs)?;
        ensure!(
            missing
                .iter()
                .all(|(id, size)| selected_blobs.get(id) == Some(size)),
            "recomputation missing closure exceeds selected result"
        );
        if missing.is_empty() {
            return Ok(RecomputePreparation::Unavailable);
        }
        let Some(witness) = self.results.recompute_witness(key, &lease).await? else {
            return Ok(RecomputePreparation::Unavailable);
        };
        let selected_bytes = selected_blobs.values().copied().sum::<u64>();
        let result_bytes = lease.blobs().values().copied().sum::<u64>();
        // Lease closures were already checked against max_result_bytes.
        let remote_fraction = if result_bytes == 0 {
            0
        } else {
            u64::try_from(u128::from(selected_bytes) * 1_000_000 / u128::from(result_bytes))?
        };
        let sessions = Arc::clone(self);
        tokio::task::spawn_blocking(move || {
            let inputs = match sessions.resolve_action_inputs(&request, declared)? {
                Ok(inputs) => inputs,
                Err(trees) => return Ok(RecomputePreparation::MissingInputs { trees }),
            };
            let placement = Arc::new(PlacementInputs::prepare(
                &inputs,
                #[cfg(test)]
                &sessions.preparation_counts,
            )?);
            Ok(RecomputePreparation::Ready(Box::new(PreparedRecompute {
                witness,
                placement,
                remote_fraction,
                inputs,
                request,
                selection,
                ticket,
                requester,
            })))
        })
        .await?
    }

    /// Install at most one short-lived comparison on its authenticated hit.
    /// No compile permit is held by a quote. A newer quote supersedes it.
    ///
    /// # Errors
    /// The original hit disappeared, its owner changed, or the prediction
    /// does not describe the verified comparison.
    pub fn retain_recompute_quote(
        &self,
        prepared: Box<PreparedRecompute>,
        quote: RecomputeQuote,
    ) -> Result<Ticket> {
        ensure!(
            quote.witness == prepared.witness && quote.worker != quote.witness.producer(),
            "prediction differs from verified comparison"
        );
        let session = self.get(prepared.ticket)?;
        let mut state = Self::lock(&session)?;
        ensure!(
            state.admission_owner == Some(prepared.requester),
            NativeLeaseRejected::Unauthorized
        );
        self.authorize_reader(&mut state, Publisher::Client)?;
        ensure!(
            matches!(state.phase, Phase::Ready(Ready::Result(_)))
                && state.hit_action == Some(prepared.witness.action),
            NativeLeaseRejected::Expired
        );
        let token = Ticket(rand::random());
        let expires = Instant::now()
            + self
                .limits
                .idle_timeout
                .min(sccache_timing::timeouts().scheduler_placement_freshness());
        let previous = state
            .recompute_quote
            .replace(Box::new(StoredRecomputeQuote {
                token,
                quote,
                expires,
                prepared,
            }));
        drop(state);
        drop(previous);
        Ok(token)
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
        let declaration = request.declaration_digest()?;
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
        let Phase::Pending(pending) = &mut state.phase else {
            bail!("native ticket is no longer pending");
        };
        let action = &mut **pending;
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
        let recompute = action.recompute;
        ensure!(
            recompute.is_none_or(|constraint| constraint.requester == requester
                && constraint.profile == selection.profile),
            "recompute allocation differs from comparison"
        );
        let inputs = Arc::clone(&action.inputs);
        let prepared = action.prepared_placement.clone();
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
        let placement = claim.prepare_placement(
            &inputs,
            prepared,
            #[cfg(test)]
            &self.preparation_counts,
        )?;
        Ok(SchedulePreparation::Dispatch(ScheduleReservation {
            recompute,
            claim,
            placement,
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
        let session = self.get(ticket)?;
        let mut state = Self::lock(&session)?;
        let action = self.pending_worker(&mut state, publisher)?;
        ensure!(
            &action.request == request,
            "execution declaration differs from admission"
        );
        drop(state);
        Ok(())
    }

    /// Wait for the scheduler's exact assignment transaction to finish.
    /// A rejected or superseded delegation never authorizes compilation.
    /// # Errors
    /// The ticket, publisher or immutable declaration is invalid.
    pub async fn wait_execution(
        &self,
        watch: crate::wire::DelegationWatch,
        peer: crate::PeerId,
    ) -> Result<()> {
        let publisher = Publisher::Worker {
            peer,
            job: watch.job,
        };
        loop {
            let mut changes = {
                let session = self.get(watch.ticket)?;
                let mut state = Self::lock(&session)?;
                let Phase::Pending(pending) = &state.phase else {
                    bail!("native action no longer pending");
                };
                if let Some(intent) = &state.allocating {
                    ensure!(
                        intent.declaration == watch.declaration,
                        "execution declaration differs from admission"
                    );
                    let changes = state.changes.subscribe();
                    drop(state);
                    changes
                } else {
                    let declaration = pending.request.declaration_digest()?;
                    ensure!(
                        declaration == watch.declaration,
                        "execution declaration differs from admission"
                    );
                    self.authorize(&mut state, publisher)?;
                    return Ok(());
                }
            };
            changes
                .changed()
                .await
                .map_err(|_| NativeLeaseRejected::Expired)?;
        }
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
        let valid_for = if matches!(&state.phase, Phase::Admitting(admission) if admission.negotiating())
        {
            state.expires.saturating_duration_since(Instant::now())
        } else {
            self.limits.idle_timeout
        };
        drop(state);
        Ok(crate::wire::LeaseRenewal { valid_for })
    }

    // The closure must come from this exact validated manifest, either at
    // untrusted worker ingestion or from a verified immutable owner lease.
    fn validate_result_limits(
        &self,
        manifest: &ResultManifest,
        blobs: &BTreeMap<ContentId, u64>,
    ) -> Result<u64> {
        self.limits.check_blobs(Kind::Action, blobs)?;
        let logical_bytes = manifest.logical_bytes()?;
        ensure!(
            logical_bytes <= self.limits.max_result_bytes,
            "native result logical byte limit exceeded"
        );
        Ok(logical_bytes)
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
        self.validate_result_limits(&manifest, &manifest.blobs()?)?;
        let session = self.get(ticket)?;
        let mut state = Self::lock(&session)?;
        self.authorize(&mut state, publisher)?;
        match &mut state.phase {
            Phase::Pending(pending) => {
                let action = &mut **pending;
                action.request.validate_output_contract(&manifest)?;
                if let Some(dependency) = &action.dependency {
                    ensure!(
                        dependency.discovery.is_some() && action.inputs_staged,
                        "dependency continuation has not completed"
                    );
                }
                action.early.validate_result(&manifest)?;
                if let Some(previous) = &action.result {
                    ensure!(
                        previous == &manifest,
                        "result manifest changed after negotiation"
                    );
                } else {
                    action.result = Some(manifest);
                    action.early.changed();
                    state.changes.send_replace(());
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
        let children = state.deliveries.take().collect::<Vec<_>>();
        drop(state);
        self.retire_tree_children(children)?;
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
        let verified = InputManifest::new(manifest)?;
        self.limits.check_blobs(Kind::Tree, verified.blobs())?;
        self.tree_offers.offer(sender, verified).await
    }

    /// # Errors
    /// Expired or unauthorized ticket, incomplete or failed worker publication.
    pub async fn commit_remote_tree(
        &self,
        ticket: Ticket,
        sender: crate::PeerId,
    ) -> Result<TreeId> {
        let manifest = self.tree_offers.commit(ticket, sender).await?;
        Ok(self.remember_input_manifest(manifest)?.id())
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

    fn validate_tree_target<'a>(
        &self,
        state: &'a mut Session,
        reader: Publisher,
        target: TreeDeliveryTarget,
    ) -> Result<&'a mut PendingAction> {
        let pending = self.pending_worker(state, reader)?;
        ensure!(pending.result.is_none(), NativeLeaseRejected::Unauthorized);
        match target {
            TreeDeliveryTarget::Required(id) => ensure!(
                !pending.inputs_staged && pending.request.input_trees.contains(&id),
                NativeLeaseRejected::Unauthorized
            ),
            TreeDeliveryTarget::Incremental => {
                ensure!(pending.inputs_staged, NativeLeaseRejected::Unauthorized);
            }
        }
        Ok(pending)
    }

    /// Reserve a child before sending its ticket to the worker. Holding the
    /// parent lock across registration makes cancellation and stage transitions
    /// a fence, rather than a second best-effort lookup.
    ///
    /// # Errors
    /// Invalid assignment, undeclared tree or exhausted delivery capacity.
    pub fn reserve_tree_delivery(
        &self,
        action: Ticket,
        reader: Publisher,
        target: TreeDeliveryTarget,
    ) -> Result<Ticket> {
        self.reap()?;
        let parent = self.get(action)?;
        let mut state = Self::lock(&parent)?;
        let pending = self.validate_tree_target(&mut state, reader, target)?;
        let phase = match target {
            TreeDeliveryTarget::Required(id) => {
                let input = Arc::clone(
                    pending
                        .inputs
                        .get(&id)
                        .context("missing admitted input manifest")?,
                );
                let origin = state
                    .allocation
                    .as_ref()
                    .context("missing delegated action allocation")?
                    .requester;
                Phase::Ready(Ready::Tree(Box::new(TreeDelivery {
                    incremental: None,
                    action,
                    origin,
                    input,
                    packages: BTreeMap::new(),
                    package_offers: BTreeMap::new(),
                })))
            }
            TreeDeliveryTarget::Incremental => Phase::TreeOpening(None),
        };
        // Required transfers are serial: a new reservation supersedes the
        // previous one, even if its asynchronous close was lost. Concurrent
        // advisory discovery is refused rather than replacing an active seed.
        let slot = state.deliveries.slot(target);
        if matches!(target, TreeDeliveryTarget::Incremental) {
            if let Some(previous) = *slot {
                ensure!(!self.sessions()?.contains_key(&previous), NativeServiceBusy);
            }
        } else {
            self.retire_tree_children(slot.take())?;
        }
        let ticket = self.register_session(
            Kind::Tree,
            reader,
            phase,
            None,
            None,
            Some(TreeReservation { action, target }),
        )?;
        *slot = Some(ticket);
        drop(state);
        Ok(ticket)
    }

    fn tree_reservation(
        &self,
        ticket: Ticket,
        reader: Publisher,
    ) -> Result<(SharedSession, SharedSession, TreeReservation)> {
        let child = self.get(ticket)?;
        let reservation = {
            let state = Self::lock(&child)?;
            ensure!(state.publisher == reader, NativeLeaseRejected::Unauthorized);
            state
                .tree_reservation
                .ok_or(NativeLeaseRejected::Unauthorized)?
        };
        let parent = self.get(reservation.action)?;
        Ok((parent, child, reservation))
    }

    fn check_tree_parent<'a>(
        &self,
        state: &'a mut Session,
        ticket: Ticket,
        reader: Publisher,
        reservation: TreeReservation,
    ) -> Result<&'a mut PendingAction> {
        ensure!(
            *state.deliveries.slot(reservation.target) == Some(ticket),
            NativeLeaseRejected::Expired
        );
        self.validate_tree_target(state, reader, reservation.target)
    }

    /// Replay the manifest on a caller-known required delivery ticket.
    ///
    /// # Errors
    /// Invalid or expired reservation or assignment.
    pub fn open_tree(&self, ticket: Ticket, reader: Publisher) -> Result<TreeRead> {
        let (parent, child, reservation) = self.tree_reservation(ticket, reader)?;
        ensure!(
            matches!(reservation.target, TreeDeliveryTarget::Required(_)),
            NativeLeaseRejected::Unauthorized
        );
        let mut parent_state = Self::lock(&parent)?;
        self.check_tree_parent(&mut parent_state, ticket, reader, reservation)?;
        let mut state = Self::lock(&child)?;
        let delivery = self.tree_reader(&mut state, reader)?;
        let manifest = delivery.input.shared_manifest();
        drop(state);
        drop(parent_state);
        Ok(TreeRead { ticket, manifest })
    }

    /// Cancel an abandoned reliable reservation reply, but never a ticket the
    /// worker has already started using.
    /// # Errors
    /// Invalid owner or unavailable registry.
    pub fn abandon_tree_delivery(&self, ticket: Ticket, reader: Publisher) -> Result<()> {
        self.release_tree_delivery(ticket, reader, true)
    }

    /// Close a caller-known child even if it is still discovering a seed.
    /// Already retired children are an idempotent success.
    /// # Errors
    /// Invalid owner or unavailable registry.
    pub fn close_tree_delivery(&self, ticket: Ticket, reader: Publisher) -> Result<()> {
        self.release_tree_delivery(ticket, reader, false)
    }

    fn release_tree_delivery(
        &self,
        ticket: Ticket,
        reader: Publisher,
        unclaimed: bool,
    ) -> Result<()> {
        match self.close_checked(ticket, |state| {
            ensure!(
                state.tree_reservation.is_some() && state.publisher == reader,
                NativeLeaseRejected::Unauthorized
            );
            Ok(!unclaimed || !state.claimed)
        }) {
            Ok(_) => Ok(()),
            Err(error)
                if error.downcast_ref::<NativeLeaseRejected>()
                    == Some(&NativeLeaseRejected::Expired) =>
            {
                Ok(())
            }
            Err(error) => Err(error),
        }
    }

    fn retire_tree_children(&self, children: impl IntoIterator<Item = Ticket>) -> Result<usize> {
        let mut retired = 0;
        for ticket in children {
            match self.close_checked(ticket, |state| Ok(state.tree_reservation.is_some())) {
                Ok(closed) => retired += usize::from(closed),
                Err(error)
                    if error.downcast_ref::<NativeLeaseRejected>()
                        == Some(&NativeLeaseRejected::Expired) => {}
                Err(error) => return Err(error),
            }
        }
        Ok(retired)
    }

    /// Observe peer head incarnations before a delegated compilation starts.
    /// # Errors
    /// Invalid assignment.
    pub async fn incremental_predecessors(
        &self,
        ticket: Ticket,
        reader: Publisher,
    ) -> Result<Vec<crate::IncrementalPredecessor>> {
        let Publisher::Worker { peer, .. } = reader else {
            bail!("incremental observation requires a worker");
        };
        let action = self.get(ticket)?;
        let identity = {
            let mut state = Self::lock(&action)?;
            let pending = self.pending_worker(&mut state, reader)?;
            let identity = pending.request.incremental;
            drop(state);
            identity
        };
        let Some(identity) = identity else {
            return Ok(Vec::new());
        };
        Ok(self
            .tree_offers
            .incremental_predecessors(peer, identity.family, self.limits.peer_discovery_timeout)
            .await)
    }

    /// Forward a causal notice from an authenticated producer. This does
    /// not require the exact result ticket to outlive its client delivery.
    /// # Errors
    /// Invalid notice or successor verification failure.
    pub async fn supersede_incremental(
        &self,
        producer: Publisher,
        notice: crate::IncrementalSupersession,
    ) -> Result<usize> {
        let Publisher::Worker { peer, .. } = producer else {
            bail!("incremental supersession requires a worker");
        };
        self.tree_offers
            .supersede_incremental(
                peer,
                notice,
                self.limits.idle_timeout.min(Duration::from_secs(2)),
            )
            .await
    }

    /// Reconcile unacknowledged advisory invalidations on a worker heartbeat.
    /// # Errors
    /// Durable journal lookup or acknowledgement failed.
    pub async fn reconcile_incremental(
        &self,
        worker: crate::PeerId,
        announced_pending: bool,
    ) -> Result<()> {
        self.tree_offers
            .reconcile_incremental(
                worker,
                announced_pending,
                self.limits.idle_timeout.min(Duration::from_secs(2)),
            )
            .await
    }

    /// Discover or replay the selected optional seed on its reserved ticket.
    /// A negative result is also replayed. A cancelled discovery cannot publish
    /// after either the parent or the reservation has been retired.
    /// # Errors
    /// Invalid assignment or manifest limits.
    pub async fn open_incremental(
        &self,
        ticket: Ticket,
        reader: Publisher,
    ) -> Result<Option<TreeRead>> {
        let Publisher::Worker { peer, .. } = reader else {
            bail!("incremental delivery requires a worker");
        };
        let (parent, child, reservation) = self.tree_reservation(ticket, reader)?;
        ensure!(
            reservation.target == TreeDeliveryTarget::Incremental,
            NativeLeaseRejected::Unauthorized
        );
        let (identity, cancelled, claim) = {
            let mut parent_state = Self::lock(&parent)?;
            let identity = self
                .check_tree_parent(&mut parent_state, ticket, reader, reservation)?
                .request
                .incremental;
            let mut state = Self::lock(&child)?;
            self.authorize_reader(&mut state, reader)?;
            let result = match &mut state.phase {
                Phase::Ready(Ready::Tree(delivery)) => {
                    ensure!(
                        delivery.incremental.as_ref().is_some_and(RemoteTree::valid),
                        NativeLeaseRejected::Expired
                    );
                    return Ok(Some(TreeRead {
                        ticket,
                        manifest: delivery.input.shared_manifest(),
                    }));
                }
                Phase::Ready(Ready::TreeAbsent) => return Ok(None),
                Phase::TreeOpening(attempt) => {
                    ensure!(attempt.is_none(), NativeServiceBusy);
                    let (sender, cancelled) = tokio::sync::oneshot::channel();
                    *attempt = Some(sender);
                    (identity, cancelled, TreeOpenClaim(Arc::clone(&child)))
                }
                _ => return Err(NativeLeaseRejected::Expired.into()),
            };
            drop(state);
            drop(parent_state);
            result
        };
        let seed = if let Some(identity) = identity {
            tokio::select! {
                biased;
                _ = cancelled => return Err(NativeLeaseRejected::Expired.into()),
                seed = self.tree_offers.incremental_seed(
                    peer, identity, self.limits.idle_timeout.min(Duration::from_secs(2)),
                ) => seed,
            }
        } else {
            None
        };
        let delivery = seed
            .map(|seed| -> Result<_> {
                let input = self.remember_input_manifest(seed.verified_manifest())?;
                Ok(TreeDelivery {
                    origin: seed.worker(),
                    incremental: Some(seed),
                    action: reservation.action,
                    input,
                    packages: BTreeMap::new(),
                    package_offers: BTreeMap::new(),
                })
            })
            .transpose()?;
        let mut parent_state = Self::lock(&parent)?;
        self.check_tree_parent(&mut parent_state, ticket, reader, reservation)?;
        let mut state = Self::lock(&child)?;
        self.authorize_reader(&mut state, reader)?;
        ensure!(
            matches!(state.phase, Phase::TreeOpening(Some(_))),
            NativeLeaseRejected::Expired
        );
        let reply = delivery.as_ref().map(|delivery| TreeRead {
            ticket,
            manifest: delivery.input.shared_manifest(),
        });
        state.phase = Phase::Ready(delivery.map_or(Ready::TreeAbsent, |delivery| {
            Ready::Tree(Box::new(delivery))
        }));
        drop(state);
        drop(parent_state);
        drop(claim);
        Ok(reply)
    }

    async fn collect_package_catalog(
        &self,
        requester: Option<crate::PeerId>,
        declared: &BTreeMap<ContentId, u64>,
        query: Arc<PackageCatalogQuery>,
        budget: Duration,
    ) -> (PackageCatalog, BTreeMap<ContentId, BTreeSet<crate::PeerId>>) {
        let mut catalog = PackageCatalog::default();
        let mut owners: BTreeMap<ContentId, BTreeSet<crate::PeerId>> = BTreeMap::new();
        let mut associations = 0_usize;
        for (worker, incoming) in self
            .tree_offers
            .package_catalogs(requester, query, budget)
            .await
        {
            let archives: Vec<_> = incoming.archives().collect();
            // An invalid advisory report must not partially mutate the
            // combined catalog or grant authority to transfer an archive.
            if let Err(error) = catalog.merge(incoming, declared) {
                log::warn!("invalid worker package catalog: {error:#}");
                continue;
            }
            for archive in archives {
                if owners.entry(archive.blob.id).or_default().insert(worker) {
                    associations += 1;
                    if associations > MAX_PACKAGE_OWNER_ASSOCIATIONS {
                        return (PackageCatalog::default(), BTreeMap::new());
                    }
                }
            }
        }
        (catalog, owners)
    }

    /// Advisory package coverage from worker indexes. No body I/O or
    /// storage ownership on the scheduler.
    pub async fn placement_package_catalog(&self, placement: &PlacementInputs) -> PackageCatalog {
        let (mut catalog, _) = self
            .collect_package_catalog(
                None,
                &placement.blobs,
                Arc::clone(&placement.query),
                sccache_timing::timeouts().scheduler_package_placement(),
            )
            .await;
        catalog.restrict_to_trees(placement.trees.iter().map(AsRef::as_ref));
        catalog
    }

    /// Discover verified package coverage without selecting or pinning a source.
    /// # Errors
    /// Unauthorized or invalid delivery request.
    pub async fn discover_packages(
        &self,
        ticket: Ticket,
        reader: Publisher,
        missing: &[BlobRef],
    ) -> Result<PackageDiscovery> {
        let Publisher::Worker { peer, .. } = reader else {
            bail!("package delivery requires a worker")
        };
        let session = self.get(ticket)?;
        {
            let mut state = Self::lock(&session)?;
            let delivery = self.tree_reader(&mut state, reader)?;
            crate::validate_blob_subset(delivery.input.blobs(), missing)
                .context("invalid package request content")?;
            drop(state);
        }
        let declared = missing.iter().map(|blob| (blob.id, blob.size)).collect();
        let (catalog, mut owners) = self
            .collect_package_catalog(
                Some(peer),
                &declared,
                Arc::new(PackageCatalogQuery::new(missing.to_vec())),
                sccache_timing::timeouts().scheduler_package_discovery(),
            )
            .await;
        let mut routes = self.tree_offers.workers()?;
        for candidates in owners.values_mut() {
            candidates.retain(|owner| routes.contains_key(owner));
        }
        owners.retain(|_, candidates| !candidates.is_empty());
        let offered_peers: BTreeSet<_> = owners.values().flatten().copied().collect();
        routes.retain(|owner, _| offered_peers.contains(owner));
        let offers = catalog
            .archives()
            .filter_map(|archive| {
                owners
                    .get(&archive.blob.id)
                    .map(|peers| (archive.blob.id, (archive.blob.size, peers.clone())))
            })
            .collect();
        let mut state = Self::lock(&session)?;
        let delivery = self.tree_reader(&mut state, reader)?;
        delivery.package_offers = offers;
        drop(state);
        Ok(PackageDiscovery {
            catalog,
            owners,
            routes,
        })
    }

    /// Pin only exact receiver-selected archive/owner pairs from discovery.
    /// # Errors
    /// Unauthorized selection, invalid delivery or oversized pin set.
    pub async fn pin_packages(
        &self,
        ticket: Ticket,
        reader: Publisher,
        selected: &[ArchiveSelection],
    ) -> Result<Vec<ArchiveSelection>> {
        ensure!(
            matches!(reader, Publisher::Worker { .. }),
            "package delivery requires a worker"
        );
        ensure!(selected.len() <= MAX_PACKAGE_PINS, "too many package pins");
        let session = self.get(ticket)?;
        {
            let mut state = Self::lock(&session)?;
            let delivery = self.tree_reader(&mut state, reader)?;
            validate_archive_selections(delivery, selected)?;
            drop(state);
        }
        let deadline =
            tokio::time::Instant::now() + sccache_timing::timeouts().scheduler_package_pin();
        let mut pins = Vec::new();
        for selection in selected {
            if let Ok(Ok(Some(pin))) = tokio::time::timeout_at(
                deadline,
                self.tree_offers
                    .pin_archive(selection.owner, selection.blob),
            )
            .await
            {
                pins.push((*selection, pin));
            }
        }
        let mut state = Self::lock(&session)?;
        let delivery = self.tree_reader(&mut state, reader)?;
        validate_archive_selections(delivery, selected)?;
        let mut confirmed = Vec::new();
        let mut replaced = Vec::new();
        for (selection, pin) in pins {
            confirmed.push(selection);
            if let Some(old) = delivery.packages.insert(selection.blob.id, pin) {
                replaced.push(old);
            }
        }
        drop(state);
        drop(replaced);
        Ok(confirmed)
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
                ensure!(pending.result.is_some(), "missing result declaration");
            }
            Phase::Publishing(_) => return Err(NativeServiceBusy.into()),
            Phase::Admitting(_) | Phase::TreeOpening(_) | Phase::Failed => {
                bail!("native session cannot commit")
            }
        }
        self.retire_tree_children(state.deliveries.take())?;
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
                if state.worker_lost {
                    state.expires = Instant::now();
                    Err(error.context(NativeLeaseRejected::Expired))
                } else {
                    Err(error)
                }
            }
        };
        state.changes.send_replace(());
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
            let begin = Arc::clone(&sessions);
            let start = tokio::task::spawn_blocking(move || begin.begin_commit(ticket, publisher))
                .await??;
            match start {
                CommitStart::Ready(reply) => Ok(reply),
                CommitStart::Pending { session, pending } => {
                    let result = pending
                        .publish(publisher, sessions.limits.idle_timeout)
                        .await;
                    tokio::task::spawn_blocking(move || sessions.finish_commit(&session, result))
                        .await?
                }
            }
        })
        .await?
    }

    /// Claim one opportunistic replica offer from an exact committed
    /// producer lease. Replayed commit RPCs cannot create extra copies.
    /// The returned Arc keeps the source closure renewed independently of
    /// the original client's session while the metadata-only pull runs.
    /// # Errors
    /// Invalid publication ticket or expired lease.
    pub fn take_replica_source(
        &self,
        ticket: Ticket,
        publisher: Publisher,
    ) -> Result<Option<Arc<RemoteResult>>> {
        let session = self.get(ticket)?;
        let mut state = Self::lock(&session)?;
        self.authorize(&mut state, publisher)?;
        if state.replica_offered || !matches!(publisher, Publisher::Worker { .. }) {
            return Ok(None);
        }
        let Phase::Ready(Ready::Result(lease)) = &state.phase else {
            return Ok(None);
        };
        ensure!(lease.valid(), NativeLeaseRejected::Expired);
        let lease = Arc::clone(lease);
        state.replica_offered = true;
        drop(state);
        Ok(Some(lease))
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
                NativeLeaseRejected::Expired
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
            Phase::Ready(Ready::Tree(_) | Ready::TreeAbsent) | Phase::TreeOpening(_) => {
                bail!("native action has a tree result")
            }
            Phase::Admitting(_) => bail!("native admission is not complete"),
            Phase::Failed => NativeStatus::Failed,
        })
    }

    /// Wait for negotiated metadata or durable publication without polling.
    /// The watch is read-only and does not renew or retain the ticket. Normal
    /// lease renewal remains the responsibility of the action owner.
    /// # Errors
    /// The ticket is invalid, expired or cannot refer to an action result.
    pub async fn watch_publication(
        &self,
        ticket: Ticket,
        preview: bool,
    ) -> Result<crate::wire::PublicationState> {
        use crate::wire::PublicationState;
        loop {
            let mut changes = {
                let session = self.get(ticket)?;
                let state = Self::lock(&session)?;
                ensure!(state.kind == Kind::Action, "native ticket is not an action");
                ensure!(
                    state.allocating.is_some()
                        || matches!(state.phase, Phase::Publishing(_))
                        || state.expires > Instant::now(),
                    NativeLeaseRejected::Expired
                );
                match &state.phase {
                    Phase::Ready(Ready::Result(lease)) => {
                        ensure!(lease.valid(), NativeLeaseRejected::Expired);
                        return Ok(PublicationState::Ready);
                    }
                    Phase::Failed => return Ok(PublicationState::Failed),
                    Phase::Pending(_) | Phase::Publishing(_)
                        if preview && state.negotiated_result().is_some() =>
                    {
                        return Ok(PublicationState::Negotiated);
                    }
                    Phase::Pending(_) | Phase::Publishing(_) => {
                        let changes = state.changes.subscribe();
                        drop(state);
                        changes
                    }
                    _ => bail!("native ticket has no action result"),
                }
            };
            // Release both the mutex and the session Arc before waiting, so
            // this observer cannot keep an expired session or its pins alive.
            changes
                .changed()
                .await
                .map_err(|_| NativeLeaseRejected::Expired)?;
        }
    }

    /// Wait until an exact delegated action no longer owns its worker receipt.
    /// A failed action still owns its diagnostics; publication, failure and
    /// worker completion are not a release. Observing does not renew the lease.
    /// # Errors
    /// Session access is poisoned or otherwise unavailable.
    pub async fn wait_receipt_release(
        &self,
        claim: crate::wire::ReceiptClaim,
        worker: crate::PeerId,
    ) -> Result<()> {
        let owner = Publisher::Worker {
            peer: worker,
            job: claim.job,
        };
        loop {
            let mut changes = {
                let session = match self.get(claim.ticket) {
                    Ok(session) => session,
                    Err(error)
                        if error.downcast_ref::<NativeLeaseRejected>()
                            == Some(&NativeLeaseRejected::Expired) =>
                    {
                        return Ok(());
                    }
                    Err(error) => return Err(error),
                };
                let state = Self::lock(&session)?;
                if state.kind != Kind::Action
                    || (state.allocating.is_none()
                        && (state.publisher != owner
                            || (state.expires <= Instant::now()
                                && !matches!(state.phase, Phase::Publishing(_)))))
                {
                    return Ok(());
                }
                // A failed assignment can finish before the allocation reply
                // arrives. Wait for that exact scheduling intent to resolve.
                let changes = state.changes.subscribe();
                drop(state);
                changes
            };
            if changes.changed().await.is_err() {
                return Ok(());
            }
        }
    }

    /// Authorize exact content delivery under a live result or input-tree
    /// lease. Return per-blob authoritative producer evidence in request order.
    ///
    /// # Errors
    /// Returns an error for expired tickets, invalid leases or undeclared content.
    pub fn authorize_blob_sources(
        &self,
        ticket: Ticket,
        reader: Publisher,
        blobs: &[BlobRef],
    ) -> Result<Vec<Option<crate::PeerId>>> {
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
                let producer = lease.worker();
                drop(state);
                Ok(vec![Some(producer); blobs.len()])
            }
            Phase::Ready(Ready::Tree(delivery)) => {
                ensure!(declared(delivery.input.blobs()), "undeclared input source");
                let Publisher::Worker { peer, .. } = reader else {
                    bail!("input source requires a delegated worker");
                };
                if let Some(seed) = &delivery.incremental {
                    ensure!(seed.valid(), NativeLeaseRejected::Expired);
                    return Ok(vec![Some(seed.worker()); blobs.len()]);
                }
                let origin = delivery.origin;
                drop(state);
                self.retained.input_sources(origin, peer, blobs)
            }
            _ => {
                let preview = state
                    .negotiated_result()
                    .context("native delivery not ready")?;
                ensure!(
                    declared(&preview.blobs()?),
                    "undeclared negotiated result source"
                );
                drop(state);
                Ok(vec![producer; blobs.len()])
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
            let delivery = self.tree_reader(&mut state, reader)?;
            ensure!(
                delivery.incremental.is_none(),
                "advisory snapshot has no client backfill"
            );
            let result = (
                delivery.action,
                delivery.input.id(),
                Arc::clone(&delivery.input),
            );
            drop(state);
            result
        };
        crate::validate_blob_subset(input.blobs(), &missing)
            .context("invalid input prefetch content")?;
        let session = self.get(action)?;
        let mut state = Self::lock(&session)?;
        let action = self.pending_worker(&mut state, reader)?;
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
            if let Some((_, flight)) = action.demands.get(&blob.id)
                && !flight.lock()?.complete
            {
                continue;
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
                    changes: watch::channel(()).0,
                });
                flights.insert(key, Arc::downgrade(&flight));
                flight
            };
            action.demands.insert(blob.id, (tree, flight));
        }
        drop(flights);
        state.changes.send_replace(());
        drop(state);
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
            let delivery = self.tree_reader(&mut state, reader)?;
            ensure!(
                delivery.input.blobs().get(&blob.id) == Some(&blob.size),
                "undeclared received input"
            );
            let result = (delivery.action, blob.id);
            drop(state);
            result
        };
        let session = self.get(action)?;
        let mut state = Self::lock(&session)?;
        self.authorize(&mut state, reader)?;
        let Phase::Pending(pending) = &mut state.phase else {
            return Ok(());
        };
        if let Some((_, flight)) = pending.demands.remove(&id) {
            let mut flight_state = flight.lock()?;
            flight_state.complete = true;
            flight_state.claim = None;
            flight.changes.send_replace(());
            drop(flight_state);
        }
        drop(state);
        Ok(())
    }

    /// The executor has pinned all input trees and no longer needs origin
    /// transfers. Release unconsumed claims before entering the CPU queue.
    ///
    /// Returns true only for the first successful transition, so a replay
    /// cannot double-report the scheduler observation.
    ///
    /// # Errors
    /// Returns an error for an invalid or unauthorized action ticket.
    pub fn inputs_staged(&self, ticket: Ticket, publisher: Publisher) -> Result<bool> {
        let session = self.get(ticket)?;
        let mut state = Self::lock(&session)?;
        let action = self.pending_worker(&mut state, publisher)?;
        let changed = !action.inputs_staged;
        if changed {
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
                    flight.changes.send_replace(());
                }
            }
            action.demands.clear();
            action.unavailable.clear();
            action.inputs_staged = true;
            state.changes.send_replace(());
        }
        let children = state.deliveries.required.take();
        drop(state);
        self.retire_tree_children(children)?;
        Ok(changed)
    }

    fn authorize_origin(&self, state: &mut Session, sender: crate::PeerId) -> Result<()> {
        ensure!(
            state.admission_owner.is_none_or(|owner| owner == sender),
            NativeLeaseRejected::Unauthorized
        );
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
            if let Some(dependency) = &action.dependency {
                return Ok(dependency
                    .pending_demand()
                    .map_or(InputSelection::Waiting, |demand| {
                        InputSelection::Dependency(Box::new(demand.clone()))
                    }));
            }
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
                flight.changes.send_replace(());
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
        let (demand, flight, offer) = {
            let selected = self.select_input(ticket, sender)?;
            match selected {
                InputSelection::Complete => return Ok(InputPoll::Complete),
                InputSelection::Dependency(demand) => return Ok(InputPoll::Dependency(demand)),
                InputSelection::Waiting => return Ok(InputPoll::Waiting),
                InputSelection::Claimed {
                    demand,
                    flight,
                    offer,
                } => (demand, flight, offer),
            }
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
        let observed = if let Some(previous) = current.as_ref().filter(|offer| offer.live()) {
            match previous.refresh().await {
                Ok(routed) => Some(routed),
                Err(error)
                    if error.downcast_ref::<NativeLeaseRejected>()
                        == Some(&NativeLeaseRejected::Expired) =>
                {
                    None
                }
                Err(error) => return Err(error),
            }
        } else {
            None
        };
        let routed = if let Some(routed) = observed {
            routed
        } else {
            // An observation cannot resurrect the worker's old ticket. Drop
            // that lease before allocating a distinct replacement, and avoid
            // provisioning an offer for a claim that has already been lost.
            *current = None;
            if !flight.current(ticket, &offer)? {
                return Ok(InputPoll::Waiting);
            }
            let manifest = NativeStore::blob_retention_manifest(demand.blob)?;
            current
                .insert(
                    self.tree_offers
                        .offer_input(flight.requester, sender, manifest)
                        .await?,
                )
                .initial()
        };
        if !flight.current(ticket, &offer)? {
            return Ok(InputPoll::Waiting);
        }
        Ok(InputPoll::Demand {
            input: demand,
            offer: Box::new(routed),
        })
    }

    fn input_observers(&self, ticket: Ticket) -> Result<Vec<watch::Receiver<()>>> {
        let session = self.get(ticket)?;
        let state = Self::lock(&session)?;
        let mut observers = vec![state.changes.subscribe()];
        if let Phase::Pending(pending) = &state.phase {
            observers.extend(
                pending
                    .demands
                    .values()
                    .map(|(_, flight)| flight.changes.subscribe()),
            );
        }
        drop(state);
        Ok(observers)
    }

    /// Wait for a sender-bound input offer or for staging to complete. The
    /// subscription precedes selection so demand changes, claim release, and
    /// session closure cannot be lost between the state check and the wait.
    /// # Errors
    /// Invalid origin, expired action, or worker ingress failure.
    pub async fn wait_input(&self, ticket: Ticket, sender: crate::PeerId) -> Result<InputPoll> {
        use std::{
            future::{Future, poll_fn},
            task::Poll,
        };
        loop {
            let mut observers = self.input_observers(ticket)?;
            let result = self.poll_input(ticket, sender).await?;
            if !matches!(result, InputPoll::Waiting) {
                return Ok(result);
            }
            // Do not retain the session or shared claim while waiting.
            let mut changes = observers
                .iter_mut()
                .map(|observer| Box::pin(observer.changed()))
                .collect::<Vec<_>>();
            poll_fn(|cx| {
                if changes
                    .iter_mut()
                    .any(|change| change.as_mut().poll(cx).is_ready())
                {
                    Poll::Ready(())
                } else {
                    Poll::Pending
                }
            })
            .await;
        }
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
            // The action principal and exact demand were already verified.
            // Losing this claim is stale state, not an authorization failure.
            .ok_or(NativeLeaseRejected::Expired)?;
        claim.expires = self.deadline();
        Ok(Some(Arc::clone(&claim.offer)))
    }

    /// Keep a sender-bound worker transfer alive while its origin streams bytes.
    /// # Errors
    /// Invalid or expired claim, unauthorized origin or worker renewal failure.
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
                .is_some_and(|input| input.blobs().get(&blob.id) == Some(&blob.size)),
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
            flight.changes.send_replace(());
        }
        action.unavailable.insert((declined, blob.id));
        if let Some((&alternate, _)) = action.inputs.iter().find(|(id, input)| {
            input.blobs().get(&blob.id) == Some(&blob.size)
                && !action.unavailable.contains(&(**id, blob.id))
        }) {
            *tree = alternate;
        }
        drop(pending);
        state.changes.send_replace(());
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
        let bytes = observation
            .direct_bytes
            .checked_add(observation.local_bytes)
            .context("delivery size overflow")?;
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

    /// Revoke the exact pending action whose assigned worker was replaced.
    /// A completed receipt or an in-progress durable publication owns its
    /// own closure and must not be discarded by placement reconciliation.
    /// # Errors
    /// Session registry or state access failed.
    pub fn revoke_worker_job(
        &self,
        worker: crate::PeerId,
        claim: crate::wire::ReceiptClaim,
    ) -> Result<()> {
        let publisher = Publisher::Worker {
            peer: worker,
            job: claim.job,
        };
        match self.close_checked(claim.ticket, |state| {
            if state.publisher != publisher {
                return Ok(false);
            }
            if matches!(state.phase, Phase::Publishing(_)) {
                state.worker_lost = true;
            }
            Ok(matches!(state.phase, Phase::Pending(_)))
        }) {
            Ok(_) => Ok(()),
            Err(error)
                if error.downcast_ref::<NativeLeaseRejected>()
                    == Some(&NativeLeaseRejected::Expired) =>
            {
                Ok(())
            }
            Err(error) => Err(error),
        }
    }

    /// Release a delivery ticket, or cancel an unfinished action.
    ///
    /// # Errors
    /// Returns an error for unauthorized tickets or publication already in progress.
    pub fn close(&self, ticket: Ticket, reader: Publisher) -> Result<()> {
        match self.close_checked(ticket, |state| {
            self.authorize_reader(state, reader)?;
            Ok(true)
        }) {
            // A worker delivery can already have been retired by the next
            // tree open or a parent transition. Cleanup is idempotent; known
            // tickets belonging to another assignment still reject the caller.
            Err(error)
                if matches!(reader, Publisher::Worker { .. })
                    && error.downcast_ref::<NativeLeaseRejected>()
                        == Some(&NativeLeaseRejected::Expired) =>
            {
                Ok(())
            }
            result => result.map(|_| ()),
        }
    }

    fn close_checked(
        &self,
        ticket: Ticket,
        authorize: impl FnOnce(&mut Session) -> Result<bool>,
    ) -> Result<bool> {
        let session = self.get(ticket)?;
        let (capacity, previous, children, quote) = {
            let mut state = Self::lock(&session)?;
            if !authorize(&mut state)? {
                return Ok(false);
            }
            ensure!(
                !matches!(state.phase, Phase::Publishing(_)),
                "native publication in progress"
            );
            state.expires = Instant::now();
            state.allocating = None;
            let capacity = state.capacity.take();
            let previous = std::mem::replace(&mut state.phase, Phase::Failed);
            state.changes.send_replace(());
            (
                capacity,
                previous,
                state.deliveries.take().collect::<Vec<_>>(),
                state.recompute_quote.take(),
            )
        };
        let removed = self.sessions()?.remove(&ticket);
        let closed = removed.is_some();
        drop(removed);
        drop(previous);
        self.retire_tree_children(children)?;
        drop(capacity);
        drop(quote);
        Ok(closed)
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
        let children = state.deliveries.take().collect::<Vec<_>>();
        state.changes.send_replace(());
        drop(state);
        drop(previous);
        self.retire_tree_children(children)?;
        Ok(())
    }
}

mod admission;
mod early;
mod live;
mod retention;
mod telemetry;
pub use telemetry::AdmissionReason;

#[cfg(test)]
mod tests;
