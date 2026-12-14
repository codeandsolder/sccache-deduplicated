//! Worker-owned ingestion of immutable trees. The scheduler authorizes only
//! metadata; the authenticated origin sends bytes directly to this worker.
use std::{
    collections::BTreeMap,
    sync::{
        Arc, Mutex, MutexGuard,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

use anyhow::{Context, Result, anyhow, ensure};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use crate::{
    BlobEncoding, BlobRef, NativeLeaseRejected, NativeServiceBusy, NativeStore,
    NativeUploadAlreadyStaged, PeerId, PhysicalStager, StagedBlob, TreeId, TreeLease, TreeManifest,
    VerifiedOwnerManifest,
    transfer::Transfer,
    wire::{LeaseRenewal, Ticket, TreeIngressReply, TreeIngressRequest, TreeOffer},
};

#[derive(Clone, Copy, Debug)]
pub struct TreeIngressLimits {
    pub idle_timeout: Duration,
    pub metadata_bytes: usize,
    pub concurrent_uploads: usize,
    pub uploads_per_tree: usize,
}

impl TreeIngressLimits {
    fn validate(self) -> Result<()> {
        ensure!(
            !self.idle_timeout.is_zero()
                && Instant::now().checked_add(self.idle_timeout).is_some()
                && self.metadata_bytes > 0
                && (1..=Semaphore::MAX_PERMITS).contains(&self.concurrent_uploads)
                && self.uploads_per_tree > 0,
            "invalid worker tree ingress bounds"
        );
        Ok(())
    }

    fn deadline(self) -> Instant {
        Instant::now() + self.idle_timeout
    }

    const fn renewal(self) -> LeaseRenewal {
        LeaseRenewal {
            valid_for: self.idle_timeout,
        }
    }
}

struct Pending {
    tree: Arc<VerifiedOwnerManifest<TreeManifest>>,
    transfer: Transfer,
}

enum Phase {
    Preparing(Arc<TreeManifest>),
    Pending(Box<Pending>),
    Publishing(Arc<TreeManifest>),
    Ready(Arc<TreeLease>),
    Failed,
    Cancelled,
}

struct Session {
    sender: PeerId,
    id: TreeId,
    expires: Instant,
    phase: Phase,
}

impl Session {
    fn touch(&mut self, limits: TreeIngressLimits) -> Result<()> {
        ensure!(
            self.expires > Instant::now() && !matches!(self.phase, Phase::Cancelled),
            NativeLeaseRejected::Expired
        );
        self.expires = limits.deadline();
        Ok(())
    }

    fn offer(
        &mut self,
        ticket: Ticket,
        sender: PeerId,
        declaration: &TreeManifest,
        limits: TreeIngressLimits,
    ) -> Result<TreeOffer> {
        ensure!(self.sender == sender, NativeLeaseRejected::Unauthorized);
        let original = match &self.phase {
            Phase::Preparing(manifest) | Phase::Publishing(manifest) => manifest.as_ref(),
            Phase::Pending(pending) => pending.tree.manifest(),
            Phase::Ready(lease) => lease.manifest(),
            Phase::Failed | Phase::Cancelled => return Err(NativeLeaseRejected::Expired.into()),
        };
        ensure!(original == declaration, "tree ingress offer changed");
        self.refresh(ticket, limits)
    }

    fn refresh(&mut self, ticket: Ticket, limits: TreeIngressLimits) -> Result<TreeOffer> {
        self.touch(limits)?;
        let missing = match &self.phase {
            Phase::Pending(pending) => pending.transfer.missing(),
            Phase::Ready(_) => Vec::new(),
            Phase::Preparing(_) | Phase::Publishing(_) => return Err(NativeServiceBusy.into()),
            Phase::Failed | Phase::Cancelled => return Err(NativeLeaseRejected::Expired.into()),
        };
        Ok(TreeOffer {
            ticket,
            id: self.id,
            missing,
        })
    }
}

type SharedSession = Arc<Mutex<Session>>;

struct Entry {
    charge: usize,
    session: SharedSession,
}

#[derive(Default)]
struct Registry {
    entries: BTreeMap<Ticket, Entry>,
    bytes: usize,
}

/// One worker's bounded input ingestion service. No scheduler CAS, result
/// catalog, or compiler-job allocation is needed to publish a tree.
pub struct TreeIngress {
    store: NativeStore,
    limits: TreeIngressLimits,
    registry: Mutex<Registry>,
    uploads: Arc<Semaphore>,
    active_uploads: Arc<AtomicUsize>,
}

impl TreeIngress {
    /// The co-resident submission service shares this exact managed store.
    #[must_use = "use the existing store rather than opening another instance"]
    pub fn store(&self) -> NativeStore {
        self.store.clone()
    }

    /// # Errors
    /// Invalid resource limits.
    pub fn new(store: NativeStore, limits: TreeIngressLimits) -> Result<Self> {
        limits.validate()?;
        Self::with_upload_slots(
            store,
            limits,
            Arc::new(Semaphore::new(limits.concurrent_uploads)),
        )
    }

    /// Share the worker's raw staging admission with peer input acquisition.
    /// The caller owns the semaphore capacity and supplies the same configured
    /// concurrency as the ingress limits.
    /// # Errors
    /// Invalid resource limits.
    pub fn with_upload_slots(
        store: NativeStore,
        limits: TreeIngressLimits,
        uploads: Arc<Semaphore>,
    ) -> Result<Self> {
        limits.validate()?;
        Ok(Self {
            store,
            limits,
            registry: Mutex::default(),
            uploads,
            active_uploads: Arc::new(AtomicUsize::new(0)),
        })
    }

    fn upload_slot(&self) -> Result<UploadAdmission> {
        let permit = Arc::clone(&self.uploads)
            .try_acquire_owned()
            .map_err(|_| NativeServiceBusy)?;
        self.active_uploads.fetch_add(1, Ordering::Relaxed);
        Ok(UploadAdmission {
            _permit: permit,
            active: Arc::clone(&self.active_uploads),
        })
    }

    /// Body transfers currently holding worker ingestion capacity.
    #[must_use = "the count describes current ingress pressure"]
    pub fn active_uploads(&self) -> usize {
        self.active_uploads.load(Ordering::Relaxed)
    }

    #[cfg(test)]
    pub(crate) fn reservation_usage(&self) -> Result<(usize, usize)> {
        let registry = self.registry()?;
        Ok((registry.entries.len(), registry.bytes))
    }

    fn registry(&self) -> Result<MutexGuard<'_, Registry>> {
        self.registry
            .lock()
            .map_err(|_| anyhow!("worker tree ingress registry poisoned"))
    }

    fn session(session: &SharedSession) -> Result<MutexGuard<'_, Session>> {
        session
            .lock()
            .map_err(|_| anyhow!("worker tree ingress session poisoned"))
    }

    fn get(&self, ticket: Ticket) -> Result<SharedSession> {
        self.registry()?
            .entries
            .get(&ticket)
            .map(|entry| Arc::clone(&entry.session))
            .ok_or_else(|| NativeLeaseRejected::Expired.into())
    }

    /// Expire idle transactions, releasing pins and stage reservations outside
    /// the registry lock. Owned publications are allowed to finish.
    /// # Errors
    /// Registry failure.
    pub fn reap(&self) -> Result<()> {
        let now = Instant::now();
        let mut registry = self.registry()?;
        let mut released = 0;
        let mut retired = Vec::new();
        registry.entries.retain(|_, entry| {
            let mut session = match entry.session.try_lock() {
                Ok(session) => session,
                Err(std::sync::TryLockError::WouldBlock) => return true,
                Err(std::sync::TryLockError::Poisoned(poisoned)) => {
                    released += entry.charge;
                    retired.push(std::mem::replace(
                        &mut poisoned.into_inner().phase,
                        Phase::Cancelled,
                    ));
                    return false;
                }
            };
            if session.expires > now || matches!(session.phase, Phase::Publishing(_)) {
                return true;
            }
            released += entry.charge;
            retired.push(std::mem::replace(&mut session.phase, Phase::Cancelled));
            false
        });
        registry.bytes -= released;
        drop(registry);
        drop(retired);
        Ok(())
    }

    /// Authorize an exact immutable tree and sender before accepting any
    /// payload. Replaying a ticket cannot change its manifest or principal.
    /// # Errors
    /// Invalid identity, metadata capacity, expiry or storage pressure.
    pub fn offer(
        &self,
        ticket: Ticket,
        sender: PeerId,
        manifest: TreeManifest,
    ) -> Result<TreeOffer> {
        self.reap()?;
        // An existing ticket already binds an independently verified exact
        // declaration. Do not hash, reconstruct the closure or charge it again.
        let existing = self
            .registry()?
            .entries
            .get(&ticket)
            .map(|entry| Arc::clone(&entry.session));
        if let Some(session) = existing {
            return Self::session(&session)?.offer(ticket, sender, &manifest, self.limits);
        }
        let tree = self.store.verify_tree_declaration(manifest)?;
        #[cfg(test)]
        self.store.observe_tree_charge();
        let id = tree.id();
        let charge =
            usize::try_from(sccache_binary_codec::encoding().encoded_size(tree.manifest())?)?
                .checked_add(
                    tree.blobs()
                        .len()
                        .checked_mul(128)
                        .context("tree ingress metadata overflow")?,
                )
                .and_then(|bytes| bytes.checked_add(256))
                .context("tree ingress metadata overflow")?;
        let session = {
            let mut registry = self.registry()?;
            if let Some(entry) = registry.entries.get(&ticket) {
                let session = Arc::clone(&entry.session);
                drop(registry);
                return Self::session(&session)?.offer(
                    ticket,
                    sender,
                    tree.manifest(),
                    self.limits,
                );
            }
            if charge > self.limits.metadata_bytes.saturating_sub(registry.bytes) {
                return Err(NativeServiceBusy.into());
            }
            let session = Arc::new(Mutex::new(Session {
                sender,
                id,
                expires: self.limits.deadline(),
                phase: Phase::Preparing(tree.shared_manifest()),
            }));
            registry.entries.insert(
                ticket,
                Entry {
                    charge,
                    session: Arc::clone(&session),
                },
            );
            registry.bytes += charge;
            session
        };
        // Pin or reserve physical storage without holding either registry or
        // session locks. A cancelled preparation cannot resurrect the ticket.
        let prepared = self.prepare(tree);
        let mut state = Self::session(&session)?;
        if let Err(error) = state.touch(self.limits) {
            drop(state);
            self.remove(ticket, Some(&session))?;
            return Err(error);
        }
        ensure!(
            matches!(state.phase, Phase::Preparing(_)),
            "tree ingress preparation changed"
        );
        match prepared {
            Ok(phase) => {
                state.phase = phase;
                state.refresh(ticket, self.limits)
            }
            Err(error) => {
                state.phase = Phase::Failed;
                drop(state);
                self.remove(ticket, Some(&session))?;
                Err(error)
            }
        }
    }

    /// Observe the missing stages of an existing reservation without
    /// creating any new worker state if the ticket was retired.
    /// # Errors
    /// Unknown or expired ticket, or a temporarily busy reservation.
    pub fn refresh(&self, ticket: Ticket) -> Result<TreeOffer> {
        Self::session(&self.get(ticket)?)?.refresh(ticket, self.limits)
    }

    fn prepare(&self, tree: Arc<VerifiedOwnerManifest<TreeManifest>>) -> Result<Phase> {
        if let Some(lease) = self.store.lookup_shared_verified_tree(&tree)? {
            return Ok(Phase::Ready(lease));
        }
        let transfer = Transfer::new(&self.store, self.store.reserve_blobs(tree.blobs())?)?;
        Ok(Phase::Pending(Box::new(Pending { tree, transfer })))
    }

    /// Reserve one actual body transfer. Only the scheduler-designated
    /// authenticated origin may upload the exact missing blob.
    /// # Errors
    /// Unauthorized sender, invalid or busy upload, or storage failure.
    pub fn prepare_upload(
        &self,
        ticket: Ticket,
        sender: PeerId,
        blob: BlobRef,
        encoding: BlobEncoding,
    ) -> Result<(TreeIngressClaim, PhysicalStager)> {
        let mut claim = TreeIngressClaim {
            _slot: self.upload_slot()?,
            session: self.get(ticket)?,
            blob,
            limits: self.limits,
            store: self.store.clone(),
            active: false,
        };
        let budget = {
            let mut state = Self::session(&claim.session)?;
            ensure!(state.sender == sender, NativeLeaseRejected::Unauthorized);
            state.touch(self.limits)?;
            match &mut state.phase {
                Phase::Pending(pending) => {
                    pending.transfer.start(blob, self.limits.uploads_per_tree)?;
                    pending.transfer.budget()
                }
                Phase::Ready(lease) => {
                    ensure!(
                        lease.blobs().get(&blob.id) == Some(&blob.size),
                        "unexpected content upload"
                    );
                    return Err(NativeUploadAlreadyStaged.into());
                }
                Phase::Preparing(_) | Phase::Publishing(_) => return Err(NativeServiceBusy.into()),
                Phase::Failed | Phase::Cancelled => return Err(NativeLeaseRejected::Expired.into()),
            }
        };
        claim.active = true;
        let stager = self
            .store
            .prepare_physical_reserved(blob, encoding, budget)?;
        Ok((claim, stager))
    }

    /// Ingest a caller-owned reader without a wire encoding or network hop.
    /// Uses the same sender-bound claim and physical verification as remote ingress.
    /// Returns whether new content was staged rather than already present.
    /// # Errors
    /// Invalid lease, sender, content or storage failure.
    pub fn upload_reader(
        &self,
        ticket: Ticket,
        sender: PeerId,
        blob: BlobRef,
        encoding: BlobEncoding,
        reader: impl std::io::Read,
    ) -> Result<bool> {
        let (claim, mut stage) = match self.prepare_upload(ticket, sender, blob, encoding) {
            Ok(prepared) => prepared,
            Err(error) if error.is::<NativeUploadAlreadyStaged>() => return Ok(false),
            Err(error) => return Err(error),
        };
        let classify =
            |error| crate::NativeInputRejected::classify(error, crate::NativeInputSource::Local);
        stage.read_from(reader).map_err(classify)?;
        claim.finish(stage.finish().map_err(classify)?)?;
        Ok(true)
    }

    /// Verify a Garage transfer using the same sender-bound ingress reservation.
    #[cfg(target_os = "linux")]
    pub fn upload_garage(&self, ticket: Ticket, sender: PeerId, blob: BlobRef) -> Result<bool> {
        let garage = self
            .store
            .garage_connection()
            .context("Garage storage is not configured")?;
        let (claim, stage) = match self.prepare_upload(ticket, sender, blob, BlobEncoding::Raw) {
            Ok(prepared) => prepared,
            Err(error) if error.is::<NativeUploadAlreadyStaged>() => return Ok(false),
            Err(error) => return Err(error),
        };
        let classify = |error| {
            crate::NativeInputRejected::classify(error, crate::NativeInputSource::Transport)
        };
        claim.finish(
            garage
                .stage_transfer(ticket, blob, stage)
                .map_err(classify)?,
        )?;
        Ok(true)
    }

    /// Commit only a fully verified closure. Resident admission is performed
    /// outside the session lock, and retryable pressure preserves all stages.
    /// A disconnected RPC waiter does not cancel the durable transaction.
    /// # Errors
    /// Unknown ticket, incomplete input, storage or publication failure.
    pub async fn commit(self: &Arc<Self>, ticket: Ticket) -> Result<TreeId> {
        let service = Arc::clone(self);
        tokio::spawn(async move { service.commit_owned(ticket).await }).await?
    }

    async fn commit_owned(&self, ticket: Ticket) -> Result<TreeId> {
        let session = self.get(ticket)?;
        let mut pending = {
            let mut state = Self::session(&session)?;
            state.touch(self.limits)?;
            let declaration = match &state.phase {
                Phase::Ready(lease) => return Ok(lease.id()),
                Phase::Pending(pending) => {
                    ensure!(
                        pending.transfer.complete(),
                        "tree ingress upload incomplete"
                    );
                    pending.tree.shared_manifest()
                }
                Phase::Preparing(_) | Phase::Publishing(_) => return Err(NativeServiceBusy.into()),
                Phase::Failed | Phase::Cancelled => return Err(NativeLeaseRejected::Expired.into()),
            };
            let Phase::Pending(pending) =
                std::mem::replace(&mut state.phase, Phase::Publishing(declaration))
            else {
                return Err(anyhow!("tree ingress publication phase changed"));
            };
            drop(state);
            pending
        };
        let store = self.store.clone();
        let admission = tokio::task::spawn_blocking(move || {
            let admitted = pending.transfer.admit(&store);
            (pending, admitted)
        })
        .await;
        let (staged, admitted) = match admission {
            Ok(result) => result,
            Err(error) => {
                let mut state = Self::session(&session)?;
                if matches!(state.phase, Phase::Publishing(_)) {
                    state.phase = Phase::Failed;
                }
                drop(state);
                return Err(error.into());
            }
        };
        pending = staged;
        if let Err(error) = admitted {
            let mut state = Self::session(&session)?;
            ensure!(
                matches!(state.phase, Phase::Publishing(_)),
                NativeLeaseRejected::Expired
            );
            state.expires = self.limits.deadline();
            state.phase = Phase::Pending(pending);
            drop(state);
            return Err(error);
        }
        let Pending { tree, transfer } = *pending;
        let published = async {
            let lease = transfer.publish_async(&self.store, tree).await?;
            let store = self.store.clone();
            tokio::task::spawn_blocking(move || store.remember_shared_tree(lease)).await?
        }
        .await;
        let mut state = Self::session(&session)?;
        ensure!(
            matches!(state.phase, Phase::Publishing(_)),
            NativeLeaseRejected::Expired
        );
        state.expires = self.limits.deadline();
        let result = match published {
            Ok(lease) => {
                let id = lease.id();
                state.phase = Phase::Ready(lease);
                Ok(id)
            }
            Err(error) => {
                state.phase = Phase::Failed;
                Err(error)
            }
        };
        drop(state);
        result
    }

    /// Renew the scheduler-authorized input closure.
    /// # Errors
    /// The ticket no longer exists or expired.
    pub fn renew(&self, ticket: Ticket) -> Result<LeaseRenewal> {
        Self::session(&self.get(ticket)?)?.touch(self.limits)?;
        Ok(self.limits.renewal())
    }

    fn remove(&self, ticket: Ticket, expected: Option<&SharedSession>) -> Result<()> {
        let removed = {
            let mut registry = self.registry()?;
            if registry.entries.get(&ticket).is_none_or(|entry| {
                expected.is_some_and(|expected| !Arc::ptr_eq(expected, &entry.session))
            }) {
                return Ok(());
            }
            let entry = registry
                .entries
                .remove(&ticket)
                .context("tree ingress registry changed")?;
            registry.bytes -= entry.charge;
            drop(registry);
            entry.session
        };
        let retired = std::mem::replace(&mut Self::session(&removed)?.phase, Phase::Cancelled);
        drop(retired);
        Ok(())
    }

    /// Release a tree or cancel a transfer. In-progress publication may
    /// finish durably but cannot recreate the released delivery lease.
    /// # Errors
    /// Registry failure.
    pub fn release(&self, ticket: Ticket) -> Result<()> {
        self.remove(ticket, None)
    }

    /// Heartbeat hint for outstanding incremental publication metadata.
    #[must_use = "the heartbeat must convey pending incremental publications"]
    pub fn has_incremental_announcements(&self) -> bool {
        #[cfg(target_os = "linux")]
        {
            self.store.has_incremental_announcements()
        }
        #[cfg(not(target_os = "linux"))]
        {
            false
        }
    }

    /// Execute a scheduler-authenticated control request.
    /// # Errors
    /// Invalid request, expiry or storage failure.
    pub async fn handle(self: &Arc<Self>, request: TreeIngressRequest) -> Result<TreeIngressReply> {
        match request {
            TreeIngressRequest::Commit { ticket } => {
                Ok(TreeIngressReply::Committed(self.commit(ticket).await?))
            }
            request => {
                let service = Arc::clone(self);
                tokio::task::spawn_blocking(move || match request {
                    TreeIngressRequest::IncrementalAnnouncement => {
                        #[cfg(target_os = "linux")]
                        let notice = service.store.incremental_announcement()?;
                        #[cfg(not(target_os = "linux"))]
                        let notice = None;
                        Ok(TreeIngressReply::IncrementalAnnouncement(notice))
                    }
                    TreeIngressRequest::IncrementalAnnounced { family, successor } => {
                        #[cfg(target_os = "linux")]
                        service
                            .store
                            .ack_incremental_announcement(family, successor)?;
                        #[cfg(not(target_os = "linux"))]
                        let _ = (family, successor);
                        Ok(TreeIngressReply::IncrementalAnnounced)
                    }
                    TreeIngressRequest::IncrementalStamp(family) => {
                        #[cfg(target_os = "linux")]
                        let stamp = service.store.incremental_head(family)?;
                        #[cfg(not(target_os = "linux"))]
                        let stamp = {
                            let _ = family;
                            None
                        };
                        Ok(TreeIngressReply::IncrementalStamp(stamp))
                    }
                    TreeIngressRequest::IncrementalRetire { family, expected } => {
                        #[cfg(target_os = "linux")]
                        let retired = service.store.retire_incremental(family, expected)?;
                        #[cfg(not(target_os = "linux"))]
                        let retired = {
                            let _ = (family, expected);
                            false
                        };
                        Ok(TreeIngressReply::IncrementalRetired(retired))
                    }
                    TreeIngressRequest::IncrementalHead(identity) => {
                        #[cfg(target_os = "linux")]
                        let manifest = service
                            .store
                            .incremental_seed(identity)?
                            .map(|lease| Arc::new(lease.manifest().clone()));
                        #[cfg(not(target_os = "linux"))]
                        let manifest = {
                            let _ = identity;
                            None
                        };
                        Ok(TreeIngressReply::IncrementalHead(manifest))
                    }
                    TreeIngressRequest::Offer {
                        ticket,
                        sender,
                        manifest,
                    } => Ok(TreeIngressReply::Offered {
                        offer: service.offer(ticket, sender, Arc::unwrap_or_clone(manifest))?,
                        lease: service.limits.renewal(),
                    }),
                    TreeIngressRequest::Refresh { ticket } => Ok(TreeIngressReply::Offered {
                        offer: service.refresh(ticket)?,
                        lease: service.limits.renewal(),
                    }),
                    TreeIngressRequest::Renew { ticket } => {
                        Ok(TreeIngressReply::Renewed(service.renew(ticket)?))
                    }
                    TreeIngressRequest::Release { ticket } => {
                        service.release(ticket)?;
                        Ok(TreeIngressReply::Released)
                    }
                    TreeIngressRequest::Commit { .. } => Err(anyhow!("unexpected ingress commit")),
                })
                .await?
            }
        }
    }
}

struct UploadAdmission {
    _permit: OwnedSemaphorePermit,
    active: Arc<AtomicUsize>,
}

impl Drop for UploadAdmission {
    fn drop(&mut self) {
        self.active.fetch_sub(1, Ordering::Relaxed);
    }
}

/// The body claim is independent of the codec and file I/O. Dropping it
/// after a failed or cancelled stream immediately releases transfer capacity.
pub struct TreeIngressClaim {
    session: SharedSession,
    blob: BlobRef,
    limits: TreeIngressLimits,
    store: NativeStore,
    active: bool,
    _slot: UploadAdmission,
}

impl TreeIngressClaim {
    /// Attach the fully verified physical stage to its original transaction.
    /// # Errors
    /// Wrong content, expired transaction or failed allocation reconciliation.
    pub fn finish(mut self, staged: StagedBlob) -> Result<()> {
        ensure!(
            staged.reference() == self.blob,
            "tree ingress stage differs from requested blob"
        );
        let mut state = TreeIngress::session(&self.session)?;
        state.touch(self.limits)?;
        let Phase::Pending(pending) = &mut state.phase else {
            return Err(NativeLeaseRejected::Expired.into());
        };
        pending.transfer.attach(&self.store, staged)?;
        drop(state);
        self.active = false;
        Ok(())
    }
}

impl Drop for TreeIngressClaim {
    fn drop(&mut self) {
        if self.active
            && let Ok(mut state) = self.session.lock()
            && let Phase::Pending(pending) = &mut state.phase
        {
            pending.transfer.cancel(self.blob.id);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ContentId, TreeEntry, TreeMetadata, TreePath, TreeTimestamp};

    fn limits() -> TreeIngressLimits {
        TreeIngressLimits {
            idle_timeout: Duration::from_secs(30),
            metadata_bytes: 64 * 1024,
            concurrent_uploads: 2,
            uploads_per_tree: 1,
        }
    }

    fn manifest(parts: &[(&str, &[u8])]) -> Result<TreeManifest> {
        let root = TreeMetadata {
            mode: 0o755,
            modified: TreeTimestamp {
                seconds: 1,
                nanoseconds: 0,
            },
        };
        let entries = parts
            .iter()
            .map(|(name, bytes)| {
                Ok((
                    TreePath::new(name.as_bytes().to_vec())?,
                    TreeEntry::File {
                        blob: BlobRef {
                            id: ContentId::of(bytes),
                            size: bytes.len() as u64,
                        },
                        metadata: TreeMetadata {
                            mode: 0o644,
                            ..root
                        },
                    },
                ))
            })
            .collect::<Result<_>>()?;
        Ok(TreeManifest { root, entries })
    }

    fn supply(service: &TreeIngress, ticket: Ticket, sender: PeerId, bytes: &[u8]) -> Result<()> {
        let blob = BlobRef {
            id: ContentId::of(bytes),
            size: bytes.len() as u64,
        };
        let (claim, mut stage) = service.prepare_upload(ticket, sender, blob, BlobEncoding::Raw)?;
        stage.read_from(bytes)?;
        claim.finish(stage.finish()?)
    }

    #[test]
    fn ingress_competes_with_worker_staging_without_counting_it_as_uploads() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let slots = Arc::new(Semaphore::new(2));
        let service = TreeIngress::with_upload_slots(
            NativeStore::open(dir.path())?,
            limits(),
            Arc::clone(&slots),
        )?;
        let owner = PeerId::from_digest([1; 32]);
        let ticket = Ticket(rand::random());
        let offer = service.offer(ticket, owner, manifest(&[("a", b"alpha")])?)?;
        let staging = slots.try_acquire_many(2)?;
        assert_eq!(service.active_uploads(), 0);
        let rejected = service.prepare_upload(ticket, owner, offer.missing[0], BlobEncoding::Raw);
        assert!(matches!(rejected, Err(error) if error.is::<NativeServiceBusy>()));
        drop(staging);
        let (claim, stage) =
            service.prepare_upload(ticket, owner, offer.missing[0], BlobEncoding::Raw)?;
        assert_eq!(service.active_uploads(), 1);
        assert!(slots.try_acquire_many(2).is_err());
        drop((claim, stage));
        assert_eq!(service.active_uploads(), 0);
        let _staging = slots.try_acquire_many(2)?;
        Ok(())
    }

    #[tokio::test]
    async fn local_ingress_broken_source_releases_claim_without_retrying() -> Result<()> {
        struct BrokenSource(usize);
        impl std::io::Read for BrokenSource {
            fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
                self.0 += 1;
                Err(std::io::Error::from_raw_os_error(libc::EPIPE))
            }
        }
        let dir = tempfile::tempdir()?;
        let service = Arc::new(TreeIngress::new(NativeStore::open(dir.path())?, limits())?);
        let owner = PeerId::from_digest([1; 32]);
        let ticket = Ticket(rand::random());
        let tree = manifest(&[("a", b"alpha")])?;
        let offer = service.offer(ticket, owner, tree.clone())?;
        let mut source = BrokenSource(0);
        let error = service
            .upload_reader(
                ticket,
                owner,
                offer.missing[0],
                BlobEncoding::Raw,
                &mut source,
            )
            .expect_err("broken caller must not be interpreted as busy");
        assert!(error.is::<crate::LocalUploadError>());
        assert!(!error.is::<NativeServiceBusy>());
        assert_eq!(
            error
                .downcast_ref::<std::io::Error>()
                .and_then(std::io::Error::raw_os_error),
            Some(libc::EPIPE)
        );
        assert_eq!(source.0, 1);
        let error = service
            .upload_reader(
                ticket,
                owner,
                offer.missing[0],
                BlobEncoding::Raw,
                &b"alph"[..],
            )
            .expect_err("short caller must not be interpreted as a transport failure");
        assert!(error.is::<crate::LocalUploadError>());
        assert!(!error.is::<NativeServiceBusy>());
        assert_eq!(service.active_uploads(), 0);
        assert_eq!(
            service.offer(ticket, owner, tree.clone())?.missing,
            offer.missing
        );
        service.upload_reader(
            ticket,
            owner,
            offer.missing[0],
            BlobEncoding::Raw,
            &b"alpha"[..],
        )?;
        assert_eq!(service.commit(ticket).await?, tree.id()?);
        Ok(())
    }

    #[tokio::test]
    async fn authorized_ingress_is_idempotent_and_pins_exact_tree() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = NativeStore::open(dir.path())?;
        let service = Arc::new(TreeIngress::new(store.clone(), limits())?);
        let owner = PeerId::from_digest([1; 32]);
        let other = PeerId::from_digest([2; 32]);
        let ticket = Ticket(rand::random());
        let tree = manifest(&[("a", b"alpha"), ("b", b"beta")])?;
        let offer = service.offer(ticket, owner, tree.clone())?;
        assert_eq!(offer.id, tree.id()?);
        assert_eq!(offer.missing.len(), 2);
        assert_eq!(service.offer(ticket, owner, tree.clone())?, offer);
        assert!(service.offer(ticket, other, tree.clone()).is_err());
        assert!(
            service
                .offer(ticket, owner, manifest(&[("a", b"other")])?)
                .is_err()
        );
        assert!(
            service
                .prepare_upload(ticket, other, offer.missing[0], BlobEncoding::Raw)
                .is_err()
        );
        let (claim, stage) =
            service.prepare_upload(ticket, owner, offer.missing[0], BlobEncoding::Raw)?;
        assert!(
            service
                .prepare_upload(ticket, owner, offer.missing[1], BlobEncoding::Raw)
                .is_err()
        );
        assert!(service.commit(ticket).await.is_err());
        drop((claim, stage));
        supply(&service, ticket, owner, b"alpha")?;
        supply(&service, ticket, owner, b"beta")?;
        assert_eq!(service.offer(ticket, owner, tree.clone())?.missing, []);
        assert_eq!(service.commit(ticket).await?, tree.id()?);
        assert_eq!(service.commit(ticket).await?, tree.id()?);
        let blob = offer.missing[0];
        assert_eq!(store.evict_tree(tree.id()?)?, crate::Eviction::Pinned);
        assert!(store.open_available_physical(blob)?.is_some());
        service.release(ticket)?;
        assert!(service.renew(ticket).is_err());
        store.evict_tree(tree.id()?)?;
        store.collect_garbage(32)?;
        assert!(store.open_available_physical(blob)?.is_none());
        Ok(())
    }

    #[tokio::test]
    async fn release_reclaims_partial_ingress_and_never_resurrects_ticket() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = NativeStore::open(dir.path())?;
        let service = Arc::new(TreeIngress::new(store.clone(), limits())?);
        let owner = PeerId::from_digest([1; 32]);
        let ticket = Ticket(rand::random());
        let offer = service.offer(ticket, owner, manifest(&[("a", b"alpha")])?)?;
        let (claim, mut stage) =
            service.prepare_upload(ticket, owner, offer.missing[0], BlobEncoding::Raw)?;
        stage.read_from(&b"alpha"[..])?;
        service.release(ticket)?;
        assert!(claim.finish(stage.finish()?).is_err());
        assert!(service.commit(ticket).await.is_err());
        let error = service
            .refresh(ticket)
            .expect_err("observing a retired ticket must not allocate a new lease");
        assert_eq!(
            error.downcast_ref::<NativeLeaseRejected>(),
            Some(&NativeLeaseRejected::Expired)
        );
        assert_eq!(service.registry()?.bytes, 0);
        assert_eq!(store.stats()?.blobs, 0);
        Ok(())
    }

    fn single_blob_capacity_store(
        dir: &std::path::Path,
        payload: &[u8],
    ) -> Result<(NativeStore, u64)> {
        let probe_dir = tempfile::tempdir_in(dir)?;
        let probe = NativeStore::open(probe_dir.path())?;
        let footprint = probe.stage(payload)?.allocated_bytes();
        drop(probe);
        probe_dir.close()?;
        let store = NativeStore::open_managed(
            1,
            dir,
            dir,
            crate::SpacePolicy {
                min_available_bytes: 1,
                target_available_bytes: 1,
                max_resident_bytes: Some(footprint),
                target_resident_bytes: Some(footprint),
                max_evictions_per_pass: 8,
                gc_batch: 8,
            },
        )?;
        Ok((store, footprint))
    }

    fn large_ingress_service(store: &NativeStore, metadata_mib: usize) -> Result<Arc<TreeIngress>> {
        Ok(Arc::new(TreeIngress::new(
            store.clone(),
            TreeIngressLimits {
                metadata_bytes: metadata_mib * 1024 * 1024,
                ..limits()
            },
        )?))
    }

    fn repeated_payloads(count: u32, repeats: usize) -> Vec<Vec<u8>> {
        (0..count)
            .map(|i| i.to_le_bytes().repeat(repeats))
            .collect()
    }

    fn repeated_tree(entries: usize, payloads: &[Vec<u8>]) -> Result<TreeManifest> {
        let names = (0..entries)
            .map(|i| format!("file-{i:08}"))
            .collect::<Vec<_>>();
        let parts = names
            .iter()
            .enumerate()
            .map(|(i, name)| (name.as_str(), payloads[i % payloads.len()].as_slice()))
            .collect::<Vec<_>>();
        manifest(&parts)
    }

    fn concurrent_resident_offers(
        service: &TreeIngress,
        owner: PeerId,
        declarations: Vec<(Ticket, TreeManifest)>,
        id: TreeId,
    ) -> Result<()> {
        std::thread::scope(|scope| {
            let offers = declarations
                .into_iter()
                .map(|(ticket, declaration)| {
                    scope.spawn(move || service.offer(ticket, owner, declaration))
                })
                .collect::<Vec<_>>();
            for offer in offers {
                let offer = offer
                    .join()
                    .map_err(|_| anyhow::anyhow!("concurrent offer panicked"))??;
                assert_eq!(offer.id, id);
                assert_eq!(offer.missing, [] as [BlobRef; 0]);
            }
            Ok(())
        })
    }

    #[tokio::test]
    async fn verified_ingress_reuses_declaration_and_shared_pins_until_durable_reopen() -> Result<()>
    {
        use crate::store::reservation_observation::{TreeWork, Work};
        use std::io::Read;

        let dir = tempfile::tempdir()?;
        let store = NativeStore::open(dir.path())?;
        let service = large_ingress_service(&store, 8)?;
        let owner = PeerId::from_digest([1; 32]);
        let payloads = repeated_payloads(16, 32);
        let tree = repeated_tree(512, &payloads)?;
        let id = tree.id()?;
        let ticket = Ticket(rand::random());
        let offer = service.offer(ticket, owner, tree.clone())?;
        assert_eq!(offer.id, id);
        assert_eq!(offer.missing.len(), payloads.len());
        let expected = |count| TreeWork {
            verifications: count,
            verified_entries: count * tree.entries.len(),
            closure_entries: count * payloads.len(),
            charges: count,
            ..TreeWork::default()
        };
        assert_eq!(store.take_tree_work(), expected(1));
        let proof = {
            let session = service.get(ticket)?;
            let session = TreeIngress::session(&session)?;
            let Phase::Pending(pending) = &session.phase else {
                anyhow::bail!("new input should require upload");
            };
            let proof = Arc::clone(&pending.tree);
            drop(session);
            proof
        };
        let charged = service.registry()?.bytes;
        assert_eq!(service.offer(ticket, owner, tree.clone())?, offer);
        assert_eq!(service.registry()?.bytes, charged);
        assert_eq!(store.take_tree_work(), TreeWork::default());
        for bytes in &payloads {
            supply(&service, ticket, owner, bytes)?;
        }
        assert_eq!(service.commit(ticket).await?, id);
        // No second verification, decode, or closure allocation on publication.
        assert_eq!(store.take_tree_work(), TreeWork::default());
        let lease = store
            .lookup_shared_tree(id)?
            .context("missing live input")?;
        assert!(std::ptr::eq(lease.manifest(), proof.manifest()));
        assert!(std::ptr::eq(lease.blobs(), proof.blobs()));
        assert_eq!(lease.manifest(), &tree);
        for bytes in &payloads {
            let mut actual = Vec::new();
            lease
                .open_blob(ContentId::of(bytes))?
                .read_to_end(&mut actual)?;
            assert_eq!(&actual, bytes);
        }
        drop(proof);
        store.take_reservation_work();
        let tickets = (0..8).map(|_| Ticket(rand::random())).collect::<Vec<_>>();
        let declarations = tickets
            .iter()
            .map(|&ticket| (ticket, tree.clone()))
            .collect();
        concurrent_resident_offers(&service, owner, declarations, id)?;
        assert_eq!(store.take_tree_work(), expected(tickets.len()));
        // Live lease: no disk manifest decode, presence probe, or new root pin.
        assert_eq!(store.take_reservation_work(), Work::default());
        for &ticket in &tickets {
            let session = service.get(ticket)?;
            let session = TreeIngress::session(&session)?;
            let Phase::Ready(warm) = &session.phase else {
                anyhow::bail!("resident input should be ready");
            };
            let same = Arc::ptr_eq(warm, &lease);
            drop(session);
            assert!(same);
        }
        service.release(ticket)?;
        drop(lease);
        assert_eq!(store.evict_tree(id)?, crate::Eviction::Pinned);
        assert_eq!(store.collect_garbage(32)?.blobs, 0);
        for ticket in tickets {
            assert_eq!(service.commit(ticket).await?, id);
            service.release(ticket)?;
        }
        assert_eq!(service.registry()?.bytes, 0);
        drop((service, store));
        verify_cold_reopened_tree(dir.path(), ticket, owner, &tree, id, payloads.len()).await
    }

    async fn verify_cold_reopened_tree(
        dir: &std::path::Path,
        ticket: Ticket,
        owner: PeerId,
        tree: &TreeManifest,
        id: TreeId,
        distinct_blobs: usize,
    ) -> Result<()> {
        use crate::store::reservation_observation::{TreeWork, Work};
        // A cold reopened store must independently check the durable record
        // and every physical member, but needs no second manifest digest.
        let store = NativeStore::open(dir)?;
        let service = large_ingress_service(&store, 8)?;
        let offer = service.offer(ticket, owner, tree.clone())?;
        assert_eq!(offer.id, id);
        assert_eq!(offer.missing, [] as [BlobRef; 0]);
        assert_eq!(
            store.take_tree_work(),
            TreeWork {
                decodes: 1,
                decoded_entries: tree.entries.len(),
                verifications: 1,
                verified_entries: tree.entries.len(),
                closure_entries: distinct_blobs,
                charges: 1,
            }
        );
        assert_eq!(
            store.take_reservation_work(),
            Work {
                probes: distinct_blobs,
                tree_pins: 1,
                ..Work::default()
            }
        );
        assert_eq!(service.commit(ticket).await?, id);
        assert_eq!(store.evict_tree(id)?, crate::Eviction::Pinned);
        service.release(ticket)?;
        assert!(matches!(
            store.evict_tree(id)?,
            crate::Eviction::Removed { .. }
        ));
        assert_eq!(
            store.collect_garbage(32)?.blobs,
            u64::try_from(distinct_blobs)?
        );
        Ok(())
    }

    #[tokio::test]
    async fn invalid_ingress_declarations_and_payloads_do_not_change_a_bound_ticket() -> Result<()>
    {
        let dir = tempfile::tempdir()?;
        let store = NativeStore::open(dir.path())?;
        let service = Arc::new(TreeIngress::new(store.clone(), limits())?);
        let owner = PeerId::from_digest([1; 32]);
        let other = PeerId::from_digest([2; 32]);
        let ticket = Ticket(rand::random());
        let tree = manifest(&[("a", b"alpha")])?;
        let malformed = manifest(&[("undeclared/child", b"alpha")])?;
        assert!(service.offer(ticket, owner, malformed.clone()).is_err());
        assert_eq!(service.registry()?.bytes, 0);
        let offer = service.offer(ticket, owner, tree.clone())?;
        let charge = service.registry()?.bytes;
        let mut changed = tree.clone();
        changed.root.modified.seconds += 1;
        assert!(service.offer(ticket, owner, changed).is_err());
        assert!(service.offer(ticket, owner, malformed).is_err());
        assert!(matches!(
            service.offer(ticket, other, tree.clone()),
            Err(error) if error.downcast_ref::<NativeLeaseRejected>() == Some(&NativeLeaseRejected::Unauthorized)
        ));
        assert_eq!(service.registry()?.bytes, charge);
        assert_eq!(service.offer(ticket, owner, tree.clone())?, offer);
        assert!(service.commit(ticket).await.is_err());
        assert!(
            service
                .upload_reader(
                    ticket,
                    owner,
                    offer.missing[0],
                    BlobEncoding::Raw,
                    &b"wrong"[..]
                )
                .is_err()
        );
        assert_eq!(service.refresh(ticket)?, offer);
        assert_eq!(store.stats()?.trees, 0);
        supply(&service, ticket, owner, b"alpha")?;
        assert_eq!(service.commit(ticket).await?, tree.id()?);
        assert!(service.offer(ticket, other, tree.clone()).is_err());
        assert_eq!(service.offer(ticket, owner, tree)?.missing, []);
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn release_during_publication_does_not_resurrect_ingress_ticket() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = NativeStore::open(dir.path())?;
        let service = Arc::new(TreeIngress::new(store.clone(), limits())?);
        let owner = PeerId::from_digest([1; 32]);
        let ticket = Ticket(rand::random());
        let tree = manifest(&[("a", b"alpha")])?;
        let id = tree.id()?;
        service.offer(ticket, owner, tree.clone())?;
        supply(&service, ticket, owner, b"alpha")?;
        let (entered, resume) = store.pause_next_reservation()?;
        let commit = {
            let service = Arc::clone(&service);
            tokio::spawn(async move { service.commit(ticket).await })
        };
        tokio::task::spawn_blocking(move || entered.recv_timeout(Duration::from_secs(10)))
            .await??;
        assert!(
            matches!(service.offer(ticket, owner, tree), Err(error) if error.is::<NativeServiceBusy>())
        );
        service.release(ticket)?;
        resume.send(())?;
        let error = commit
            .await?
            .expect_err("released ticket must not acquire a lease");
        assert_eq!(
            error.downcast_ref::<NativeLeaseRejected>(),
            Some(&NativeLeaseRejected::Expired)
        );
        assert!(service.refresh(ticket).is_err());
        assert_eq!(service.registry()?.bytes, 0);
        let lease = store
            .lookup_tree(id)?
            .context("owned publication must finish durably")?;
        assert_eq!(lease.id(), id);
        drop(lease);
        assert!(matches!(
            store.evict_tree(id)?,
            crate::Eviction::Removed { .. }
        ));
        Ok(())
    }

    #[tokio::test]
    async fn retryable_resident_pressure_preserves_verified_ingress_stages() -> Result<()> {
        let dir = crate::store::immediate_allocation_tempdir()?;
        let (store, footprint) = single_blob_capacity_store(dir.path(), b"first")?;
        let service = Arc::new(TreeIngress::new(store.clone(), limits())?);
        let owner = PeerId::from_digest([1; 32]);
        let a = Ticket(rand::random());
        let b = Ticket(rand::random());
        let first = manifest(&[("first", b"first")])?;
        let second = manifest(&[("second", b"other")])?;
        service.offer(a, owner, first.clone())?;
        supply(&service, a, owner, b"first")?;
        assert_eq!(service.commit(a).await?, first.id()?);
        service.offer(b, owner, second.clone())?;
        supply(&service, b, owner, b"other")?;
        store.take_tree_work();
        let error = service
            .commit(b)
            .await
            .expect_err("pinned resident quota must prevent publication");
        assert!(error.is::<crate::StageSpaceExhausted>());
        assert!(
            service.refresh(b)?.missing.is_empty(),
            "stage lost on retryable pressure"
        );
        assert_eq!(
            store.take_tree_work(),
            crate::store::reservation_observation::TreeWork::default()
        );
        assert_eq!(store.evict_tree(first.id()?)?, crate::Eviction::Pinned);
        service.release(a)?;
        let reclaimed = store.maintain_space()?.context("missing space policy")?;
        assert_eq!(reclaimed.evicted_roots, 1);
        assert!(reclaimed.target_satisfied);
        assert_eq!(service.commit(b).await?, second.id()?);
        assert_eq!(
            store.take_tree_work(),
            crate::store::reservation_observation::TreeWork::default()
        );
        assert_eq!(store.stats()?.allocated_bytes, footprint);
        assert_eq!(store.space_status()?.staged_bytes, Some(0));
        Ok(())
    }

    #[tokio::test]
    #[ignore = "large ingress-to-durable-publication benchmark"]
    async fn benchmark_verified_tree_ingress() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = NativeStore::open(dir.path())?;
        let service = large_ingress_service(&store, 128)?;
        let owner = PeerId::from_digest([1; 32]);
        let payloads = repeated_payloads(256, 1024);
        let tree = repeated_tree(20_000, &payloads)?;
        let id = tree.id()?;
        let ticket = Ticket(rand::random());
        let declaration = tree.clone();
        let started = Instant::now();
        let offer = service.offer(ticket, owner, declaration)?;
        let cold_offer = started.elapsed();
        assert_eq!(offer.missing.len(), payloads.len());
        for payload in &payloads {
            supply(&service, ticket, owner, payload)?;
        }
        let upload = started.elapsed().saturating_sub(cold_offer);
        let before_commit = Instant::now();
        assert_eq!(service.commit(ticket).await?, id);
        let cold_commit = before_commit.elapsed();
        eprintln!(
            "cold offer={cold_offer:?}, upload={upload:?}, durable commit={cold_commit:?}, total={:?}, work={:?}, reservations={:?}",
            started.elapsed(),
            store.take_tree_work(),
            store.take_reservation_work()
        );
        let declaration = tree.clone();
        let started = Instant::now();
        assert_eq!(
            service.offer(ticket, owner, declaration)?.missing,
            [] as [BlobRef; 0]
        );
        eprintln!(
            "exact replay={:?}, work={:?}, reservations={:?}",
            started.elapsed(),
            store.take_tree_work(),
            store.take_reservation_work()
        );
        let declaration = tree.clone();
        let warm_ticket = Ticket(rand::random());
        let started = Instant::now();
        assert_eq!(
            service.offer(warm_ticket, owner, declaration)?.missing,
            [] as [BlobRef; 0]
        );
        assert_eq!(service.commit(warm_ticket).await?, id);
        eprintln!(
            "warm offer+commit={:?}, work={:?}, reservations={:?}",
            started.elapsed(),
            store.take_tree_work(),
            store.take_reservation_work()
        );
        let declarations = (0..8)
            .map(|_| (Ticket(rand::random()), tree.clone()))
            .collect::<Vec<_>>();
        let started = Instant::now();
        concurrent_resident_offers(&service, owner, declarations, id)?;
        eprintln!(
            "8 concurrent warm offers={:?}, work={:?}, reservations={:?}",
            started.elapsed(),
            store.take_tree_work(),
            store.take_reservation_work()
        );
        Ok(())
    }

    #[tokio::test]
    async fn duplicate_ingress_admits_only_actual_resident_allocation() -> Result<()> {
        let dir = crate::store::immediate_allocation_tempdir()?;
        let (store, footprint) = single_blob_capacity_store(dir.path(), b"object")?;
        let service = Arc::new(TreeIngress::new(store.clone(), limits())?);
        let owner = PeerId::from_digest([1; 32]);
        let first = manifest(&[("first", b"object")])?;
        let second = manifest(&[("second", b"object")])?;
        let a = Ticket(rand::random());
        let b = Ticket(rand::random());
        service.offer(a, owner, first.clone())?;
        service.offer(b, owner, second.clone())?;
        supply(&service, a, owner, b"object")?;
        supply(&service, b, owner, b"object")?;
        assert_eq!(store.space_status()?.staged_bytes, Some(2 * footprint));
        assert_eq!(service.commit(a).await?, first.id()?);
        assert_eq!(service.commit(b).await?, second.id()?);
        assert_eq!(store.stats()?.blobs, 1);
        assert_eq!(store.stats()?.allocated_bytes, footprint);
        let status = store.space_status()?;
        assert_eq!(status.forecast_bytes, Some(0));
        assert_eq!(status.staged_bytes, Some(0));
        assert_eq!(status.reserved_bytes, Some(0));
        Ok(())
    }
}
