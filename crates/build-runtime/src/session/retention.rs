//! Build-scoped remote retention. Acquire a worker group before releasing
//! the original action lease, so GC never observes a pin gap.
use super::{
    Arc, BTreeMap, BlobRef, ContentId, Context, HashMap, Instant, Mutex, MutexGuard,
    NativeLeaseRejected, NativeServiceBusy, NativeSessions, Phase, Publisher, Ready, RemoteResult,
    Result, Ticket, anyhow, bail, ensure,
};

use std::collections::BTreeSet;

use crate::{
    OwnerLeaseError, PackageIdentity, PeerId, RemoteOwnerGroup, RemotePackage, ResultId,
    RetainedPackage, VerifiedOwnerManifest,
};

#[derive(Default)]
pub(super) struct RetentionGroups {
    state: Mutex<RetentionState>,
}

#[derive(Default)]
struct RetentionState {
    groups: HashMap<Ticket, Group>,
    by_owner: BTreeMap<PeerId, BTreeSet<Ticket>>,
}

impl RetentionState {
    fn insert(&mut self, ticket: Ticket, group: Group) {
        self.by_owner.entry(group.owner).or_default().insert(ticket);
        self.groups.insert(ticket, group);
    }

    fn remove(&mut self, ticket: &Ticket) -> Option<Group> {
        let group = self.groups.remove(ticket)?;
        if let std::collections::btree_map::Entry::Occupied(mut index) =
            self.by_owner.entry(group.owner)
        {
            index.get_mut().remove(ticket);
            if index.get().is_empty() {
                index.remove();
            }
        }
        Some(group)
    }
}

// A discovered package already owns an independent worker lease. An action
// or early tree lease belongs to its producer and must be acquired anew.
enum RetentionCandidate<'a, M: crate::OwnerManifest> {
    Borrowed(&'a crate::RemoteLease<M>),
    Discovered(crate::RemoteLease<M>),
}

impl<M: crate::OwnerManifest> RetentionCandidate<'_, M> {
    const fn lease(&self) -> &crate::RemoteLease<M> {
        match self {
            Self::Borrowed(lease) => lease,
            Self::Discovered(lease) => lease,
        }
    }
}

#[derive(Clone, Copy)]
enum RetainedObject {
    Result(ResultId),
    Package(PackageIdentity),
    Tree(crate::TreeId),
    Projection(PeerId),
}

struct Group {
    claimed: bool,
    owner: crate::PeerId,
    expires: Instant,
    metadata_bytes: u64,
    results: BTreeMap<ResultId, Arc<RemoteResult>>,
    packages: BTreeMap<PackageIdentity, Arc<RemotePackage>>,
    trees: BTreeMap<crate::TreeId, Arc<crate::RemoteTree>>,
    workers: BTreeMap<PeerId, Arc<RemoteOwnerGroup>>,
    blobs: BTreeMap<ContentId, (u64, RetainedObject)>,
    projections: BTreeMap<ContentId, BlobRef>,
    add_gate: Arc<tokio::sync::Mutex<()>>,
}

impl RetentionGroups {
    fn lock(&self) -> Result<MutexGuard<'_, RetentionState>> {
        self.state
            .lock()
            .map_err(|_| anyhow!("native retention map poisoned"))
    }

    pub(super) fn count(&self) -> Result<usize> {
        Ok(self.lock()?.groups.len())
    }

    #[cfg(test)]
    pub(super) fn indexed_count(&self) -> Result<usize> {
        Ok(self.lock()?.by_owner.values().map(BTreeSet::len).sum())
    }

    pub(super) fn reap(&self, now: Instant) -> Result<usize> {
        let expired = {
            let mut state = self.lock()?;
            let tickets = state
                .groups
                .iter()
                .filter_map(|(ticket, group)| (group.expires <= now).then_some(*ticket))
                .collect::<Vec<_>>();
            let expired = tickets
                .iter()
                .filter_map(|ticket| state.remove(ticket))
                .collect::<Vec<_>>();
            drop(state);
            expired
        };
        Ok(expired.len())
    }
    /// The tree delivery already authorized each exact blob. Only groups
    /// owned by its authenticated origin can supply additional owner evidence.
    /// This lookup neither extends retention deadlines nor pins new objects.
    pub(super) fn input_sources(
        &self,
        origin: PeerId,
        receiver: PeerId,
        blobs: &[BlobRef],
    ) -> Result<Vec<Option<PeerId>>> {
        let state = self.lock()?;
        let now = Instant::now();
        let groups = state
            .by_owner
            .get(&origin)
            .into_iter()
            .flatten()
            .filter_map(|ticket| state.groups.get(ticket))
            .filter(|group| group.expires > now)
            .collect::<Vec<_>>();
        let sources = blobs
            .iter()
            .map(|&blob| {
                groups
                    .iter()
                    .filter(|group| group.blobs.contains_key(&blob.id))
                    .filter_map(|group| group.source(blob).ok())
                    .min_by_key(|peer| (*peer != receiver, *peer))
            })
            .collect();
        drop(state);
        Ok(sources)
    }
}

impl Group {
    fn touch(&mut self, peer: crate::PeerId, deadline: Instant) -> Result<()> {
        if self.owner != peer {
            return Err(NativeLeaseRejected::Unauthorized.into());
        }
        if self.expires <= Instant::now() {
            return Err(NativeLeaseRejected::Expired.into());
        }
        ensure!(
            self.workers.values().all(|worker| worker.valid()),
            NativeLeaseRejected::Expired
        );
        self.expires = deadline;
        self.claimed = true;
        Ok(())
    }

    fn admission_charge(
        &self,
        manifest: &impl serde::Serialize,
        blobs: &BTreeMap<ContentId, u64>,
        max_metadata: u64,
    ) -> Result<u64> {
        let bytes = sccache_binary_codec::encoding()
            .encoded_size(manifest)?
            .checked_add(u64::try_from(blobs.len())?.saturating_mul(128))
            .and_then(|bytes| bytes.checked_add(256))
            .context("native retention metadata size overflow")?;
        let next = self
            .metadata_bytes
            .checked_add(bytes)
            .context("native retention metadata size overflow")?;
        ensure!(
            next <= max_metadata,
            "native retention metadata capacity exceeded"
        );
        for (&blob, &size) in blobs {
            ensure!(
                self.blobs
                    .get(&blob)
                    .is_none_or(|(previous, _)| *previous == size),
                "conflicting retained content length"
            );
        }
        Ok(next)
    }

    fn prepare_add<M: crate::OwnerManifest + serde::Serialize>(
        &self,
        verified: &VerifiedOwnerManifest<M>,
        limit: u64,
        already_retained: &impl Fn(&Self, &VerifiedOwnerManifest<M>) -> Result<bool>,
    ) -> Result<Option<u64>> {
        if already_retained(self, verified)? {
            return Ok(None);
        }
        self.admission_charge(verified.manifest(), verified.blobs(), limit)
            .map(Some)
    }

    fn has_package(&self, verified: &VerifiedOwnerManifest<RetainedPackage>) -> Result<bool> {
        let Some(previous) = self.packages.get(&verified.id()) else {
            return Ok(false);
        };
        ensure!(
            previous.manifest().receipt == verified.manifest().receipt,
            "package identity changed"
        );
        Ok(true)
    }

    fn register<M: crate::OwnerManifest>(
        &mut self,
        lease: &crate::RemoteLease<M>,
        object: RetainedObject,
        next_bytes: u64,
    ) {
        for (&blob, &size) in lease.blobs() {
            self.blobs
                .entry(blob)
                .and_modify(|previous| {
                    // A materialized original is a stronger source than a view.
                    if matches!(previous.1, RetainedObject::Projection(_)) {
                        *previous = (size, object);
                    }
                })
                .or_insert((size, object));
        }
        self.workers
            .entry(lease.worker())
            .or_insert_with(|| lease.group());
        self.metadata_bytes = next_bytes;
    }

    fn insert(&mut self, lease: Arc<RemoteResult>, next_bytes: u64) {
        let id = lease.id();
        self.register(&lease, RetainedObject::Result(id), next_bytes);
        self.results.insert(id, lease);
    }

    fn insert_package(&mut self, lease: Arc<RemotePackage>, next_bytes: u64) {
        let id = lease.id();
        self.register(&lease, RetainedObject::Package(id), next_bytes);
        self.packages.insert(id, lease);
    }

    fn insert_tree(&mut self, lease: Arc<crate::RemoteTree>, next_bytes: u64) {
        let id = lease.id();
        self.register(&lease, RetainedObject::Tree(id), next_bytes);
        self.trees.insert(id, lease);
    }

    fn source(&self, blob: BlobRef) -> Result<PeerId> {
        let (size, object) = self
            .blobs
            .get(&blob.id)
            .context("undeclared retained blob")?;
        ensure!(*size == blob.size, "incorrect retained blob length");
        match object {
            RetainedObject::Result(id) => {
                let lease = self.results.get(id).context("retained result missing")?;
                ensure!(lease.valid(), NativeLeaseRejected::Expired);
                Ok(lease.worker())
            }
            RetainedObject::Package(id) => {
                let lease = self.packages.get(id).context("retained package missing")?;
                ensure!(lease.valid(), NativeLeaseRejected::Expired);
                Ok(lease.worker())
            }
            RetainedObject::Tree(id) => {
                let lease = self.trees.get(id).context("retained tree missing")?;
                ensure!(lease.valid(), NativeLeaseRejected::Expired);
                Ok(lease.worker())
            }
            RetainedObject::Projection(worker) => {
                let group = self
                    .workers
                    .get(worker)
                    .context("retained projection owner missing")?;
                ensure!(group.valid(), NativeLeaseRejected::Expired);
                Ok(*worker)
            }
        }
    }
}

mod projection;

impl NativeSessions {
    // All operations on a live retention group share the authorization,
    // expiration and renewal contract. The registry lock never spans an await.
    fn with_retention_group<T>(
        &self,
        ticket: Ticket,
        owner: PeerId,
        operation: impl FnOnce(&mut Group) -> Result<T>,
    ) -> Result<T> {
        let mut groups = self.retained.lock()?;
        let group = groups
            .groups
            .get_mut(&ticket)
            .ok_or(NativeLeaseRejected::Expired)?;
        group.touch(owner, self.deadline())?;
        let result = operation(group);
        drop(groups);
        result
    }

    /// Start a bounded, peer-owned retention group independent of compile
    /// admission slots. One group can pin thousands of successful actions.
    /// # Errors
    /// Returns an error if the retention group limit is exhausted.
    pub fn open_retention(&self, owner: crate::PeerId) -> Result<Ticket> {
        let mut groups = self.retained.lock()?;
        if groups.groups.len() >= self.limits.max_sessions {
            drop(groups);
            self.retained.reap(Instant::now())?;
            groups = self.retained.lock()?;
        }
        ensure!(
            groups.groups.len() < self.limits.max_sessions,
            NativeServiceBusy
        );
        let ticket = loop {
            let ticket = Ticket(rand::random());
            if !groups.groups.contains_key(&ticket) {
                break ticket;
            }
        };
        groups.insert(
            ticket,
            Group {
                claimed: false,
                owner,
                expires: self.deadline(),
                metadata_bytes: 0,
                results: BTreeMap::new(),
                packages: BTreeMap::new(),
                trees: BTreeMap::new(),
                workers: BTreeMap::new(),
                blobs: BTreeMap::new(),
                projections: BTreeMap::new(),
                add_gate: Arc::new(tokio::sync::Mutex::new(())),
            },
        );
        drop(groups);
        Ok(ticket)
    }

    /// Retain a committed result before closing the original action ticket.
    /// Idempotent for an identical result; a refresh cannot substitute another
    /// result for the one actually observed by this caller.
    /// # Errors
    /// Returns an error for an unauthorized, uncommitted or inconsistent result.
    pub async fn retain_result(
        &self,
        group: Ticket,
        action: Ticket,
        expected: ResultId,
        owner: crate::PeerId,
    ) -> Result<()> {
        let session = self.get(action)?;
        let lease = {
            let mut state = Self::lock(&session)?;
            self.authorize_reader(&mut state, Publisher::Client)?;
            ensure!(
                state
                    .allocation
                    .as_ref()
                    .is_none_or(|allocation| allocation.requester == owner),
                "native retention requester differs from action owner"
            );
            let Phase::Ready(Ready::Result(lease)) = &state.phase else {
                bail!("only committed results can be retained");
            };
            let lease = Arc::clone(lease);
            drop(state);
            lease
        };
        ensure!(
            lease.manifest().success(),
            "failed execution is not an intermediate producer"
        );
        ensure!(
            lease.id() == expected,
            "native retained result differs from observed result"
        );
        self.retain_verified_lease(
            group,
            RetentionCandidate::Borrowed(&lease),
            owner,
            |group, verified| Ok(group.results.contains_key(&verified.id())),
            Group::insert,
        )
        .await
    }

    // Transfer a producer's independent tree lease to the requesting build.
    pub(super) async fn retain_early_tree(
        &self,
        group: Ticket,
        lease: &crate::RemoteTree,
        owner: PeerId,
    ) -> Result<()> {
        self.retain_verified_lease(
            group,
            RetentionCandidate::Borrowed(lease),
            owner,
            |group, verified| Ok(group.trees.contains_key(&verified.id())),
            Group::insert_tree,
        )
        .await
    }

    // All immutable objects use the same serialized admission and commit.
    // Discovery and producer leases remain live until the new group owns them.
    async fn retain_verified_lease<M: crate::OwnerManifest + serde::Serialize>(
        &self,
        ticket: Ticket,
        candidate: RetentionCandidate<'_, M>,
        owner: PeerId,
        already_retained: impl Fn(&Group, &VerifiedOwnerManifest<M>) -> Result<bool>,
        insert: impl FnOnce(&mut Group, Arc<crate::RemoteLease<M>>, u64),
    ) -> Result<()> {
        let worker = candidate.lease().worker();
        let verified = candidate.lease().verified_manifest();
        let limit = u64::try_from(self.limits.max_manifest_cache_bytes)?;
        let gate =
            self.with_retention_group(ticket, owner, |group| Ok(Arc::clone(&group.add_gate)))?;
        let _add = gate.lock().await;
        let prepared = self.with_retention_group(ticket, owner, |group| {
            Ok(group
                .prepare_add(&verified, limit, &already_retained)?
                .map(|charge| (group.workers.get(&worker).cloned(), charge)))
        })?;
        let Some((worker_group, next_bytes)) = prepared else {
            return Ok(());
        };
        // An expired producer is no longer an authorized source for this
        // action. A newly discovered independent package lease, however,
        // never belonged to the build group and can be reacquired.
        if !candidate.lease().valid() {
            return match candidate {
                RetentionCandidate::Borrowed(_) => Err(NativeLeaseRejected::Expired.into()),
                RetentionCandidate::Discovered(_) => Err(NativeServiceBusy.into()),
            };
        }
        let existing_group = worker_group.is_some();
        let acquisition = if let Some(worker_group) = worker_group {
            worker_group.acquire(verified).await
        } else {
            match candidate {
                RetentionCandidate::Borrowed(_) => {
                    self.results.owners().acquire_on(worker, verified).await
                }
                RetentionCandidate::Discovered(lease) => Ok(Some(lease)),
            }
        };
        // No scheduler retention metadata has been committed yet. Capacity
        // pressure can be replayed without substituting a different result.
        // Losing an existing owner group, unlike failing to open a new one,
        // invalidates all of that build's previously retained objects.
        let acquired = acquisition
            .map_err(|error| match error.downcast_ref::<OwnerLeaseError>() {
                Some(OwnerLeaseError::Expired) if existing_group => {
                    error.context(NativeLeaseRejected::Expired)
                }
                Some(OwnerLeaseError::Capacity | OwnerLeaseError::Expired) => {
                    error.context(NativeServiceBusy)
                }
                None => error,
            })?
            .context("retained content unavailable on its worker")?;
        if !acquired.valid() {
            return if existing_group {
                Err(NativeLeaseRejected::Expired.into())
            } else {
                Err(NativeServiceBusy.into())
            };
        }
        self.with_retention_group(ticket, owner, |group| {
            insert(group, Arc::new(acquired), next_bytes);
            Ok(())
        })
    }

    /// Retain the exact verified original package on a physical worker.
    /// No client-provided tree can substitute for the worker's package index.
    /// # Errors
    /// Invalid provenance, unauthorized/expired group, or metadata limit.
    pub async fn retain_package(
        &self,
        group: Ticket,
        package: RetainedPackage,
        owner: PeerId,
    ) -> Result<bool> {
        let verified = VerifiedOwnerManifest::new(package)?;
        let limit = u64::try_from(self.limits.max_manifest_cache_bytes)?;
        let charge = self.with_retention_group(group, owner, |group| {
            group.prepare_add(&verified, limit, &Group::has_package)
        })?;
        if charge.is_none() {
            return Ok(true);
        }
        // Cold package discovery does not hold the build-wide publication
        // gate. Admission is checked again inside the shared commit path.
        let Some(provisional) = self
            .results
            .owners()
            .discover(None, &verified)
            .await?
            .into_lease()
        else {
            return Ok(false);
        };
        self.retain_verified_lease(
            group,
            RetentionCandidate::Discovered(provisional),
            owner,
            Group::has_package,
            Group::insert_package,
        )
        .await?;
        Ok(true)
    }

    /// Renew a build-wide lease, independent of the number of retained results.
    /// # Errors
    /// Returns an error for an expired or unauthorized group.
    pub fn renew_retention(
        &self,
        group: Ticket,
        owner: crate::PeerId,
    ) -> Result<crate::wire::LeaseRenewal> {
        self.with_retention_group(group, owner, |_| Ok(()))?;
        Ok(crate::wire::LeaseRenewal {
            valid_for: self.limits.idle_timeout,
        })
    }

    /// Authorize exact retained content for direct worker delivery.
    /// # Errors
    /// Returns an error for an expired group or undeclared content.
    pub fn retained_sources(
        &self,
        group: Ticket,
        owner: crate::PeerId,
        blobs: &[BlobRef],
    ) -> Result<Vec<PeerId>> {
        ensure!(
            !blobs.is_empty() && blobs.len() <= crate::wire::MAX_SOURCE_BATCH,
            "invalid retained source batch"
        );
        self.with_retention_group(group, owner, |group| {
            blobs.iter().map(|&blob| group.source(blob)).collect()
        })
    }

    /// Roll back an abandoned open reply only while the group is unclaimed.
    /// A renewal or any successful authorized use transfers ownership.
    /// # Errors
    /// Another owner supplied the ticket or the registry is unavailable.
    pub fn abandon_retention(&self, ticket: Ticket, owner: PeerId) -> Result<bool> {
        let removed = {
            let mut state = self.retained.lock()?;
            let Some(group) = state.groups.get(&ticket) else {
                return Ok(false);
            };
            ensure!(group.owner == owner, NativeLeaseRejected::Unauthorized);
            if group.claimed {
                return Ok(false);
            }
            state.remove(&ticket)
        };
        let released = removed.is_some();
        drop(removed);
        Ok(released)
    }

    /// Close a group, releasing all its content pins outside the registry lock.
    /// # Errors
    /// Returns an error for an unauthorized group or invalid registry.
    pub fn close_retention(&self, group: Ticket, owner: crate::PeerId) -> Result<()> {
        let removed = {
            let mut groups = self.retained.lock()?;
            let current = groups
                .groups
                .get(&group)
                .ok_or(NativeLeaseRejected::Expired)?;
            ensure!(current.owner == owner, NativeLeaseRejected::Unauthorized);
            groups.remove(&group)
        };
        drop(removed);
        Ok(())
    }
}
