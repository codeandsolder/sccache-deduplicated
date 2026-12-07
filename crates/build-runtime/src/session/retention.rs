//! Build-scoped remote retention. Acquire a worker group before releasing
//! the original action lease, so GC never observes a pin gap.
use super::{
    Arc, BTreeMap, BlobRef, ContentId, Context, HashMap, Instant, Mutex, MutexGuard,
    NativeLeaseRejected, NativeSessions, Phase, Publisher, Ready, RemoteResult, Result, Ticket,
    anyhow, bail, ensure,
};
use std::collections::BTreeSet;

use crate::{
    PackageIdentity, PeerId, RemoteOwnerGroup, RemotePackage, ResultId, RetainedPackage,
    VerifiedOwnerManifest,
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

#[derive(Clone, Copy)]
enum RetainedObject {
    Result(ResultId),
    Package(PackageIdentity),
    Tree(crate::TreeId),
    Projection(PeerId),
}

struct Group {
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
        Ok(())
    }

    fn admission_charge(
        &self,
        manifest: &impl serde::Serialize,
        blobs: &BTreeMap<ContentId, u64>,
        max_metadata: u64,
    ) -> Result<u64> {
        let bytes = bincode::serialized_size(manifest)?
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
    /// Start a bounded, peer-owned retention group independent of compile
    /// admission slots. One group can pin thousands of successful actions.
    /// # Errors
    /// Returns an error if the retention group limit is exhausted.
    pub fn open_retention(&self, owner: crate::PeerId) -> Result<Ticket> {
        let mut groups = self.retained.lock()?;
        ensure!(
            groups.groups.len() < self.limits.max_sessions,
            "native retention group capacity exceeded"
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
            lease.id() == expected,
            "native retained result differs from observed result"
        );
        let gate = {
            let mut groups = self.retained.lock()?;
            let group = groups
                .groups
                .get_mut(&group)
                .context("unknown native retention group")?;
            group.touch(owner, self.deadline())?;
            let gate = Arc::clone(&group.add_gate);
            drop(groups);
            gate
        };
        // One acquisition per group at a time; the registry lock is never
        // held across worker RPCs. The action lease remains live throughout.
        let _add = gate.lock().await;
        let (worker_group, next_bytes) = {
            let mut groups = self.retained.lock()?;
            let group = groups
                .groups
                .get_mut(&group)
                .context("unknown native retention group")?;
            group.touch(owner, self.deadline())?;
            if group.results.contains_key(&expected) {
                return Ok(());
            }
            let next_bytes = group.admission_charge(
                lease.manifest(),
                lease.blobs(),
                u64::try_from(self.limits.max_manifest_cache_bytes)?,
            )?;
            let result = (group.workers.get(&lease.worker()).cloned(), next_bytes);
            drop(groups);
            result
        };
        let acquired = if let Some(worker_group) = worker_group {
            worker_group.acquire(lease.verified_manifest()).await?
        } else {
            // Each build owns independent remote groups. Do not retain an
            // action group shared by unrelated build consumers.
            self.results
                .owners()
                .acquire_on(lease.worker(), lease.verified_manifest())
                .await?
        }
        .context("retained result unavailable on its worker")?;
        ensure!(acquired.valid(), NativeLeaseRejected::Expired);
        let mut groups = self.retained.lock()?;
        let group = groups
            .groups
            .get_mut(&group)
            .context("unknown or expired native retention group")?;
        group.touch(owner, self.deadline())?;
        group.insert(Arc::new(acquired), next_bytes);
        drop(groups);
        Ok(())
    }

    // Transfer a producer's independent tree lease to the requesting build.
    // The provisional lease stays alive throughout the owner acquisition.
    pub(super) async fn retain_early_tree(
        &self,
        group: Ticket,
        lease: Arc<crate::RemoteTree>,
        owner: PeerId,
    ) -> Result<()> {
        let gate = {
            let mut groups = self.retained.lock()?;
            let group = groups
                .groups
                .get_mut(&group)
                .context("unknown native retention group")?;
            group.touch(owner, self.deadline())?;
            Arc::clone(&group.add_gate)
        };
        let _add = gate.lock().await;
        let (worker_group, next_bytes) = {
            let mut groups = self.retained.lock()?;
            let group = groups
                .groups
                .get_mut(&group)
                .context("unknown native retention group")?;
            group.touch(owner, self.deadline())?;
            if group.trees.contains_key(&lease.id()) {
                return Ok(());
            }
            let charge = group.admission_charge(
                lease.manifest(),
                lease.blobs(),
                u64::try_from(self.limits.max_manifest_cache_bytes)?,
            )?;
            (group.workers.get(&lease.worker()).cloned(), charge)
        };
        let acquired = if let Some(worker_group) = worker_group {
            worker_group.acquire(lease.verified_manifest()).await?
        } else {
            self.results
                .owners()
                .acquire_on(lease.worker(), lease.verified_manifest())
                .await?
        }
        .context("early artifact unavailable on its worker")?;
        ensure!(acquired.valid(), NativeLeaseRejected::Expired);
        let mut groups = self.retained.lock()?;
        let group = groups
            .groups
            .get_mut(&group)
            .context("unknown or expired native retention group")?;
        group.touch(owner, self.deadline())?;
        group.insert_tree(Arc::new(acquired), next_bytes);
        drop(groups);
        Ok(())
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
        let id = verified.id();
        let package = verified.manifest();
        let blobs = verified.blobs();
        let gate = {
            let mut groups = self.retained.lock()?;
            let group = groups
                .groups
                .get_mut(&group)
                .context("unknown native retention group")?;
            group.touch(owner, self.deadline())?;
            if let Some(previous) = group.packages.get(&id) {
                ensure!(
                    previous.manifest().receipt == package.receipt,
                    "package identity changed"
                );
                return Ok(true);
            }
            group.admission_charge(
                package,
                blobs,
                u64::try_from(self.limits.max_manifest_cache_bytes)?,
            )?;
            let gate = Arc::clone(&group.add_gate);
            drop(groups);
            gate
        };
        // Cold package lookups and worker discovery for unrelated packages
        // must not hold the build-wide publication gate.
        let Some(provisional) = self
            .results
            .owners()
            .discover(None, &verified)
            .await?
            .into_lease()
        else {
            return Ok(false);
        };
        let _add = gate.lock().await;
        let (existing, next_bytes) = {
            let mut groups = self.retained.lock()?;
            let group = groups
                .groups
                .get_mut(&group)
                .context("unknown native retention group")?;
            group.touch(owner, self.deadline())?;
            if let Some(previous) = group.packages.get(&id) {
                ensure!(
                    previous.manifest().receipt == package.receipt,
                    "package identity changed"
                );
                return Ok(true);
            }
            let charge = group.admission_charge(
                package,
                blobs,
                u64::try_from(self.limits.max_manifest_cache_bytes)?,
            )?;
            let result = (group.workers.get(&provisional.worker()).cloned(), charge);
            drop(groups);
            result
        };
        let acquired = if let Some(existing) = existing {
            // The discovery lease pins the verified package index until the
            // build's shared worker group has acquired it.
            existing
                .acquire(verified)
                .await?
                .context("resident package lost during retention")?
        } else {
            provisional
        };
        ensure!(acquired.valid(), NativeLeaseRejected::Expired);
        let mut groups = self.retained.lock()?;
        let group = groups
            .groups
            .get_mut(&group)
            .context("unknown or expired native retention group")?;
        group.touch(owner, self.deadline())?;
        group.insert_package(Arc::new(acquired), next_bytes);
        drop(groups);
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
        self.retained
            .lock()?
            .groups
            .get_mut(&group)
            .ok_or(NativeLeaseRejected::Expired)?
            .touch(owner, self.deadline())?;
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
        let mut groups = self.retained.lock()?;
        let group = groups
            .groups
            .get_mut(&group)
            .context("unknown or expired native retention group")?;
        group.touch(owner, self.deadline())?;
        let sources = blobs.iter().map(|&blob| group.source(blob)).collect();
        drop(groups);
        sources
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
                .context("unknown native retention group")?;
            ensure!(
                current.owner == owner,
                "native retention group belongs to another peer"
            );
            groups.remove(&group)
        };
        drop(removed);
        Ok(())
    }
}
