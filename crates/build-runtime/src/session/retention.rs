//! Build-scoped remote retention. Acquire a worker group before releasing
//! the original action lease, so GC never observes a pin gap.
use super::{
    Arc, BTreeMap, BlobRef, ContentId, Context, HashMap, Instant, Mutex, MutexGuard,
    NativeLeaseRejected, NativeSessions, Phase, Publisher, Ready, RemoteResult, Result, Ticket,
    anyhow, bail, ensure,
};
use crate::{PeerId, RemoteOwnerGroup, RemoteTree, ResultId, TreeId, TreeManifest};

#[derive(Default)]
pub(super) struct RetentionGroups {
    groups: Mutex<HashMap<Ticket, Group>>,
}

#[derive(Clone, Copy)]
enum RetainedObject {
    Result(ResultId),
    Tree(TreeId),
}

struct Group {
    owner: crate::PeerId,
    expires: Instant,
    metadata_bytes: u64,
    results: BTreeMap<ResultId, Arc<RemoteResult>>,
    trees: BTreeMap<TreeId, Arc<RemoteTree>>,
    workers: BTreeMap<PeerId, Arc<RemoteOwnerGroup>>,
    blobs: BTreeMap<ContentId, (u64, RetainedObject)>,
    add_gate: Arc<tokio::sync::Mutex<()>>,
}

impl RetentionGroups {
    fn lock(&self) -> Result<MutexGuard<'_, HashMap<Ticket, Group>>> {
        self.groups
            .lock()
            .map_err(|_| anyhow!("native retention map poisoned"))
    }

    pub(super) fn reap(&self, now: Instant) -> Result<usize> {
        let expired = {
            let mut groups = self.lock()?;
            let expired = groups
                .extract_if(|_, group| group.expires <= now)
                .map(|(_, group)| group)
                .collect::<Vec<_>>();
            drop(groups);
            expired
        };
        Ok(expired.len())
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

    fn insert(&mut self, lease: Arc<RemoteResult>, next_bytes: u64) {
        let id = lease.id();
        for (&blob, &size) in lease.blobs() {
            self.blobs
                .entry(blob)
                .or_insert((size, RetainedObject::Result(id)));
        }
        self.workers
            .entry(lease.worker())
            .or_insert_with(|| lease.group());
        self.results.insert(id, lease);
        self.metadata_bytes = next_bytes;
    }

    fn insert_tree(&mut self, lease: Arc<RemoteTree>, next_bytes: u64) {
        let id = lease.id();
        for (&blob, &size) in lease.blobs() {
            self.blobs
                .entry(blob)
                .or_insert((size, RetainedObject::Tree(id)));
        }
        self.workers
            .entry(lease.worker())
            .or_insert_with(|| lease.group());
        self.trees.insert(id, lease);
        self.metadata_bytes = next_bytes;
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
            RetainedObject::Tree(id) => {
                let lease = self.trees.get(id).context("retained tree missing")?;
                ensure!(lease.valid(), NativeLeaseRejected::Expired);
                Ok(lease.worker())
            }
        }
    }
}

impl NativeSessions {
    /// Start a bounded, peer-owned retention group independent of compile
    /// admission slots. One group can pin thousands of successful actions.
    /// # Errors
    /// Returns an error if the retention group limit is exhausted.
    pub fn open_retention(&self, owner: crate::PeerId) -> Result<Ticket> {
        let mut groups = self.retained.lock()?;
        ensure!(
            groups.len() < self.limits.max_sessions,
            "native retention group capacity exceeded"
        );
        let ticket = loop {
            let ticket = Ticket(rand::random());
            if !groups.contains_key(&ticket) {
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
                trees: BTreeMap::new(),
                workers: BTreeMap::new(),
                blobs: BTreeMap::new(),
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
            lease.manifest().id()? == expected,
            "native retained result differs from observed result"
        );
        let gate = {
            let mut groups = self.retained.lock()?;
            let group = groups
                .get_mut(&group)
                .context("unknown native retention group")?;
            group.touch(owner, self.deadline())?;
            Arc::clone(&group.add_gate)
        };
        // One acquisition per group at a time; the registry lock is never
        // held across worker RPCs. The action lease remains live throughout.
        let _add = gate.lock().await;
        let (worker_group, next_bytes) = {
            let mut groups = self.retained.lock()?;
            let group = groups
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
            (group.workers.get(&lease.worker()).cloned(), next_bytes)
        };
        let acquired = if let Some(worker_group) = worker_group {
            worker_group.acquire(lease.manifest().clone()).await?
        } else {
            // Each build owns independent remote groups. Do not retain an
            // action group shared by unrelated build consumers.
            self.results
                .owners()
                .acquire_on(lease.worker(), lease.manifest().clone())
                .await?
        }
        .context("retained result unavailable on its worker")?;
        ensure!(acquired.valid(), NativeLeaseRejected::Expired);
        let mut groups = self.retained.lock()?;
        let group = groups
            .get_mut(&group)
            .context("unknown or expired native retention group")?;
        group.touch(owner, self.deadline())?;
        group.insert(Arc::new(acquired), next_bytes);
        Ok(())
    }

    /// Pin an exact resident immutable tree for a build without uploading it.
    /// A false return means no worker confirmed ownership; callers may reacquire.
    /// # Errors
    /// Invalid manifest, unauthorized/expired group, or metadata limit.
    pub async fn retain_tree(
        &self,
        group: Ticket,
        manifest: TreeManifest,
        owner: PeerId,
    ) -> Result<bool> {
        let id = manifest.id()?;
        let blobs = manifest.blobs()?;
        let gate = {
            let mut groups = self.retained.lock()?;
            let group = groups
                .get_mut(&group)
                .context("unknown native retention group")?;
            group.touch(owner, self.deadline())?;
            Arc::clone(&group.add_gate)
        };
        let _add = gate.lock().await;
        let next_bytes = {
            let mut groups = self.retained.lock()?;
            let group = groups
                .get_mut(&group)
                .context("unknown native retention group")?;
            group.touch(owner, self.deadline())?;
            if group.trees.contains_key(&id) {
                return Ok(true);
            }
            group.admission_charge(
                &manifest,
                &blobs,
                u64::try_from(self.limits.max_manifest_cache_bytes)?,
            )?
        };
        let Some(provisional) = self.results.owners().discover(None, &manifest).await? else {
            return Ok(false);
        };
        let existing = {
            let mut groups = self.retained.lock()?;
            let group = groups
                .get_mut(&group)
                .context("unknown native retention group")?;
            group.touch(owner, self.deadline())?;
            group.workers.get(&provisional.worker()).cloned()
        };
        let acquired = if let Some(existing) = existing {
            // Keep the discovery pin alive until the build-wide group owns it.
            existing
                .acquire(manifest)
                .await?
                .context("resident tree lost during retention")?
        } else {
            provisional
        };
        ensure!(acquired.valid(), NativeLeaseRejected::Expired);
        let mut groups = self.retained.lock()?;
        let group = groups
            .get_mut(&group)
            .context("unknown or expired native retention group")?;
        group.touch(owner, self.deadline())?;
        group.insert_tree(Arc::new(acquired), next_bytes);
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
            .get_mut(&group)
            .context("unknown or expired native retention group")?;
        group.touch(owner, self.deadline())?;
        blobs.iter().map(|&blob| group.source(blob)).collect()
    }

    /// Close a group, releasing all its content pins outside the registry lock.
    /// # Errors
    /// Returns an error for an unauthorized group or invalid registry.
    pub fn close_retention(&self, group: Ticket, owner: crate::PeerId) -> Result<()> {
        let removed = {
            let mut groups = self.retained.lock()?;
            let current = groups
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
